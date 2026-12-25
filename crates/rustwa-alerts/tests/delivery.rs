//! Alerts on their way to email and Telegram.

mod common;

use std::time::Duration;

use common::{FakeTelegram, World, tenant, token};
use rustwa_alerts::channels::{self, Changes, NewChannel, Target};
use rustwa_alerts::delivery::{AlertJob, EMAIL_QUEUE, TELEGRAM_QUEUE};
use rustwa_alerts::{AlertType, inbox};
use rustwa_core::{ErrorCode, new_uuid};
use rustwa_jobs::JobError;
use rustwa_notifications::{Mailer, SmtpSettings};
use rustwa_tenancy::tenant_tx;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

async fn alert(w: &World, subject: &str) {
    let mut tx = w.tx().await;
    let alert = inbox::NewAlert {
        tenant_id: w.ctx.tenant_id(),
        alert: AlertType::SessionDisconnected,
        session_id: Some(new_uuid()),
        webhook_id: None,
        subject: subject.into(),
        reason: Some("PROVIDER_UNAVAILABLE".into()),
    };
    inbox::publish(&mut tx, &[alert]).await.unwrap();
    tx.commit().await.unwrap();
}

fn telegram_target() -> Target {
    Target::telegram(&token().into(), "-1001234567890").unwrap()
}

async fn load(w: &World, id: Uuid) -> channels::Channel {
    channels::get(&mut w.tx().await, id).await.unwrap()
}

#[tokio::test]
async fn telegram_gets_plain_text_in_the_language_of_the_creator() {
    let w = World::new().await;
    let api = FakeTelegram::start().await;
    w.sql("UPDATE users SET locale = 'id', timezone = 'Asia/Jakarta'")
        .await;
    let channel = w
        .channel(&telegram_target(), &["session.disconnected"])
        .await;
    assert_eq!(channel.destination, "chat ...7890");
    alert(&w, "<b>Toko</b> [x](https://evil.example)").await;
    let jobs = w.jobs().await;
    assert_eq!(jobs.len(), 1);
    assert_eq!(jobs[0].0, TELEGRAM_QUEUE);
    w.deliverer(&api.url).handle(&jobs[0].1).await.unwrap();

    let (path, body) = &api.seen()[0];
    assert_eq!(*path, format!("/bot{}/sendMessage", token()));
    assert_eq!(body["chat_id"], "-1001234567890");
    assert!(body.get("parse_mode").is_none() && body.get("entities").is_none());
    let text = body["text"].as_str().unwrap();
    assert!(
        text.starts_with("[RustWa] \"<b>Toko</b> [x](https://evil.example)\" terputus\n"),
        "{text}"
    );
    assert!(
        text.contains("(Asia/Jakarta)") && text.contains("Alasan: "),
        "{text}"
    );
    assert!(
        text.contains("https://wa.example.com/sessions/ses_"),
        "{text}"
    );
    let after = load(&w, channel.id).await;
    assert!(after.last_success_at.is_some() && after.last_error.is_none());

    // The token is not stored in the clear, neither in the channel nor in a job.
    let stored: String = sqlx::query_scalar(
        "SELECT (SELECT string_agg(encode(encrypted_config, 'escape') || c::text, '')
                 FROM notification_channels c)
                || (SELECT string_agg(j::text, '') FROM jobs j)",
    )
    .fetch_one(w.db.pool())
    .await
    .unwrap();
    assert!(!stored.contains("t0ps3cret") && !stored.contains("1001234567890"));
    w.cleanup().await;
}

#[tokio::test]
async fn failures_have_codes_and_decide_about_retries() {
    let w = World::new().await;
    let api = FakeTelegram::start().await;
    let channel = w
        .channel(&telegram_target(), &["session.disconnected"])
        .await;
    alert(&w, "Shop").await;
    let job = w.jobs().await.remove(0).1;
    let deliverer = w.deliverer(&api.url);
    for (status, code, permanent) in [
        (500, "TELEGRAM_UNAVAILABLE", false),
        // Not followed.
        (302, "TELEGRAM_UNAVAILABLE", false),
        (401, "BOT_TOKEN_INVALID", true),
        (403, "BOT_BLOCKED", true),
        (400, "REJECTED", true),
    ] {
        api.answer_with(status);
        let e = deliverer.handle(&job).await.unwrap_err();
        assert_eq!(e.to_string(), code);
        assert_eq!(matches!(e, JobError::Permanent(_)), permanent, "{status}");
        let after = load(&w, channel.id).await;
        assert_eq!(after.last_error.as_deref(), Some(code));
        assert!(after.last_failure_at.is_some() && after.last_success_at.is_none());
    }
    assert_eq!(api.seen().len(), 5);
    api.answer_with(429);
    match deliverer.handle(&job).await.unwrap_err() {
        JobError::RetryAfter { delay, message } => {
            assert_eq!(message, "RATE_LIMITED");
            assert!(delay >= Duration::from_secs(3), "{delay:?}");
        }
        e => panic!("{e:?}"),
    }
    let e = w.deliverer("http://127.0.0.1:1").handle(&job).await;
    assert_eq!(e.unwrap_err().to_string(), "CONNECT_FAILED");
    api.answer_with(200);
    deliverer.handle(&job).await.unwrap();
    assert_eq!(load(&w, channel.id).await.last_error, None);
    w.cleanup().await;
}

#[tokio::test]
async fn what_is_no_longer_wanted_is_not_sent() {
    let w = World::new().await;
    let api = FakeTelegram::start().await;
    let channel = w
        .channel(&telegram_target(), &["session.disconnected"])
        .await;
    alert(&w, "Shop").await;
    let job = w.jobs().await.remove(0).1;
    let deliverer = w.deliverer(&api.url);

    w.sql("UPDATE tenants SET status = 'suspended'").await;
    deliverer.handle(&job).await.unwrap();
    w.sql("UPDATE tenants SET status = 'active'").await;
    let events = ["webhook.disabled".to_owned()];
    for changes in [
        Changes {
            enabled: Some(false),
            ..Changes::default()
        },
        Changes {
            enabled: Some(true),
            events: Some(&events),
            ..Changes::default()
        },
    ] {
        let mut tx = w.tx().await;
        let current = channels::lock(&mut tx, channel.id).await.unwrap();
        channels::update(&mut tx, None, &current, &changes)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        deliverer.handle(&job).await.unwrap();
    }
    let mut tx = w.tx().await;
    channels::delete(&mut tx, channel.id).await.unwrap();
    tx.commit().await.unwrap();
    deliverer.handle(&job).await.unwrap();
    assert!(api.seen().is_empty());
    w.cleanup().await;
}

async fn converse(stream: TcpStream, tx: UnboundedSender<String>) {
    let (read, mut write) = stream.into_split();
    let mut lines = BufReader::new(read).lines();
    write.write_all(b"220 test\r\n").await.unwrap();
    let (mut seen, mut in_data) = (String::new(), false);
    while let Ok(Some(line)) = lines.next_line().await {
        seen.push_str(&line);
        seen.push('\n');
        let answer = match line.as_str() {
            "." if in_data => {
                in_data = false;
                let _ = tx.send(std::mem::take(&mut seen));
                "250 ok"
            }
            _ if in_data => continue,
            "DATA" => {
                in_data = true;
                "354 go"
            }
            _ => "250 ok",
        };
        let _ = write.write_all(format!("{answer}\r\n").as_bytes()).await;
    }
}

/// Answers every SMTP conversation and returns the messages it got.
async fn smtp() -> (Mailer, UnboundedReceiver<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (tx, rx) = unbounded_channel();
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            tokio::spawn(converse(stream, tx.clone()));
        }
    });
    let mailer = Mailer::new(&SmtpSettings {
        url: format!("smtp://127.0.0.1:{port}?tls=none").into(),
        password: None,
        from: "wa@example.com".into(),
    });
    (mailer.unwrap(), rx)
}

/// The real workers: Telegram is down, and email arrives all the same.
#[tokio::test]
async fn a_broken_channel_does_not_hold_up_the_others() {
    let w = World::new().await;
    let silent = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (mailer, mut mails) = smtp().await;
    let telegram = w
        .channel(&telegram_target(), &["session.disconnected"])
        .await;
    let email = Target::email("ops@example.com").unwrap();
    let email = w.channel(&email, &["session.disconnected"]).await;
    for n in 0..20 {
        alert(&w, &format!("Shop {n}")).await;
    }
    let mut deliverer = w.deliverer(&format!("http://{}", silent.local_addr().unwrap()));
    deliverer.mailer = Some(mailer);
    let stop = CancellationToken::new();
    let workers: Vec<_> = deliverer
        .workers(Duration::from_millis(100))
        .into_iter()
        .map(|worker| tokio::spawn(worker.run(stop.clone())))
        .collect();
    for _ in 0..20 {
        // Well within the timeout of a request to Telegram.
        let mail = tokio::time::timeout(Duration::from_secs(8), mails.recv())
            .await
            .expect("email is held up")
            .unwrap();
        assert!(mail.contains("RCPT TO:<ops@example.com>"), "{mail}");
        assert!(mail.contains("is disconnected"), "{mail}");
    }
    stop.cancel();
    for worker in workers {
        worker.await.unwrap().unwrap();
    }
    assert!(load(&w, email.id).await.last_success_at.is_some());
    assert!(load(&w, telegram.id).await.last_success_at.is_none());
    // Interrupted, not lost.
    let jobs = w.jobs().await;
    assert_eq!(jobs.iter().filter(|j| j.0 == TELEGRAM_QUEUE).count(), 20);
    w.cleanup().await;
}

#[tokio::test]
async fn channels_belong_to_one_tenant_and_are_limited() {
    let w = World::new().await;
    let (other, _) = tenant(&w.db, &w.app, "b").await;
    let channel = w.channel(&telegram_target(), &["webhook.disabled"]).await;
    let mut tx = tenant_tx(&w.app, &other).await.unwrap();
    let missing = |r: Result<(), rustwa_core::Error>| {
        assert_eq!(r.unwrap_err().code(), ErrorCode::NotFound);
    };
    assert!(channels::list(&mut tx).await.unwrap().is_empty());
    missing(channels::get(&mut tx, channel.id).await.map(drop));
    missing(channels::delete(&mut tx, channel.id).await);
    missing(channels::start_test(&mut tx, channel.id).await);
    let kms = Some(&*w.kms);
    missing(
        channels::load_target(&mut tx, kms, channel.id)
            .await
            .map(drop),
    );
    drop(tx);

    // In parallel, so that a limit without a lock would be passed.
    let mut tasks = tokio::task::JoinSet::new();
    for _ in 0..25 {
        let (pool, ctx) = (w.app.clone(), w.ctx.clone());
        tasks.spawn(async move {
            let target = Target::email("ops@example.com")?;
            let mut tx = tenant_tx(&pool, &ctx).await?;
            let events = ["webhook.disabled".to_owned()];
            let new = NewChannel {
                name: "x",
                target: &target,
                events: &events,
                created_by: None,
            };
            channels::create(&mut tx, None, &new).await?;
            tx.commit().await
        });
    }
    let results = tasks.join_all().await;
    assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 19);
    for e in results.into_iter().filter_map(Result::err) {
        assert_eq!(e.code(), ErrorCode::QuotaExceeded);
    }
    assert!(w.jobs().await.iter().all(|j| j.0 != EMAIL_QUEUE));

    // Somebody else's channel in a job is resolved to the tenant of the channel, not trusted.
    let api = FakeTelegram::start().await;
    let job = AlertJob {
        channel_id: channel.id,
        notification_id: Some(new_uuid()),
    };
    w.deliverer(&api.url).handle(&job).await.unwrap();
    assert!(api.seen().is_empty());
    w.cleanup().await;
}
