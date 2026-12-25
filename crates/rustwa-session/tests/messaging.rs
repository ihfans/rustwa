//! Messages from the queue through the supervisor to the sandbox, and back.

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::{World, config};
use rustwa_core::{Error, ErrorCode, IdPrefix, PrefixedId, new_uuid};
use rustwa_media::{MediaService, Scanner, Store};
use rustwa_messaging::messages::{
    self, Direction, Filter, Message, MessageStatus as M, NewMessage, Priority, Target,
};
use rustwa_messaging::queue::{self, Next};
use rustwa_messaging::{Content, conversations};
use rustwa_provider::sandbox::numbers;
use rustwa_provider::{
    Accepted, BoxFuture, Capability, CapabilitySet, CloseReason, ConnectRequest, Connected,
    Connection, ConnectionStatus, DeliveryStatus, DeliveryUpdate, DisconnectMode, EventSender,
    InboundContent, InboundMessage, Media, MediaKind, OutboundMessage, Provider, ProviderError,
    ProviderErrorCode, ProviderEvent, ProviderType, SendOutcome, event_channel,
};
use rustwa_session::sessions::{self, SessionStatus as S};
use rustwa_tenancy::tenant_tx;
use serde_json::json;
use time::OffsetDateTime;
use uuid::Uuid;

fn text(to: &str) -> NewMessage {
    NewMessage {
        to: Target::Phone(to.parse().unwrap()),
        content: Content::Text { body: "hi".into() },
        reply_to: None,
        priority: Priority::Normal,
        ttl_seconds: 3600,
    }
}

fn person(n: usize) -> String {
    format!("+62812000{n:05}")
}

impl World {
    async fn try_enqueue(&self, session: Uuid, new: &NewMessage) -> Result<Message, Error> {
        let mut tx = tenant_tx(&self.app, &self.ctx).await.unwrap();
        sessions::lock_for_sending(&mut tx, session).await?;
        let message = messages::enqueue(&mut tx, session, CapabilitySet::all(), new).await?;
        tx.commit().await.unwrap();
        Ok(message)
    }

    async fn enqueue(&self, session: Uuid, new: &NewMessage) -> Uuid {
        self.try_enqueue(session, new).await.unwrap().id
    }

    async fn retry(&self, id: Uuid, accept_duplicate: bool) -> Result<Message, Error> {
        let mut tx = tenant_tx(&self.app, &self.ctx).await.unwrap();
        let session = messages::get(&mut tx, id).await.unwrap().session_id;
        sessions::lock_for_sending(&mut tx, session).await?;
        let message = messages::retry(&mut tx, id, accept_duplicate).await?;
        tx.commit().await.unwrap();
        Ok(message)
    }

    async fn message(&self, id: Uuid) -> Message {
        let mut tx = tenant_tx(&self.app, &self.ctx).await.unwrap();
        messages::get(&mut tx, id).await.unwrap()
    }

    #[track_caller]
    fn until_message(&self, id: Uuid, status: M) -> impl Future<Output = Message> + '_ {
        let caller = std::panic::Location::caller();
        async move {
            for _ in 0..1000 {
                let message = self.message(id).await;
                if message.status == status {
                    return message;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            panic!("{caller}: never {status:?}: {:?}", self.message(id).await);
        }
    }

    async fn attempts(&self, id: Uuid) -> Vec<String> {
        let mut tx = tenant_tx(&self.app, &self.ctx).await.unwrap();
        let mut attempts = messages::attempts(&mut tx, id, 100).await.unwrap();
        attempts.reverse();
        attempts.into_iter().map(|a| a.status).collect()
    }

    async fn message_events(&self, session: Uuid, id: Uuid) -> Vec<String> {
        let id = PrefixedId::from_uuid(IdPrefix::Message, id).to_string();
        let mut tx = tenant_tx(&self.app, &self.ctx).await.unwrap();
        rustwa_events::list_for_session(&mut tx, session, 0, 10_000)
            .await
            .unwrap()
            .into_iter()
            .filter(|e| e.payload["message_id"] == json!(id))
            .map(|e| e.event_type)
            .collect()
    }

    async fn inbox(&self) -> Vec<Message> {
        let filter = Filter {
            direction: Some(Direction::Inbound),
            ..Filter::default()
        };
        let mut tx = tenant_tx(&self.app, &self.ctx).await.unwrap();
        let page = messages::list(&mut tx, &filter, 100, None).await.unwrap();
        page.items
    }
}

#[tokio::test]
async fn a_message_is_sent_and_followed_until_it_is_read() {
    let w = World::new().await;
    let running = w.start("w1");
    let session = w.paired().await;
    let id = w.enqueue(session, &text(numbers::READ)).await;
    let message = w.until_message(id, M::Read).await;
    assert!(message.error.is_none() && message.attempt_count == 1);
    let (sent, delivered) = (message.sent_at.unwrap(), message.delivered_at.unwrap());
    assert!(sent <= delivered && delivered <= message.read_at.unwrap());
    assert_eq!(w.attempts(id).await, ["ACCEPTED"]);
    assert_eq!(
        w.message_events(session, id).await,
        [
            "message.queued",
            "message.sent",
            "message.delivered",
            "message.read"
        ]
    );
    // Events point at the message; what it says is only in the message.
    let leaks: i64 =
        sqlx::query_scalar("SELECT count(*) FROM events WHERE payload::text ~ 'hi\"|999000'")
            .fetch_one(w.db.pool())
            .await
            .unwrap();
    assert_eq!(leaks, 0);
    running.stop().await;
    w.cleanup().await;
}

#[tokio::test]
async fn every_outcome_leads_to_the_right_status() {
    let w = World::new().await;
    let running = w.start("w1");
    let session = w.paired().await;
    let cases = [
        (
            numbers::UNREACHABLE,
            M::Failed,
            Some("RECIPIENT_UNREACHABLE"),
            vec!["NOT_SENT"],
        ),
        (
            numbers::REJECTED,
            M::Failed,
            Some("MESSAGE_REJECTED"),
            vec!["NOT_SENT"],
        ),
        (
            numbers::DELIVERY_FAILS,
            M::Failed,
            Some("RECIPIENT_UNREACHABLE"),
            vec!["ACCEPTED"],
        ),
        (
            numbers::FAILS_ONCE,
            M::Read,
            None,
            vec!["NOT_SENT", "ACCEPTED"],
        ),
        (
            numbers::UNAVAILABLE,
            M::Failed,
            Some("PROVIDER_UNAVAILABLE"),
            vec!["NOT_SENT"; 3],
        ),
        (
            numbers::UNKNOWN_LOST,
            M::Unknown,
            Some("RESULT_UNKNOWN"),
            vec!["UNKNOWN"],
        ),
        // Reconciled by the delivery report, without sending again.
        (numbers::UNKNOWN_DELIVERED, M::Read, None, vec!["UNKNOWN"]),
    ];
    let mut ids = Vec::new();
    for (number, ..) in &cases {
        ids.push(w.enqueue(session, &text(number)).await);
    }
    for (id, (number, status, code, attempts)) in ids.iter().zip(&cases) {
        let message = w.until_message(*id, *status).await;
        let found = message.error.map(|e| e.code);
        assert_eq!(found.as_deref(), *code, "{number}");
        assert_eq!(w.attempts(*id).await, *attempts, "{number}");
    }
    let unknown = ids[5];
    assert_eq!(
        w.message_events(session, unknown).await,
        ["message.queued", "message.unknown"]
    );

    // A failure can be repeated, an unknown result only when a duplicate is acceptable.
    let err = w.retry(unknown, false).await.unwrap_err();
    assert_eq!(err.code(), ErrorCode::ResultUnknown);
    assert_eq!(
        w.retry(unknown, true).await.unwrap().status,
        M::Queued,
        "accepted"
    );
    assert_eq!(w.retry(ids[0], false).await.unwrap().status, M::Queued);
    let failed = w.until_message(ids[0], M::Failed).await;
    assert_eq!(failed.attempt_count, 2);
    let err = w.retry(ids[3], true).await.unwrap_err();
    assert_eq!(err.code(), ErrorCode::Conflict);
    running.stop().await;
    w.cleanup().await;
}

#[tokio::test]
async fn a_lost_connection_leaves_no_message_behind() {
    let w = World::new().await;
    let running = w.start("w1");
    let session = w.paired().await;
    let lost = w.enqueue(session, &text(numbers::CONNECTION_LOST)).await;
    let message = w.until_message(lost, M::Unknown).await;
    assert_eq!(
        message.error.unwrap().reason.as_deref(),
        Some("connection_lost")
    );
    // The next one waits for the new connection.
    let next = w.enqueue(session, &text(numbers::READ)).await;
    w.until_message(next, M::Read).await;
    // Here the provider reports a lost connection: certainly not sent, so it is tried again.
    let retried = w.enqueue(session, &text(numbers::RECONNECTS)).await;
    for _ in 0..500 {
        if w.attempts(retried).await.len() > 3 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        w.attempts(retried).await.len() > 3,
        "waiting does not count"
    );
    assert_eq!(w.attempts(lost).await, ["UNKNOWN"], "never repeated");
    running.stop().await;
    w.cleanup().await;
}

#[tokio::test]
async fn a_crash_while_sending_is_not_repeated_and_the_queue_survives() {
    let w = World::new().await;
    let running = w.start("w1");
    let session = w.paired().await;
    let open = w.enqueue(session, &text(numbers::SLOW)).await;
    w.until_message(open, M::Processing).await;
    // The same chat has to wait for its turn.
    let queued = w.enqueue(session, &text(numbers::SLOW)).await;
    running.task.abort();
    let _ = running.task.await;
    assert_eq!(w.message(queued).await.status, M::Queued);

    let running = w.start("w2");
    let message = w.until_message(open, M::Unknown).await;
    assert_eq!(
        message.error.unwrap().reason.as_deref(),
        Some("interrupted")
    );
    w.until_message(queued, M::Read).await;
    assert_eq!(w.attempts(open).await, ["UNKNOWN"]);
    assert_eq!(w.attempts(queued).await, ["ACCEPTED"]);
    running.stop().await;
    w.cleanup().await;
}

#[tokio::test]
async fn a_shutdown_waits_for_the_answer_and_keeps_the_rest() {
    let w = World::new().await;
    // Enough time for the slow recipient.
    let mut patient = config("w1");
    patient.lease = Duration::from_secs(10);
    let running = w.start_with(patient, w.sandbox.clone());
    let session = w.paired().await;
    let open = w.enqueue(session, &text(numbers::SLOW)).await;
    w.until_message(open, M::Processing).await;
    let queued = w.enqueue(session, &text(numbers::SLOW)).await;
    running.stop().await;
    let status = w.message(open).await.status;
    assert!(
        matches!(status, M::Accepted | M::Sent | M::Delivered | M::Read),
        "{status:?}"
    );
    assert_eq!(w.message(queued).await.status, M::Queued);
    assert!(w.attempts(queued).await.is_empty());

    let running = w.start("w2");
    w.until_message(queued, M::Read).await;

    // A session that is meant to be stopped takes no messages.
    w.disconnect(session, false).await;
    let err = w
        .try_enqueue(session, &text(numbers::READ))
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::SessionNotConnected);
    running.stop().await;
    w.cleanup().await;
}

/// Number, start and end of every attempt, in the order they started.
async fn timeline(w: &World) -> Vec<(i16, Uuid, OffsetDateTime, OffsetDateTime)> {
    sqlx::query_as(
        "SELECT m.priority, m.id, a.started_at, COALESCE(a.finished_at, now())
         FROM message_attempts a JOIN messages m ON m.id = a.message_id
         ORDER BY a.started_at",
    )
    .fetch_all(w.db.pool())
    .await
    .unwrap()
}

#[tokio::test]
async fn urgent_messages_go_first_and_bulk_leaves_room() {
    let w = World::new().await;
    let running = w.start("w1");
    let session = w.paired().await;
    running.stop().await;
    let mut ids = Vec::new();
    for n in 0..12 {
        let priority = match n {
            10 => Priority::Normal,
            11 => Priority::Transactional,
            _ => Priority::Bulk,
        };
        let new = NewMessage {
            priority,
            ..text(&person(n))
        };
        ids.push(w.enqueue(session, &new).await);
    }
    let running = w.start("w2");
    for id in &ids {
        w.until_message(*id, M::Read).await;
    }
    let sends = timeline(&w).await;
    assert_eq!(
        sends.iter().map(|s| s.0).collect::<Vec<_>>(),
        [0, 5, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9]
    );
    let bulk: Vec<_> = sends.iter().filter(|s| s.0 == 9).collect();
    for (_, _, started, _) in &bulk {
        let open = bulk.iter().filter(|b| b.2 <= *started && b.3 > *started);
        assert!(open.count() <= 3, "bulk leaves room");
    }
    running.stop().await;
    w.cleanup().await;
}

#[tokio::test]
async fn one_chat_keeps_its_order_while_others_go_on() {
    // Long enough for a busy machine.
    let w = World::with_slow_answer(Duration::from_secs(8)).await;
    let running = w.start("w1");
    let session = w.paired().await;
    let slow = w.enqueue(session, &text(numbers::SLOW)).await;
    w.until_message(slow, M::Processing).await;
    let mut ids = Vec::new();
    for _ in 0..4 {
        ids.push(w.enqueue(session, &text(numbers::READ)).await);
    }
    for id in &ids {
        w.until_message(*id, M::Read).await;
    }
    assert_eq!(
        w.message(slow).await.status,
        M::Processing,
        "nobody waits for a slow answer to another chat"
    );
    let sends: Vec<_> = timeline(&w)
        .await
        .into_iter()
        .filter(|s| s.1 != slow)
        .collect();
    assert_eq!(sends.iter().map(|s| s.1).collect::<Vec<_>>(), ids);
    assert!(sends.windows(2).all(|pair| pair[0].3 <= pair[1].2));
    running.stop().await;
    w.cleanup().await;
}

#[tokio::test]
async fn received_messages_are_stored_with_their_conversation() {
    let w = World::new().await;
    let running = w.start("w1");
    let session = w.paired().await;
    let sent = w.enqueue(session, &text(numbers::REPLIES)).await;
    w.until_message(sent, M::Read).await;
    let mut inbox = Vec::new();
    for _ in 0..500 {
        inbox = w.inbox().await;
        if !inbox.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let reply = &inbox[0];
    assert_eq!(reply.status, M::Received);
    assert_eq!(
        reply.conversation_id,
        w.message(sent).await.conversation_id,
        "same chat"
    );
    assert_eq!(reply.content["type"], "text");
    assert_eq!(
        w.message_events(session, reply.id).await,
        ["message.received"]
    );
    let mut tx = tenant_tx(&w.app, &w.ctx).await.unwrap();
    let chat = conversations::get(&mut tx, reply.conversation_id)
        .await
        .unwrap();
    assert_eq!(chat.last_message_id, reply.id);
    assert_eq!(**chat.display_name.as_ref().unwrap(), "Sandbox contact");
    drop(tx);

    // Text that PostgreSQL cannot store must not block the messages after it.
    let from = person(1);
    let phone = w.sandbox.control(session).unwrap();
    phone.receive_text(from.parse().unwrap(), Some("x\0".into()), "a\0b");
    phone.receive_text(from.parse().unwrap(), None, "next");
    for _ in 0..500 {
        inbox = w.inbox().await;
        if inbox.len() == 3 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(inbox[0].content["body"], "next");
    assert_eq!(inbox[1].content["body"], "a\u{fffd}b");
    running.stop().await;
    w.cleanup().await;
}

#[tokio::test]
async fn duplicates_are_dropped_only_for_the_same_sender() {
    let w = World::new().await;
    let session = w.session().await;
    let message = |sender: &str, content| {
        InboundMessage::new(
            "same-id".into(),
            sender.parse().unwrap(),
            content,
            OffsetDateTime::now_utc() + Duration::from_secs(86400),
        )
        .in_group("group-1".into())
    };
    let hi = || InboundContent::Text("hi".into());
    let mut tx = tenant_tx(&w.app, &w.ctx).await.unwrap();
    let (a, b) = (person(1), person(2));
    assert!(
        queue::receive(&mut tx, session, &message(&a, hi()), None)
            .await
            .unwrap()
    );
    assert!(
        !queue::receive(&mut tx, session, &message(&a, hi()), None)
            .await
            .unwrap()
    );
    // Somebody else in the group cannot suppress a message by using its ID.
    assert!(
        queue::receive(&mut tx, session, &message(&b, hi()), None)
            .await
            .unwrap()
    );
    let reaction = InboundMessage::new(
        "other".into(),
        a.parse().unwrap(),
        InboundContent::Reaction {
            external_id: "same-id".into(),
            emoji: "x".into(),
        },
        OffsetDateTime::now_utc(),
    )
    .in_group("group-1".into());
    assert!(
        queue::receive(&mut tx, session, &reaction, None)
            .await
            .unwrap()
    );
    tx.commit().await.unwrap();

    let inbox = w.inbox().await;
    assert_eq!(inbox.len(), 3);
    assert_eq!(inbox[0].content["type"], "reaction");
    assert!(
        inbox[0].content["message_id"]
            .as_str()
            .unwrap()
            .starts_with("msg_")
    );
    assert!(
        inbox[2].sent_at.unwrap() <= OffsetDateTime::now_utc(),
        "a sender cannot date a message in the future"
    );
    let mut tx = tenant_tx(&w.app, &w.ctx).await.unwrap();
    let chats = conversations::list(&mut tx, Some(session), 10, None)
        .await
        .unwrap();
    assert_eq!(chats.items.len(), 1);
    assert_eq!(chats.items[0].phone_number, None);

    // Answer in the group, and react to a message in it.
    let chat = chats.items[0].id;
    let new = NewMessage {
        to: Target::Conversation(chat),
        reply_to: Some(inbox[2].id),
        ..text(&a)
    };
    let all = CapabilitySet::all();
    let queued = messages::enqueue(&mut tx, session, all, &new)
        .await
        .unwrap();
    assert_eq!((queued.conversation_id, queued.counterpart), (chat, None));
    let err = messages::enqueue(&mut tx, session, all.without(Capability::Groups), &new).await;
    assert_eq!(err.unwrap_err().code(), ErrorCode::CapabilityNotSupported);
    // The message to answer is in another chat.
    let elsewhere = NewMessage {
        reply_to: Some(inbox[2].id),
        ..text(&a)
    };
    let err = messages::enqueue(&mut tx, session, all, &elsewhere).await;
    assert_eq!(err.unwrap_err().code(), ErrorCode::ValidationError);
    let Next::Send(out) = queue::next(&mut tx, session, true).await.unwrap() else {
        panic!("one message is due");
    };
    assert_eq!(out.message.reply_to.as_deref(), Some("same-id"));
    drop(tx);
    w.cleanup().await;
}

#[tokio::test]
async fn delivery_reports_never_turn_back() {
    let w = World::new().await;
    let session = w.session().await;
    let mut tx = tenant_tx(&w.app, &w.ctx).await.unwrap();
    let id = messages::enqueue(&mut tx, session, CapabilitySet::all(), &text(&person(1)))
        .await
        .unwrap()
        .id;
    let Next::Send(out) = queue::next(&mut tx, session, true).await.unwrap() else {
        panic!("one message is due");
    };
    assert_eq!(out.id, id);
    let update = |status, client_ref| DeliveryUpdate {
        external_id: "ext".into(),
        client_ref,
        status,
        at: OffsetDateTime::now_utc(),
    };
    let failed = DeliveryStatus::Failed(ProviderErrorCode::Rejected);
    // Too early: the send is not answered yet.
    for early in [
        update(DeliveryStatus::Sent, Some(id)),
        update(failed, Some(id)),
        update(DeliveryStatus::Read, None),
    ] {
        assert!(!queue::apply_update(&mut tx, session, &early).await.unwrap());
    }
    let policy = rustwa_messaging::RetryPolicy::default();
    let accepted = SendOutcome::Accepted(Accepted {
        external_id: "ext".into(),
    });
    let late = SendOutcome::NotSent(ProviderErrorCode::Unavailable.into());
    for outcome in [&accepted, &late] {
        // The second answer to the same attempt is ignored.
        queue::record(&mut tx, session, id, 1, outcome, &policy)
            .await
            .unwrap();
        let message = messages::get(&mut tx, id).await.unwrap();
        assert_eq!(message.status, M::Accepted);
    }
    for (status, expected) in [
        (DeliveryStatus::Delivered, M::Delivered),
        (DeliveryStatus::Sent, M::Delivered),
        (failed, M::Delivered),
        (DeliveryStatus::Read, M::Read),
        (DeliveryStatus::Delivered, M::Read),
    ] {
        let update = update(status, None);
        assert!(
            queue::apply_update(&mut tx, session, &update)
                .await
                .unwrap()
        );
        let message = messages::get(&mut tx, id).await.unwrap();
        assert_eq!(message.status, expected);
        assert!(message.sent_at.is_some() && message.delivered_at.is_some());
    }

    // Only "read" is reported: the steps before it are implied, and each is told once.
    let quick = messages::enqueue(&mut tx, session, CapabilitySet::all(), &text(&person(3)))
        .await
        .unwrap()
        .id;
    queue::next(&mut tx, session, true).await.unwrap();
    for status in [
        DeliveryStatus::Read,
        DeliveryStatus::Sent,
        DeliveryStatus::Delivered,
    ] {
        let update = update(status, Some(quick));
        assert!(
            queue::apply_update(&mut tx, session, &update)
                .await
                .unwrap()
        );
    }
    let ids = [id, quick].map(|id| PrefixedId::from_uuid(IdPrefix::Message, id).to_string());
    let events = rustwa_events::list_for_session(&mut tx, session, 0, 100)
        .await
        .unwrap();
    for id in ids {
        let told: Vec<_> = events
            .iter()
            .filter(|e| e.payload["message_id"] == json!(id))
            .map(|e| e.event_type.as_str())
            .collect();
        let expected = [
            "message.queued",
            "message.sent",
            "message.delivered",
            "message.read",
        ];
        assert_eq!(told, expected);
    }

    // Taken, but the sender never learned about it: back into the queue.
    let other = messages::enqueue(&mut tx, session, CapabilitySet::all(), &text(&person(2)))
        .await
        .unwrap()
        .id;
    queue::next(&mut tx, session, true).await.unwrap();
    queue::release(&mut tx, session, &[other]).await.unwrap();
    let status = messages::get(&mut tx, other).await.unwrap().status;
    assert_eq!(status, M::Processing);
    queue::release(&mut tx, session, &[]).await.unwrap();
    let status = messages::get(&mut tx, other).await.unwrap().status;
    assert_eq!(status, M::Queued);
    drop(tx);
    w.cleanup().await;
}

/// Reports a delivery before it answers the send, and cannot carry our reference.
struct Hasty;

struct HastyConnection(tokio::sync::Mutex<Option<EventSender>>);

impl Provider for Hasty {
    fn provider_type(&self) -> ProviderType {
        ProviderType::Sandbox
    }
    fn capabilities(&self) -> CapabilitySet {
        CapabilitySet::all()
    }
    fn connect(&self, _: ConnectRequest) -> BoxFuture<'_, Result<Connected, ProviderError>> {
        Box::pin(async {
            let (events, stream) = event_channel(8);
            for status in [ConnectionStatus::Connecting, ConnectionStatus::Connected] {
                events.send(ProviderEvent::StatusChanged(status)).await;
            }
            Ok(Connected {
                connection: Arc::new(HastyConnection(Some(events).into())),
                events: stream,
            })
        })
    }
}

impl Connection for HastyConnection {
    fn status(&self) -> ConnectionStatus {
        ConnectionStatus::Connected
    }
    fn send<'a>(&'a self, message: &'a OutboundMessage) -> BoxFuture<'a, SendOutcome> {
        Box::pin(async move {
            let external_id = format!("hasty-{}", message.client_ref);
            let events = self.0.lock().await;
            events
                .as_ref()
                .unwrap()
                .send(ProviderEvent::DeliveryUpdated(DeliveryUpdate {
                    external_id: external_id.clone(),
                    client_ref: None,
                    status: DeliveryStatus::Delivered,
                    at: OffsetDateTime::now_utc(),
                }))
                .await;
            drop(events);
            tokio::time::sleep(Duration::from_millis(50)).await;
            SendOutcome::Accepted(Accepted { external_id })
        })
    }
    fn disconnect(&self, _: DisconnectMode) -> BoxFuture<'_, Result<(), ProviderError>> {
        Box::pin(async {
            if let Some(events) = self.0.lock().await.take() {
                events.close(CloseReason::Requested);
            }
            Ok(())
        })
    }
}

#[tokio::test]
async fn a_report_that_is_faster_than_the_answer_is_not_lost() {
    let w = World::new().await;
    let mut config = config("w1");
    // Losing the lease on a busy machine is not the subject here.
    config.lease = Duration::from_secs(30);
    let running = w.start_with(config, Arc::new(Hasty));
    let session = w.session().await;
    w.connect(session).await;
    w.until_status(session, S::Connected).await;
    for n in 0..3 {
        let id = w.enqueue(session, &text(&person(n))).await;
        w.until_message(id, M::Delivered).await;
        // Stored together with the answer, so a worker that dies right after it loses nothing.
        let together: bool = sqlx::query_scalar(
            "SELECT m.xmin = a.xmin FROM messages m
             JOIN message_attempts a ON a.message_id = m.id WHERE m.id = $1",
        )
        .bind(id)
        .fetch_one(w.db.pool())
        .await
        .unwrap();
        assert!(together);
    }
    running.stop().await;
    w.cleanup().await;
}

#[tokio::test]
async fn messages_expire_and_end_with_their_session() {
    let w = World::new().await;
    let session = w.session().await;
    // Meant to be connected, but there is no worker.
    w.connect(session).await;
    let late = w.enqueue(session, &text(&person(1))).await;
    let waiting = w.enqueue(session, &text(&person(2))).await;
    sqlx::query("UPDATE messages SET expires_at = now() WHERE id = $1")
        .bind(late)
        .execute(w.db.pool())
        .await
        .unwrap();
    assert_eq!(queue::sweep(&w.app).await.unwrap(), 1);
    assert_eq!(queue::sweep(&w.app).await.unwrap(), 0);
    let message = w.message(late).await;
    assert_eq!(message.status, M::Failed);
    assert_eq!(message.error.unwrap().code, "MESSAGE_EXPIRED");
    assert_eq!(
        w.message_events(session, late).await,
        ["message.queued", "message.failed"]
    );
    assert_eq!(w.message(waiting).await.status, M::Queued);

    w.disconnect(session, false).await;
    let mut tx = tenant_tx(&w.app, &w.ctx).await.unwrap();
    sessions::delete(&mut tx, session).await.unwrap();
    tx.commit().await.unwrap();
    let message = w.message(waiting).await;
    assert_eq!(message.status, M::Failed);
    assert_eq!(
        message.error.unwrap().reason.as_deref(),
        Some("session_deleted")
    );
    let missing = PrefixedId::from_uuid(IdPrefix::Message, new_uuid()).to_string();
    assert!(missing.starts_with("msg_"));
    w.cleanup().await;
}

#[tokio::test]
async fn a_stuck_scanner_costs_the_file_but_no_message() {
    let mut w = World::new().await;
    // Accepts connections and never answers.
    let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let scanner = Scanner::new(silent.local_addr().unwrap().to_string());
    let files = tempfile::tempdir().unwrap();
    let store = Store::Local(files.path().to_owned());
    w.media = Arc::new(MediaService::new(w.app.clone(), store, Some(scanner), 1024));
    let running = w.start("w1");
    let session = w.paired().await;
    let control = w.sandbox.control(session).unwrap();
    let from = || person(1).parse().unwrap();
    for _ in 0..3 {
        let media = Media {
            kind: MediaKind::Document,
            mime_type: "text/plain".into(),
            data: Arc::<[u8]>::from(&b"hello"[..]).into(),
            file_name: None,
            caption: None,
        };
        control.receive_media(from(), media);
    }
    control.receive_text(from(), None, "after the files");
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(w.inbox().await.len(), 0, "the first file is being checked");
    running.stop().await;
    let inbox = w.inbox().await;
    assert_eq!(inbox.len(), 4);
    w.cleanup().await;
}

/// Delivers one message with a file twice, as after a reconnect.
struct Repeating;

impl Provider for Repeating {
    fn provider_type(&self) -> ProviderType {
        ProviderType::Sandbox
    }
    fn capabilities(&self) -> CapabilitySet {
        CapabilitySet::all()
    }
    fn connect(&self, _: ConnectRequest) -> BoxFuture<'_, Result<Connected, ProviderError>> {
        Box::pin(async {
            let (events, stream) = event_channel(8);
            for status in [ConnectionStatus::Connecting, ConnectionStatus::Connected] {
                events.send(ProviderEvent::StatusChanged(status)).await;
            }
            let message = |id: &str, content| {
                let from = person(1).parse().unwrap();
                let at = OffsetDateTime::now_utc();
                ProviderEvent::MessageReceived(InboundMessage::new(id.into(), from, content, at))
            };
            for _ in 0..2 {
                let media = Media {
                    kind: MediaKind::Document,
                    mime_type: "text/plain".into(),
                    data: Arc::<[u8]>::from(&b"hello"[..]).into(),
                    file_name: None,
                    caption: None,
                };
                let content = InboundContent::Media(media);
                events.send(message("same", content)).await;
            }
            let last = InboundContent::Text("last".into());
            events.send(message("last", last)).await;
            Ok(Connected {
                connection: Arc::new(HastyConnection(Some(events).into())),
                events: stream,
            })
        })
    }
}

#[tokio::test]
async fn a_repeated_message_does_not_keep_a_second_file() {
    let w = World::new().await;
    let mut config = config("w1");
    config.lease = Duration::from_secs(30);
    let running = w.start_with(config, Arc::new(Repeating));
    let session = w.session().await;
    w.connect(session).await;
    for _ in 0..1000 {
        if w.inbox().await.len() == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    running.stop().await;
    assert_eq!(w.inbox().await.len(), 2);
    // The one that the message uses stays, the copy goes.
    let files: Vec<(String, bool)> = sqlx::query_as(
        "SELECT f.status, EXISTS (SELECT 1 FROM messages m WHERE m.media_id = f.id)
         FROM media_files f ORDER BY f.created_at",
    )
    .fetch_all(w.db.pool())
    .await
    .unwrap();
    assert_eq!(files, [("READY".into(), true), ("DELETING".into(), false)]);
    assert_eq!(w.media.tidy().await.unwrap(), 1);
    w.cleanup().await;
}
