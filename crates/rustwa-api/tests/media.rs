//! Media files over HTTP, and on their way through a session.

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::{Client, Fixture, ref_id};
use http::{HeaderMap, Method, StatusCode, header};
use rustwa_core::{IdPrefix, PrefixedId, new_uuid};
use rustwa_provider::sandbox::numbers;
use rustwa_provider::{Media, MediaKind};
use rustwa_session::{Supervisor, SupervisorConfig};
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

fn png() -> Vec<u8> {
    let mut data = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR".to_vec();
    data.extend([0, 0, 0, 2, 0, 0, 0, 3]);
    data.extend([8, 6, 0, 0, 0]);
    data
}

async fn upload(c: &mut Client, mime_type: &str, data: Vec<u8>) -> (StatusCode, Value) {
    let (status, _, body) = c
        .send_raw(Method::POST, "/v1/media", Some((mime_type, data)))
        .await;
    (status, serde_json::from_slice(&body).unwrap())
}

async fn png_id(c: &mut Client) -> String {
    let (status, body) = upload(c, "image/png", png()).await;
    assert_eq!(status, 201, "{body}");
    body["data"]["id"].as_str().unwrap().to_owned()
}

async fn download(c: &mut Client, uri: &str) -> (StatusCode, HeaderMap, Vec<u8>) {
    c.send_raw(Method::GET, uri, None).await
}

async fn session(c: &mut Client) -> String {
    let new = json!({"name": "Shop", "provider_type": "sandbox"});
    let created = c.post("/v1/sessions", new).await.ok();
    let uri = format!("/v1/sessions/{}", created["id"].as_str().unwrap());
    c.post(&format!("{uri}/connect"), json!({})).await.ok();
    uri
}

async fn until(c: &mut Client, uri: &str, done: impl Fn(&Value) -> bool) -> Value {
    let mut last = Value::Null;
    for _ in 0..1000 {
        last = c.get(uri).await.ok();
        if done(&last) {
            return last;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("{uri} stays {last}");
}

fn stored_files(f: &Fixture) -> usize {
    fn count(dir: &std::path::Path) -> usize {
        std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .map(|p| if p.is_dir() { count(&p) } else { 1 })
            .sum()
    }
    count(f.files.path())
}

#[tokio::test]
async fn a_file_is_uploaded_read_and_deleted() {
    let f = Fixture::ready().await;
    let (a, b) = (f.tenant("alpha").await, f.tenant("beta").await);
    f.member(a, "a@example.com", "owner").await;
    f.member(a, "viewer@example.com", "viewer").await;
    f.member(b, "b@example.com", "owner").await;
    let mut alice = f.login("a@example.com").await;
    let mut bob = f.login("b@example.com").await;

    let mut named = alice.with_header("x-rustwa-file-name", "..%2FFoto%20%C3%A9.exe");
    let (status, body) = upload(&mut named, "image/png", png()).await;
    assert_eq!(status, 201, "{body}");
    let file = &body["data"];
    assert_eq!(file["kind"], "image");
    assert_eq!(file["mime_type"], "image/png");
    assert_eq!(file["file_name"], "Foto é.exe.png");
    assert_eq!((&file["width"], &file["height"]), (&json!(2), &json!(3)));
    assert_eq!(stored_files(&f), 1);
    let uri = format!("/v1/media/{}", file["id"].as_str().unwrap());
    assert_eq!(&alice.get(&uri).await.ok(), file);

    let content = format!("{uri}/content");
    let (status, headers, data) = download(&mut alice, &content).await;
    assert_eq!((status, data), (StatusCode::OK, png()));
    assert_eq!(headers[header::CONTENT_TYPE], "image/png");
    assert_eq!(
        headers[header::CONTENT_DISPOSITION],
        "attachment; filename*=UTF-8''Foto%20%C3%A9.exe.png"
    );
    assert_eq!(headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
    let csp = headers[header::CONTENT_SECURITY_POLICY].to_str().unwrap();
    assert!(csp.contains("sandbox"), "{csp}");
    assert_eq!(
        headers
            .get_all(header::CONTENT_SECURITY_POLICY)
            .iter()
            .count(),
        1
    );

    // Nobody else sees it, not even that it exists.
    for (method, path) in [
        (Method::GET, uri.clone()),
        (Method::GET, content.clone()),
        (Method::DELETE, uri.clone()),
    ] {
        bob.send(method, &path, None).await.err(404, "NOT_FOUND");
    }
    bob.post(&format!("{uri}/link"), json!({}))
        .await
        .err(404, "NOT_FOUND");
    let theirs = session(&mut bob).await;
    let stolen = json!({"to": "+6281234567890",
        "content": {"type": "media", "media_id": file["id"]}});
    let reply = bob.post(&format!("{theirs}/messages"), stolen).await;
    assert!(reply.status.is_client_error(), "{}", reply.body);

    // The link works without signing in, until the file is gone.
    alice
        .post(&format!("{uri}/link"), json!({"expires_in_seconds": 59}))
        .await
        .err(422, "VALIDATION_ERROR");
    let link = alice.post(&format!("{uri}/link"), json!({})).await.ok();
    let link = link["url"].as_str().unwrap();
    let link = &link[link.find("/v1/media-links/").unwrap()..];
    let (status, _, data) = download(&mut f.client(), link).await;
    assert_eq!((status, data), (StatusCode::OK, png()));
    let forged = format!("{}A", &link[..link.len() - 2]);
    assert_eq!(download(&mut f.client(), &forged).await.0, 404);

    let mut viewer = f.login("viewer@example.com").await;
    viewer.delete(&uri).await.err(403, "FORBIDDEN");
    alice.delete(&uri).await.ok();
    assert_eq!(f.audit_count("media.deleted").await, 1);
    assert_eq!(f.audit_count("media.link_created").await, 1);
    assert_eq!(download(&mut alice, &content).await.0, 404);
    assert_eq!(download(&mut f.client(), link).await.0, 404);
    alice.delete(&uri).await.err(404, "NOT_FOUND");
    f.media.tidy().await.unwrap();
    assert_eq!(stored_files(&f), 0);
    f.cleanup().await;
}

#[tokio::test]
async fn bad_uploads_are_refused_and_leave_nothing() {
    let f = Fixture::ready().await;
    let t = f.tenant("alpha").await;
    f.member(t, "owner@example.com", "owner").await;
    let mut c = f.login("owner@example.com").await;
    let (status, body) = upload(&mut c, "image/png", Vec::new()).await;
    assert_eq!(
        (status.as_u16(), &body["error"]["details"]["file"]),
        (422, &json!("empty"))
    );
    for (mime_type, data, reason) in [
        (
            "application/octet-stream",
            b"MZ\x90\0".to_vec(),
            "unsupported_type",
        ),
        ("image/jpeg", png(), "type_mismatch"),
        (
            "text/html",
            b"<script>alert(1)</script>".to_vec(),
            "type_mismatch",
        ),
    ] {
        let (status, body) = upload(&mut c, mime_type, data).await;
        assert_eq!(status, 415, "{body}");
        assert_eq!(body["error"]["details"]["reason"], reason);
    }
    let (status, body) = upload(&mut c, "text/plain", vec![b'a'; f.media.max_bytes() + 1]).await;
    assert_eq!(status, 413, "{body}");
    let (status, body) = upload(&mut c, "text/plain", vec![b'a'; f.media.max_bytes()]).await;
    assert_eq!(status, 201, "{body}");
    let whole = body["data"]["id"].as_str().unwrap();
    c.delete(&format!("/v1/media/{whole}")).await.ok();
    f.media.tidy().await.unwrap();

    // The quota counts bytes, and deleted files give theirs back.
    sqlx::query("UPDATE plans SET quotas = '{\"max_media_bytes\": 40}'")
        .execute(f.sql())
        .await
        .unwrap();
    let first = png_id(&mut c).await;
    let (status, body) = upload(&mut c, "image/png", png()).await;
    assert_eq!(status, 429);
    assert_eq!(body["error"]["code"], "QUOTA_EXCEEDED");
    assert_eq!(body["error"]["details"]["quota"], "max_media_bytes");
    assert_eq!(stored_files(&f), 1);
    c.delete(&format!("/v1/media/{first}")).await.ok();
    f.media.tidy().await.unwrap();
    png_id(&mut c).await;
    f.cleanup().await;
}

#[tokio::test]
async fn files_travel_through_a_session() {
    let f = Fixture::ready().await;
    let t = f.tenant("alpha").await;
    f.member(t, "owner@example.com", "owner").await;
    let mut c = f.login("owner@example.com").await;
    let uri = session(&mut c).await;
    let send = format!("{uri}/messages");
    let id = uri.rsplit('/').next().unwrap();
    let id: Uuid = PrefixedId::parse_with(IdPrefix::Session, id).unwrap();
    let file = png_id(&mut c).await;
    let file_uri = format!("/v1/media/{file}");
    let message = |to: &str, file: &str| {
        json!({"to": to,
        "content": {"type": "media", "media_id": file, "caption": "look"}})
    };
    let nowhere = message(numbers::READ, &ref_id(IdPrefix::Media, new_uuid()));
    c.post(&send, nowhere).await.err(422, "VALIDATION_ERROR");

    // Queued while the session is not connected yet: the file is needed.
    let sent = c.post(&send, message(numbers::REPLIES, &file)).await.ok();
    assert_eq!(sent["media"]["id"], json!(file));
    let d = c.delete(&file_uri).await.err(409, "CONFLICT");
    assert_eq!(d["reason"], "in_use");

    let stop = CancellationToken::new();
    let supervisor = Supervisor::new(
        f.state.pool().clone(),
        common::kms(),
        Arc::clone(&f.providers),
        Arc::clone(&f.media),
        SupervisorConfig::new(10),
    );
    let supervisor = tokio::spawn(supervisor.run(stop.clone()));
    until(&mut c, &uri, |s| s["status"] == "WAITING_FOR_PAIRING").await;
    let control = f.sandbox.control(id).unwrap();
    control.complete_pairing();
    let one = format!("/v1/messages/{}", sent["id"].as_str().unwrap());
    until(&mut c, &one, |m| m["status"] == "READ").await;

    // The sandbox sends the same file back.
    let inbox = "/v1/messages?direction=inbound";
    let list = until(&mut c, inbox, |m| m.as_array().unwrap().len() == 1).await;
    let received = &list[0];
    assert_eq!(received["content"]["unavailable"], Value::Null);
    assert_eq!(received["content"]["caption"], "look");
    assert_eq!(received["content"]["media_id"], received["media"]["id"]);
    assert_ne!(received["media"]["id"], json!(file));
    let theirs = received["media"]["id"].as_str().unwrap();
    let (status, _, data) = download(&mut c, &format!("/v1/media/{theirs}/content")).await;
    assert_eq!((status, data), (StatusCode::OK, png()));

    // A program instead of a picture costs the file, not the message.
    control.receive_media(
        "+6281234567890".parse().unwrap(),
        Media {
            kind: MediaKind::Image,
            mime_type: "image/png".into(),
            data: Arc::<[u8]>::from(&b"MZ\x90\0"[..]).into(),
            file_name: Some("cat.png".to_owned().into()),
            caption: None,
        },
    );
    let list = until(&mut c, inbox, |m| m.as_array().unwrap().len() == 2).await;
    assert_eq!(list[0]["content"]["unavailable"], "unsupported_type");
    assert_eq!(list[0]["content"]["media_id"], Value::Null);
    assert_eq!(list[0]["media"], Value::Null);

    // Used files stay, unused ones go after a day.
    let unused = png_id(&mut c).await;
    assert_eq!(stored_files(&f), 3);
    sqlx::query("UPDATE media_files SET created_at = now() - interval '2 days'")
        .execute(f.sql())
        .await
        .unwrap();
    assert_eq!(f.media.tidy().await.unwrap(), 1);
    assert_eq!(stored_files(&f), 2);
    assert_eq!(
        c.get(&format!("/v1/media/{unused}")).await.ok()["available"],
        false
    );
    assert_eq!(c.get(&file_uri).await.ok()["available"], true);

    // While the storage is away, the message waits and loses no retries.
    let (root, away) = (f.files.path().join("tenants"), f.files.path().join("away"));
    std::fs::rename(&root, &away).unwrap();
    let sent = c.post(&send, message(numbers::READ, &file)).await.ok();
    let one = format!("/v1/messages/{}", sent["id"].as_str().unwrap());
    let waiting = until(&mut c, &one, |m| {
        m["status"] == "QUEUED" && !m["attempts"].as_array().unwrap().is_empty()
    })
    .await;
    assert_eq!(waiting["attempts"][0]["status"], "NOT_SENT");
    let retries: i32 = sqlx::query_scalar("SELECT max(retry_count) FROM messages")
        .fetch_one(f.sql())
        .await
        .unwrap();
    assert_eq!(retries, 0);
    std::fs::rename(&away, &root).unwrap();
    until(&mut c, &one, |m| m["status"] == "READ").await;

    // Contents that disappeared from the storage end the message. Nothing was sent.
    let lost = png_id(&mut c).await;
    let raw: Uuid = PrefixedId::parse_with(IdPrefix::Media, &lost).unwrap();
    let mut dirs = vec![f.files.path().to_owned()];
    while let Some(dir) = dirs.pop() {
        for path in std::fs::read_dir(dir).unwrap().map(|e| e.unwrap().path()) {
            if path.is_dir() {
                dirs.push(path);
            } else if path.to_string_lossy().contains(&raw.to_string())
                || path.to_string_lossy().contains(&raw.simple().to_string())
            {
                std::fs::remove_file(path).unwrap();
            }
        }
    }
    let sent = c.post(&send, message(numbers::READ, &lost)).await.ok();
    let one = format!("/v1/messages/{}", sent["id"].as_str().unwrap());
    let failed = until(&mut c, &one, |m| m["status"] == "FAILED").await;
    assert_eq!(failed["attempts"].as_array().unwrap().len(), 1);

    // After deleting, the message stays and says so.
    c.delete(&file_uri).await.ok();
    let d = c.post(&send, message(numbers::READ, &file)).await;
    d.err(422, "VALIDATION_ERROR");
    stop.cancel();
    supervisor.await.unwrap();
    f.cleanup().await;
}
