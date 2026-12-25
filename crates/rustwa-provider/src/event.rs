use std::time::Duration;

use rustwa_core::{SecretBytes, SecretString};
use serde::Serialize;
use time::OffsetDateTime;
use tokio::sync::{mpsc, oneshot};
use uuid::Uuid;

use crate::message::MAX_TEXT_CHARS;
use crate::{Media, PhoneNumber, ProviderErrorCode, Redacted};

const MAX_SENDER_NAME_CHARS: usize = 256;
/// An emoji is one character to the reader, but can consist of many.
const MAX_EMOJI_CHARS: usize = 64;
const MAX_ID_BYTES: usize = 1024;

/// Whether an ID assigned by a provider can be stored and looked up.
pub(crate) fn is_usable_id(id: &str) -> bool {
    (1..=MAX_ID_BYTES).contains(&id.len()) && !id.contains('\0')
}

/// State of a connection while it is open. The end is [`ProviderEvent::Closed`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum ConnectionStatus {
    Connecting,
    WaitingForPairing,
    Connected,
    /// The provider restores the connection on its own.
    Reconnecting,
    Closed,
}

/// Why a connection ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum CloseReason {
    /// `disconnect` was called.
    Requested,
    /// The cancellation token fired or the connection was dropped.
    Cancelled,
    /// Nobody completed the pairing in time.
    PairingTimedOut,
    /// Ended by WhatsApp or from the phone, including blocked numbers. Credentials are void.
    LoggedOut,
    /// The provider gave up. Connecting again with the same credentials may work.
    ConnectionLost,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PairingKind {
    /// Contents of a QR code.
    Qr,
    /// Code to type on the phone.
    Code,
}

/// Data that links a phone. Whoever sees it can take over the session: show it only to the person
/// who is connecting, never log it, and store it only encrypted and for as long as it is valid.
#[derive(Debug, Clone)]
pub struct PairingData {
    pub kind: PairingKind,
    pub payload: SecretString,
    pub valid_for: Duration,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountIdentity {
    pub phone: Option<PhoneNumber>,
}

/// How far a message got. Later states include the earlier ones.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeliveryStatus {
    /// Left the provider.
    Sent,
    /// Reached the phone.
    Delivered,
    Read,
    /// Accepted before, but it will not arrive.
    Failed(ProviderErrorCode),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeliveryUpdate {
    pub external_id: String,
    /// [`OutboundMessage::client_ref`](crate::OutboundMessage::client_ref), when the provider can
    /// carry it.
    pub client_ref: Option<Uuid>,
    pub status: DeliveryStatus,
    pub at: OffsetDateTime,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum InboundContent {
    Text(Redacted<String>),
    /// Type and kind are what the sender says. An empty file is one the provider did not load,
    /// for example because of its size.
    Media(Media),
    Reaction {
        external_id: String,
        /// Empty when the reaction was removed.
        emoji: Redacted<String>,
    },
    /// Something this version cannot represent. Reported instead of silently dropped.
    Unsupported {
        kind: &'static str,
    },
}

/// A received message. All of it is untrusted input.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct InboundMessage {
    pub external_id: String,
    pub sender: PhoneNumber,
    /// Set for group messages.
    pub group: Option<Redacted<String>>,
    /// Name chosen by the sender.
    pub sender_name: Option<Redacted<String>>,
    pub content: InboundContent,
    pub at: OffsetDateTime,
}

/// Cut `text`. PostgreSQL cannot store NUL, and a message that cannot be stored would block all
/// later ones.
fn truncate(text: String, max: usize) -> String {
    let text = if text.contains('\0') {
        text.replace('\0', "\u{fffd}")
    } else {
        text
    };
    match text.char_indices().nth(max) {
        Some((end, _)) => text[..end].to_owned(),
        None => text,
    }
}

impl InboundMessage {
    /// Oversized text and names are cut, so one message cannot exhaust later stages.
    pub fn new(
        external_id: String,
        sender: PhoneNumber,
        content: InboundContent,
        at: OffsetDateTime,
    ) -> Self {
        let content = match content {
            InboundContent::Text(body) => {
                InboundContent::Text(truncate(body.into_inner(), MAX_TEXT_CHARS).into())
            }
            InboundContent::Media(mut media) => {
                media.mime_type = truncate(media.mime_type, MAX_SENDER_NAME_CHARS);
                media.file_name = media
                    .file_name
                    .map(|n| truncate(n.into_inner(), MAX_SENDER_NAME_CHARS).into());
                media.caption = media
                    .caption
                    .map(|c| truncate(c.into_inner(), MAX_TEXT_CHARS).into());
                InboundContent::Media(media)
            }
            InboundContent::Reaction { external_id, emoji } => InboundContent::Reaction {
                external_id,
                emoji: truncate(emoji.into_inner(), MAX_EMOJI_CHARS).into(),
            },
            other @ InboundContent::Unsupported { .. } => other,
        };
        Self {
            external_id,
            sender,
            group: None,
            sender_name: None,
            content,
            at,
        }
    }

    #[must_use]
    pub fn with_sender_name(mut self, name: String) -> Self {
        self.sender_name = Some(truncate(name, MAX_SENDER_NAME_CHARS).into());
        self
    }

    #[must_use]
    pub fn in_group(mut self, group: String) -> Self {
        self.group = Some(group.into());
        self
    }
}

#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum ProviderEvent {
    StatusChanged(ConnectionStatus),
    /// Replaces any earlier pairing data.
    Pairing(PairingData),
    /// The phone was linked.
    Paired(AccountIdentity),
    /// Store these encrypted before relying on the session: they replace all earlier credentials.
    CredentialsUpdated(SecretBytes),
    MessageReceived(InboundMessage),
    DeliveryUpdated(DeliveryUpdate),
    /// Always the last event.
    Closed(CloseReason),
}

impl ProviderEvent {
    fn has_unusable_id(&self) -> bool {
        let unusable = |id: &str| !is_usable_id(id);
        match self {
            Self::MessageReceived(m) => {
                unusable(&m.external_id)
                    || m.group.clone().is_some_and(|g| unusable(&g.into_inner()))
                    || matches!(&m.content, InboundContent::Reaction { external_id, .. }
                                if unusable(external_id))
            }
            Self::DeliveryUpdated(u) => unusable(&u.external_id),
            _ => false,
        }
    }
}

/// Create the event channel of one connection. `capacity` bounds the memory a slow consumer can
/// cost; a full channel makes the provider wait.
pub fn event_channel(capacity: usize) -> (EventSender, EventStream) {
    let (events, receiver) = mpsc::channel(capacity.max(1));
    let (reason, closed) = oneshot::channel();
    (
        EventSender { events, reason },
        EventStream {
            receiver,
            closed,
            finished: false,
        },
    )
}

/// Provider side of the event channel.
#[derive(Debug)]
pub struct EventSender {
    events: mpsc::Sender<ProviderEvent>,
    reason: oneshot::Sender<CloseReason>,
}

impl EventSender {
    /// Returns `false` when nobody listens any more. Close the connection then.
    ///
    /// An event with an ID that is empty, oversized, or contains NUL is dropped: a changed ID would
    /// match the wrong message.
    pub async fn send(&self, event: ProviderEvent) -> bool {
        if event.has_unusable_id() {
            tracing::warn!("provider event with an unusable ID dropped");
            return !self.events.is_closed();
        }
        self.events.send(event).await.is_ok()
    }

    /// End the stream. Never waits, even when the channel is full. Dropping the sender instead,
    /// for example in a panic, ends the stream as [`CloseReason::ConnectionLost`].
    pub fn close(self, reason: CloseReason) {
        // Fails only when nobody listens.
        let _ = self.reason.send(reason);
    }
}

/// Events of one connection, in order. The stream always ends with exactly one
/// [`ProviderEvent::Closed`].
#[derive(Debug)]
pub struct EventStream {
    receiver: mpsc::Receiver<ProviderEvent>,
    closed: oneshot::Receiver<CloseReason>,
    finished: bool,
}

impl EventStream {
    /// Next event, `None` after `Closed`. Cancel safe.
    pub async fn recv(&mut self) -> Option<ProviderEvent> {
        if self.finished {
            return None;
        }
        let event = self.receiver.recv().await.unwrap_or_else(|| {
            ProviderEvent::Closed(
                self.closed
                    .try_recv()
                    .unwrap_or(CloseReason::ConnectionLost),
            )
        });
        self.finished = matches!(event, ProviderEvent::Closed(_));
        Some(event)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn the_stream_ends_with_one_close() {
        let (tx, mut rx) = event_channel(1);
        assert!(
            tx.send(ProviderEvent::StatusChanged(ConnectionStatus::Connected))
                .await
        );
        // The channel is full; closing must not wait for the consumer.
        tx.close(CloseReason::LoggedOut);
        assert!(matches!(
            rx.recv().await,
            Some(ProviderEvent::StatusChanged(_))
        ));
        assert!(matches!(
            rx.recv().await,
            Some(ProviderEvent::Closed(CloseReason::LoggedOut))
        ));
        assert!(rx.recv().await.is_none());

        let (tx, mut rx) = event_channel(1);
        drop(tx);
        assert!(matches!(
            rx.recv().await,
            Some(ProviderEvent::Closed(CloseReason::ConnectionLost))
        ));
        assert!(rx.recv().await.is_none());
    }

    #[test]
    fn debug_hides_pairing_credentials_and_senders() {
        let message = InboundMessage::new(
            "id".into(),
            "+6281234567890".parse().unwrap(),
            InboundContent::Text("s3cret".into()),
            OffsetDateTime::UNIX_EPOCH,
        )
        .with_sender_name("s3cret".into())
        .in_group("s3cret".into());
        let events = [
            ProviderEvent::MessageReceived(message),
            ProviderEvent::Pairing(PairingData {
                kind: PairingKind::Qr,
                payload: "s3cret".into(),
                valid_for: Duration::from_secs(20),
            }),
            ProviderEvent::CredentialsUpdated(SecretBytes::new(*b"s3cret")),
            ProviderEvent::Paired(AccountIdentity {
                phone: "+6281234567890".parse().ok(),
            }),
        ];
        let out = format!("{events:?}");
        assert!(!out.contains("s3cret") && !out.contains("8123") && !out.contains("115, 51"));
    }

    #[tokio::test]
    async fn events_with_unusable_ids_are_dropped() {
        let message = |id: &str, target: &str| {
            let content = InboundContent::Reaction {
                external_id: target.into(),
                emoji: "x".repeat(1000).into(),
            };
            let from = "+6281234567890".parse().unwrap();
            InboundMessage::new(id.into(), from, content, OffsetDateTime::UNIX_EPOCH)
        };
        let long = "i".repeat(MAX_ID_BYTES + 1);
        let (tx, mut rx) = event_channel(8);
        for m in [
            message(&long, "a"),
            message("a", &long),
            message("a", "b").in_group(long.clone()),
            message("", "b"),
            message("a\0", "b"),
            message("good", "b"),
        ] {
            assert!(tx.send(ProviderEvent::MessageReceived(m)).await);
        }
        tx.close(CloseReason::Requested);
        let Some(ProviderEvent::MessageReceived(m)) = rx.recv().await else {
            panic!("the good message arrives");
        };
        assert_eq!(m.external_id, "good");
        let InboundContent::Reaction { emoji, .. } = m.content else {
            panic!("still a reaction");
        };
        assert_eq!(emoji.into_inner().len(), MAX_EMOJI_CHARS);
        assert!(matches!(rx.recv().await, Some(ProviderEvent::Closed(_))));
    }

    #[test]
    fn oversized_input_is_cut_on_a_character_boundary() {
        assert_eq!(truncate("ééé".into(), 2), "éé");
        assert_eq!(truncate("ab".into(), 2), "ab");
        assert_eq!(truncate("a\0b".into(), 9), "a\u{fffd}b");
    }
}
