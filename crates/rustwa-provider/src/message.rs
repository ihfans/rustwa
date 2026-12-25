use std::fmt;
use std::str::FromStr;
use std::sync::Arc;

use serde::Serialize;
use uuid::Uuid;

use crate::{Capability, CapabilitySet, ProviderError, ProviderErrorCode, Redacted};

/// Longest text of any kind, in characters. A provider may accept less.
pub const MAX_TEXT_CHARS: usize = 65_536;
/// Largest media file. A provider may accept less.
pub const MAX_MEDIA_BYTES: usize = 100 * 1024 * 1024;
const MAX_NAME_CHARS: usize = 256;
const MAX_ID_CHARS: usize = 512;
const MAX_BUTTONS: usize = 10;
const MAX_TEMPLATE_VARIABLES: usize = 100;

/// Phone number in E.164 format. `Debug` hides it; [`PhoneNumber::as_str`] is the explicit way.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct PhoneNumber(String);

impl PhoneNumber {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for PhoneNumber {
    type Err = ProviderError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let digits = s.strip_prefix('+').unwrap_or_default();
        if (7..=15).contains(&digits.len())
            && !digits.starts_with('0')
            && digits.bytes().all(|b| b.is_ascii_digit())
        {
            Ok(Self(s.to_owned()))
        } else {
            Err(invalid("phone_number_invalid"))
        }
    }
}

impl fmt::Debug for PhoneNumber {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PhoneNumber([REDACTED])")
    }
}

/// A chat to send to.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Recipient {
    Phone(PhoneNumber),
    /// Group ID as reported by the same provider.
    Group(Redacted<String>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MediaKind {
    Image,
    Video,
    Audio,
    Document,
    Sticker,
}

impl MediaKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Image => "image",
            Self::Video => "video",
            Self::Audio => "audio",
            Self::Document => "document",
            Self::Sticker => "sticker",
        }
    }

    pub fn from_name(raw: &str) -> Option<Self> {
        [
            Self::Image,
            Self::Video,
            Self::Audio,
            Self::Document,
            Self::Sticker,
        ]
        .into_iter()
        .find(|k| k.as_str() == raw)
    }
}

/// A media file. It is always handed over as bytes: a provider never fetches a URL, so a request
/// cannot make the server open a connection of the caller's choice.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Media {
    pub kind: MediaKind,
    pub mime_type: String,
    pub data: Redacted<Arc<[u8]>>,
    pub file_name: Option<Redacted<String>>,
    pub caption: Option<Redacted<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Button {
    /// Returned when the recipient presses the button.
    pub id: String,
    pub title: Redacted<String>,
}

#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum Content {
    Text(Redacted<String>),
    Media(Media),
    Location {
        latitude: Redacted<f64>,
        longitude: Redacted<f64>,
        name: Option<Redacted<String>>,
    },
    Contact {
        name: Redacted<String>,
        phone: PhoneNumber,
    },
    Buttons {
        body: Redacted<String>,
        buttons: Vec<Button>,
    },
    Template {
        name: String,
        /// Language tag such as `id` or `en_US`.
        language: String,
        variables: Vec<Redacted<String>>,
    },
    /// An empty emoji removes the reaction.
    Reaction {
        external_id: String,
        emoji: Redacted<String>,
    },
}

/// A message to send, independent of any provider.
#[derive(Debug, Clone, PartialEq)]
pub struct OutboundMessage {
    /// ID of the message in RustWa. Providers that can carry it repeat it in
    /// [`DeliveryUpdate::client_ref`](crate::DeliveryUpdate::client_ref), which is how a message
    /// with an unknown result is reconciled later.
    pub client_ref: Uuid,
    pub to: Recipient,
    pub content: Content,
    /// Provider ID of the message being answered.
    pub reply_to: Option<String>,
}

fn invalid(reason: &'static str) -> ProviderError {
    ProviderError::new(ProviderErrorCode::InvalidRequest).with_reason(reason)
}

fn check_text(text: &str, max: usize, reason: &'static str) -> Result<(), ProviderError> {
    // Every character takes at least one byte, so short strings need no counting.
    if text.trim().is_empty() || (text.len() > max && text.chars().count() > max) {
        return Err(invalid(reason));
    }
    Ok(())
}

impl OutboundMessage {
    pub fn text(client_ref: Uuid, to: PhoneNumber, body: impl Into<String>) -> Self {
        Self {
            client_ref,
            to: Recipient::Phone(to),
            content: Content::Text(Redacted::new(body.into())),
            reply_to: None,
        }
    }

    /// Everything the provider must support to send this message as it is.
    pub fn required_capabilities(&self) -> CapabilitySet {
        let mut set = CapabilitySet::of(&[match &self.content {
            Content::Text(_) => Capability::SendText,
            Content::Media(_) => Capability::SendMedia,
            Content::Location { .. } => Capability::SendLocation,
            Content::Contact { .. } => Capability::SendContact,
            Content::Buttons { .. } => Capability::InteractiveButtons,
            Content::Template { .. } => Capability::Templates,
            Content::Reaction { .. } => Capability::Reactions,
        }]);
        if matches!(self.to, Recipient::Group(_)) {
            set = set.with(Capability::Groups);
        }
        if self.reply_to.is_some() {
            set = set.with(Capability::Replies);
        }
        set
    }

    /// Limits that hold for every provider.
    pub fn validate(&self) -> Result<(), ProviderError> {
        if let Content::Media(media) = &self.content
            && (media.data.is_empty() || media.data.len() > MAX_MEDIA_BYTES)
        {
            return Err(invalid("media_size_invalid"));
        }
        self.validate_without_media()
    }

    /// [`Self::validate`] for a message whose media file is still to be loaded.
    pub fn validate_without_media(&self) -> Result<(), ProviderError> {
        if let Recipient::Group(id) = &self.to {
            check_text(id, MAX_ID_CHARS, "group_invalid")?;
        }
        if let Some(id) = &self.reply_to {
            check_text(id, MAX_ID_CHARS, "reply_to_invalid")?;
        }
        match &self.content {
            Content::Text(body) => check_text(body, MAX_TEXT_CHARS, "text_invalid"),
            Content::Media(media) => {
                check_text(&media.mime_type, MAX_NAME_CHARS, "mime_type_invalid")?;
                if let Some(name) = &media.file_name {
                    check_text(name, MAX_NAME_CHARS, "file_name_invalid")?;
                }
                match &media.caption {
                    Some(caption) => check_text(caption, MAX_TEXT_CHARS, "caption_invalid"),
                    None => Ok(()),
                }
            }
            Content::Location {
                latitude,
                longitude,
                name,
            } => {
                // NaN is in neither range.
                if !(-90.0..=90.0).contains(&**latitude) || !(-180.0..=180.0).contains(&**longitude)
                {
                    return Err(invalid("location_invalid"));
                }
                match name {
                    Some(name) => check_text(name, MAX_NAME_CHARS, "location_invalid"),
                    None => Ok(()),
                }
            }
            Content::Contact { name, .. } => check_text(name, MAX_NAME_CHARS, "contact_invalid"),
            Content::Buttons { body, buttons } => {
                check_text(body, MAX_TEXT_CHARS, "text_invalid")?;
                if buttons.is_empty() || buttons.len() > MAX_BUTTONS {
                    return Err(invalid("buttons_invalid"));
                }
                buttons.iter().try_for_each(|b| {
                    check_text(&b.id, MAX_NAME_CHARS, "buttons_invalid")?;
                    check_text(&b.title, MAX_NAME_CHARS, "buttons_invalid")
                })
            }
            Content::Template {
                name,
                language,
                variables,
            } => {
                check_text(name, MAX_NAME_CHARS, "template_invalid")?;
                check_text(language, 16, "template_invalid")?;
                if variables.len() > MAX_TEMPLATE_VARIABLES
                    || variables.iter().any(|v| v.chars().count() > MAX_TEXT_CHARS)
                {
                    return Err(invalid("template_invalid"));
                }
                Ok(())
            }
            Content::Reaction { external_id, emoji } => {
                check_text(external_id, MAX_ID_CHARS, "reaction_invalid")?;
                if emoji.len() > 64 {
                    return Err(invalid("reaction_invalid"));
                }
                Ok(())
            }
        }
    }
}

/// The provider took over the message. This does not mean it was delivered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Accepted {
    /// Message ID assigned by the provider; delivery updates refer to it.
    pub external_id: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum UnknownReason {
    /// No answer before the deadline.
    Timeout,
    /// The connection ended while the answer was outstanding.
    ConnectionLost,
    /// There was an answer, but it does not say what happened.
    UnclearAnswer,
}

/// Nobody knows whether the message was sent. Do not retry; wait for a delivery update with the
/// same `client_ref` or `external_id`, or leave the decision to a person.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnknownOutcome {
    pub reason: UnknownReason,
    /// Known when the provider lets the sender choose the message ID.
    pub external_id: Option<String>,
}

impl UnknownOutcome {
    pub const fn new(reason: UnknownReason) -> Self {
        Self {
            reason,
            external_id: None,
        }
    }

    /// The error to record on the message.
    pub const fn error(&self) -> ProviderError {
        ProviderError::new(ProviderErrorCode::ResultUnknown).with_reason(match self.reason {
            UnknownReason::Timeout => "timeout",
            UnknownReason::ConnectionLost => "connection_lost",
            UnknownReason::UnclearAnswer => "unclear_answer",
        })
    }
}

/// Result of a send. Deliberately not a `Result`: callers have to handle all three cases.
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use = "a send can fail or have an unknown result"]
pub enum SendOutcome {
    Accepted(Accepted),
    /// The message certainly did not leave. The error says whether trying again makes sense.
    NotSent(ProviderError),
    Unknown(UnknownOutcome),
}

impl From<ProviderError> for SendOutcome {
    /// An error that does not know the result never becomes "not sent". That includes a timeout:
    /// the message may have left before the answer got lost.
    fn from(err: ProviderError) -> Self {
        match err.code() {
            ProviderErrorCode::ResultUnknown => {
                Self::Unknown(UnknownOutcome::new(UnknownReason::UnclearAnswer))
            }
            ProviderErrorCode::Timeout => {
                Self::Unknown(UnknownOutcome::new(UnknownReason::Timeout))
            }
            _ => Self::NotSent(err),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message(content: Content) -> OutboundMessage {
        OutboundMessage {
            client_ref: Uuid::nil(),
            to: Recipient::Phone("+6281234567890".parse().unwrap()),
            content,
            reply_to: None,
        }
    }

    fn reason(m: &OutboundMessage) -> Option<&'static str> {
        m.validate().err().and_then(|e| e.reason())
    }

    #[test]
    fn phone_numbers_are_e164() {
        for bad in [
            "",
            "+",
            "0812345678",
            "+0812345678",
            "+62 812345",
            "+123456",
            "+1234567890123456",
            "++6281234567",
        ] {
            assert!(bad.parse::<PhoneNumber>().is_err(), "{bad}");
        }
        assert_eq!(
            "+6281234567890".parse::<PhoneNumber>().unwrap().as_str(),
            "+6281234567890"
        );
    }

    #[test]
    fn capabilities_follow_content_and_chat() {
        let mut m = message(Content::Text("hi".into()));
        assert_eq!(
            m.required_capabilities(),
            CapabilitySet::of(&[Capability::SendText])
        );
        m.to = Recipient::Group("g".into());
        m.reply_to = Some("x".into());
        assert_eq!(
            m.required_capabilities(),
            CapabilitySet::of(&[
                Capability::SendText,
                Capability::Groups,
                Capability::Replies
            ])
        );
    }

    #[test]
    fn limits() {
        assert_eq!(reason(&message(Content::Text("hi".into()))), None);
        assert_eq!(
            reason(&message(Content::Text("é".repeat(MAX_TEXT_CHARS).into()))),
            None
        );
        assert_eq!(
            reason(&message(Content::Text(
                "a".repeat(MAX_TEXT_CHARS + 1).into()
            ))),
            Some("text_invalid")
        );
        assert_eq!(
            reason(&message(Content::Text(" \n".into()))),
            Some("text_invalid")
        );
        assert_eq!(
            reason(&message(Content::Location {
                latitude: f64::NAN.into(),
                longitude: 0.0.into(),
                name: None,
            })),
            Some("location_invalid")
        );
        assert_eq!(
            reason(&message(Content::Buttons {
                body: "b".into(),
                buttons: vec![]
            })),
            Some("buttons_invalid")
        );
        assert_eq!(
            reason(&message(Content::Media(Media {
                kind: MediaKind::Image,
                mime_type: "image/png".into(),
                data: Redacted::new(Arc::from([])),
                file_name: None,
                caption: None,
            }))),
            Some("media_size_invalid")
        );
    }

    #[test]
    fn an_unclear_error_is_not_a_failure() {
        let outcome = SendOutcome::from(ProviderError::new(ProviderErrorCode::ResultUnknown));
        assert!(matches!(outcome, SendOutcome::Unknown(_)));
    }

    #[test]
    fn debug_hides_people_and_content() {
        let secret = "s3cret-content";
        let contents = [
            Content::Text(secret.into()),
            Content::Media(Media {
                kind: MediaKind::Document,
                mime_type: "text/plain".into(),
                data: Redacted::new(Arc::from(secret.as_bytes())),
                file_name: Some(secret.into()),
                caption: Some(secret.into()),
            }),
            Content::Location {
                latitude: 12.5.into(),
                longitude: 12.5.into(),
                name: Some(secret.into()),
            },
            Content::Contact {
                name: secret.into(),
                phone: "+6281234567890".parse().unwrap(),
            },
            Content::Buttons {
                body: secret.into(),
                buttons: vec![Button {
                    id: "1".into(),
                    title: secret.into(),
                }],
            },
            Content::Template {
                name: "t".into(),
                language: "en".into(),
                variables: vec![secret.into()],
            },
            Content::Reaction {
                external_id: "x".into(),
                emoji: secret.into(),
            },
        ];
        for content in contents {
            let out = format!("{:?}", message(content));
            for leak in [secret, "81234567890", "12.5", "115, 51"] {
                assert!(!out.contains(leak), "{out}");
            }
        }
    }
}
