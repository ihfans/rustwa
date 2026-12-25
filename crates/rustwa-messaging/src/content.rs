use std::fmt;

use std::sync::Arc;

use rustwa_core::{IdPrefix, PrefixedId};
use rustwa_media::MediaFile;
use rustwa_provider::{
    Content as ProviderContent, Media, MediaKind, OutboundMessage, ProviderError,
    ProviderErrorCode, Recipient, Redacted,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::conversations::Kind;

/// Contents of a message to send, as accepted by the API and as stored. `Debug` shows the type
/// only.
#[derive(Clone, PartialEq, Serialize, Deserialize, ToSchema)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Content {
    Text {
        #[schema(example = "Your order is ready.")]
        body: String,
    },
    /// A file uploaded or received before.
    Media {
        #[schema(example = "med_01JFZ8Y3W1N4V9Q2K7T5M6R0AB")]
        media_id: String,
        #[serde(default)]
        caption: Option<String>,
        /// Unset = as the kind of the file.
        #[serde(default)]
        send_as: Option<SendAs>,
    },
    Location {
        latitude: f64,
        longitude: f64,
        name: Option<String>,
    },
    Contact {
        name: String,
        /// E.164.
        phone_number: String,
    },
    Buttons {
        body: String,
        buttons: Vec<Button>,
    },
    /// A template approved by the platform.
    Template {
        name: String,
        /// Language tag such as `id` or `en_US`.
        language: String,
        #[serde(default)]
        variables: Vec<String>,
    },
    Reaction {
        /// Message of the same conversation (`msg_...`).
        message_id: String,
        /// Empty to remove the reaction.
        emoji: String,
    },
}

#[derive(Clone, PartialEq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct Button {
    /// Returned when the recipient presses the button.
    pub id: String,
    pub title: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum SendAs {
    /// The recipient gets the file as it is, for example an image without compression.
    Document,
    /// Only for WebP images.
    Sticker,
}

impl fmt::Debug for Content {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Content({})", self.kind())
    }
}

fn bad(reason: &'static str) -> ProviderError {
    ProviderError::new(ProviderErrorCode::InvalidRequest).with_reason(reason)
}

impl Content {
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::Text { .. } => "text",
            Self::Media { .. } => "media",
            Self::Location { .. } => "location",
            Self::Contact { .. } => "contact",
            Self::Buttons { .. } => "buttons",
            Self::Template { .. } => "template",
            Self::Reaction { .. } => "reaction",
        }
    }

    /// The file that a message sends.
    pub(crate) fn media_id(&self) -> Result<Option<Uuid>, ProviderError> {
        match self {
            Self::Media { media_id, .. } => PrefixedId::parse_with(IdPrefix::Media, media_id)
                .map(Some)
                .map_err(|_| bad("media_invalid")),
            _ => Ok(None),
        }
    }

    /// The message that a reaction belongs to.
    pub(crate) fn reaction_target(&self) -> Result<Option<Uuid>, ProviderError> {
        match self {
            Self::Reaction { message_id, .. } => {
                PrefixedId::parse_with(IdPrefix::Message, message_id)
                    .map(Some)
                    .map_err(|_| bad("reaction_invalid"))
            }
            _ => Ok(None),
        }
    }
}

/// What a message refers to: provider IDs of other messages, and its file.
#[derive(Debug, Default)]
pub(crate) struct References {
    pub reply_to: Option<String>,
    pub reaction_target: Option<String>,
    pub media: Option<MediaFile>,
}

/// Turn a stored message into what a provider gets, and check its limits. The contents of a media
/// file are left out; whoever sends the message puts them in.
pub(crate) fn outbound(
    client_ref: Uuid,
    kind: Kind,
    address: &str,
    content: Content,
    references: References,
) -> Result<OutboundMessage, ProviderError> {
    let content = match content {
        Content::Text { body } => ProviderContent::Text(body.into()),
        Content::Media {
            caption, send_as, ..
        } => {
            let file = references.media.ok_or_else(|| bad("media_unavailable"))?;
            let kind = match send_as {
                None => file.kind,
                Some(SendAs::Document) => MediaKind::Document,
                Some(SendAs::Sticker) if file.mime_type == "image/webp" => MediaKind::Sticker,
                Some(SendAs::Sticker) => return Err(bad("sticker_invalid")),
            };
            ProviderContent::Media(Media {
                kind,
                file_name: Some(
                    file.file_name
                        .unwrap_or_else(|| rustwa_media::default_name(&file.mime_type).into()),
                ),
                mime_type: file.mime_type,
                data: Redacted::new(Arc::from([])),
                caption: caption.map(Into::into),
            })
        }
        Content::Location {
            latitude,
            longitude,
            name,
        } => ProviderContent::Location {
            latitude: latitude.into(),
            longitude: longitude.into(),
            name: name.map(Into::into),
        },
        Content::Contact { name, phone_number } => ProviderContent::Contact {
            name: name.into(),
            phone: phone_number.parse()?,
        },
        Content::Buttons { body, buttons } => ProviderContent::Buttons {
            body: body.into(),
            buttons: buttons
                .into_iter()
                .map(|b| rustwa_provider::Button {
                    id: b.id,
                    title: b.title.into(),
                })
                .collect(),
        },
        Content::Template {
            name,
            language,
            variables,
        } => ProviderContent::Template {
            name,
            language,
            variables: variables.into_iter().map(Into::into).collect(),
        },
        Content::Reaction { emoji, .. } => ProviderContent::Reaction {
            external_id: references
                .reaction_target
                .ok_or_else(|| bad("reaction_invalid"))?,
            emoji: emoji.into(),
        },
    };
    let message = OutboundMessage {
        client_ref,
        to: match kind {
            Kind::Person => Recipient::Phone(address.parse()?),
            Kind::Group => Recipient::Group(address.into()),
        },
        content,
        reply_to: references.reply_to,
    };
    message.validate_without_media()?;
    Ok(message)
}

/// PostgreSQL cannot store NUL in text or JSON.
pub(crate) fn has_nul(value: &Value) -> bool {
    match value {
        Value::String(s) => s.contains('\0'),
        Value::Array(items) => items.iter().any(has_nul),
        Value::Object(fields) => fields.values().any(has_nul),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn build(content: Value) -> Result<OutboundMessage, ProviderError> {
        let content = serde_json::from_value(content).unwrap();
        let references = References {
            reply_to: None,
            reaction_target: Some("ext".into()),
            media: Some(MediaFile {
                id: Uuid::nil(),
                kind: MediaKind::Image,
                mime_type: "image/png".into(),
                size_bytes: 1,
                width: None,
                height: None,
                file_name: None,
                sha256: Vec::new(),
                available: true,
                created_at: time::OffsetDateTime::UNIX_EPOCH,
            }),
        };
        outbound(
            Uuid::nil(),
            Kind::Person,
            "+6281234567890",
            content,
            references,
        )
    }

    #[test]
    fn contents_have_a_stable_form() {
        let target = PrefixedId::new(IdPrefix::Message).to_string();
        let file = PrefixedId::new(IdPrefix::Media).to_string();
        for content in [
            json!({"type": "text", "body": "hi"}),
            json!({"type": "media", "media_id": file, "caption": null, "send_as": "document"}),
            json!({"type": "location", "latitude": -6.2, "longitude": 106.8, "name": null}),
            json!({"type": "contact", "name": "Ani", "phone_number": "+6281234567890"}),
            json!({"type": "buttons", "body": "?", "buttons": [{"id": "y", "title": "Yes"}]}),
            json!({"type": "template", "name": "otp", "language": "id", "variables": ["1"]}),
            json!({"type": "reaction", "message_id": target, "emoji": ""}),
        ] {
            let parsed: Content = serde_json::from_value(content.clone()).unwrap();
            assert_eq!(content["type"], parsed.kind());
            assert_eq!(serde_json::to_value(&parsed).unwrap(), content);
            build(content).unwrap();
        }
        for bad in [
            json!({"type": "text", "body": "hi", "extra": 1}),
            json!({"type": "image"}),
            json!({"body": "hi"}),
        ] {
            assert!(serde_json::from_value::<Content>(bad).is_err());
        }
    }

    #[test]
    fn only_webp_becomes_a_sticker() {
        let file = PrefixedId::new(IdPrefix::Media).to_string();
        let err = build(json!({"type": "media", "media_id": file, "send_as": "sticker"}));
        assert_eq!(err.unwrap_err().reason(), Some("sticker_invalid"));
        let sent = build(json!({"type": "media", "media_id": file})).unwrap();
        let ProviderContent::Media(media) = sent.content else {
            panic!("not a media message");
        };
        assert_eq!(media.kind, MediaKind::Image);
        assert_eq!(media.file_name.unwrap().as_str(), "file.png");
    }

    #[test]
    fn limits_apply() {
        let err = build(json!({"type": "text", "body": " "})).unwrap_err();
        assert_eq!(err.reason(), Some("text_invalid"));
        let err = build(json!({"type": "contact", "name": "x", "phone_number": "0812"}));
        assert_eq!(err.unwrap_err().reason(), Some("phone_number_invalid"));
    }

    #[test]
    fn debug_hides_contents_and_nul_is_found() {
        let content = Content::Text {
            body: "s3cret".into(),
        };
        assert_eq!(format!("{content:?}"), "Content(text)");
        assert!(has_nul(&json!({"a": ["x\0"]})));
        assert!(!has_nul(&json!({"a": ["\\u0000", 0]})));
    }
}
