//! Alerts for the people of a tenant.
//!
//! [`monitor`] watches the sessions of all tenants and notices when one is in trouble. An alert
//! goes to the [`inbox`] in the dashboard and, as one job per channel, to the email addresses and
//! Telegram chats in [`channels`]. [`delivery`] carries out those jobs: at least once, and each
//! channel on its own.

pub mod channels;
pub mod delivery;
pub mod inbox;
pub mod monitor;
pub mod telegram;

use rustwa_core::Error;

/// What people can be told about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlertType {
    /// A session that should be connected is not.
    SessionDisconnected,
    /// A session stopped and needs a person: pair again, or look at the error.
    SessionActionRequired,
    /// A session is back after one of the alerts above.
    SessionRecovered,
    /// A webhook was turned off because it kept failing.
    WebhookDisabled,
}

impl AlertType {
    pub const ALL: &'static [Self] = &[
        Self::SessionDisconnected,
        Self::SessionActionRequired,
        Self::SessionRecovered,
        Self::WebhookDisabled,
    ];

    /// Stable name, part of the public API.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SessionDisconnected => "session.disconnected",
            Self::SessionActionRequired => "session.action_required",
            Self::SessionRecovered => "session.recovered",
            Self::WebhookDisabled => "webhook.disabled",
        }
    }

    pub const fn severity(self) -> &'static str {
        match self {
            Self::SessionActionRequired => "critical",
            Self::SessionDisconnected | Self::WebhookDisabled => "warning",
            Self::SessionRecovered => "info",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|t| t.as_str() == name)
    }
}

fn invalid(field: &str) -> Error {
    Error::validation(serde_json::json!({ field: "invalid" }))
}
