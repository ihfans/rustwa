use std::fmt;
use std::time::Duration;

use rustwa_core::{Error, ErrorCode};
use serde::Serialize;
use serde_json::json;

use crate::CapabilitySet;

/// What a caller may do after an error.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorClass {
    /// Nothing was sent and the cause may pass: try again later.
    Retryable,
    /// Nothing was sent and trying again unchanged will not help.
    Permanent,
    /// It may have happened. Never retry without reconciling first.
    Unknown,
}

/// Every way a provider operation can go wrong. Implementations map their own errors to these.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ProviderErrorCode {
    /// Turned off by a switch, or not part of this build.
    Disabled,
    CapabilityNotSupported,
    /// The request itself is malformed.
    InvalidRequest,
    NotConnected,
    /// The session was ended by WhatsApp or from the phone. It has to be paired again.
    LoggedOut,
    /// Credentials are missing, damaged, or not accepted.
    AuthFailed,
    RateLimited,
    /// The provider refused this message.
    Rejected,
    RecipientUnreachable,
    /// The network or the remote service is down.
    Unavailable,
    /// No answer in time, for operations without a lasting effect.
    Timeout,
    /// The operation may or may not have happened.
    ResultUnknown,
}

impl ProviderErrorCode {
    /// Public error code.
    pub const fn error_code(self) -> ErrorCode {
        match self {
            Self::Disabled => ErrorCode::ProviderDisabled,
            Self::CapabilityNotSupported => ErrorCode::CapabilityNotSupported,
            Self::InvalidRequest => ErrorCode::ValidationError,
            Self::NotConnected => ErrorCode::SessionNotConnected,
            Self::LoggedOut => ErrorCode::SessionLoggedOut,
            Self::AuthFailed => ErrorCode::ProviderAuthFailed,
            Self::RateLimited => ErrorCode::ProviderRateLimited,
            Self::Rejected => ErrorCode::MessageRejected,
            Self::RecipientUnreachable => ErrorCode::RecipientUnreachable,
            Self::Unavailable => ErrorCode::ProviderUnavailable,
            Self::Timeout => ErrorCode::ProviderTimeout,
            Self::ResultUnknown => ErrorCode::ResultUnknown,
        }
    }

    pub const fn class(self) -> ErrorClass {
        match self {
            Self::NotConnected | Self::RateLimited | Self::Unavailable | Self::Timeout => {
                ErrorClass::Retryable
            }
            Self::Disabled
            | Self::CapabilityNotSupported
            | Self::InvalidRequest
            | Self::LoggedOut
            | Self::AuthFailed
            | Self::Rejected
            | Self::RecipientUnreachable => ErrorClass::Permanent,
            Self::ResultUnknown => ErrorClass::Unknown,
        }
    }
}

impl Serialize for ProviderErrorCode {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.error_code().as_str())
    }
}

/// Error of a provider operation.
///
/// It has no room for free text, so an adapter cannot leak a phone number, a token, or a server
/// response through it. Everything here is safe to log and to show.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub struct ProviderError {
    code: ProviderErrorCode,
    reason: Option<&'static str>,
    provider_code: Option<i64>,
    retry_after: Option<Duration>,
    missing: CapabilitySet,
}

impl ProviderError {
    pub const fn new(code: ProviderErrorCode) -> Self {
        Self {
            code,
            reason: None,
            provider_code: None,
            retry_after: None,
            missing: CapabilitySet::EMPTY,
        }
    }

    pub const fn missing_capabilities(missing: CapabilitySet) -> Self {
        let mut err = Self::new(ProviderErrorCode::CapabilityNotSupported);
        err.missing = missing;
        err
    }

    /// Stable `snake_case` detail, e.g. `text_empty`.
    #[must_use]
    pub const fn with_reason(mut self, reason: &'static str) -> Self {
        self.reason = Some(reason);
        self
    }

    /// Numeric error code of the remote service.
    #[must_use]
    pub const fn with_provider_code(mut self, code: i64) -> Self {
        self.provider_code = Some(code);
        self
    }

    #[must_use]
    pub const fn with_retry_after(mut self, wait: Duration) -> Self {
        self.retry_after = Some(wait);
        self
    }

    pub const fn code(&self) -> ProviderErrorCode {
        self.code
    }

    pub const fn class(&self) -> ErrorClass {
        self.code.class()
    }

    pub const fn reason(&self) -> Option<&'static str> {
        self.reason
    }

    pub const fn provider_code(&self) -> Option<i64> {
        self.provider_code
    }

    pub const fn retry_after(&self) -> Option<Duration> {
        self.retry_after
    }

    /// Capabilities that were needed but are not offered.
    pub const fn missing(&self) -> CapabilitySet {
        self.missing
    }
}

impl From<ProviderErrorCode> for ProviderError {
    fn from(code: ProviderErrorCode) -> Self {
        Self::new(code)
    }
}

impl fmt::Display for ProviderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code.error_code().as_str())?;
        if let Some(reason) = self.reason {
            write!(f, " ({reason})")?;
        }
        if let Some(code) = self.provider_code {
            write!(f, " [provider code {code}]")?;
        }
        Ok(())
    }
}

impl From<ProviderError> for Error {
    fn from(err: ProviderError) -> Self {
        let mut details = json!({ "class": err.class() });
        if let Some(reason) = err.reason {
            details["reason"] = json!(reason);
        }
        if let Some(code) = err.provider_code {
            details["provider_code"] = json!(code);
        }
        if let Some(wait) = err.retry_after {
            details["retry_after_seconds"] = json!(wait.as_secs());
        }
        if !err.missing.is_empty() {
            details["capabilities"] = json!(err.missing);
        }
        Error::new(err.code.error_code())
            .with_details(details)
            .with_source(err)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Capability;

    #[test]
    fn maps_to_public_errors() {
        let err: Error = ProviderError::missing_capabilities(CapabilitySet::of(&[
            Capability::Templates,
            Capability::Groups,
        ]))
        .into();
        assert_eq!(err.code(), ErrorCode::CapabilityNotSupported);
        assert_eq!(
            err.details().unwrap(),
            &json!({ "class": "permanent", "capabilities": ["templates", "groups"] })
        );

        let err: Error = ProviderError::new(ProviderErrorCode::RateLimited)
            .with_retry_after(Duration::from_secs(30))
            .with_provider_code(130_429)
            .into();
        assert_eq!(err.code(), ErrorCode::ProviderRateLimited);
        assert_eq!(
            err.details().unwrap(),
            &json!({ "class": "retryable", "retry_after_seconds": 30, "provider_code": 130_429 })
        );
        assert_eq!(
            ProviderErrorCode::ResultUnknown.class(),
            ErrorClass::Unknown
        );
    }
}
