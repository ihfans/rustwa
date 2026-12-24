//! Error aplikasi dengan kode stabil berbahasa Inggris.
//!
//! `code` selalu stabil dan dipakai klien; pesan yang dilihat pengguna dilokalkan di lapisan API
//! (crate `rustwa-i18n`). Detail internal (`source`) hanya untuk log, tidak pernah dikirim ke klien.

use std::fmt;

use serde::{Deserialize, Serialize};

/// Kode error stabil. Nilai serialisasi berbentuk `SCREAMING_SNAKE_CASE` dan tidak boleh diubah
/// setelah dirilis (bagian dari kontrak API).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
#[non_exhaustive]
pub enum ErrorCode {
    BadRequest,
    ValidationError,
    InvalidJson,
    Unauthorized,
    Forbidden,
    NotFound,
    MethodNotAllowed,
    Conflict,
    PayloadTooLarge,
    UnsupportedMediaType,
    RateLimited,
    RequestTimeout,
    SetupRequired,
    SetupTokenInvalid,
    SetupTokenExpired,
    SetupAlreadyCompleted,
    InvalidCredentials,
    SessionExpired,
    CsrfInvalid,
    StepUpRequired,
    MfaRequired,
    MfaInvalid,
    MfaExpired,
    LinkInvalid,
    MfaEnrollmentRequired,
    PasskeyRequired,
    TenantSuspended,
    WeakPassword,
    QuotaExceeded,
    CapabilityNotSupported,
    ProviderDisabled,
    ProviderUnavailable,
    ProviderTimeout,
    ProviderRateLimited,
    ProviderAuthFailed,
    SessionNotConnected,
    SessionLoggedOut,
    RecipientUnreachable,
    MessageRejected,
    ResultUnknown,
    MessageExpired,
    ServiceUnavailable,
    InternalError,
}

impl ErrorCode {
    /// Semua kode (untuk test kelengkapan terjemahan & dokumentasi).
    pub const ALL: &'static [ErrorCode] = &[
        ErrorCode::BadRequest,
        ErrorCode::ValidationError,
        ErrorCode::InvalidJson,
        ErrorCode::Unauthorized,
        ErrorCode::Forbidden,
        ErrorCode::NotFound,
        ErrorCode::MethodNotAllowed,
        ErrorCode::Conflict,
        ErrorCode::PayloadTooLarge,
        ErrorCode::UnsupportedMediaType,
        ErrorCode::RateLimited,
        ErrorCode::RequestTimeout,
        ErrorCode::SetupRequired,
        ErrorCode::SetupTokenInvalid,
        ErrorCode::SetupTokenExpired,
        ErrorCode::SetupAlreadyCompleted,
        ErrorCode::InvalidCredentials,
        ErrorCode::SessionExpired,
        ErrorCode::CsrfInvalid,
        ErrorCode::StepUpRequired,
        ErrorCode::MfaRequired,
        ErrorCode::MfaInvalid,
        ErrorCode::MfaExpired,
        ErrorCode::LinkInvalid,
        ErrorCode::MfaEnrollmentRequired,
        ErrorCode::PasskeyRequired,
        ErrorCode::TenantSuspended,
        ErrorCode::WeakPassword,
        ErrorCode::QuotaExceeded,
        ErrorCode::CapabilityNotSupported,
        ErrorCode::ProviderDisabled,
        ErrorCode::ProviderUnavailable,
        ErrorCode::ProviderTimeout,
        ErrorCode::ProviderRateLimited,
        ErrorCode::ProviderAuthFailed,
        ErrorCode::SessionNotConnected,
        ErrorCode::SessionLoggedOut,
        ErrorCode::RecipientUnreachable,
        ErrorCode::MessageRejected,
        ErrorCode::ResultUnknown,
        ErrorCode::MessageExpired,
        ErrorCode::ServiceUnavailable,
        ErrorCode::InternalError,
    ];

    /// Representasi string stabil, mis. `"SETUP_REQUIRED"`.
    pub const fn as_str(self) -> &'static str {
        match self {
            ErrorCode::BadRequest => "BAD_REQUEST",
            ErrorCode::ValidationError => "VALIDATION_ERROR",
            ErrorCode::InvalidJson => "INVALID_JSON",
            ErrorCode::Unauthorized => "UNAUTHORIZED",
            ErrorCode::Forbidden => "FORBIDDEN",
            ErrorCode::NotFound => "NOT_FOUND",
            ErrorCode::MethodNotAllowed => "METHOD_NOT_ALLOWED",
            ErrorCode::Conflict => "CONFLICT",
            ErrorCode::PayloadTooLarge => "PAYLOAD_TOO_LARGE",
            ErrorCode::UnsupportedMediaType => "UNSUPPORTED_MEDIA_TYPE",
            ErrorCode::RateLimited => "RATE_LIMITED",
            ErrorCode::RequestTimeout => "REQUEST_TIMEOUT",
            ErrorCode::SetupRequired => "SETUP_REQUIRED",
            ErrorCode::SetupTokenInvalid => "SETUP_TOKEN_INVALID",
            ErrorCode::SetupTokenExpired => "SETUP_TOKEN_EXPIRED",
            ErrorCode::SetupAlreadyCompleted => "SETUP_ALREADY_COMPLETED",
            ErrorCode::InvalidCredentials => "INVALID_CREDENTIALS",
            ErrorCode::SessionExpired => "SESSION_EXPIRED",
            ErrorCode::CsrfInvalid => "CSRF_INVALID",
            ErrorCode::StepUpRequired => "STEP_UP_REQUIRED",
            ErrorCode::MfaRequired => "MFA_REQUIRED",
            ErrorCode::MfaInvalid => "MFA_INVALID",
            ErrorCode::MfaExpired => "MFA_EXPIRED",
            ErrorCode::LinkInvalid => "LINK_INVALID",
            ErrorCode::MfaEnrollmentRequired => "MFA_ENROLLMENT_REQUIRED",
            ErrorCode::PasskeyRequired => "PASSKEY_REQUIRED",
            ErrorCode::TenantSuspended => "TENANT_SUSPENDED",
            ErrorCode::WeakPassword => "WEAK_PASSWORD",
            ErrorCode::QuotaExceeded => "QUOTA_EXCEEDED",
            ErrorCode::CapabilityNotSupported => "CAPABILITY_NOT_SUPPORTED",
            ErrorCode::ProviderDisabled => "PROVIDER_DISABLED",
            ErrorCode::ProviderUnavailable => "PROVIDER_UNAVAILABLE",
            ErrorCode::ProviderTimeout => "PROVIDER_TIMEOUT",
            ErrorCode::ProviderRateLimited => "PROVIDER_RATE_LIMITED",
            ErrorCode::ProviderAuthFailed => "PROVIDER_AUTH_FAILED",
            ErrorCode::SessionNotConnected => "SESSION_NOT_CONNECTED",
            ErrorCode::SessionLoggedOut => "SESSION_LOGGED_OUT",
            ErrorCode::RecipientUnreachable => "RECIPIENT_UNREACHABLE",
            ErrorCode::MessageRejected => "MESSAGE_REJECTED",
            ErrorCode::ResultUnknown => "RESULT_UNKNOWN",
            ErrorCode::MessageExpired => "MESSAGE_EXPIRED",
            ErrorCode::ServiceUnavailable => "SERVICE_UNAVAILABLE",
            ErrorCode::InternalError => "INTERNAL_ERROR",
        }
    }

    /// Kode status HTTP yang sesuai. Disimpan sebagai `u16` agar crate ini bebas dependensi HTTP.
    pub const fn http_status(self) -> u16 {
        match self {
            ErrorCode::BadRequest | ErrorCode::InvalidJson => 400,
            ErrorCode::Unauthorized
            | ErrorCode::SetupTokenInvalid
            | ErrorCode::SetupTokenExpired
            | ErrorCode::InvalidCredentials
            | ErrorCode::MfaInvalid
            | ErrorCode::MfaExpired
            | ErrorCode::SessionExpired => 401,
            ErrorCode::Forbidden
            | ErrorCode::SetupRequired
            | ErrorCode::CsrfInvalid
            | ErrorCode::StepUpRequired
            | ErrorCode::MfaRequired
            | ErrorCode::MfaEnrollmentRequired
            | ErrorCode::PasskeyRequired
            | ErrorCode::ProviderDisabled
            | ErrorCode::TenantSuspended => 403,
            ErrorCode::NotFound => 404,
            ErrorCode::MethodNotAllowed => 405,
            ErrorCode::RequestTimeout => 408,
            // An unknown result is not a 5xx: clients retry those on their own, and the message may
            // already be on its way.
            ErrorCode::Conflict
            | ErrorCode::SetupAlreadyCompleted
            | ErrorCode::SessionNotConnected
            | ErrorCode::SessionLoggedOut
            | ErrorCode::ResultUnknown
            | ErrorCode::MessageExpired => 409,
            ErrorCode::LinkInvalid => 410,
            ErrorCode::PayloadTooLarge => 413,
            ErrorCode::UnsupportedMediaType => 415,
            ErrorCode::ValidationError
            | ErrorCode::CapabilityNotSupported
            | ErrorCode::ProviderAuthFailed
            | ErrorCode::RecipientUnreachable
            | ErrorCode::MessageRejected
            | ErrorCode::WeakPassword => 422,
            ErrorCode::RateLimited | ErrorCode::QuotaExceeded | ErrorCode::ProviderRateLimited => {
                429
            }
            ErrorCode::InternalError => 500,
            ErrorCode::ServiceUnavailable | ErrorCode::ProviderUnavailable => 503,
            ErrorCode::ProviderTimeout => 504,
        }
    }

    /// Apakah error ini kesalahan server (5xx) - dipakai untuk level log.
    pub const fn is_server_error(self) -> bool {
        self.http_status() >= 500
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

type BoxError = Box<dyn std::error::Error + Send + Sync + 'static>;

/// Error aplikasi. `details` aman dikirim ke klien; `source` hanya untuk log internal.
#[derive(Debug)]
pub struct Error {
    code: ErrorCode,
    details: Option<serde_json::Value>,
    source: Option<BoxError>,
}

/// Alias `Result` dengan [`Error`].
pub type Result<T, E = Error> = std::result::Result<T, E>;

impl Error {
    pub fn new(code: ErrorCode) -> Self {
        Self {
            code,
            details: None,
            source: None,
        }
    }

    /// Error internal dengan penyebab (penyebab tidak pernah dikirim ke klien).
    pub fn internal(source: impl Into<BoxError>) -> Self {
        Self::new(ErrorCode::InternalError).with_source(source)
    }

    /// Error validasi dengan detail per field, mis. `{"token": "required"}`.
    pub fn validation(details: serde_json::Value) -> Self {
        Self::new(ErrorCode::ValidationError).with_details(details)
    }

    #[must_use]
    pub fn with_details(mut self, details: serde_json::Value) -> Self {
        self.details = Some(details);
        self
    }

    #[must_use]
    pub fn with_source(mut self, source: impl Into<BoxError>) -> Self {
        self.source = Some(source.into());
        self
    }

    pub fn code(&self) -> ErrorCode {
        self.code
    }

    pub fn details(&self) -> Option<&serde_json::Value> {
        self.details.as_ref()
    }

    /// Penyebab internal (hanya untuk log).
    pub fn internal_source(&self) -> Option<&(dyn std::error::Error + Send + Sync + 'static)> {
        self.source.as_deref()
    }
}

impl From<ErrorCode> for Error {
    fn from(code: ErrorCode) -> Self {
        Self::new(code)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.source {
            Some(source) => write!(f, "{}: {source}", self.code),
            None => write!(f, "{}", self.code),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.source
            .as_deref()
            .map(|e| e as &(dyn std::error::Error + 'static))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn code_serializes_as_screaming_snake_case() {
        for code in ErrorCode::ALL {
            let json = serde_json::to_string(code).unwrap();
            assert_eq!(json, format!("\"{}\"", code.as_str()));
        }
    }

    #[test]
    fn status_mapping() {
        assert_eq!(ErrorCode::NotFound.http_status(), 404);
        assert_eq!(ErrorCode::SetupRequired.http_status(), 403);
        assert_eq!(ErrorCode::InternalError.http_status(), 500);
        assert!(ErrorCode::ServiceUnavailable.is_server_error());
        assert!(!ErrorCode::ValidationError.is_server_error());
    }

    #[test]
    fn display_includes_source_for_logs() {
        let err = Error::internal(std::io::Error::other("disk full"));
        assert_eq!(err.code(), ErrorCode::InternalError);
        assert_eq!(err.to_string(), "INTERNAL_ERROR: disk full");
        assert!(err.internal_source().is_some());
    }
}
