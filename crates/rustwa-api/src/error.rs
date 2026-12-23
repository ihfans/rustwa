//! Respons error standar:
//! `{ "success": false, "error": { "code", "message", "details", "request_id" } }`.
//!
//! `message` dilokalkan dari `Accept-Language`; `code` stabil. Detail internal (penyebab)
//! hanya dicatat ke log, tidak pernah dikirim ke klien.

use axum::Json;
use axum::response::{IntoResponse, Response};
use http::StatusCode;
use rustwa_core::{Error, ErrorCode};
use rustwa_i18n::{Locale, error_message, fallback_error_message};
use serde::Serialize;
use utoipa::ToSchema;

use crate::context;

/// Error API (pembungkus [`rustwa_core::Error`]).
#[derive(Debug)]
pub struct ApiError(pub Error);

impl ApiError {
    pub fn new(code: ErrorCode) -> Self {
        Self(Error::new(code))
    }

    pub fn code(&self) -> ErrorCode {
        self.0.code()
    }
}

impl From<Error> for ApiError {
    fn from(err: Error) -> Self {
        Self(err)
    }
}

impl From<ErrorCode> for ApiError {
    fn from(code: ErrorCode) -> Self {
        Self::new(code)
    }
}

impl From<rustwa_storage::StorageError> for ApiError {
    fn from(err: rustwa_storage::StorageError) -> Self {
        Self(err.into())
    }
}

/// Isi objek `error`.
#[derive(Debug, Serialize, ToSchema)]
pub struct ErrorBody {
    /// Kode stabil berbahasa Inggris, mis. `SETUP_REQUIRED`.
    #[schema(example = "NOT_FOUND")]
    pub code: String,
    /// Pesan terlokalisasi (en/id) mengikuti `Accept-Language`.
    pub message: String,
    #[schema(value_type = Object)]
    pub details: serde_json::Value,
    #[schema(example = "req_01JFZ8Y3W1N4V9Q2K7T5M6R0AB")]
    pub request_id: String,
}

/// Amplop error.
#[derive(Debug, Serialize, ToSchema)]
pub struct ErrorEnvelope {
    /// Selalu `false`.
    pub success: bool,
    pub error: ErrorBody,
}

/// Bangun body error untuk `code` dengan konteks request aktif.
pub fn error_envelope(code: ErrorCode, details: Option<&serde_json::Value>) -> ErrorEnvelope {
    let ctx = context::current();
    let locale = ctx.as_ref().map_or(Locale::En, |c| c.locale);
    let request_id = ctx.map(|c| c.request_id).unwrap_or_default();
    ErrorEnvelope {
        success: false,
        error: ErrorBody {
            code: code.as_str().to_owned(),
            message: error_message(code.as_str(), locale)
                .unwrap_or_else(|| fallback_error_message(locale))
                .to_owned(),
            details: details.cloned().unwrap_or_else(|| serde_json::json!({})),
            request_id,
        },
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let code = self.0.code();
        let status =
            StatusCode::from_u16(code.http_status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        if code.is_server_error() {
            tracing::error!(error = %self.0, code = code.as_str(), "request failed");
        } else {
            tracing::debug!(error = %self.0, code = code.as_str(), "request rejected");
        }
        let mut response = (status, Json(error_envelope(code, self.0.details()))).into_response();
        let retry_after = match code {
            ErrorCode::ServiceUnavailable => Some(5),
            ErrorCode::RateLimited => self
                .0
                .details()
                .and_then(|d| d["retry_after_seconds"].as_u64()),
            _ => None,
        };
        if let Some(secs) = retry_after {
            response
                .headers_mut()
                .insert(http::header::RETRY_AFTER, http::HeaderValue::from(secs));
        }
        response
    }
}
