//! Platform administration.

pub mod audit;
pub mod quotas;
pub mod tenants;
pub mod users;

use rustwa_core::{Error, IdPrefix, PrefixedId};
use serde_json::json;
use uuid::Uuid;

use crate::access::ApiRoutes;
use crate::extract::invalid_field;
use crate::{ApiError, AppState};

/// All of `/admin/v1`. Served only on the admin listener when there is one.
pub fn routes(state: &AppState) -> ApiRoutes {
    tenants::routes(state)
        .merge(quotas::routes(state))
        .merge(users::routes(state))
        .merge(audit::routes(state))
}

/// Written reason for an action on a tenant: 1 to 500 characters on a single line.
fn parse_reason(raw: &str) -> Result<&str, ApiError> {
    let reason = raw.trim();
    if reason.is_empty() {
        return Err(Error::validation(json!({ "reason": "required" })).into());
    }
    if reason.chars().count() > 500 {
        return Err(Error::validation(json!({ "reason": "too_long" })).into());
    }
    if reason.chars().any(char::is_control) {
        return Err(invalid_field("reason"));
    }
    Ok(reason)
}

/// Trimmed text filter from the query string, `None` when empty.
fn parse_filter<'a>(
    field: &str,
    raw: Option<&'a str>,
    max_chars: usize,
) -> Result<Option<&'a str>, ApiError> {
    let Some(value) = raw.map(str::trim).filter(|v| !v.is_empty()) else {
        return Ok(None);
    };
    if value.chars().count() > max_chars || value.chars().any(char::is_control) {
        return Err(invalid_field(field));
    }
    Ok(Some(value))
}

/// `platform` (`None`) or a tenant ID.
fn parse_scope(raw: &str) -> Result<Option<Uuid>, ApiError> {
    if raw == "platform" {
        return Ok(None);
    }
    PrefixedId::parse_with(IdPrefix::Tenant, raw)
        .map(Some)
        .map_err(|_| invalid_field("scope"))
}
