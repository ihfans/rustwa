//! Extractor dengan penolakan berformat standar.

use std::net::{IpAddr, SocketAddr};

use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{ConnectInfo, FromRequest, FromRequestParts, Query, Request};
use http::request::Parts;
use http::{HeaderMap, HeaderValue};
use ipnet::IpNet;
use rustwa_auth::ClientMeta;
use rustwa_core::{Error, ErrorCode, IdPrefix, PrefixedId};
use rustwa_tenancy::Page;
use serde::de::DeserializeOwned;
use uuid::Uuid;

use crate::context::RequestContext;
use crate::{ApiError, ApiResponse};

/// Pengganti `axum::Json` yang mengembalikan error berformat standar.
#[derive(Debug, Clone, Copy, Default)]
pub struct ApiJson<T>(pub T);

impl<S, T> FromRequest<S> for ApiJson<T>
where
    T: DeserializeOwned,
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        match Json::<T>::from_request(req, state).await {
            Ok(Json(value)) => Ok(Self(value)),
            Err(rejection) => Err(map_json_rejection(&rejection)),
        }
    }
}

fn map_json_rejection(rejection: &JsonRejection) -> ApiError {
    match rejection {
        JsonRejection::MissingJsonContentType(_) => ErrorCode::UnsupportedMediaType.into(),
        JsonRejection::JsonSyntaxError(_) => ErrorCode::InvalidJson.into(),
        JsonRejection::JsonDataError(e) => Error::validation(serde_json::json!({
            "reason": e.body_text(),
        }))
        .into(),
        JsonRejection::BytesRejection(e) if e.status() == http::StatusCode::PAYLOAD_TOO_LARGE => {
            ErrorCode::PayloadTooLarge.into()
        }
        _ => ErrorCode::BadRequest.into(),
    }
}

/// Client address. Behind a trusted proxy it comes from `X-Forwarded-For`, otherwise it is the
/// TCP peer. Determined once per request by the request-context middleware.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientIp(pub Option<IpAddr>);

impl ClientIp {
    /// Address stored in the request, or unknown.
    pub fn of(extensions: &http::Extensions) -> Self {
        extensions.get::<Self>().copied().unwrap_or(Self(None))
    }

    /// Walk `X-Forwarded-For` from the right, starting at the peer, for as long as the hop that
    /// reported an address is trusted. Everything further left may be forged by the client.
    pub fn resolve(peer: Option<IpAddr>, headers: &HeaderMap, trusted: &[IpNet]) -> Self {
        let is_trusted = |ip: IpAddr| trusted.iter().any(|net| net.contains(&ip));
        let Some(peer) = peer.map(|ip| ip.to_canonical()) else {
            return Self(None);
        };
        let mut current = peer;
        let values: Vec<&HeaderValue> = headers.get_all(X_FORWARDED_FOR).iter().collect();
        let mut hops = values
            .iter()
            .rev()
            .flat_map(|v| v.to_str().unwrap_or("invalid").rsplit(','));
        while is_trusted(current) {
            let Some(hop) = hops.next().map(str::trim) else {
                break;
            };
            let parsed = hop
                .parse::<IpAddr>()
                .ok()
                .or_else(|| hop.parse::<SocketAddr>().ok().map(|a| a.ip()));
            match parsed {
                Some(ip) => current = ip.to_canonical(),
                None => break,
            }
        }
        Self(Some(current))
    }
}

const X_FORWARDED_FOR: &str = "x-forwarded-for";

/// Peer address of the TCP connection.
pub fn peer_ip(extensions: &http::Extensions) -> Option<IpAddr> {
    extensions
        .get::<ConnectInfo<SocketAddr>>()
        .map(|c| c.0.ip())
}

/// Address, user agent, and request ID for the audit log.
#[derive(Debug, Clone)]
pub struct Meta(pub ClientMeta);

impl<S: Send + Sync> FromRequestParts<S> for Meta {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        Ok(Self(ClientMeta {
            ip: ClientIp::of(&parts.extensions).0,
            user_agent: parts
                .headers
                .get(http::header::USER_AGENT)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned),
            request_id: parts
                .extensions
                .get::<RequestContext>()
                .map(|c| c.request_id.clone()),
        }))
    }
}

/// UUID from the `{id}` path segment, checked against the expected prefix.
pub fn parse_id(prefix: IdPrefix, raw: &str) -> Result<Uuid, ApiError> {
    PrefixedId::parse_with(prefix, raw).map_err(|_| {
        Error::new(ErrorCode::BadRequest)
            .with_details(
                serde_json::json!({ "reason": "invalid_id", "expected": prefix.as_str() }),
            )
            .into()
    })
}

const DEFAULT_LIMIT: i64 = 50;
const MAX_LIMIT: i64 = 100;

/// Cursor pagination parameters (`?limit=&cursor=`).
#[derive(Debug, Clone, Copy)]
pub struct Paging {
    pub limit: i64,
    pub cursor: Option<Uuid>,
}

impl<S: Send + Sync> FromRequestParts<S> for Paging {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, ApiError> {
        #[derive(serde::Deserialize)]
        struct Raw {
            limit: Option<String>,
            cursor: Option<String>,
        }
        let Query(raw) = Query::<Raw>::from_request_parts(parts, state)
            .await
            .map_err(|_| ApiError::new(ErrorCode::BadRequest))?;
        let limit = match raw.limit.as_deref() {
            None => DEFAULT_LIMIT,
            Some(s) => s
                .parse::<i64>()
                .ok()
                .filter(|n| (1..=MAX_LIMIT).contains(n))
                .ok_or_else(|| invalid_field("limit"))?,
        };
        let cursor = raw
            .cursor
            .filter(|c| !c.is_empty())
            .map(|c| Uuid::try_parse(&c).map_err(|_| invalid_field("cursor")))
            .transpose()?;
        Ok(Self { limit, cursor })
    }
}

/// `VALIDATION_ERROR` naming one invalid field.
pub fn invalid_field(field: &str) -> ApiError {
    let mut details = serde_json::Map::new();
    details.insert(field.to_owned(), "invalid".into());
    Error::validation(details.into()).into()
}

/// Turn a page into a response with `next_cursor` and `has_more`.
pub fn paged<T, U: serde::Serialize>(page: Page<T>, f: impl FnMut(T) -> U) -> ApiResponse<Vec<U>> {
    let meta = serde_json::json!({
        "next_cursor": page.next.map(|id| id.simple().to_string()),
        "has_more": page.next.is_some(),
    });
    ApiResponse::ok(page.items.into_iter().map(f).collect()).with_meta(meta)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn resolve(peer: &str, xff: &[&str]) -> String {
        let mut headers = HeaderMap::new();
        for v in xff {
            headers.append(X_FORWARDED_FOR, v.parse().unwrap());
        }
        let trusted: Vec<IpNet> = vec!["10.0.0.0/8".parse().unwrap(), "::1/128".parse().unwrap()];
        ClientIp::resolve(Some(peer.parse().unwrap()), &headers, &trusted)
            .0
            .unwrap()
            .to_string()
    }

    #[test]
    fn forwarded_for_only_from_trusted_peers() {
        assert_eq!(resolve("203.0.113.9", &["1.1.1.1"]), "203.0.113.9");
        assert_eq!(resolve("10.0.0.1", &["1.1.1.1"]), "1.1.1.1");
        assert_eq!(resolve("::ffff:10.0.0.1", &["1.1.1.1"]), "1.1.1.1");
        assert_eq!(resolve("10.0.0.1", &[]), "10.0.0.1");
    }

    #[test]
    fn forged_leftmost_entries_are_ignored() {
        assert_eq!(resolve("10.0.0.1", &["9.9.9.9, 1.1.1.1"]), "1.1.1.1");
        assert_eq!(
            resolve("10.0.0.1", &["9.9.9.9, 1.1.1.1, 10.0.0.2"]),
            "1.1.1.1"
        );
        assert_eq!(resolve("10.0.0.1", &["9.9.9.9", "1.1.1.1"]), "1.1.1.1");
        assert_eq!(resolve("10.0.0.1", &["1.1.1.1, junk"]), "10.0.0.1");
        assert_eq!(resolve("10.0.0.1", &["[2001:db8::1]:443"]), "2001:db8::1");
    }
}
