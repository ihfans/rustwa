//! Uploading, reading, and passing on media files.

use std::collections::HashMap;
use std::error::Error as _;
use std::fmt::Write as _;
use std::io;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Instant;

use axum::body::{Body, Bytes};
use axum::extract::{Path, State};
use axum::response::Response;
use futures_util::stream;
use http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use rustwa_core::{Error, ErrorCode, IdPrefix, PrefixedId};
use rustwa_media::{Incoming, MediaFile, MediaService, Origin, files};
use rustwa_messaging::view::Media;
use rustwa_tenancy::{Permission, PlatformAccess, TenantContext, platform_tx, tenant_tx};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use time::{Duration, OffsetDateTime};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use utoipa::ToSchema;
use uuid::Uuid;

use crate::access::{Access, ApiRoutes, TenantAuth};
use crate::error::ErrorEnvelope;
use crate::extract::{ApiJson, Meta, invalid_field, parse_id};
use crate::{ApiError, ApiResponse, AppState};

pub const UPLOAD_PATH: &str = "/v1/media";
const FILE_NAME: &str = "x-rustwa-file-name";
const LINK_SECONDS: std::ops::RangeInclusive<u32> = 60..=3600;
const DEFAULT_LINK_SECONDS: u32 = 300;
const CHUNK: usize = 64 * 1024;
/// A download may take this long, and a second more for every `SLOWEST_RATE` bytes.
const SLOWEST_START: std::time::Duration = std::time::Duration::from_secs(60);
const SLOWEST_RATE: u32 = 32 * 1024;
const ONE_SECOND: std::time::Duration = std::time::Duration::from_secs(1);

pub fn routes(state: &AppState) -> ApiRoutes {
    let read = Access::Tenant(Permission::MessageRead);
    let write = Access::Tenant(Permission::MessageSend);
    ApiRoutes::new(state.clone())
        .route(Method::POST, UPLOAD_PATH, write, upload)
        .route(Method::GET, "/v1/media/{id}", read, get)
        .route(Method::DELETE, "/v1/media/{id}", write, remove)
        .route(Method::GET, "/v1/media/{id}/content", read, content)
        .route(Method::POST, "/v1/media/{id}/link", read, link)
        .route(
            Method::GET,
            "/v1/media-links/{token}",
            Access::Public,
            follow_link,
        )
}

/// Memory for files in requests. One tenant cannot use up all of it.
pub struct Slots {
    /// In KiB.
    memory: Arc<Semaphore>,
    max_kib: u32,
    per_tenant: usize,
    used: Arc<Mutex<HashMap<Uuid, usize>>>,
}

/// Gives the place back when dropped.
struct Slot {
    tenant_id: Uuid,
    used: Arc<Mutex<HashMap<Uuid, usize>>>,
    _permit: OwnedSemaphorePermit,
}

impl Slots {
    /// For signed in clients.
    pub fn api() -> Self {
        Self::new(128 * 1024, 8)
    }

    /// For links. Whoever has one can be slow on purpose, and must not hold up the others.
    pub fn links() -> Self {
        Self::new(96 * 1024, 4)
    }

    fn new(max_kib: u32, per_tenant: usize) -> Self {
        Self {
            memory: Arc::new(Semaphore::new(max_kib as usize)),
            max_kib,
            per_tenant,
            used: Arc::default(),
        }
    }

    fn take(&self, tenant_id: Uuid, bytes: usize) -> Result<Slot, ApiError> {
        let mut used = self.used.lock().unwrap_or_else(PoisonError::into_inner);
        let count = used.get(&tenant_id).copied().unwrap_or_default();
        if count >= self.per_tenant {
            return Err(Error::new(ErrorCode::RateLimited)
                .with_details(json!({ "scope": "media", "limit": self.per_tenant }))
                .into());
        }
        let kib = u32::try_from(bytes / 1024 + 1)
            .unwrap_or(self.max_kib)
            .min(self.max_kib);
        let permit = Arc::clone(&self.memory)
            .try_acquire_many_owned(kib)
            .map_err(|_| ErrorCode::ServiceUnavailable)?;
        used.insert(tenant_id, count + 1);
        drop(used);
        Ok(Slot {
            tenant_id,
            used: Arc::clone(&self.used),
            _permit: permit,
        })
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut used = self.used.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(count) = used.get_mut(&self.tenant_id) {
            *count -= 1;
            if *count == 0 {
                used.remove(&self.tenant_id);
            }
        }
    }
}

fn service(state: &AppState) -> Result<&MediaService, ApiError> {
    state
        .media()
        .ok_or_else(|| ErrorCode::ServiceUnavailable.into())
}

fn percent_decode(raw: &str) -> Option<String> {
    let mut out = Vec::with_capacity(raw.len());
    let mut bytes = raw.bytes();
    while let Some(b) = bytes.next() {
        if b == b'%' {
            let digit = |b: Option<u8>| char::from(b?).to_digit(16);
            let (high, low) = (digit(bytes.next())?, digit(bytes.next())?);
            out.push(u8::try_from(high << 4 | low).ok()?);
        } else {
            out.push(b);
        }
    }
    String::from_utf8(out).ok()
}

fn percent_encode(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for b in raw.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(b));
        } else {
            // Writing to a String cannot fail.
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

/// Upload a file, to send it with a message of type `media`.
///
/// The body is the file itself. Its type is determined from the contents; a `Content-Type` that
/// says something else is refused. Accepted are JPEG, PNG and WebP images, MP4 and 3GP videos,
/// Ogg Opus, MP3, AAC, M4A and AMR audio, and PDF, DOCX, XLSX, PPTX, TXT and CSV documents. A
/// file that no message uses is deleted after a day.
#[utoipa::path(
    post, path = "/v1/media", tag = "media", security(("session" = []), ("api_key" = [])),
    params(("X-RustWa-File-Name" = Option<String>, Header, description = "Name of the file, percent-encoded UTF-8")),
    request_body(content = Vec<u8>, content_type = "application/octet-stream"),
    responses(
        (status = 201, description = "Stored", body = ApiResponse<Media>),
        (status = 413, description = "PAYLOAD_TOO_LARGE", body = ErrorEnvelope),
        (status = 415, description = "UNSUPPORTED_MEDIA_TYPE: `details.reason` is `unsupported_type` or `type_mismatch`", body = ErrorEnvelope),
        (status = 422, description = "VALIDATION_ERROR: `details.file` is `empty`, `malware` or `too_many_pixels`", body = ErrorEnvelope),
        (status = 429, description = "QUOTA_EXCEEDED: `details.quota` is `max_media_bytes`. RATE_LIMITED: `details.scope` is `media` when too many files are on their way at once", body = ErrorEnvelope),
        (status = 503, description = "SERVICE_UNAVAILABLE: the storage or the malware scanner does not answer", body = ErrorEnvelope)
    )
)]
pub async fn upload(
    State(state): State<AppState>,
    auth: TenantAuth,
    headers: HeaderMap,
    body: Body,
) -> Result<ApiResponse<Media>, ApiError> {
    let media = service(&state)?;
    let file_name = headers
        .get(FILE_NAME)
        .map(|v| {
            v.to_str()
                .ok()
                .and_then(percent_decode)
                .ok_or_else(|| invalid_field("file_name"))
        })
        .transpose()?;
    let declared_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let limit = headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok()?.parse::<usize>().ok())
        .unwrap_or(media.max_bytes());
    if limit > media.max_bytes() {
        return Err(ErrorCode::PayloadTooLarge.into());
    }
    let _slot = state.media_slots().take(auth.ctx.tenant_id(), limit)?;
    let data = axum::body::to_bytes(body, limit).await.map_err(|e| {
        let too_large = e
            .source()
            .is_some_and(|s| s.is::<http_body_util::LengthLimitError>());
        if too_large {
            ErrorCode::PayloadTooLarge
        } else {
            ErrorCode::BadRequest
        }
    })?;
    let file = Incoming {
        data: Arc::<[u8]>::from(&data[..]).into(),
        origin: Origin::Upload,
        declared_type,
        file_name: file_name.map(Into::into),
        kind: None,
    };
    drop(data);
    let file = media.save(&auth.ctx, file).await.map_err(Error::from)?;
    Ok(ApiResponse::ok(file.into()).with_status(StatusCode::CREATED))
}

async fn find(state: &AppState, ctx: &TenantContext, id: Uuid) -> Result<MediaFile, ApiError> {
    let mut tx = tenant_tx(state.pool(), ctx).await?;
    let file = files::get(&mut tx, id).await?;
    tx.commit().await?;
    Ok(file)
}

/// What is known about a file.
#[utoipa::path(
    get, path = "/v1/media/{id}", tag = "media", security(("session" = []), ("api_key" = [])),
    params(("id" = String, Path, description = "Media ID (`med_...`)")),
    responses(
        (status = 200, description = "File", body = ApiResponse<Media>),
        (status = 404, description = "NOT_FOUND", body = ErrorEnvelope)
    )
)]
pub async fn get(
    State(state): State<AppState>,
    auth: TenantAuth,
    Path(id): Path<String>,
) -> Result<ApiResponse<Media>, ApiError> {
    let id = parse_id(IdPrefix::Media, &id)?;
    Ok(ApiResponse::ok(find(&state, &auth.ctx, id).await?.into()))
}

/// Delete a file. Messages that used it stay, without the file.
#[utoipa::path(
    delete, path = "/v1/media/{id}", tag = "media", security(("session" = []), ("api_key" = [])),
    params(("id" = String, Path, description = "Media ID (`med_...`)")),
    responses(
        (status = 200, description = "Deleted", body = ApiResponse<Value>),
        (status = 404, description = "NOT_FOUND", body = ErrorEnvelope),
        (status = 409, description = "CONFLICT: `details.reason` is `in_use` while a queued message needs it", body = ErrorEnvelope)
    )
)]
pub async fn remove(
    State(state): State<AppState>,
    auth: TenantAuth,
    meta: Meta,
    Path(id): Path<String>,
) -> Result<ApiResponse<Value>, ApiError> {
    let id = parse_id(IdPrefix::Media, &id)?;
    let mut tx = tenant_tx(state.pool(), &auth.ctx).await?;
    files::delete(&mut tx, id).await?;
    let shown = PrefixedId::from_uuid(IdPrefix::Media, id).to_string();
    let entry = auth
        .audit(&meta, "media.deleted")
        .resource("media", Some(&shown));
    rustwa_storage::audit::insert(&mut *tx, &entry).await?;
    tx.commit().await?;
    Ok(ApiResponse::ok(json!({ "id": shown, "deleted": true })))
}

/// The file as a download. Received files come from strangers, so no browser gets to show them as
/// part of this site.
async fn download(
    state: &AppState,
    ctx: &TenantContext,
    file: &MediaFile,
    slots: &Slots,
) -> Result<Response, ApiError> {
    let size = usize::try_from(file.size_bytes).map_err(Error::internal)?;
    let slot = slots.take(ctx.tenant_id(), size)?;
    let data = service(state)?.read(ctx, file).await.map_err(|e| {
        tracing::warn!(error = %e, "cannot read a media file");
        ErrorCode::ServiceUnavailable
    })?;
    let data = Bytes::from(data.ok_or(ErrorCode::NotFound)?);
    let length = data.len();
    let name = match &file.file_name {
        Some(name) => percent_encode(name),
        None => rustwa_media::default_name(&file.mime_type),
    };
    // The slot goes along, because the file stays in memory until the client has all of it.
    // A client that takes it drop by drop is cut off.
    let end = Instant::now() + SLOWEST_START + data.len() as u32 / SLOWEST_RATE * ONE_SECOND;
    let chunks = stream::unfold((data, slot), move |(mut data, slot)| async move {
        if data.is_empty() {
            return None;
        }
        if Instant::now() > end {
            data.clear();
            return Some((Err(io::Error::from(io::ErrorKind::TimedOut)), (data, slot)));
        }
        let chunk = data.split_to(data.len().min(CHUNK));
        Some((Ok(chunk), (data, slot)))
    });
    let mime_type = HeaderValue::from_str(&file.mime_type).map_err(Error::internal)?;
    Response::builder()
        .header(header::CONTENT_TYPE, mime_type)
        .header(header::CONTENT_LENGTH, length)
        .header(
            header::CONTENT_DISPOSITION,
            format!("attachment; filename*=UTF-8''{name}"),
        )
        .header(
            header::CONTENT_SECURITY_POLICY,
            "default-src 'none'; frame-ancestors 'none'; sandbox",
        )
        .body(Body::from_stream(chunks))
        .map_err(|e| Error::internal(e).into())
}

/// The contents of a file, as a download.
#[utoipa::path(
    get, path = "/v1/media/{id}/content", tag = "media", security(("session" = []), ("api_key" = [])),
    params(("id" = String, Path, description = "Media ID (`med_...`)")),
    responses(
        (status = 200, description = "The file", content_type = "application/octet-stream", body = Vec<u8>),
        (status = 404, description = "NOT_FOUND: also when the file was deleted", body = ErrorEnvelope),
        (status = 429, description = "RATE_LIMITED: `details.scope` is `media` when too many files are on their way at once", body = ErrorEnvelope),
        (status = 503, description = "SERVICE_UNAVAILABLE: the storage does not answer", body = ErrorEnvelope)
    )
)]
pub async fn content(
    State(state): State<AppState>,
    auth: TenantAuth,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    let id = parse_id(IdPrefix::Media, &id)?;
    let file = find(&state, &auth.ctx, id).await?;
    download(&state, &auth.ctx, &file, state.media_slots()).await
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateMediaLinkRequest {
    /// 60 to 3600, default 300.
    #[serde(default)]
    pub expires_in_seconds: Option<u32>,
}

#[derive(Serialize, ToSchema)]
pub struct MediaLink {
    pub url: String,
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: OffsetDateTime,
}

/// A link to the contents that works without signing in, for a short time. Whoever has it can
/// read the file, also from outside the IP allowlist. Deleting the file ends it.
#[utoipa::path(
    post, path = "/v1/media/{id}/link", tag = "media", security(("session" = []), ("api_key" = [])),
    params(("id" = String, Path, description = "Media ID (`med_...`)")),
    request_body = CreateMediaLinkRequest,
    responses(
        (status = 201, description = "Link", body = ApiResponse<MediaLink>),
        (status = 404, description = "NOT_FOUND", body = ErrorEnvelope),
        (status = 422, description = "VALIDATION_ERROR", body = ErrorEnvelope),
        (status = 503, description = "SERVICE_UNAVAILABLE: the instance has no master key", body = ErrorEnvelope)
    )
)]
pub async fn link(
    State(state): State<AppState>,
    auth: TenantAuth,
    meta: Meta,
    Path(id): Path<String>,
    ApiJson(body): ApiJson<CreateMediaLinkRequest>,
) -> Result<ApiResponse<MediaLink>, ApiError> {
    let id = parse_id(IdPrefix::Media, &id)?;
    let seconds = body.expires_in_seconds.unwrap_or(DEFAULT_LINK_SECONDS);
    if !LINK_SECONDS.contains(&seconds) {
        return Err(invalid_field("expires_in_seconds"));
    }
    let key = service(&state)?
        .link_key()
        .ok_or(ErrorCode::ServiceUnavailable)?;
    let mut tx = tenant_tx(state.pool(), &auth.ctx).await?;
    if !files::get(&mut tx, id).await?.available {
        return Err(ErrorCode::NotFound.into());
    }
    let shown = PrefixedId::from_uuid(IdPrefix::Media, id).to_string();
    let entry = auth
        .audit(&meta, "media.link_created")
        .resource("media", Some(&shown));
    rustwa_storage::audit::insert(&mut *tx, &entry).await?;
    tx.commit().await?;
    let expires_at = OffsetDateTime::now_utc() + Duration::seconds(i64::from(seconds));
    let token = key.sign(auth.ctx.tenant_id(), id, expires_at);
    let mut url = state.config().site_url();
    url.set_path(&format!("/v1/media-links/{token}"));
    Ok(ApiResponse::ok(MediaLink {
        url: url.into(),
        expires_at,
    })
    .with_status(StatusCode::CREATED))
}

/// The contents behind a link from `POST /v1/media/{id}/link`.
#[utoipa::path(
    get, path = "/v1/media-links/{token}", tag = "media",
    params(("token" = String, Path, description = "From the link")),
    responses(
        (status = 200, description = "The file", content_type = "application/octet-stream", body = Vec<u8>),
        (status = 404, description = "NOT_FOUND: the link is wrong or expired, or the file was deleted", body = ErrorEnvelope)
    )
)]
pub async fn follow_link(
    State(state): State<AppState>,
    Path(token): Path<String>,
) -> Result<Response, ApiError> {
    let (tenant_id, id) = service(&state)?
        .link_key()
        .and_then(|key| key.open(&token, OffsetDateTime::now_utc()))
        .ok_or(ErrorCode::NotFound)?;
    let mut tx = platform_tx(state.pool(), PlatformAccess::MediaLink).await?;
    let ctx = TenantContext::for_media_link(&mut tx, tenant_id, id).await?;
    tx.commit().await?;
    let ctx = ctx.ok_or(ErrorCode::NotFound)?;
    let file = find(&state, &ctx, id).await?;
    download(&state, &ctx, &file, state.media_link_slots()).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_tenant_cannot_take_every_slot() {
        let slots = Slots::new(100, 2);
        let (a, b) = (Uuid::from_u128(1), Uuid::from_u128(2));
        let first = slots.take(a, 1).unwrap();
        let _second = slots.take(a, 1).unwrap();
        let refused = slots.take(a, 1).err().unwrap();
        assert_eq!(refused.code(), ErrorCode::RateLimited);
        // Larger than everything: takes everything, when it is free.
        let refused = slots.take(b, 1 << 40).err().unwrap();
        assert_eq!(refused.code(), ErrorCode::ServiceUnavailable);
        drop(first);
        slots.take(a, 90 * 1024).unwrap();
        slots.take(b, 90 * 1024).unwrap();
    }

    #[test]
    fn names_survive_the_header() {
        let name = "Faktur é \"1\"\r\n%.pdf";
        assert_eq!(percent_decode(&percent_encode(name)).unwrap(), name);
        assert!(!percent_encode(name).contains(['"', '\r', '\n', ' ']));
        for bad in ["%", "%4", "%zz", "%ff"] {
            assert_eq!(percent_decode(bad), None, "{bad}");
        }
    }
}
