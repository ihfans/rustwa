//! Event streams over SSE.
//!
//! A stream reads the event log in short transactions and holds nothing in between but its
//! place. Whether the caller may still read is checked again at intervals.

use std::collections::VecDeque;
use std::convert::Infallible;
use std::time::Duration;

use axum::extract::{Path, Query, State};
use axum::response::sse::{Event as Frame, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use futures_util::stream;
use http::header::{CACHE_CONTROL, HeaderName};
use http::request::Parts;
use http::{HeaderMap, Method};
use rustwa_core::{Error, ErrorCode, IdPrefix};
use rustwa_events::{Cursor, Event, EventType, Reader, Scope, Subscription};
use rustwa_messaging::view;
use rustwa_session::sessions;
use rustwa_tenancy::{Permission, tenant_tx};
use serde::Deserialize;
use serde_json::json;
use tokio::time::{Instant, sleep, sleep_until};
use tokio_util::sync::CancellationToken;
use utoipa::IntoParams;
use uuid::Uuid;

use crate::access::{Access, ApiRoutes, TenantAuth, reauthorize};
use crate::error::ErrorEnvelope;
use crate::extract::{invalid_field, parse_id};
use crate::server::ServerShutdown;
use crate::{ApiError, AppState};

const RULE: Access = Access::Tenant(Permission::SessionRead);
const LAST_EVENT_ID: &str = "last-event-id";
const HEARTBEAT: Duration = Duration::from_secs(15);
/// How long clients wait before they connect again.
const RETRY: Duration = Duration::from_secs(3);
/// Reads without a wake-up, in case one is lost.
const POLL: Duration = Duration::from_secs(10);
/// Pause before reading after a wake-up, so that a burst of events is read at once.
const COALESCE: Duration = Duration::from_millis(50);
/// Suggested to clients that find no free place.
const RETRY_AFTER_SECONDS: u64 = 30;

pub fn routes(state: &AppState) -> ApiRoutes {
    ApiRoutes::new(state.clone())
        .route(Method::GET, "/v1/events", RULE, tenant)
        .route(Method::GET, "/v1/sessions/{id}/events", RULE, session)
}

#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct StreamQuery {
    /// Continue after this `id` of an earlier stream of the same URL. The `Last-Event-ID` header
    /// goes first. Without either, the stream starts with what happens from now on.
    last_event_id: Option<String>,
}

/// Follow the events of all sessions.
///
/// Server-Sent Events. Each has the type in `event`, an `Envelope` in `data`, and in `id` the
/// position to continue from, which is not the ID of the event. Frames with only an `id` move the
/// position. Delivery is at least once: after a reconnect events can repeat, with the same
/// `id` inside the envelope. Order is guaranteed within a session.
///
/// `message.*` events are included if the caller also has `message.read`, and carry the message in
/// `data.message`. `stream.gap` means that events after the given position were removed by
/// retention; the stream continues with the oldest that remains. The stream ends when the caller
/// loses access or the login expires: refresh it and connect again.
#[utoipa::path(
    get, path = "/v1/events", tag = "events", security(("session" = []), ("api_key" = [])),
    params(
        StreamQuery,
        ("Last-Event-ID" = Option<String>, Header, description = "Position to continue from")
    ),
    responses(
        (status = 200, description = "Stream of events", body = String, content_type = "text/event-stream"),
        (status = 422, description = "VALIDATION_ERROR: unknown position", body = ErrorEnvelope),
        (status = 429, description = "RATE_LIMITED: too many open streams", body = ErrorEnvelope)
    )
)]
pub async fn tenant(
    State(state): State<AppState>,
    auth: TenantAuth,
    Query(query): Query<StreamQuery>,
    parts: Parts,
) -> Result<Response, ApiError> {
    open(state, auth, Scope::Tenant, query, parts).await
}

/// Follow the events of one session.
///
/// Works like `GET /v1/events`. The stream ends after `session.deleted`.
#[utoipa::path(
    get, path = "/v1/sessions/{id}/events", tag = "events", security(("session" = []), ("api_key" = [])),
    params(
        ("id" = String, Path, description = "Session ID (`ses_...`)"),
        StreamQuery,
        ("Last-Event-ID" = Option<String>, Header, description = "Position to continue from")
    ),
    responses(
        (status = 200, description = "Stream of events", body = String, content_type = "text/event-stream"),
        (status = 422, description = "VALIDATION_ERROR: unknown position", body = ErrorEnvelope),
        (status = 404, description = "NOT_FOUND", body = ErrorEnvelope),
        (status = 429, description = "RATE_LIMITED: too many open streams", body = ErrorEnvelope)
    )
)]
pub async fn session(
    State(state): State<AppState>,
    auth: TenantAuth,
    Path(id): Path<String>,
    Query(query): Query<StreamQuery>,
    parts: Parts,
) -> Result<Response, ApiError> {
    let id = parse_id(IdPrefix::Session, &id)?;
    open(state, auth, Scope::Session(id), query, parts).await
}

/// Browsers repeat the original URL when they reconnect, so the header is the newer one.
fn cursor(
    headers: &HeaderMap,
    query: StreamQuery,
    tenant_id: Uuid,
    scope: Scope,
) -> Result<Option<Cursor>, ApiError> {
    let invalid = || invalid_field("last_event_id");
    let header = headers
        .get(LAST_EVENT_ID)
        .map(|v| v.to_str().map(str::to_owned).map_err(|_| invalid()))
        .transpose()?;
    header
        .filter(|raw| !raw.is_empty())
        .or(query.last_event_id)
        .filter(|raw| !raw.is_empty())
        .map(|raw| Cursor::parse(&raw, tenant_id, scope).ok_or_else(invalid))
        .transpose()
}

async fn open(
    state: AppState,
    auth: TenantAuth,
    scope: Scope,
    query: StreamQuery,
    parts: Parts,
) -> Result<Response, ApiError> {
    let tenant_id = auth.ctx.tenant_id();
    let cursor = cursor(&parts.headers, query, tenant_id, scope)?;
    let hub = state.events();
    let place = hub.subscribe(tenant_id, auth.caller()).map_err(|_| {
        Error::new(ErrorCode::RateLimited).with_details(json!({
            "scope": "event_streams",
            "retry_after_seconds": RETRY_AFTER_SECONDS,
        }))
    })?;
    {
        let _turn = hub.turn().await;
        ensure_exists(&state, &auth, scope).await?;
    }
    let reader = Reader::open(hub, &auth.ctx, scope, cursor).await?;
    let shutdown = parts
        .extensions
        .get::<ServerShutdown>()
        .map(|s| s.0.clone())
        .unwrap_or_default();
    let mut live = Live {
        recheck_at: Instant::now() + state.config().events_auth_check(),
        state,
        auth,
        scope,
        parts,
        place,
        reader,
        shutdown,
        queue: VecDeque::new(),
        announced: 0,
        last: false,
        gone: false,
    };
    // Sent at once: the client knows that it is connected, and where to continue.
    let first = live.position_frame().retry(RETRY);
    live.queue.push_back(first);

    let frames = stream::unfold(live, |mut live| async {
        let frame = live.next().await?;
        Some((Ok::<_, Infallible>(frame), live))
    });
    let headers = [
        (CACHE_CONTROL, "no-store"),
        // Tells nginx not to collect the response.
        (HeaderName::from_static("x-accel-buffering"), "no"),
    ];
    let sse = Sse::new(frames).keep_alive(KeepAlive::new().interval(HEARTBEAT));
    Ok((headers, sse).into_response())
}

async fn ensure_exists(state: &AppState, auth: &TenantAuth, scope: Scope) -> Result<(), ApiError> {
    if let Scope::Session(id) = scope {
        let mut tx = tenant_tx(state.pool(), &auth.ctx).await?;
        sessions::get(&mut tx, id).await?;
        tx.commit().await?;
    }
    Ok(())
}

/// An open stream.
struct Live {
    state: AppState,
    auth: TenantAuth,
    scope: Scope,
    /// The request, to check it again.
    parts: Parts,
    place: Subscription,
    reader: Reader,
    shutdown: CancellationToken,
    recheck_at: Instant,
    /// Frames to send before reading on.
    queue: VecDeque<Frame>,
    /// Position the client knows once the queue is sent.
    announced: i64,
    /// Nothing follows after the queue.
    last: bool,
    /// The session was deleted. The stream ends once its last events are read.
    gone: bool,
}

impl Live {
    /// Next frame, or `None` at the end of the stream.
    async fn next(&mut self) -> Option<Frame> {
        let shutdown = self.shutdown.clone();
        tokio::select! {
            biased;
            () = shutdown.cancelled() => None,
            frame = self.advance() => frame,
        }
    }

    async fn advance(&mut self) -> Option<Frame> {
        loop {
            // Also between queued frames: a slow client may take long to receive them.
            if Instant::now() >= self.recheck_at {
                self.recheck().await?;
            }
            if let Some(frame) = self.queue.pop_front() {
                return Some(frame);
            }
            if self.last {
                return None;
            }
            self.place.reset();
            let more = match self.read().await {
                Ok(more) => more,
                Err(e) => {
                    // The client connects again and continues where it was.
                    tracing::warn!(error = %e.0, "event stream ended");
                    return None;
                }
            };
            if more || !self.queue.is_empty() {
                continue;
            }
            if self.gone {
                return None;
            }
            let unsettled = self.reader.is_unsettled().then(|| self.reader.position());
            tokio::select! {
                () = sleep_until(self.recheck_at) => {}
                () = sleep(POLL) => {}
                () = self.place.changed(unsettled) => sleep(COALESCE).await,
            }
        }
    }

    /// `None` when the caller may no longer read this stream.
    async fn recheck(&mut self) -> Option<()> {
        let _turn = self.state.events().turn().await;
        let tenant_id = self.auth.ctx.tenant_id();
        let result = async {
            let auth = reauthorize(&self.state, RULE, &mut self.parts).await?;
            if auth.ctx.tenant_id() != tenant_id {
                // The person switched to another tenant.
                return Err(ErrorCode::Forbidden.into());
            }
            let reads = |a: &TenantAuth| a.permissions.contains(&Permission::MessageRead);
            if reads(&self.auth) && !reads(&auth) {
                // There may be messages in the queue. Whoever connects again gets the rest.
                return Err(ErrorCode::Forbidden.into());
            }
            match ensure_exists(&self.state, &auth, self.scope).await {
                Err(e) if e.code() == ErrorCode::NotFound => self.gone = true,
                other => other?,
            }
            Ok::<_, ApiError>(auth)
        }
        .await;
        match result {
            Ok(auth) => {
                self.auth = auth;
                self.recheck_at = Instant::now() + self.state.config().events_auth_check();
                Some(())
            }
            Err(e) => {
                tracing::debug!(code = e.code().as_str(), "event stream closed");
                None
            }
        }
    }

    /// Queue the next events. Returns whether there may be more.
    async fn read(&mut self) -> Result<bool, ApiError> {
        let contents = self.auth.permissions.contains(&Permission::MessageRead);
        let hub = self.state.events();
        let turn = hub.turn().await;
        let settled = hub.settled();
        let mut tx = tenant_tx(self.state.pool(), &self.auth.ctx).await?;
        let page = self.reader.read(&mut tx, hub, settled).await?;
        let (events, positions): (Vec<Event>, Vec<i64>) = page
            .events
            .into_iter()
            .filter(|p| contents || !p.event.is_about_message())
            .map(|p| (p.event, p.position))
            .unzip();
        let envelopes = view::envelopes(&mut tx, &events, contents).await?;
        tx.commit().await?;
        drop(turn);

        if page.gap {
            self.queue.push_back(
                Frame::default()
                    .event("stream.gap")
                    .data(json!({ "reason": "retention" }).to_string()),
            );
        }
        for (envelope, position) in envelopes.iter().zip(positions) {
            let frame = Frame::default()
                .id(self.cursor(position))
                .event(&envelope.event_type)
                .json_data(envelope)
                .map_err(Error::internal)?;
            self.queue.push_back(frame);
            self.announced = position;
            if self.scope != Scope::Tenant
                && envelope.event_type == EventType::SessionDeleted.as_str()
            {
                self.last = true;
            }
        }
        if self.reader.position() != self.announced {
            let frame = self.position_frame();
            self.queue.push_back(frame);
        }
        Ok(page.more)
    }

    fn cursor(&self, position: i64) -> String {
        Cursor::new(self.auth.ctx.tenant_id(), self.scope, position).to_string()
    }

    /// Tells the client the position without an event.
    fn position_frame(&mut self) -> Frame {
        self.announced = self.reader.position();
        Frame::default().id(self.cursor(self.announced))
    }
}
