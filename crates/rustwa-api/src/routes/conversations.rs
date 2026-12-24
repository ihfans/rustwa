//! Chats of the active tenant.

use axum::extract::{Path, Query, State};
use http::Method;
use rustwa_core::IdPrefix;
use rustwa_messaging::{conversations, messages};
use rustwa_tenancy::{Permission, tenant_tx};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use utoipa::ToSchema;

use crate::access::{Access, ApiRoutes, TenantAuth, display_id};
use crate::error::ErrorEnvelope;
use crate::extract::{Paging, paged, parse_id};
use crate::routes::messages::Message;
use crate::{ApiError, ApiResponse, AppState};

pub fn routes(state: &AppState) -> ApiRoutes {
    let read = Access::Tenant(Permission::MessageRead);
    ApiRoutes::new(state.clone())
        .route(Method::GET, "/v1/conversations", read, list)
        .route(Method::GET, "/v1/conversations/{id}", read, get)
        .route(
            Method::GET,
            "/v1/conversations/{id}/messages",
            read,
            messages,
        )
}

#[derive(Debug, Serialize, ToSchema)]
pub struct Conversation {
    #[schema(example = "cnv_01JFZ8Y3W1N4V9Q2K7T5M6R0AB")]
    pub id: String,
    pub session_id: String,
    /// `person` | `group`
    pub kind: String,
    /// `null` for groups.
    pub phone_number: Option<String>,
    /// Name the person chose. Untrusted.
    pub display_name: Option<String>,
    pub last_message_id: String,
    #[serde(with = "time::serde::rfc3339")]
    pub last_message_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
}

impl From<conversations::Conversation> for Conversation {
    fn from(c: conversations::Conversation) -> Self {
        Self {
            id: display_id(IdPrefix::Conversation, c.id),
            session_id: display_id(IdPrefix::Session, c.session_id),
            kind: c.kind.as_str().to_owned(),
            phone_number: c.phone_number.map(|p| p.as_str().to_owned()),
            display_name: c.display_name.map(|n| n.into_inner()),
            last_message_id: display_id(IdPrefix::Message, c.last_message_id),
            last_message_at: c.last_message_at,
            created_at: c.created_at,
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct ConversationQuery {
    session_id: Option<String>,
}

/// Conversations, most recently active first.
#[utoipa::path(
    get, path = "/v1/conversations", tag = "conversations", security(("session" = []), ("api_key" = [])),
    params(
        ("limit" = Option<i64>, Query, description = "1 to 100, default 50"),
        ("cursor" = Option<String>, Query, description = "`next_cursor` of the previous page"),
        ("session_id" = Option<String>, Query, description = "Only this session (`ses_...`)")
    ),
    responses(
        (status = 200, description = "Conversations", body = ApiResponse<Vec<Conversation>>),
        (status = 403, description = "FORBIDDEN / TENANT_SUSPENDED", body = ErrorEnvelope)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    auth: TenantAuth,
    paging: Paging,
    Query(query): Query<ConversationQuery>,
) -> Result<ApiResponse<Vec<Conversation>>, ApiError> {
    let session_id = query
        .session_id
        .map(|id| parse_id(IdPrefix::Session, &id))
        .transpose()?;
    let mut tx = tenant_tx(state.pool(), &auth.ctx).await?;
    let page = conversations::list(&mut tx, session_id, paging.limit, paging.cursor).await?;
    tx.commit().await?;
    Ok(paged(page, Conversation::from))
}

/// One conversation.
#[utoipa::path(
    get, path = "/v1/conversations/{id}", tag = "conversations", security(("session" = []), ("api_key" = [])),
    params(("id" = String, Path, description = "Conversation ID (`cnv_...`)")),
    responses(
        (status = 200, description = "Conversation", body = ApiResponse<Conversation>),
        (status = 404, description = "NOT_FOUND", body = ErrorEnvelope)
    )
)]
pub async fn get(
    State(state): State<AppState>,
    auth: TenantAuth,
    Path(id): Path<String>,
) -> Result<ApiResponse<Conversation>, ApiError> {
    let id = parse_id(IdPrefix::Conversation, &id)?;
    let mut tx = tenant_tx(state.pool(), &auth.ctx).await?;
    let conversation = conversations::get(&mut tx, id).await?;
    tx.commit().await?;
    Ok(ApiResponse::ok(conversation.into()))
}

/// Messages of a conversation, newest first.
#[utoipa::path(
    get, path = "/v1/conversations/{id}/messages", tag = "conversations", security(("session" = []), ("api_key" = [])),
    params(
        ("id" = String, Path, description = "Conversation ID (`cnv_...`)"),
        ("limit" = Option<i64>, Query, description = "1 to 100, default 50"),
        ("cursor" = Option<String>, Query, description = "`next_cursor` of the previous page")
    ),
    responses(
        (status = 200, description = "Messages", body = ApiResponse<Vec<Message>>),
        (status = 404, description = "NOT_FOUND", body = ErrorEnvelope)
    )
)]
pub async fn messages(
    State(state): State<AppState>,
    auth: TenantAuth,
    Path(id): Path<String>,
    paging: Paging,
) -> Result<ApiResponse<Vec<Message>>, ApiError> {
    let id = parse_id(IdPrefix::Conversation, &id)?;
    let mut tx = tenant_tx(state.pool(), &auth.ctx).await?;
    conversations::get(&mut tx, id).await?;
    let filter = messages::Filter {
        conversation_id: Some(id),
        ..messages::Filter::default()
    };
    let page = messages::list(&mut tx, &filter, paging.limit, paging.cursor).await?;
    tx.commit().await?;
    Ok(paged(page, Message::from))
}
