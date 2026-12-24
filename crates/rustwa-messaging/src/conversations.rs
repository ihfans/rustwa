//! Chats of a session, with a person or a group.

use rustwa_core::{Error, ErrorCode, new_uuid};
use rustwa_provider::{PhoneNumber, Redacted};
use rustwa_tenancy::{Page, TenantTx, db_err};
use time::OffsetDateTime;
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Person,
    Group,
}

impl Kind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Person => "person",
            Self::Group => "group",
        }
    }

    pub(crate) fn parse(raw: &str) -> Result<Self, Error> {
        match raw {
            "person" => Ok(Self::Person),
            "group" => Ok(Self::Group),
            _ => Err(Error::internal("unknown conversation kind in database")),
        }
    }
}

#[derive(Debug, Clone)]
pub struct Conversation {
    pub id: Uuid,
    pub session_id: Uuid,
    pub kind: Kind,
    /// Phone number, `None` for groups.
    pub phone_number: Option<PhoneNumber>,
    /// Name the person chose. Untrusted text.
    pub display_name: Option<Redacted<String>>,
    pub last_message_id: Uuid,
    pub last_message_at: OffsetDateTime,
    pub created_at: OffsetDateTime,
}

#[derive(sqlx::FromRow)]
struct Row {
    id: Uuid,
    session_id: Uuid,
    kind: String,
    address: String,
    display_name: Option<String>,
    last_message_id: Uuid,
    last_message_at: OffsetDateTime,
    created_at: OffsetDateTime,
}

const COLUMNS: &str = "id, session_id, kind, address, display_name, last_message_id,
    last_message_at, created_at";

impl TryFrom<Row> for Conversation {
    type Error = Error;

    fn try_from(row: Row) -> Result<Self, Error> {
        let kind = Kind::parse(&row.kind)?;
        Ok(Self {
            id: row.id,
            session_id: row.session_id,
            kind,
            phone_number: match kind {
                Kind::Person => Some(row.address.parse()?),
                Kind::Group => None,
            },
            display_name: row.display_name.map(Redacted::new),
            last_message_id: row.last_message_id,
            last_message_at: row.last_message_at,
            created_at: row.created_at,
        })
    }
}

pub async fn get(tx: &mut TenantTx, id: Uuid) -> Result<Conversation, Error> {
    let tenant_id = tx.tenant_id();
    let row: Option<Row> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {COLUMNS} FROM conversations WHERE tenant_id = $1 AND id = $2"
    )))
    .bind(tenant_id)
    .bind(id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(db_err)?;
    row.ok_or(ErrorCode::NotFound)?.try_into()
}

/// Most recently active first. The cursor is the last message of the last conversation, so a
/// conversation that becomes active meanwhile moves to the first page.
pub async fn list(
    tx: &mut TenantTx,
    session_id: Option<Uuid>,
    limit: i64,
    cursor: Option<Uuid>,
) -> Result<Page<Conversation>, Error> {
    let tenant_id = tx.tenant_id();
    let rows: Vec<Row> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {COLUMNS} FROM conversations
         WHERE tenant_id = $1 AND ($2::uuid IS NULL OR session_id = $2)
           AND ($3::uuid IS NULL OR last_message_id < $3)
         ORDER BY last_message_id DESC LIMIT $4"
    )))
    .bind(tenant_id)
    .bind(session_id)
    .bind(cursor)
    .bind(limit + 1)
    .fetch_all(&mut **tx)
    .await
    .map_err(db_err)?;
    let items = rows
        .into_iter()
        .map(Conversation::try_from)
        .collect::<Result<_, _>>()?;
    Ok(Page::from_overfetch(items, limit, |c: &Conversation| {
        c.last_message_id
    }))
}

/// Address of a conversation of this session.
pub(crate) async fn address(
    tx: &mut TenantTx,
    session_id: Uuid,
    id: Uuid,
) -> Result<Option<(Kind, String)>, Error> {
    let tenant_id = tx.tenant_id();
    let row: Option<(String, String)> = sqlx::query_as(
        "SELECT kind, address FROM conversations
         WHERE tenant_id = $1 AND session_id = $2 AND id = $3",
    )
    .bind(tenant_id)
    .bind(session_id)
    .bind(id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(db_err)?;
    row.map(|(kind, address)| Ok((Kind::parse(&kind)?, address)))
        .transpose()
}

/// Conversation with this address, created when it is new. `message_id` is its next message;
/// call [`touch`] once that is stored.
pub(crate) async fn find_or_create(
    tx: &mut TenantTx,
    session_id: Uuid,
    kind: Kind,
    address: &str,
    message_id: Uuid,
) -> Result<Uuid, Error> {
    let tenant_id = tx.tenant_id();
    // The update changes nothing; it makes RETURNING work for an existing row.
    sqlx::query_scalar(
        "INSERT INTO conversations (id, tenant_id, session_id, kind, address, last_message_id,
                                    last_message_at)
         VALUES ($1, $2, $3, $4, $5, $6, now())
         ON CONFLICT (tenant_id, session_id, kind, address)
         DO UPDATE SET address = EXCLUDED.address
         RETURNING id",
    )
    .bind(new_uuid())
    .bind(tenant_id)
    .bind(session_id)
    .bind(kind.as_str())
    .bind(address)
    .bind(message_id)
    .fetch_one(&mut **tx)
    .await
    .map_err(db_err)
}

/// Note a new message, and the name of the person if one is given.
pub(crate) async fn touch(
    tx: &mut TenantTx,
    id: Uuid,
    message_id: Uuid,
    display_name: Option<&str>,
) -> Result<(), Error> {
    let tenant_id = tx.tenant_id();
    sqlx::query(
        "UPDATE conversations
         SET last_message_id = GREATEST(last_message_id, $3), last_message_at = now(),
             display_name = COALESCE($4, display_name), updated_at = now()
         WHERE tenant_id = $1 AND id = $2",
    )
    .bind(tenant_id)
    .bind(id)
    .bind(message_id)
    .bind(display_name)
    .execute(&mut **tx)
    .await
    .map_err(db_err)?;
    Ok(())
}
