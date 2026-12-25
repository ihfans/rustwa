//! Scoped transactions. Every setting is transaction-local, so nothing leaks through the pool.

use std::ops::{Deref, DerefMut};

use rustwa_core::Error;
use sqlx::{PgConnection, PgPool, Postgres, Transaction};
use uuid::Uuid;

use crate::context::PlatformActor;
use crate::{TenantContext, db_err};

pub(crate) async fn set_local(
    conn: &mut PgConnection,
    name: &'static str,
    value: &str,
) -> Result<(), Error> {
    sqlx::query("SELECT set_config($1, $2, true)")
        .bind(name)
        .bind(value)
        .execute(conn)
        .await
        .map_err(db_err)?;
    Ok(())
}

macro_rules! scoped_tx {
    ($(#[$meta:meta])* $name:ident { $($field:ident : $ty:ty),* }) => {
        $(#[$meta])*
        pub struct $name {
            tx: Transaction<'static, Postgres>,
            $($field: $ty,)*
        }

        impl $name {
            pub async fn commit(self) -> Result<(), Error> {
                self.tx.commit().await.map_err(db_err)
            }
        }

        impl Deref for $name {
            type Target = PgConnection;
            fn deref(&self) -> &PgConnection {
                &self.tx
            }
        }

        impl DerefMut for $name {
            fn deref_mut(&mut self) -> &mut PgConnection {
                &mut self.tx
            }
        }
    };
}

scoped_tx! {
    /// Transaction limited to one tenant by row-level security.
    TenantTx { tenant_id: Uuid }
}
scoped_tx! {
    /// Transaction limited to the rows of one signed-in user.
    UserTx { user_id: Uuid }
}
scoped_tx! {
    /// Transaction with cross-tenant access. Obtain it through [`platform_tx`].
    PlatformTx {}
}

impl TenantTx {
    /// Tenant of this transaction, for explicit `tenant_id = $1` filters.
    pub fn tenant_id(&self) -> Uuid {
        self.tenant_id
    }
}

impl UserTx {
    pub fn user_id(&self) -> Uuid {
        self.user_id
    }
}

/// Begin a transaction scoped to the tenant of `ctx`.
pub async fn tenant_tx(pool: &PgPool, ctx: &TenantContext) -> Result<TenantTx, Error> {
    let mut tx = pool.begin().await.map_err(db_err)?;
    set_local(&mut tx, "app.tenant_id", &ctx.tenant_id().to_string()).await?;
    Ok(TenantTx {
        tx,
        tenant_id: ctx.tenant_id(),
    })
}

/// Begin a transaction scoped to the rows owned by an authenticated user.
pub async fn user_tx(pool: &PgPool, user_id: Uuid) -> Result<UserTx, Error> {
    let mut tx = pool.begin().await.map_err(db_err)?;
    set_local(&mut tx, "app.user_id", &user_id.to_string()).await?;
    Ok(UserTx { tx, user_id })
}

/// Why cross-tenant access is needed. These are the only legitimate reasons.
#[derive(Debug, Clone, Copy)]
pub enum PlatformAccess<'a> {
    /// Resolving a login session cookie or rotating its refresh token.
    SessionResolution,
    /// Looking up an account by email during login.
    Login,
    /// Reading or creating the platform data key that protects a person's own secret.
    UserSecret,
    /// Following an invitation link: the token names the tenant.
    InvitationLink,
    /// Requesting or following a password reset link.
    PasswordReset,
    /// Reading the recipient and contents of an email that is about to be sent.
    MailDelivery,
    /// Finding sessions that need a worker, and taking their lease.
    SessionLease,
    /// Finding messages that expired in the queue, and removing old idempotency keys.
    MessageHousekeeping,
    /// Following a link to a media file: its signature names the tenant.
    MediaLink,
    /// Removing media files that nobody uses.
    MediaHousekeeping,
    /// Removing events that are older than the retention period.
    EventRetention,
    /// Finding events and webhook deliveries that are due, and claiming them.
    WebhookDispatch,
    /// Watching sessions for incidents, delivering alerts, and removing old ones.
    Alerts,
    /// Creating the first administrator and tenant.
    Setup,
    /// A handler acting for a user whose platform role was confirmed by the database.
    PlatformRole(&'a PlatformActor),
    /// An operator command run on the server host, such as audit verify. Never used by HTTP
    /// handlers; a test in `rustwa-api` checks this.
    Maintenance,
    /// An operator command on the server host that changes an account. Never used by HTTP
    /// handlers.
    OperatorCommand,
}

impl PlatformAccess<'_> {
    const fn as_str(&self) -> &'static str {
        match self {
            PlatformAccess::SessionResolution => "session_resolution",
            PlatformAccess::Login => "login",
            PlatformAccess::UserSecret => "user_secret",
            PlatformAccess::InvitationLink => "invitation_link",
            PlatformAccess::PasswordReset => "password_reset",
            PlatformAccess::MailDelivery => "mail_delivery",
            PlatformAccess::SessionLease => "session_lease",
            PlatformAccess::MessageHousekeeping => "message_housekeeping",
            PlatformAccess::MediaLink => "media_link",
            PlatformAccess::MediaHousekeeping => "media_housekeeping",
            PlatformAccess::EventRetention => "event_retention",
            PlatformAccess::WebhookDispatch => "webhook_dispatch",
            PlatformAccess::Alerts => "alerts",
            PlatformAccess::Setup => "setup",
            PlatformAccess::PlatformRole(_) => "platform_role",
            PlatformAccess::Maintenance => "maintenance",
            PlatformAccess::OperatorCommand => "operator_command",
        }
    }
}

/// Begin a transaction with cross-tenant access. This is the single place that sets
/// `app.platform`; every caller states its reason.
pub async fn platform_tx(pool: &PgPool, access: PlatformAccess<'_>) -> Result<PlatformTx, Error> {
    tracing::trace!(reason = access.as_str(), "platform transaction");
    let mut tx = pool.begin().await.map_err(db_err)?;
    set_local(&mut tx, "app.platform", "on").await?;
    Ok(PlatformTx { tx })
}
