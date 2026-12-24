//! Inviting people to a tenant and accepting the invitation.

use rustwa_core::token::hash_token;
use rustwa_core::{Error, ErrorCode, IdPrefix, PrefixedId, SecretString, new_uuid};
use rustwa_i18n::Locale;
use rustwa_notifications::is_deliverable_address;
use rustwa_storage::audit;
use rustwa_tenancy::invitations::{self, Invitation, Invited, NewInvitation};
use rustwa_tenancy::{
    PlatformAccess, PlatformTx, TenantContext, TenantRole, db_err, is_unique_violation,
    platform_tx, tenant_tx,
};
use serde_json::{Map, Value, json};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use crate::login::password_context;
use crate::mail::{INVITE_PATH, MailJob, new_link_token};
use crate::sessions::{self, AuthSession, IssuedTokens};
use crate::setup::{check_name, timezone_exists};
use crate::throttle::{self, Subject};
use crate::{AuthService, ClientMeta, normalize_email, password, storage_err, with_meta};

pub const INVITATION_TTL: Duration = Duration::days(7);

/// An invitation and, without a mail server, the link to hand over. The link is shown once.
pub struct IssuedInvitation {
    pub invitation: Invitation,
    pub link: Option<SecretString>,
}

/// What an invitation link leads to.
#[derive(Debug, Clone)]
pub struct InvitationInfo {
    pub tenant: String,
    pub inviter: String,
    pub email: String,
    pub role: TenantRole,
    /// The invited address already has an account: sign in to accept. Otherwise register.
    pub account_exists: bool,
}

/// New account of an invited person.
#[derive(Debug, Clone)]
pub struct Registration {
    pub token: SecretString,
    pub name: String,
    pub password: SecretString,
    pub locale: Locale,
    pub timezone: String,
}

fn invitation_ref(id: Uuid) -> String {
    PrefixedId::from_uuid(IdPrefix::Invitation, id).to_string()
}

fn conflict(reason: &str) -> Error {
    Error::new(ErrorCode::Conflict).with_details(json!({ "reason": reason }))
}

async fn account_of(tx: &mut PlatformTx, email: &str) -> Result<bool, Error> {
    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM users WHERE email = $1)")
        .bind(email)
        .fetch_one(&mut **tx)
        .await
        .map_err(db_err)
}

impl AuthService {
    /// Token for a link that is handed over directly. With a mail server the worker makes it.
    fn direct_link(&self) -> Result<Option<(SecretString, [u8; 32])>, Error> {
        if self.mail_available() {
            return Ok(None);
        }
        let (token, hash) = new_link_token();
        Ok(Some((self.link(INVITE_PATH, &token)?, hash)))
    }

    fn tenant_audit(
        meta: &ClientMeta,
        tenant_id: Uuid,
        user_id: Uuid,
        action: &str,
        invitation: Uuid,
    ) -> audit::NewAuditEntry {
        let mut entry = meta
            .user_audit(user_id, action)
            .resource("invitation", Some(&invitation_ref(invitation)));
        entry.tenant_id = Some(tenant_id);
        entry
    }

    /// Invite somebody. `actor` must be allowed to grant the role.
    pub async fn invite(
        &self,
        ctx: &TenantContext,
        actor: Uuid,
        email: &str,
        role: TenantRole,
        locale: Locale,
        meta: &ClientMeta,
    ) -> Result<IssuedInvitation, Error> {
        let email = normalize_email(email)
            .filter(|e| is_deliverable_address(e))
            .ok_or_else(|| Error::validation(json!({ "email": "invalid" })))?;
        let direct = self.direct_link()?;
        let _ = throttle::charge(&self.pool, &[Subject::invite(ctx.tenant_id())]).await?;
        let mut tx = tenant_tx(&self.pool, ctx).await?;
        let new = NewInvitation {
            email: &email,
            role,
            locale: locale.as_str(),
            expires_at: OffsetDateTime::now_utc() + INVITATION_TTL,
            token_hash: direct.as_ref().map(|(_, hash)| *hash),
        };
        let invitation = invitations::create(&mut tx, ctx, actor, &new).await?;
        if direct.is_none() {
            let mail = MailJob::Invitation { id: invitation.id };
            self.queue_mail(&mut tx, Some(ctx.tenant_id()), &mail)
                .await?;
        }
        let entry = Self::tenant_audit(
            meta,
            ctx.tenant_id(),
            actor,
            "member.invited",
            invitation.id,
        );
        let entry = with_meta(entry, "role", role.as_str().into());
        audit::insert(&mut *tx, &entry).await.map_err(storage_err)?;
        tx.commit().await?;
        Ok(IssuedInvitation {
            invitation,
            link: direct.map(|(link, _)| link),
        })
    }

    /// Send a new link for an open invitation. The previous link stops working.
    pub async fn resend_invitation(
        &self,
        ctx: &TenantContext,
        actor: Uuid,
        id: Uuid,
        meta: &ClientMeta,
    ) -> Result<IssuedInvitation, Error> {
        let direct = self.direct_link()?;
        let _ = throttle::charge(&self.pool, &[Subject::invite(ctx.tenant_id())]).await?;
        let mut tx = tenant_tx(&self.pool, ctx).await?;
        let expires_at = OffsetDateTime::now_utc() + INVITATION_TTL;
        let hash = direct.as_ref().map(|(_, hash)| *hash);
        let invitation = invitations::renew(&mut tx, actor, id, expires_at, hash).await?;
        if direct.is_none() {
            self.queue_mail(&mut tx, Some(ctx.tenant_id()), &MailJob::Invitation { id })
                .await?;
        }
        let entry =
            Self::tenant_audit(meta, ctx.tenant_id(), actor, "member.invitation_resent", id);
        audit::insert(&mut *tx, &entry).await.map_err(storage_err)?;
        tx.commit().await?;
        Ok(IssuedInvitation {
            invitation,
            link: direct.map(|(link, _)| link),
        })
    }

    pub async fn revoke_invitation(
        &self,
        ctx: &TenantContext,
        actor: Uuid,
        id: Uuid,
        meta: &ClientMeta,
    ) -> Result<(), Error> {
        let mut tx = tenant_tx(&self.pool, ctx).await?;
        invitations::revoke(&mut tx, actor, id).await?;
        let entry = Self::tenant_audit(
            meta,
            ctx.tenant_id(),
            actor,
            "member.invitation_revoked",
            id,
        );
        audit::insert(&mut *tx, &entry).await.map_err(storage_err)?;
        tx.commit().await
    }

    /// Describe the invitation behind a link.
    pub async fn invitation_info(&self, token: &str) -> Result<InvitationInfo, Error> {
        let mut tx = platform_tx(&self.pool, PlatformAccess::InvitationLink).await?;
        let invited = invitations::by_token(&mut tx, &hash_token(token)).await?;
        let account_exists = account_of(&mut tx, &invited.email).await?;
        tx.commit().await?;
        Ok(InvitationInfo {
            tenant: invited.tenant,
            inviter: invited.inviter,
            email: invited.email,
            role: invited.role,
            account_exists,
        })
    }

    async fn join(
        tx: &mut PlatformTx,
        invited: &Invited,
        user_id: Uuid,
        meta: &ClientMeta,
    ) -> Result<audit::NewAuditEntry, Error> {
        invitations::accept(tx, invited, user_id).await?;
        let entry = Self::tenant_audit(
            meta,
            invited.ctx.tenant_id(),
            user_id,
            "member.joined",
            invited.id,
        );
        Ok(with_meta(entry, "role", invited.role.as_str().into()))
    }

    /// Accept with the signed-in account, which must have the invited address. The tenant becomes
    /// the active one.
    pub async fn accept_invitation(
        &self,
        session: &AuthSession,
        token: &str,
        meta: &ClientMeta,
    ) -> Result<AuthSession, Error> {
        let mut tx = platform_tx(&self.pool, PlatformAccess::InvitationLink).await?;
        let invited = invitations::by_token(&mut tx, &hash_token(token)).await?;
        if invited.email != session.email {
            return Err(
                Error::new(ErrorCode::Forbidden).with_details(json!({ "reason": "other_account" }))
            );
        }
        let entry = Self::join(&mut tx, &invited, session.user_id, meta).await?;
        sqlx::query("UPDATE user_sessions SET tenant_id = $2 WHERE id = $1 AND user_id = $3")
            .bind(session.id)
            .bind(invited.ctx.tenant_id())
            .bind(session.user_id)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        let session = sessions::load(&mut tx, session.id, sessions::Presence::Active)
            .await?
            .ok_or(ErrorCode::SessionExpired)?;
        audit::insert(&mut *tx, &entry).await.map_err(storage_err)?;
        tx.commit().await?;
        Ok(session)
    }

    /// Accept by creating an account for the invited address, and sign in.
    pub async fn register_invited(
        &self,
        input: &Registration,
        meta: &ClientMeta,
    ) -> Result<(IssuedTokens, AuthSession), Error> {
        let token_hash = hash_token(input.token.expose());
        let mut tx = platform_tx(&self.pool, PlatformAccess::InvitationLink).await?;
        let invited = invitations::by_token(&mut tx, &token_hash).await?;
        let taken = account_of(&mut tx, &invited.email).await?;
        // Do not hold a connection while hashing.
        tx.commit().await?;
        if taken {
            return Err(conflict("account_exists"));
        }
        let name = input.name.trim();
        let mut problems = Map::new();
        check_name("name", name, &mut problems);
        if !timezone_exists(&self.pool, &input.timezone).await? {
            problems.insert("timezone".into(), json!("invalid"));
        }
        if !problems.is_empty() {
            return Err(Error::validation(Value::Object(problems)));
        }
        let [a, b, c] = password_context(&invited.email, name);
        password::check_policy(input.password.expose(), &[a, b, c, &invited.tenant])?;
        let hash = self.hasher.hash(&input.password).await?;

        let mut tx = platform_tx(&self.pool, PlatformAccess::InvitationLink).await?;
        let invited = invitations::by_token(&mut tx, &token_hash).await?;
        let user_id = new_uuid();
        sqlx::query(
            "INSERT INTO users (id, email, name, password_hash, locale, timezone, last_login_at)
             VALUES ($1, $2, $3, $4, $5, $6, now())",
        )
        .bind(user_id)
        .bind(&invited.email)
        .bind(name)
        .bind(hash)
        .bind(input.locale.as_str())
        .bind(&input.timezone)
        .execute(&mut *tx)
        .await
        .map_err(|e| {
            if is_unique_violation(&e) {
                conflict("account_exists")
            } else {
                db_err(e)
            }
        })?;
        let entry = Self::join(&mut tx, &invited, user_id, meta).await?;
        let tenant_id = Some(invited.ctx.tenant_id());
        let tokens = sessions::issue(&mut tx, user_id, tenant_id, None, meta).await?;
        let session = sessions::load(&mut tx, tokens.session_id, sessions::Presence::Active)
            .await?
            .ok_or_else(|| Error::internal("new session is not loadable"))?;
        audit::insert(&mut *tx, &entry).await.map_err(storage_err)?;
        tx.commit().await?;
        Ok((tokens, session))
    }
}
