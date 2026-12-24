//! First-run setup: platform owner, default tenant, and first login in one transaction.

use rustwa_core::{Error, IdPrefix, PrefixedId, SecretString, new_uuid};
use rustwa_i18n::Locale;
use rustwa_storage::PgPool;
use rustwa_storage::audit;
use rustwa_storage::setup;
use rustwa_tenancy::tenants::{self, NewTenant};
use rustwa_tenancy::{PlatformAccess, PlatformRole, TenantRole, db_err, members, platform_tx};
use serde_json::{Map, Value, json};

use crate::login::password_context;
use crate::sessions::{self, AuthSession, IssuedTokens};
use crate::throttle::{self, Subject};
use crate::{AuthService, ClientMeta, normalize_email, password, storage_err};

/// Input for the first administrator.
#[derive(Debug, Clone)]
pub struct FirstAdmin {
    pub setup_session_token: SecretString,
    pub email: String,
    pub name: String,
    pub password: SecretString,
    pub tenant_name: String,
    pub locale: Locale,
    pub timezone: String,
    pub country: Option<String>,
}

/// Whether PostgreSQL knows this IANA time zone.
pub(crate) async fn timezone_exists(pool: &PgPool, name: &str) -> Result<bool, Error> {
    // PostgreSQL refuses NUL in text, so ask only about plausible names.
    let zone = (!name.chars().any(char::is_control)).then_some(name);
    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM pg_timezone_names WHERE name = $1)")
        .bind(zone)
        .fetch_one(pool)
        .await
        .map_err(db_err)
}

pub(crate) fn check_name(field: &str, value: &str, problems: &mut Map<String, Value>) {
    let n = value.chars().count();
    if n == 0 {
        problems.insert(field.into(), json!("required"));
    } else if n > 120 {
        problems.insert(field.into(), json!("too_long"));
    } else if value.chars().any(char::is_control) {
        problems.insert(field.into(), json!("invalid"));
    }
}

impl AuthService {
    /// Create the first administrator and finish setup. Works exactly once: concurrent calls
    /// serialize on the setup row and the loser gets `SETUP_ALREADY_COMPLETED`.
    pub async fn complete_setup(
        &self,
        input: &FirstAdmin,
        meta: &ClientMeta,
    ) -> Result<(IssuedTokens, AuthSession), Error> {
        let charged = throttle::charge(&self.pool, &[Subject::setup_ip(meta.ip)]).await?;
        // Checked before any expensive work, and again under the row lock below.
        setup::precheck_session(&self.pool, input.setup_session_token.expose()).await?;
        throttle::refund(&self.pool, charged).await?;

        let name = input.name.trim();
        let tenant_name = input.tenant_name.trim();
        let mut problems = Map::new();
        let email = normalize_email(&input.email).unwrap_or_else(|| {
            problems.insert("email".into(), json!("invalid"));
            String::new()
        });
        check_name("name", name, &mut problems);
        check_name("tenant_name", tenant_name, &mut problems);
        if !timezone_exists(&self.pool, &input.timezone).await? {
            problems.insert("timezone".into(), json!("invalid"));
        }
        if !problems.is_empty() {
            return Err(Error::validation(Value::Object(problems)));
        }
        let [a, b, c] = password_context(&email, name);
        password::check_policy(input.password.expose(), &[a, b, c, tenant_name])?;
        let hash = self.hasher.hash(&input.password).await?;

        let mut tx = platform_tx(&self.pool, PlatformAccess::Setup).await?;
        setup::lock_session(&mut tx, input.setup_session_token.expose()).await?;
        let user_id = new_uuid();
        sqlx::query(
            "INSERT INTO users (id, email, name, password_hash, locale, timezone, last_login_at)
             VALUES ($1, $2, $3, $4, $5, $6, now())",
        )
        .bind(user_id)
        .bind(&email)
        .bind(name)
        .bind(hash)
        .bind(input.locale.as_str())
        .bind(&input.timezone)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        sqlx::query("INSERT INTO platform_memberships (id, user_id, role) VALUES ($1, $2, $3)")
            .bind(new_uuid())
            .bind(user_id)
            .bind(PlatformRole::Owner.as_str())
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        let ctx = tenants::create(
            &mut tx,
            &NewTenant {
                name: tenant_name,
                country: input.country.as_deref(),
                default_timezone: &input.timezone,
                default_locale: input.locale.as_str(),
            },
        )
        .await?;
        members::add(&mut tx, &ctx, user_id, TenantRole::Owner).await?;
        let tokens = sessions::issue(&mut tx, user_id, Some(ctx.tenant_id()), None, meta).await?;
        let session = sessions::load(&mut tx, tokens.session_id, sessions::Presence::Active)
            .await?
            .ok_or_else(|| Error::internal("new session is not loadable"))?;

        let tenant_ref = PrefixedId::from_uuid(IdPrefix::Tenant, ctx.tenant_id()).to_string();
        let mut entry = meta
            .user_audit(user_id, "tenant.created")
            .resource("tenant", Some(&tenant_ref));
        entry.tenant_id = Some(ctx.tenant_id());
        audit::insert(&mut *tx, &entry).await.map_err(storage_err)?;
        let entry = meta.user_audit(user_id, "setup.admin_created");
        audit::insert(&mut *tx, &entry).await.map_err(storage_err)?;
        setup::mark_completed(&mut tx).await?;
        tx.commit().await?;
        Ok((tokens, session))
    }

    /// Verify the one-time setup token, throttled per address.
    pub async fn verify_setup_token(
        &self,
        token: &str,
        meta: &ClientMeta,
    ) -> Result<setup::SetupSession, Error> {
        let charged = throttle::charge(&self.pool, &[Subject::setup_ip(meta.ip)]).await?;
        let request = setup::RequestMeta {
            ip: meta.ip,
            user_agent: meta.user_agent.as_deref(),
            request_id: meta.request_id.as_deref(),
        };
        let session = setup::verify_token(&self.pool, token, &request).await?;
        throttle::refund(&self.pool, charged).await?;
        Ok(session)
    }
}
