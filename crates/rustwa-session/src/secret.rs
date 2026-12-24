//! One encrypted column per table.

use rustwa_core::{Error, ErrorCode, SecretBytes};
use rustwa_crypto::{FieldContext, KeyManagementProvider};
use rustwa_storage::encryption_keys::{self, PURPOSE_DATA};
use rustwa_tenancy::{TenantTx, db_err};
use uuid::Uuid;

use crate::invalid;

/// Where a secret lives. The names are constants of this crate, never input.
pub(crate) struct SecretColumn {
    pub table: &'static str,
    pub column: &'static str,
    pub key_column: &'static str,
    pub max_bytes: usize,
}

impl SecretColumn {
    fn context(&self, tenant_id: Uuid, id: Uuid) -> FieldContext<'static> {
        FieldContext {
            tenant_id: Some(tenant_id),
            table: self.table,
            column: self.column,
            record_id: id,
        }
    }

    /// Encrypt `value` and replace the stored one, `None` removes it.
    pub async fn replace(
        &self,
        tx: &mut TenantTx,
        kms: &dyn KeyManagementProvider,
        id: Uuid,
        value: Option<&SecretBytes>,
    ) -> Result<(), Error> {
        let tenant_id = tx.tenant_id();
        let (ciphertext, key_id) = match value {
            None => (None, None),
            Some(value) => {
                if value.expose().is_empty() || value.expose().len() > self.max_bytes {
                    return Err(invalid("credentials"));
                }
                let key =
                    encryption_keys::get_or_create_active(tx, kms, Some(tenant_id), PURPOSE_DATA)
                        .await?;
                let ciphertext = key
                    .encrypt(&self.context(tenant_id, id), value.expose())
                    .map_err(Error::internal)?;
                (Some(ciphertext), Some(key.id()))
            }
        };
        let Self {
            table,
            column,
            key_column,
            ..
        } = self;
        let done = sqlx::query(sqlx::AssertSqlSafe(format!(
            "UPDATE {table} SET {column} = $3, {key_column} = $4, updated_at = now()
             WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL"
        )))
        .bind(tenant_id)
        .bind(id)
        .bind(ciphertext)
        .bind(key_id)
        .execute(&mut **tx)
        .await
        .map_err(db_err)?;
        if done.rows_affected() == 0 {
            return Err(ErrorCode::NotFound.into());
        }
        Ok(())
    }

    /// Decrypt the stored value, `None` when there is none.
    pub async fn load(
        &self,
        tx: &mut TenantTx,
        kms: &dyn KeyManagementProvider,
        id: Uuid,
    ) -> Result<Option<SecretBytes>, Error> {
        let tenant_id = tx.tenant_id();
        let Self { table, column, .. } = self;
        let ciphertext: Option<Vec<u8>> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT {column} FROM {table}
             WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL"
        )))
        .bind(tenant_id)
        .bind(id)
        .fetch_optional(&mut **tx)
        .await
        .map_err(db_err)?
        .ok_or(ErrorCode::NotFound)?;
        let Some(ciphertext) = ciphertext else {
            return Ok(None);
        };
        let context = self.context(tenant_id, id);
        let plain = encryption_keys::decrypt_field(tx, kms, &context, &ciphertext).await?;
        Ok(Some(plain.into()))
    }
}
