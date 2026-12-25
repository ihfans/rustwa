//! Master keys of this process, and `rustwa-server keys`: status and rewrap.
//!
//! Changing the master key without downtime: `docs/security/key-management.md`.

use std::io::Write;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use rustwa_config::Config;
use rustwa_crypto::{FileKms, KeyManagementProvider, KeyRing, MacKey, MasterKey};
use rustwa_storage::PgPool;
use rustwa_storage::audit::{self, ActorType, NewAuditEntry};
use rustwa_storage::audit_chain;
use rustwa_storage::encryption_keys::{self, KekUsage};
use rustwa_tenancy::{PlatformAccess, platform_tx};
use serde_json::json;
use tracing::error;

use crate::audit_cmd;
use crate::cli::KeysCommand;

const BATCH: i64 = 100;
/// How long to wait for keys that another transaction holds, without any progress.
const LOCKED_RETRIES: u32 = 50;
const LOCKED_WAIT: Duration = Duration::from_millis(200);

/// Everything derived from the configured master key files.
pub struct MasterKeys {
    /// Wraps with the current key, opens with either.
    pub kms: Arc<dyn KeyManagementProvider>,
    current_ref: String,
    secondary_ref: Option<String>,
    /// Audit checkpoint keys: the current one signs, the secondary one only verifies.
    pub checkpoint_keys: Vec<MacKey>,
    /// Signs links to media files. Only the current key: links live for an hour at most.
    pub media_link_key: Option<MacKey>,
}

impl MasterKeys {
    /// `None` without `RUSTWA_MASTER_KEY_FILE`.
    pub fn load(config: &Config) -> Result<Option<Self>> {
        let mut keys = Vec::new();
        for path in config.master_key_files() {
            keys.push(
                MasterKey::from_file(path).with_context(|| {
                    format!("cannot use the master key file {}", path.display())
                })?,
            );
        }
        let mut keys = keys.into_iter();
        Ok(keys.next().map(|current| Self::new(&current, keys.next())))
    }

    fn new(current: &MasterKey, secondary: Option<MasterKey>) -> Self {
        let kms = FileKms::new(current);
        let current_ref = kms.key_ref().to_owned();
        let mut checkpoint_keys = vec![current.audit_checkpoint_key()];
        // The same key twice is one key.
        let secondary = secondary
            .map(|key| (FileKms::new(&key), key.audit_checkpoint_key()))
            .filter(|(kms, _)| kms.key_ref() != current_ref);
        let mut secondary_ref = None;
        let kms: Arc<dyn KeyManagementProvider> = match secondary {
            Some((second, mac)) => {
                secondary_ref = Some(second.key_ref().to_owned());
                checkpoint_keys.push(mac);
                Arc::new(KeyRing::new(kms, second))
            }
            None => Arc::new(kms),
        };
        Self {
            kms,
            current_ref,
            secondary_ref,
            checkpoint_keys,
            media_link_key: Some(current.media_link_key()),
        }
    }

    fn is_current(&self, usage: &KekUsage) -> bool {
        usage.provider == self.kms.provider() && usage.key_ref == self.current_ref
    }
}

async fn usage(pool: &PgPool) -> Result<Vec<KekUsage>> {
    let mut tx = platform_tx(pool, PlatformAccess::Maintenance).await?;
    Ok(encryption_keys::kek_usage(&mut tx).await?)
}

/// Explains which stored keys the loaded master keys cannot open, `None` if they open all.
fn unreadable(keys: Option<&MasterKeys>, usage: &[KekUsage]) -> Option<String> {
    let lost: Vec<String> = usage
        .iter()
        .filter(|u| !keys.is_some_and(|k| k.kms.can_unwrap(&u.provider, &u.key_ref)))
        .map(|u| format!("{} protected by master key {}", u.keys, u.key_ref))
        .collect();
    if lost.is_empty() {
        return None;
    }
    let loaded = match keys {
        None => "no master key is loaded".to_owned(),
        Some(k) => match &k.secondary_ref {
            Some(second) => format!("loaded: {} and {second}", k.current_ref),
            None => format!("loaded: {}", k.current_ref),
        },
    };
    Some(format!(
        "the loaded master key cannot open all stored encryption keys ({}; {loaded}). \
         While the master key is being changed, servers need both files: the new one as \
         RUSTWA_MASTER_KEY_FILE and the old one as RUSTWA_SECONDARY_MASTER_KEY_FILE. Then run \
         `rustwa-server keys rewrap`",
        lost.join(", ")
    ))
}

/// Refuse to run with a master key that cannot open the stored keys: reading protected data would
/// fail one request at a time, and new keys would be tied to the wrong master key.
pub async fn check_readable(
    pool: &PgPool,
    keys: Option<&MasterKeys>,
    allow_unreadable: bool,
) -> Result<()> {
    let Some(problem) = unreadable(keys, &usage(pool).await?) else {
        return Ok(());
    };
    if !allow_unreadable {
        bail!(
            "{problem}. If that key is lost for good, RUSTWA_ALLOW_UNREADABLE_KEYS=true starts \
             the server anyway"
        );
    }
    error!("{problem}. Starting anyway: RUSTWA_ALLOW_UNREADABLE_KEYS is set");
    Ok(())
}

pub async fn run(config: &Config, command: KeysCommand) -> Result<()> {
    for warning in config.validate_secret_files()? {
        eprintln!("warning: {warning}");
    }
    let keys = MasterKeys::load(config)?;
    let pool = audit_cmd::connect(config).await?;
    let mut out = std::io::stdout();
    match command {
        KeysCommand::Status => status(&pool, keys.as_ref(), &mut out).await,
        KeysCommand::Rewrap => {
            let keys = keys.context("RUSTWA_MASTER_KEY_FILE is not set")?;
            rewrap(&pool, &keys, &mut out).await
        }
    }
}

/// Prints fingerprints and counts, never key material. Fails if a stored key cannot be opened.
async fn status(
    pool: &PgPool,
    keys: Option<&MasterKeys>,
    out: &mut (impl Write + Send),
) -> Result<()> {
    let usage = usage(pool).await?;
    let label = |key_ref: &str| match keys {
        Some(k) if k.current_ref == key_ref => "current master key",
        Some(k) if k.secondary_ref.as_deref() == Some(key_ref) => "secondary master key",
        _ => "a master key that is NOT LOADED",
    };
    match keys {
        None => writeln!(out, "master key: not set")?,
        Some(k) => {
            writeln!(out, "current master key:   {}", k.current_ref)?;
            let second = k.secondary_ref.as_deref().unwrap_or("not set");
            writeln!(out, "secondary master key: {second}")?;
        }
    }
    if usage.is_empty() {
        writeln!(out, "stored encryption keys: none")?;
    } else {
        writeln!(out, "stored encryption keys:")?;
    }
    for u in &usage {
        writeln!(out, "  {} on {} ({})", u.keys, label(&u.key_ref), u.key_ref)?;
    }

    let mut old_signatures = 0;
    if let Some(k) = keys {
        let mut tx = platform_tx(pool, PlatformAccess::Maintenance).await?;
        let signers = audit_chain::last_signers(&mut tx, k.checkpoint_keys[0].id()).await?;
        writeln!(out, "audit chains by the key of their last checkpoint:")?;
        for (key_id, chains) in signers {
            let position = k
                .checkpoint_keys
                .iter()
                .position(|mac| Some(mac.id()) == key_id.as_deref());
            let label = match (&key_id, position) {
                (None, _) => "no checkpoint yet",
                (_, Some(0)) => "current master key",
                (_, Some(_)) => "secondary master key",
                (_, None) => "a master key that is NOT LOADED",
            };
            if key_id.is_some() && position != Some(0) {
                old_signatures += chains;
            }
            writeln!(out, "  {chains} on {label}")?;
        }
    }

    if let Some(problem) = unreadable(keys, &usage) {
        bail!("{problem}");
    }
    let Some(keys) = keys else {
        return Ok(());
    };
    let pending = usage.iter().any(|u| !keys.is_current(u));
    let result = match (&keys.secondary_ref, pending || old_signatures > 0) {
        (_, true) => {
            "the current master key does not protect everything yet; run `rustwa-server keys rewrap`"
        }
        (Some(_), false) => {
            "everything uses the current master key. Once every server runs with it, \
             RUSTWA_SECONDARY_MASTER_KEY_FILE can be removed. Keep the old file for old backups \
             and old audit checkpoints"
        }
        (None, false) => "everything uses the current master key",
    };
    writeln!(out, "result: {result}")?;
    Ok(())
}

async fn write_audit(pool: &PgPool, action: &str, metadata: serde_json::Value) -> Result<()> {
    let mut tx = platform_tx(pool, PlatformAccess::OperatorCommand).await?;
    let entry = NewAuditEntry {
        metadata,
        ..NewAuditEntry::new(ActorType::System, action).resource("encryption_keys", None)
    };
    audit::insert(&mut *tx, &entry).await?;
    Ok(tx.commit().await?)
}

fn pending(keys: &MasterKeys, usage: &[KekUsage]) -> i64 {
    usage
        .iter()
        .filter(|u| !keys.is_current(u))
        .map(|u| u.keys)
        .sum()
}

/// Protect every stored key with the current master key. Each batch is committed on its own, so
/// an interrupted run continues where it stopped, and servers keep working meanwhile.
async fn rewrap(pool: &PgPool, keys: &MasterKeys, out: &mut (impl Write + Send)) -> Result<()> {
    let before = usage(pool).await?;
    if let Some(problem) = unreadable(Some(keys), &before) {
        bail!("nothing was changed: {problem}");
    }
    let total = pending(keys, &before);
    let mut failed = Vec::new();
    let mut remaining = 0;
    if total == 0 {
        writeln!(
            out,
            "all stored encryption keys already use the current master key"
        )?;
    } else {
        // Written first: an interrupted run leaves a trace too.
        let from: Vec<&str> = before
            .iter()
            .filter(|u| !keys.is_current(u))
            .map(|u| u.key_ref.as_str())
            .collect();
        let detail = json!({ "from": from, "to": keys.current_ref, "keys": total });
        write_audit(pool, "encryption_keys.rewrap_started", detail).await?;

        let mut rewrapped = 0;
        let mut waited = 0;
        loop {
            let mut tx = platform_tx(pool, PlatformAccess::OperatorCommand).await?;
            let batch =
                encryption_keys::rewrap_batch(&mut tx, keys.kms.as_ref(), &failed, BATCH).await?;
            tx.commit().await?;
            for (id, e) in &batch.failed {
                writeln!(out, "FAILED: {e}")?;
                failed.push(*id);
            }
            if batch.rewrapped > 0 {
                rewrapped += batch.rewrapped;
                writeln!(out, "{rewrapped} of {total} rewrapped")?;
            }
            if batch.rewrapped > 0 || !batch.failed.is_empty() {
                waited = 0;
                continue;
            }
            remaining = pending(keys, &usage(pool).await?);
            if remaining <= failed.len() as i64 || waited == LOCKED_RETRIES {
                break;
            }
            waited += 1;
            tokio::time::sleep(LOCKED_WAIT).await;
        }
        let detail = json!({
            "to": keys.current_ref, "rewrapped": rewrapped, "failed": failed, "remaining": remaining,
        });
        write_audit(pool, "encryption_keys.rewrap_finished", detail).await?;
    }

    // Vouch for the audit log with the current key, so the old one is not needed to go on.
    let mut tx = platform_tx(pool, PlatformAccess::OperatorCommand).await?;
    let checkpoints = audit_chain::advance_checkpoints(&mut tx, &keys.checkpoint_keys).await?;
    tx.commit().await?;
    writeln!(
        out,
        "{} audit chain(s) signed with the current master key",
        checkpoints.created.len()
    )?;
    for e in &checkpoints.refused {
        writeln!(out, "NOT SIGNED: {e}")?;
    }
    writeln!(out)?;
    status(pool, Some(keys), out).await?;

    if !failed.is_empty() {
        bail!(
            "{} encryption key(s) could not be opened and are unchanged; keep the old master key",
            failed.len()
        );
    }
    if remaining > 0 {
        bail!("{remaining} encryption key(s) are in use by another transaction; run this again");
    }
    if !checkpoints.refused.is_empty() {
        bail!(
            "{} audit chain(s) were not signed; run `rustwa-server audit verify`",
            checkpoints.refused.len()
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use rustwa_crypto::FieldContext;
    use rustwa_storage::encryption_keys::PURPOSE_DATA;
    use rustwa_storage::test_support::TestDb;

    use super::*;

    /// Base64 of 32 equal bytes.
    fn key_file(dir: &Path, byte: char) -> PathBuf {
        let path = dir.join(format!("key_{byte}"));
        std::fs::write(&path, format!("{}=", byte.to_string().repeat(43))).unwrap();
        path
    }

    fn load(current: &Path, secondary: Option<&Path>) -> MasterKeys {
        let config = Config {
            master_key_file: Some(current.into()),
            secondary_master_key_file: secondary.map(Into::into),
            ..Config::default()
        };
        MasterKeys::load(&config).unwrap().unwrap()
    }

    const FIELD: FieldContext<'static> = FieldContext {
        tenant_id: None,
        table: "user_totp",
        column: "secret",
        record_id: sqlx::types::Uuid::nil(),
    };

    async fn encrypt(pool: &PgPool, keys: &MasterKeys, purpose: &str) -> Vec<u8> {
        let mut tx = platform_tx(pool, PlatformAccess::Maintenance)
            .await
            .unwrap();
        let key = encryption_keys::get_or_create_active(&mut tx, keys.kms.as_ref(), None, purpose)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        key.encrypt(&FIELD, purpose.as_bytes()).unwrap()
    }

    async fn readable(pool: &PgPool, keys: &MasterKeys, ciphertext: &[u8]) -> bool {
        let mut tx = platform_tx(pool, PlatformAccess::Maintenance)
            .await
            .unwrap();
        encryption_keys::decrypt_field(&mut tx, keys.kms.as_ref(), &FIELD, ciphertext)
            .await
            .is_ok()
    }

    async fn run(pool: &PgPool, keys: &MasterKeys) -> (Result<()>, String) {
        let mut out = Vec::new();
        let result = rewrap(pool, keys, &mut out).await;
        (result, String::from_utf8(out).unwrap())
    }

    async fn actions(pool: &PgPool) -> Vec<String> {
        let mut tx = platform_tx(pool, PlatformAccess::Maintenance)
            .await
            .unwrap();
        sqlx::query_scalar(
            "SELECT action FROM audit_logs WHERE action LIKE 'encryption_keys.%' ORDER BY chain_seq",
        )
        .fetch_all(&mut *tx)
        .await
        .unwrap()
    }

    async fn verify(pool: &PgPool, keys: &MasterKeys) -> audit_chain::VerifyReport {
        let mut tx = platform_tx(pool, PlatformAccess::Maintenance)
            .await
            .unwrap();
        audit_chain::verify(&mut tx, &keys.checkpoint_keys, &[])
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn master_key_changes_without_losing_access() {
        let db = TestDb::new().await;
        let pool = db.app_pool().await;
        let dir = tempfile::tempdir().unwrap();
        let (old_file, new_file) = (key_file(dir.path(), 'A'), key_file(dir.path(), 'E'));
        let old = load(&old_file, None);
        let prepared = load(&old_file, Some(&new_file));
        let switched = load(&new_file, Some(&old_file));
        let new = load(&new_file, None);

        // Before: everything on the old key, including a checkpoint.
        let before = encrypt(&pool, &old, PURPOSE_DATA).await;
        write_audit(&pool, "test", json!({})).await.unwrap();
        let mut tx = platform_tx(&pool, PlatformAccess::Maintenance)
            .await
            .unwrap();
        audit_chain::create_checkpoints(&mut tx, &old.checkpoint_keys)
            .await
            .unwrap();
        tx.commit().await.unwrap();

        // The new key alone is refused, by the server and by rewrap, and changes nothing.
        let error = check_readable(&pool, Some(&new), false).await.unwrap_err();
        assert!(
            error
                .to_string()
                .contains("RUSTWA_SECONDARY_MASTER_KEY_FILE"),
            "{error}"
        );
        check_readable(&pool, Some(&new), true).await.unwrap();
        check_readable(&pool, None, false).await.unwrap_err();
        let (result, _) = run(&pool, &new).await;
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("nothing was changed")
        );
        assert!(actions(&pool).await.is_empty());

        // During: servers that are prepared and servers that switched read each other's data.
        check_readable(&pool, Some(&prepared), false).await.unwrap();
        check_readable(&pool, Some(&switched), false).await.unwrap();
        let during = encrypt(&pool, &switched, "during").await;
        for keys in [&prepared, &switched] {
            assert!(readable(&pool, keys, &before).await);
            assert!(readable(&pool, keys, &during).await);
        }

        let (result, out) = run(&pool, &switched).await;
        result.unwrap();
        assert!(out.contains("1 of 1 rewrapped"), "{out}");
        assert!(out.contains("can be removed"), "{out}");
        assert!(!out.contains("AAAAAA") && !out.contains("EEEEEE"), "{out}");
        for keys in [&prepared, &switched, &new] {
            assert!(readable(&pool, keys, &before).await);
            assert!(readable(&pool, keys, &during).await);
        }
        let expected = [
            "encryption_keys.rewrap_started",
            "encryption_keys.rewrap_finished",
        ];
        assert_eq!(actions(&pool).await, expected);

        // After: the old key is not needed, not even to verify the audit log.
        check_readable(&pool, Some(&new), false).await.unwrap();
        assert!(!readable(&pool, &old, &before).await);
        let report = verify(&pool, &new).await;
        assert_eq!(report.first_break(), None);
        assert_eq!(report.partitions[0].checkpoints_unchecked, 1);
        assert!(report.checkpoints_complete());
        // With the old key at hand its checkpoints still verify.
        let report = verify(&pool, &switched).await;
        assert_eq!(report.partitions[0].checkpoints_unchecked, 0);
        assert_eq!(report.partitions[0].checkpoints_verified, 2);

        // Again: nothing to do, nothing written.
        let (result, out) = run(&pool, &switched).await;
        result.unwrap();
        assert!(out.contains("already use the current"), "{out}");
        assert_eq!(actions(&pool).await, expected);
        pool.close().await;
        db.cleanup().await;
    }

    #[tokio::test]
    async fn interrupted_rewrap_resumes_and_damaged_keys_are_reported() {
        let db = TestDb::new().await;
        let pool = db.app_pool().await;
        let dir = tempfile::tempdir().unwrap();
        let (old_file, new_file) = (key_file(dir.path(), 'A'), key_file(dir.path(), 'E'));
        let old = load(&old_file, None);
        let switched = load(&new_file, Some(&old_file));
        let mut data = Vec::new();
        for i in 0..5 {
            data.push(encrypt(&pool, &old, &format!("p{i}")).await);
        }

        // Stopped after one committed batch, and in the middle of the next.
        for commit in [true, false] {
            let mut tx = platform_tx(&pool, PlatformAccess::OperatorCommand)
                .await
                .unwrap();
            encryption_keys::rewrap_batch(&mut tx, switched.kms.as_ref(), &[], 2)
                .await
                .unwrap();
            if commit {
                tx.commit().await.unwrap();
            }
        }
        for ciphertext in &data {
            assert!(readable(&pool, &switched, ciphertext).await);
        }
        sqlx::query("UPDATE encryption_keys SET wrapped_dek = sha256('x') WHERE purpose = 'p4'")
            .execute(db.pool())
            .await
            .unwrap();

        let (result, out) = run(&pool, &switched).await;
        assert!(result.unwrap_err().to_string().contains("keep the old"));
        assert!(out.contains("2 of 3 rewrapped"), "{out}");
        assert!(out.contains("FAILED: encryption key"), "{out}");
        assert!(!out.contains("can be removed"), "{out}");
        let new = load(&new_file, None);
        for ciphertext in &data[..4] {
            assert!(readable(&pool, &new, ciphertext).await);
        }
        pool.close().await;
        db.cleanup().await;
    }

    #[test]
    fn the_same_key_twice_is_one_key() {
        let dir = tempfile::tempdir().unwrap();
        let file = key_file(dir.path(), 'A');
        let keys = load(&file, Some(&file));
        assert_eq!(keys.checkpoint_keys.len(), 1);
        assert!(keys.secondary_ref.is_none());
        assert!(MasterKeys::load(&Config::default()).unwrap().is_none());
    }
}
