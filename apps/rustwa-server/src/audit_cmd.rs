//! `rustwa-server audit`: verifikasi hash chain audit log dan pembuatan checkpoint.

use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow, bail};
use rustwa_config::{Config, check_master_key_file};
use rustwa_crypto::{MacKey, MasterKey};
use rustwa_storage::audit_chain::{self, Checkpoint, VerifyReport};
use rustwa_storage::{PgPool, PoolSettings};
use rustwa_tenancy::{PlatformAccess, platform_tx};

use crate::cli::AuditCommand;

pub async fn run(config: &Config, command: AuditCommand) -> Result<()> {
    match command {
        AuditCommand::Verify {
            key_file,
            checkpoint_file,
            require_checkpoints,
        } => {
            let keys = checkpoint_keys(config, &key_file)?;
            let external = read_checkpoints(&checkpoint_file)?;
            let pool = connect(config).await?;
            verify(
                &pool,
                &keys,
                &external,
                require_checkpoints,
                &mut std::io::stdout(),
            )
            .await
        }
        AuditCommand::Checkpoint { key_file, output } => {
            let keys = checkpoint_keys(config, &key_file)?;
            if let Some(reason) = keys.unavailable {
                bail!("cannot sign checkpoints: {reason}");
            }
            let pool = connect(config).await?;
            let count = checkpoint(&pool, &keys.keys, &output).await?;
            println!("{count} new checkpoint(s) written to {}", output.display());
            Ok(())
        }
    }
}

struct Keys {
    keys: Vec<MacKey>,
    /// Alasan tidak ada kunci (dicetak ke operator).
    unavailable: Option<String>,
}

/// `--key-file` yang diberikan eksplisit harus terbaca. Kunci dari konfigurasi boleh tidak ada:
/// checkpoint lalu dilaporkan tidak diperiksa.
fn checkpoint_keys(config: &Config, key_files: &[PathBuf]) -> Result<Keys> {
    let mut keys = Vec::new();
    for path in key_files {
        keys.push(load_key(path)?);
    }
    if !keys.is_empty() {
        return Ok(Keys {
            keys,
            unavailable: None,
        });
    }
    let loaded = match &config.master_key_file {
        Some(path) => load_key(path).map_err(|e| format!("{e:#}")),
        None => Err("no key: set RUSTWA_MASTER_KEY_FILE or pass --key-file".to_owned()),
    };
    Ok(match loaded {
        Ok(key) => Keys {
            keys: vec![key],
            unavailable: None,
        },
        Err(reason) => Keys {
            keys,
            unavailable: Some(reason),
        },
    })
}

fn load_key(path: &Path) -> Result<MacKey> {
    for warning in check_master_key_file(path).map_err(|e| anyhow!(e))? {
        eprintln!("warning: {warning}");
    }
    let master = MasterKey::from_file(path)
        .with_context(|| format!("cannot use key file {}", path.display()))?;
    Ok(master.audit_checkpoint_key())
}

/// File checkpoint: satu objek JSON per baris.
fn read_checkpoints(paths: &[PathBuf]) -> Result<Vec<Checkpoint>> {
    let mut out = Vec::new();
    for path in paths {
        let content = std::fs::read_to_string(path)
            .with_context(|| format!("cannot read checkpoint file {}", path.display()))?;
        for (i, line) in content.lines().enumerate() {
            if line.trim().is_empty() {
                continue;
            }
            out.push(serde_json::from_str(line).with_context(|| {
                format!("invalid checkpoint in {} line {}", path.display(), i + 1)
            })?);
        }
    }
    Ok(out)
}

async fn connect(config: &Config) -> Result<PgPool> {
    let url = config.require_database_url()?;
    let pool = rustwa_storage::connect(url.expose(), &PoolSettings::default())
        .await
        .context("cannot connect to the database")?;
    if !rustwa_storage::migrations_up_to_date(&pool).await? {
        bail!("database migrations are not up to date; run `rustwa-server migrate` first");
    }
    Ok(pool)
}

async fn verify(
    pool: &PgPool,
    keys: &Keys,
    external: &[Checkpoint],
    require_checkpoints: bool,
    out: &mut (impl Write + Send),
) -> Result<()> {
    let mut tx = platform_tx(pool, PlatformAccess::Maintenance)
        .await
        .map_err(|e| anyhow!("{e}"))?;
    let report = audit_chain::verify(&mut tx, &keys.keys, external).await?;
    drop(tx);
    print_report(&report, keys, out)?;

    if let Some(broken) = report.first_break() {
        bail!("audit log verification failed: {broken}");
    }
    if require_checkpoints && !report.checkpoints_complete() {
        bail!(
            "audit log verification incomplete: not every chain is covered by a checked checkpoint"
        );
    }
    Ok(())
}

fn print_report(report: &VerifyReport, keys: &Keys, out: &mut impl Write) -> std::io::Result<()> {
    for p in &report.partitions {
        writeln!(
            out,
            "{}: {} entries verified, {} checkpoint(s) verified up to entry #{}",
            p.partition, p.verified_entries, p.checkpoints_verified, p.covered_up_to
        )?;
        if p.unverified_entries > 0 {
            writeln!(
                out,
                "  UNVERIFIED: {} entries predate the hash chain and cannot be checked",
                p.unverified_entries
            )?;
        }
        if p.checkpoints_unchecked > 0 {
            writeln!(
                out,
                "  NOT CHECKED: {} checkpoint(s), signing key not available",
                p.checkpoints_unchecked
            )?;
        }
        if let Some(b) = &p.broken {
            writeln!(out, "  BROKEN: {b}")?;
        }
    }
    if let Some(reason) = &keys.unavailable {
        writeln!(out, "checkpoints were NOT CHECKED: {reason}")?;
    }
    let result = match report.first_break() {
        Some(b) => format!("FAILED, first broken entry: {b}"),
        None if report.checkpoints_complete() => "hash chain OK, checkpoints OK".to_owned(),
        None => "hash chain OK, but checkpoints are missing or were not checked: \
                 a truncated or rewritten log may go unnoticed"
            .to_owned(),
    };
    writeln!(out, "result: {result}")
}

/// Tulis dan sinkronkan file lebih dulu, baru commit: checkpoint di database selalu punya salinan
/// luar. Bila commit gagal, salinan itu tetap pernyataan yang benar tentang rantai.
async fn checkpoint(pool: &PgPool, keys: &[MacKey], output: &Path) -> Result<usize> {
    let mut tx = platform_tx(pool, PlatformAccess::Maintenance)
        .await
        .map_err(|e| anyhow!("{e}"))?;
    let created = audit_chain::create_checkpoints(&mut tx, keys).await?;
    let mut lines = String::new();
    for c in &created {
        lines.push_str(&serde_json::to_string(c)?);
        lines.push('\n');
    }
    let mut options = std::fs::OpenOptions::new();
    options.append(true).create(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options
        .open(output)
        .with_context(|| format!("cannot open {}", output.display()))?;
    file.write_all(lines.as_bytes())?;
    file.sync_all()?;
    tx.commit().await.map_err(|e| anyhow!("{e}"))?;
    Ok(created.len())
}

#[cfg(test)]
mod tests {
    use rustwa_storage::audit::{self, ActorType, NewAuditEntry};
    use rustwa_storage::test_support::TestDb;

    use super::*;

    async fn run_verify(
        pool: &PgPool,
        keys: &Keys,
        external: &[Checkpoint],
        require: bool,
    ) -> (Result<()>, String) {
        let mut out = Vec::new();
        let result = verify(pool, keys, external, require, &mut out).await;
        (result, String::from_utf8(out).unwrap())
    }

    #[tokio::test]
    async fn reports_unchecked_checkpoints_and_the_first_broken_entry() {
        let db = TestDb::new().await;
        let dir = tempfile::tempdir().unwrap();
        let key_file = dir.path().join("master_key");
        std::fs::write(&key_file, "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=").unwrap();
        let output = dir.path().join("checkpoints.jsonl");
        for _ in 0..3 {
            audit::insert(db.pool(), &NewAuditEntry::new(ActorType::System, "test"))
                .await
                .unwrap();
        }

        let with_key = checkpoint_keys(&Config::default(), &[key_file]).unwrap();
        let no_key = checkpoint_keys(&Config::default(), &[]).unwrap();
        assert!(checkpoint_keys(&Config::default(), &[dir.path().join("nope")]).is_err());

        // Kunci ada tetapi belum ada checkpoint: tidak disebut OK sepenuhnya.
        let (result, out) = run_verify(db.pool(), &with_key, &[], false).await;
        result.unwrap();
        assert!(out.contains("checkpoints are missing"), "{out}");

        assert_eq!(
            checkpoint(db.pool(), &with_key.keys, &output)
                .await
                .unwrap(),
            1
        );
        assert_eq!(
            checkpoint(db.pool(), &with_key.keys, &output)
                .await
                .unwrap(),
            0
        );
        let external = read_checkpoints(&[output]).unwrap();
        assert_eq!(external.len(), 1);
        let (result, out) = run_verify(db.pool(), &with_key, &external, true).await;
        result.unwrap();
        assert!(
            out.contains("result: hash chain OK, checkpoints OK"),
            "{out}"
        );

        let (result, out) = run_verify(db.pool(), &no_key, &[], false).await;
        result.unwrap();
        assert!(out.contains("checkpoints were NOT CHECKED"), "{out}");
        assert!(!out.contains("checkpoints OK"), "{out}");
        assert!(run_verify(db.pool(), &no_key, &[], true).await.0.is_err());

        for sql in [
            "ALTER TABLE audit_logs DISABLE TRIGGER USER",
            "UPDATE audit_logs SET action = 'evil' WHERE chain_seq = 2",
        ] {
            sqlx::query(sql).execute(db.pool()).await.unwrap();
        }
        let (result, out) = run_verify(db.pool(), &no_key, &[], false).await;
        assert!(result.unwrap_err().to_string().contains("entry #2"));
        assert!(
            out.contains("FAILED, first broken entry: platform, entry #2"),
            "{out}"
        );
        db.cleanup().await;
    }
}
