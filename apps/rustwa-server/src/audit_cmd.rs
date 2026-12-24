//! `rustwa-server audit`: verifikasi hash chain audit log dan pembuatan checkpoint.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use rustwa_config::{Config, check_master_key_file};
use rustwa_crypto::{MacKey, MasterKey};
use rustwa_storage::audit_chain::{self, AuditChainError, Checkpoint, ScheduledRun, VerifyReport};
use rustwa_storage::{PgPool, PoolSettings};
use rustwa_tenancy::{PlatformAccess, platform_tx};

use time::OffsetDateTime;
use tokio_util::sync::CancellationToken;
use tracing::{error, info, warn};

use crate::cli::AuditCommand;

/// How soon to try scheduled checkpoints again after a database error.
const ERROR_RETRY: Duration = Duration::from_secs(60);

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
        AuditCommand::Checkpoint {
            key_file,
            output,
            accept_unchecked,
        } => {
            let keys = checkpoint_keys(config, &key_file)?;
            if let Some(reason) = keys.unavailable {
                bail!("cannot sign checkpoints: {reason}");
            }
            let pool = connect(config).await?;
            let count = checkpoint(&pool, &keys.keys, &output, accept_unchecked).await?;
            println!("{count} new checkpoint(s) added to {}", output.display());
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
    let files = config.master_key_files();
    if files.is_empty() {
        return Ok(Keys {
            keys,
            unavailable: Some("no key: set RUSTWA_MASTER_KEY_FILE or pass --key-file".to_owned()),
        });
    }
    Ok(
        match files.into_iter().map(load_key).collect::<Result<_>>() {
            Ok(keys) => Keys {
                keys,
                unavailable: None,
            },
            Err(e) => Keys {
                keys,
                unavailable: Some(format!("{e:#}")),
            },
        },
    )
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

pub async fn connect(config: &Config) -> Result<PgPool> {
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
                "  NOT CHECKED: {} checkpoint(s) signed with a key that is not loaded ({}). This is \
                 normal after the master key was changed; add the old file with --key-file",
                p.checkpoints_unchecked,
                p.unchecked_key_ids
                    .iter()
                    .map(String::as_str)
                    .collect::<Vec<_>>()
                    .join(", ")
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

/// Checkpoints already in the output file. What cannot be read is reported and skipped: a line cut
/// off by a crash must not stop later copies.
fn earlier_copies(output: &Path) -> Vec<Checkpoint> {
    let content = match std::fs::read_to_string(output) {
        Ok(content) => content,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Vec::new(),
        Err(e) => {
            eprintln!(
                "warning: cannot read {}, so the log is not compared with it: {e}",
                output.display()
            );
            return Vec::new();
        }
    };
    let mut out = Vec::new();
    for (i, line) in content.lines().enumerate() {
        match serde_json::from_str(line) {
            Ok(c) => out.push(c),
            Err(_) if line.trim().is_empty() => {}
            Err(_) => eprintln!(
                "warning: {} line {} is not a checkpoint and was skipped",
                output.display(),
                i + 1
            ),
        }
    }
    out
}

/// Tulis dan sinkronkan file lebih dulu, baru commit: checkpoint di database selalu punya salinan
/// luar. Bila commit gagal, salinan itu tetap pernyataan yang benar tentang rantai.
async fn checkpoint(
    pool: &PgPool,
    keys: &[MacKey],
    output: &Path,
    accept_unchecked: bool,
) -> Result<usize> {
    let mut tx = platform_tx(pool, PlatformAccess::Maintenance)
        .await
        .map_err(|e| anyhow!("{e}"))?;
    let first = keys.first().context("no key to sign with")?;
    if !accept_unchecked {
        for (key_id, chains) in audit_chain::last_signers(&mut tx, first.id()).await? {
            if let Some(id) = key_id.filter(|id| keys.iter().all(|k| k.id() != id)) {
                bail!(
                    "the last checkpoint of {chains} chain(s) was signed with key {id}, which is \
                     not loaded; add the old master key with --key-file, or pass \
                     --accept-unchecked if it is lost"
                );
            }
        }
    }
    // Never sign a log that contradicts the copies made earlier.
    let present = earlier_copies(output);
    audit_chain::create_checkpoints_against(&mut tx, keys, &present)
        .await
        .with_context(|| {
            format!(
                "nothing signed; the log was checked against the database and {}",
                output.display()
            )
        })?;
    // The worker may already have signed the end of a chain: copy that checkpoint, unless the
    // file has it.
    let mut latest = audit_chain::latest_checkpoints(&mut tx, first.id()).await?;
    latest.retain(|c| !present.contains(c));
    let mut lines = String::new();
    for c in &latest {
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
    Ok(latest.len())
}

/// Sign the audit log every `interval` until `stop`. Workers share one schedule, kept in the
/// database, so more workers do not mean more checkpoints.
pub async fn run_schedule(
    pool: PgPool,
    keys: Vec<MacKey>,
    interval: Duration,
    stop: CancellationToken,
) {
    loop {
        let wait = tokio::select! {
            () = stop.cancelled() => break,
            wait = scheduled_run(&pool, &keys, interval) => wait,
        };
        tokio::select! {
            () = stop.cancelled() => break,
            () = tokio::time::sleep(wait) => {}
        }
    }
}

/// One attempt; returns when to try again.
async fn scheduled_run(pool: &PgPool, keys: &[MacKey], interval: Duration) -> Duration {
    let result = async {
        let mut tx = platform_tx(pool, PlatformAccess::Maintenance).await?;
        let run = audit_chain::scheduled_checkpoints(&mut tx, keys, interval).await?;
        tx.commit().await?;
        anyhow::Ok(run)
    }
    .await;
    match result {
        Ok(ScheduledRun::NotDue(wait)) => return wait,
        Ok(ScheduledRun::Done(report)) => {
            if !report.created.is_empty() {
                info!(chains = report.created.len(), "audit checkpoints written");
            }
            // A chain normally gets its first checkpoint within one interval.
            let expected_since = OffsetDateTime::now_utc() - interval * 2;
            for f in &report.first_signed {
                if f.first_entry_at < expected_since {
                    warn!(
                        partition = %f.partition, entries = f.entries,
                        "first checkpoint for an audit log that is not new. Expected after \
                         scheduled checkpoints were off or the worker was down; otherwise its \
                         checkpoints were deleted. Compare it with a copy outside the database: \
                         `rustwa-server audit verify --checkpoint-file FILE`"
                    );
                }
            }
            for refused in report.refused {
                match refused {
                    AuditChainError::SigningKeyNotLoaded { .. } => warn!(
                        "audit checkpoint not written: {refused}. Set \
                         RUSTWA_SECONDARY_MASTER_KEY_FILE to the previous master key; if it is \
                         lost, run `rustwa-server audit checkpoint --accept-unchecked`"
                    ),
                    _ => error!(
                        "audit checkpoint not written: {refused}. Run `rustwa-server audit verify`"
                    ),
                }
            }
        }
        Err(e) => {
            warn!(error = format!("{e:#}"), "audit checkpoints failed");
            return interval.min(ERROR_RETRY);
        }
    }
    interval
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
            checkpoint(db.pool(), &with_key.keys, &output, false)
                .await
                .unwrap(),
            1
        );
        assert_eq!(
            checkpoint(db.pool(), &with_key.keys, &output, false)
                .await
                .unwrap(),
            0
        );
        let external = read_checkpoints(std::slice::from_ref(&output)).unwrap();
        assert_eq!(external.len(), 1);
        // A checkpoint written by the worker still reaches the copy outside the database.
        let entry = NewAuditEntry::new(ActorType::System, "test");
        audit::insert(db.pool(), &entry).await.unwrap();
        scheduled_run(db.pool(), &with_key.keys, Duration::ZERO).await;
        for expected in [1, 0] {
            let added = checkpoint(db.pool(), &with_key.keys, &output, false)
                .await
                .unwrap();
            assert_eq!(added, expected);
        }
        let external = read_checkpoints(&[output]).unwrap();
        assert_eq!(external.last().unwrap().last_seq, 4);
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

    #[tokio::test]
    async fn a_log_that_contradicts_the_output_file_is_not_signed() {
        let db = TestDb::new().await;
        let dir = tempfile::tempdir().unwrap();
        let key_file = dir.path().join("master_key");
        std::fs::write(&key_file, "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=").unwrap();
        let keys = checkpoint_keys(&Config::default(), &[key_file]).unwrap();
        let output = dir.path().join("checkpoints.jsonl");
        let entry = NewAuditEntry::new(ActorType::System, "test");
        audit::insert(db.pool(), &entry).await.unwrap();
        checkpoint(db.pool(), &keys.keys, &output, false)
            .await
            .unwrap();
        // A line cut off by a crash does not hide the ones before it.
        let mut copies = std::fs::read_to_string(&output).unwrap();
        copies.push_str("{\"id\":\n");
        std::fs::write(&output, &copies).unwrap();
        for sql in [
            "ALTER TABLE audit_logs DISABLE TRIGGER USER",
            "ALTER TABLE audit_chain_heads DISABLE TRIGGER USER",
            "ALTER TABLE audit_checkpoints DISABLE TRIGGER USER",
            "DELETE FROM audit_checkpoints",
            "DELETE FROM audit_logs",
            "DELETE FROM audit_chain_heads",
        ] {
            sqlx::query(sql).execute(db.pool()).await.unwrap();
        }
        audit::insert(db.pool(), &entry).await.unwrap();
        let err = checkpoint(db.pool(), &keys.keys, &output, false)
            .await
            .unwrap_err();
        assert!(format!("{err:#}").contains("rewritten"), "{err:#}");
        assert_eq!(std::fs::read_to_string(&output).unwrap(), copies);
        db.cleanup().await;
    }

    /// Two workers with their own pools share one schedule.
    #[tokio::test]
    async fn workers_share_one_checkpoint_schedule() {
        let db = TestDb::new().await;
        let dir = tempfile::tempdir().unwrap();
        let key_file = dir.path().join("master_key");
        std::fs::write(&key_file, "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=").unwrap();
        let entry = NewAuditEntry::new(ActorType::System, "test");
        audit::insert(db.pool(), &entry).await.unwrap();

        let interval = Duration::from_millis(1500);
        let stop = CancellationToken::new();
        let mut workers = tokio::task::JoinSet::new();
        for _ in 0..3 {
            let keys =
                checkpoint_keys(&Config::default(), std::slice::from_ref(&key_file)).unwrap();
            let pool = db.app_pool().await;
            workers.spawn(run_schedule(pool, keys.keys, interval, stop.clone()));
        }
        // The log grows all the time, so any extra run would write an extra checkpoint.
        let started = std::time::Instant::now();
        while started.elapsed() < Duration::from_secs(5) {
            audit::insert(db.pool(), &entry).await.unwrap();
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        stop.cancel();
        while let Some(done) = workers.join_next().await {
            done.unwrap();
        }
        let (count, distinct, closest): (i64, i64, f64) = sqlx::query_as(
            "SELECT count(*), count(DISTINCT last_seq), min(gap)::float8
             FROM (SELECT last_seq, extract(epoch FROM created_at
                       - lag(created_at) OVER (ORDER BY created_at)) AS gap
                   FROM audit_checkpoints) c",
        )
        .fetch_one(db.pool())
        .await
        .unwrap();
        assert!((2..=4).contains(&count), "{count} checkpoints");
        assert_eq!(count, distinct);
        assert!(closest >= 1.5, "{closest}");
        db.cleanup().await;
    }

    #[tokio::test]
    async fn checkpoint_needs_the_previous_key_or_consent() {
        let db = TestDb::new().await;
        let dir = tempfile::tempdir().unwrap();
        let output = dir.path().join("checkpoints.jsonl");
        let mut keys = Vec::new();
        for c in ["A", "E"] {
            let path = dir.path().join(c);
            std::fs::write(&path, format!("{}=", c.repeat(43))).unwrap();
            keys.push(load_key(&path).unwrap());
        }
        let entry = NewAuditEntry::new(ActorType::System, "test");
        audit::insert(db.pool(), &entry).await.unwrap();
        checkpoint(db.pool(), &keys[..1], &output, false)
            .await
            .unwrap();
        let error = checkpoint(db.pool(), &keys[1..], &output, false)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("not loaded"), "{error}");
        let only_new = Keys {
            keys: vec![keys.pop().unwrap()],
            unavailable: None,
        };
        let (result, out) = run_verify(db.pool(), &only_new, &[], false).await;
        result.unwrap();
        assert!(out.contains("normal after the master key"), "{out}");
        assert_eq!(
            checkpoint(db.pool(), &only_new.keys, &output, true)
                .await
                .unwrap(),
            1
        );
        db.cleanup().await;
    }
}
