//! `rustwa-server backup`: `pg_dump` format custom yang langsung dienkripsi
//! (XChaCha20-Poly1305, streaming per chunk) - plaintext tidak pernah ditulis ke disk.
//!
//! Kunci backup diturunkan dari master key (`RUSTWA_MASTER_KEY_FILE` atau `--key-file`)
//! dengan pemisahan domain: `SHA-256("rustwa-backup-v1" || master_key)`.
//!
//! Format file (`.rwbk`):
//! ```text
//! "RWBK" | versi (1 byte = 1) | nonce_prefix (16 byte)
//! berulang: panjang ciphertext (u32 BE) | ciphertext (plaintext ≤ 64 KiB + tag 16 byte)
//! nonce chunk = nonce_prefix || counter (u64 BE); AAD = header || flag_terakhir (1 byte)
//! ```
//! Chunk terakhir ditandai di AAD sehingga pemotongan (truncation), penukaran urutan, dan
//! perubahan isi terdeteksi saat dekripsi.

use std::path::{Path, PathBuf};
use std::process::Stdio;

use anyhow::{Context, Result, anyhow, bail};
use base64::Engine as _;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use rustwa_config::Config;
use rustwa_storage::{DatabaseRole, PoolSettings};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tracing::info;

const MAGIC: &[u8; 4] = b"RWBK";
const VERSION: u8 = 1;
const HEADER_LEN: usize = 4 + 1 + 16;
const CHUNK: usize = 64 * 1024;
const TAG_LEN: usize = 16;

/// Kunci backup 32 byte.
pub struct BackupKey([u8; 32]);

impl BackupKey {
    /// Turunkan dari master key (32 byte).
    pub fn derive(master_key: &[u8]) -> Self {
        let mut h = Sha256::new();
        h.update(b"rustwa-backup-v1");
        h.update(master_key);
        let mut out = [0u8; 32];
        out.copy_from_slice(&h.finalize());
        Self(out)
    }

    /// Baca file master key (base64 → 32 byte) lalu turunkan kunci backup.
    pub fn from_master_key_file(path: &Path) -> Result<Self> {
        let content = std::fs::read_to_string(path)
            .with_context(|| format!("cannot read key file {}", path.display()))?;
        let raw = base64::engine::general_purpose::STANDARD
            .decode(content.trim())
            .map_err(|_| anyhow!("key file must contain base64"))?;
        if raw.len() != 32 {
            bail!("key file must decode to 32 bytes");
        }
        Ok(Self::derive(&raw))
    }

    fn cipher(&self) -> XChaCha20Poly1305 {
        XChaCha20Poly1305::new(&self.0.into())
    }
}

fn nonce(prefix: &[u8; 16], counter: u64) -> XNonce {
    let mut n = [0u8; 24];
    n[..16].copy_from_slice(prefix);
    n[16..].copy_from_slice(&counter.to_be_bytes());
    n.into()
}

fn aad(header: &[u8; HEADER_LEN], last: bool) -> [u8; HEADER_LEN + 1] {
    let mut a = [0u8; HEADER_LEN + 1];
    a[..HEADER_LEN].copy_from_slice(header);
    a[HEADER_LEN] = u8::from(last);
    a
}

/// Baca sampai `buf` penuh atau EOF; kembalikan jumlah byte.
async fn read_full<R: AsyncRead + Unpin>(r: &mut R, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut filled = 0;
    while filled < buf.len() {
        let n = r.read(&mut buf[filled..]).await?;
        if n == 0 {
            break;
        }
        filled += n;
    }
    Ok(filled)
}

/// Enkripsi stream `input` ke `output`. Mengembalikan jumlah byte plaintext.
pub async fn encrypt_stream<R, W>(key: &BackupKey, mut input: R, mut output: W) -> Result<u64>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let cipher = key.cipher();
    let mut prefix = [0u8; 16];
    rand::fill(&mut prefix);
    let mut header = [0u8; HEADER_LEN];
    header[..4].copy_from_slice(MAGIC);
    header[4] = VERSION;
    header[5..].copy_from_slice(&prefix);
    output.write_all(&header).await?;

    let mut current = vec![0u8; CHUNK];
    let mut next = vec![0u8; CHUNK];
    let mut current_len = read_full(&mut input, &mut current).await?;
    let mut counter: u64 = 0;
    let mut total: u64 = 0;
    loop {
        // Baca satu chunk ke depan untuk mengetahui apakah chunk sekarang yang terakhir.
        let next_len = if current_len == CHUNK {
            read_full(&mut input, &mut next).await?
        } else {
            0
        };
        let last = next_len == 0;
        let ct = cipher
            .encrypt(
                &nonce(&prefix, counter),
                Payload {
                    msg: &current[..current_len],
                    aad: &aad(&header, last),
                },
            )
            .map_err(|_| anyhow!("encryption failed"))?;
        let len = u32::try_from(ct.len()).context("chunk too large")?;
        output.write_all(&len.to_be_bytes()).await?;
        output.write_all(&ct).await?;
        total += current_len as u64;
        if last {
            break;
        }
        std::mem::swap(&mut current, &mut next);
        current_len = next_len;
        counter = counter.checked_add(1).context("backup too large")?;
    }
    output.flush().await?;
    Ok(total)
}

/// Dekripsi stream terenkripsi. Gagal bila isi diubah, dipotong, atau kunci salah.
pub async fn decrypt_stream<R, W>(key: &BackupKey, mut input: R, mut output: W) -> Result<u64>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let cipher = key.cipher();
    let mut header = [0u8; HEADER_LEN];
    if read_full(&mut input, &mut header).await? != HEADER_LEN || &header[..4] != MAGIC {
        bail!("not a RustWa backup file");
    }
    if header[4] != VERSION {
        bail!("unsupported backup format version {}", header[4]);
    }
    let mut prefix = [0u8; 16];
    prefix.copy_from_slice(&header[5..]);

    let mut counter: u64 = 0;
    let mut total: u64 = 0;
    let mut buf = vec![0u8; CHUNK + TAG_LEN];
    loop {
        let mut len_bytes = [0u8; 4];
        if read_full(&mut input, &mut len_bytes).await? != 4 {
            bail!("backup file is truncated");
        }
        let len = u32::from_be_bytes(len_bytes) as usize;
        if !(TAG_LEN..=CHUNK + TAG_LEN).contains(&len) {
            bail!("backup file is corrupted (invalid chunk length)");
        }
        if read_full(&mut input, &mut buf[..len]).await? != len {
            bail!("backup file is truncated");
        }
        let n = nonce(&prefix, counter);
        // Coba sebagai chunk biasa dulu, lalu sebagai chunk terakhir.
        let (plain, last) = match cipher.decrypt(
            &n,
            Payload {
                msg: &buf[..len],
                aad: &aad(&header, false),
            },
        ) {
            Ok(p) => (p, false),
            Err(_) => (
                cipher
                    .decrypt(
                        &n,
                        Payload {
                            msg: &buf[..len],
                            aad: &aad(&header, true),
                        },
                    )
                    .map_err(|_| {
                        anyhow!(
                            "backup authentication failed (wrong key or tampered file); a backup \
                             made before the master key was changed needs the old key: --key-file"
                        )
                    })?,
                true,
            ),
        };
        output.write_all(&plain).await?;
        total += plain.len() as u64;
        if last {
            let mut extra = [0u8; 1];
            if read_full(&mut input, &mut extra).await? != 0 {
                bail!("unexpected data after final backup chunk");
            }
            break;
        }
        counter = counter.checked_add(1).context("backup too large")?;
    }
    output.flush().await?;
    Ok(total)
}

/// The key of `--key-file`, or those of the configured master keys, the current one first.
fn keys_for(config: &Config, key_file: Option<&Path>) -> Result<Vec<BackupKey>> {
    let files = match key_file {
        Some(path) => vec![path],
        None => config.master_key_files(),
    };
    if files.is_empty() {
        bail!("no key: set RUSTWA_MASTER_KEY_FILE or pass --key-file");
    }
    files
        .into_iter()
        .map(BackupKey::from_master_key_file)
        .collect()
}

/// `pg_dump` reads as this role. Under row-level security it stops halfway through with an error
/// about a policy, so say up front what is wrong.
async fn check_role(db_url: &str) -> Result<()> {
    let settings = PoolSettings {
        max_connections: 1,
        ..PoolSettings::default()
    };
    let pool = rustwa_storage::connect(db_url, &settings)
        .await
        .context("cannot connect to the database")?;
    let role = DatabaseRole::current(&pool)
        .await
        .context("cannot read the attributes of the database role")?;
    pool.close().await;
    if role.is_restricted() {
        bail!(
            "database role \"{}\" sees only part of the data because of row-level security, so it \
             cannot make a backup; set DATABASE_URL to the rustwa_backup role \
             (deploy/postgres/roles.sql)",
            role.name
        );
    }
    Ok(())
}

async fn create_private(path: &Path) -> Result<tokio::fs::File> {
    let mut opts = tokio::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    opts.mode(0o600);
    opts.open(path)
        .await
        .with_context(|| format!("cannot create {}", path.display()))
}

/// `rustwa-server backup`.
pub async fn backup(
    config: &Config,
    output: &Path,
    key_file: Option<&Path>,
    pg_dump: &Path,
) -> Result<()> {
    let key = keys_for(config, key_file)?.remove(0);
    let db_url = config.require_database_url()?;
    let url = url::Url::parse(db_url.expose()).context("DATABASE_URL is not a valid URL")?;
    if output.exists() {
        bail!("{} already exists", output.display());
    }
    check_role(db_url.expose()).await?;

    let mut cmd = tokio::process::Command::new(pg_dump);
    cmd.args(["--format=custom", "--no-owner", "--no-privileges"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .kill_on_drop(true);
    // Kredensial lewat env (bukan argv) agar tidak terlihat di daftar proses.
    if let Some(host) = url.host_str() {
        cmd.env("PGHOST", host.trim_start_matches('[').trim_end_matches(']'));
    }
    if let Some(port) = url.port() {
        cmd.env("PGPORT", port.to_string());
    }
    if !url.username().is_empty() {
        cmd.env("PGUSER", decode(url.username()));
    }
    if let Some(pw) = url.password() {
        cmd.env("PGPASSWORD", decode(pw));
    }
    let db = url.path().trim_start_matches('/');
    if !db.is_empty() {
        cmd.env("PGDATABASE", decode(db));
    }
    for (k, v) in url.query_pairs() {
        if k == "sslmode" {
            cmd.env("PGSSLMODE", v.as_ref());
        }
    }

    let partial = PathBuf::from(format!("{}.partial", output.display()));
    let file = create_private(&partial).await?;
    let mut child = cmd.spawn().with_context(|| {
        format!(
            "cannot run {} (is the PostgreSQL client installed?)",
            pg_dump.display()
        )
    })?;
    let stdout = child.stdout.take().context("pg_dump stdout unavailable")?;

    let result = async {
        let bytes = encrypt_stream(&key, stdout, tokio::io::BufWriter::new(file)).await?;
        let status = child.wait().await?;
        if !status.success() {
            bail!("pg_dump failed with {status}");
        }
        Ok(bytes)
    }
    .await;
    match result {
        Ok(bytes) => {
            tokio::fs::rename(&partial, output).await?;
            info!(output = %output.display(), plaintext_bytes = bytes, "encrypted backup written");
            eprintln!(
                "Backup written to {} ({bytes} bytes before encryption). Restore: `rustwa-server backup-decrypt` then `pg_restore`.",
                output.display()
            );
            Ok(())
        }
        Err(e) => {
            let _ = tokio::fs::remove_file(&partial).await;
            Err(e)
        }
    }
}

/// `rustwa-server backup-decrypt`.
pub async fn decrypt_file(
    config: &Config,
    input: &Path,
    output: &Path,
    key_file: Option<&Path>,
) -> Result<()> {
    if output.exists() {
        bail!("{} already exists", output.display());
    }
    let partial = PathBuf::from(format!("{}.partial", output.display()));
    let mut result = Err(anyhow!("no key"));
    for key in keys_for(config, key_file)? {
        let file = tokio::fs::File::open(input)
            .await
            .with_context(|| format!("cannot open {}", input.display()))?;
        let writer = tokio::io::BufWriter::new(create_private(&partial).await?);
        result = decrypt_stream(&key, tokio::io::BufReader::new(file), writer).await;
        if result.is_ok() {
            break;
        }
        let _ = tokio::fs::remove_file(&partial).await;
    }
    let bytes = result?;
    tokio::fs::rename(&partial, output).await?;
    eprintln!(
        "Decrypted {bytes} bytes to {}. Restore with: pg_restore --no-owner -d <database> {}",
        output.display(),
        output.display()
    );
    Ok(())
}

fn decode(s: &str) -> String {
    url::form_urlencoded::parse(format!("x={s}").as_bytes())
        .next()
        .map(|(_, v)| v.into_owned())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn roundtrip(data: &[u8]) -> Vec<u8> {
        let key = BackupKey::derive(&[7u8; 32]);
        let mut enc = Vec::new();
        encrypt_stream(&key, data, &mut enc).await.unwrap();
        assert!(enc.len() > data.len());
        let mut dec = Vec::new();
        decrypt_stream(&key, enc.as_slice(), &mut dec)
            .await
            .unwrap();
        dec
    }

    #[tokio::test]
    async fn roundtrip_various_sizes() {
        for size in [0, 1, CHUNK - 1, CHUNK, CHUNK + 1, 3 * CHUNK + 17] {
            let data: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
            assert_eq!(roundtrip(&data).await, data, "size {size}");
        }
    }

    #[tokio::test]
    async fn detects_tampering_truncation_and_wrong_key() {
        let key = BackupKey::derive(&[1u8; 32]);
        let data = vec![42u8; 2 * CHUNK + 5];
        let mut enc = Vec::new();
        encrypt_stream(&key, data.as_slice(), &mut enc)
            .await
            .unwrap();

        let mut out = Vec::new();
        let wrong = BackupKey::derive(&[2u8; 32]);
        assert!(
            decrypt_stream(&wrong, enc.as_slice(), &mut out)
                .await
                .is_err()
        );

        let mut tampered = enc.clone();
        let mid = tampered.len() / 2;
        tampered[mid] ^= 1;
        assert!(
            decrypt_stream(&key, tampered.as_slice(), &mut Vec::new())
                .await
                .is_err()
        );

        // Potong tepat di batas chunk: chunk non-final terakhir tidak boleh diterima sebagai akhir.
        let first_chunk_end = HEADER_LEN + 4 + CHUNK + TAG_LEN;
        let truncated = &enc[..first_chunk_end];
        assert!(
            decrypt_stream(&key, truncated, &mut Vec::new())
                .await
                .is_err()
        );

        let mut extra = enc.clone();
        extra.push(0);
        assert!(
            decrypt_stream(&key, extra.as_slice(), &mut Vec::new())
                .await
                .is_err()
        );

        assert!(
            decrypt_stream(&key, &b"nope"[..], &mut Vec::new())
                .await
                .is_err()
        );
    }

    #[test]
    fn key_file_parsing() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("k");
        std::fs::write(&p, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n").unwrap();
        assert!(BackupKey::from_master_key_file(&p).is_ok());
        std::fs::write(&p, "c2hvcnQ=").unwrap();
        assert!(BackupKey::from_master_key_file(&p).is_err());
    }

    #[tokio::test]
    async fn old_backups_open_with_the_old_key() {
        let dir = tempfile::tempdir().unwrap();
        let path = |name: &str| dir.path().join(name);
        for (name, c) in [("old", "A"), ("new", "E")] {
            std::fs::write(path(name), format!("{}=", c.repeat(43))).unwrap();
        }
        let key = BackupKey::from_master_key_file(&path("old")).unwrap();
        let mut encrypted = Vec::new();
        encrypt_stream(&key, &b"dump"[..], &mut encrypted)
            .await
            .unwrap();
        std::fs::write(path("b.rwbk"), encrypted).unwrap();

        let mut config = Config {
            master_key_file: Some(path("new")),
            ..Config::default()
        };
        let input = path("b.rwbk");
        let error = decrypt_file(&config, &input, &path("1"), None)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("--key-file"), "{error}");
        assert!(!path("1").exists() && !path("1.partial").exists());
        decrypt_file(&config, &input, &path("2"), Some(&path("old")))
            .await
            .unwrap();
        config.secondary_master_key_file = Some(path("old"));
        decrypt_file(&config, &input, &path("3"), None)
            .await
            .unwrap();
        assert_eq!(std::fs::read(path("2")).unwrap(), b"dump");
        assert_eq!(std::fs::read(path("3")).unwrap(), b"dump");
    }

    #[tokio::test]
    async fn a_role_under_row_security_cannot_back_up() {
        use rustwa_storage::test_support::{APP_ROLE, TestDb, test_database_url};
        let db = TestDb::new().await;
        db.app_pool().await.close().await; // creates the role
        let url = test_database_url();
        // The test role cannot log in, so switch to it on connect.
        let separator = if url.contains('?') { '&' } else { '?' };
        let error = check_role(&format!("{url}{separator}options=-c%20role%3D{APP_ROLE}"))
            .await
            .unwrap_err()
            .to_string();
        assert!(error.contains("rustwa_backup"), "{error}");
        check_role(&url).await.unwrap();
        db.cleanup().await;
    }

    #[test]
    fn percent_decoding() {
        assert_eq!(decode("p%40ss%20word"), "p@ss word");
    }
}
