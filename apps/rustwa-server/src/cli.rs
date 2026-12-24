//! Definisi CLI.

use std::path::PathBuf;

use clap::{Parser, Subcommand, ValueEnum};
use rustwa_config::Mode;

#[derive(Debug, Parser)]
#[command(
    name = "rustwa-server",
    version,
    about = "RustWa - WhatsApp gateway server (API + worker + dashboard). by:sumberdev",
    after_help = "Configuration is read from RUSTWA_* environment variables (and an optional TOML file).\nSee .env.example for all options."
)]
pub struct Cli {
    /// File konfigurasi TOML (alternatif: RUSTWA_CONFIG_FILE).
    #[arg(long, global = true, value_name = "FILE")]
    pub config: Option<PathBuf>,

    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum ModeArg {
    All,
    Api,
    Worker,
}

impl From<ModeArg> for Mode {
    fn from(m: ModeArg) -> Self {
        match m {
            ModeArg::All => Mode::All,
            ModeArg::Api => Mode::Api,
            ModeArg::Worker => Mode::Worker,
        }
    }
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Jalankan server (API, worker, atau keduanya).
    Serve {
        /// Mode proses (override RUSTWA_MODE).
        #[arg(long, value_enum)]
        mode: Option<ModeArg>,
        /// Alamat bind (override RUSTWA_HOST).
        #[arg(long)]
        host: Option<String>,
        /// Port (override RUSTWA_PORT).
        #[arg(long)]
        port: Option<u16>,
        /// Izinkan RUSTWA_PUBLIC_URL non-HTTPS di production (TIDAK disarankan).
        #[arg(long)]
        insecure_allow_http: bool,
    },
    /// Jalankan migrasi database lalu keluar.
    Migrate,
    /// Terbitkan token setup baru (bila instance belum di-setup) dan cetak ke stdout.
    SetupToken,
    /// Validasi konfigurasi dan tampilkan nilai efektif (secret disamarkan).
    CheckConfig,
    /// Cek kesehatan server lokal (GET /v1/health); exit 0 bila sehat. Untuk HEALTHCHECK container.
    Healthcheck {
        /// Batas waktu (detik).
        #[arg(long, default_value_t = 5)]
        timeout_secs: u64,
    },
    /// Backup database terenkripsi (pg_dump format custom + XChaCha20-Poly1305).
    Backup {
        /// File output (mis. rustwa-2026-12-22.rwbk). Tidak boleh sudah ada.
        #[arg(long, short)]
        output: PathBuf,
        /// File master key (default: RUSTWA_MASTER_KEY_FILE).
        #[arg(long)]
        key_file: Option<PathBuf>,
        /// Path binary pg_dump.
        #[arg(long, default_value = "pg_dump")]
        pg_dump: PathBuf,
    },
    /// Dekripsi file backup menjadi dump pg_dump (untuk pg_restore).
    BackupDecrypt {
        #[arg(long, short)]
        input: PathBuf,
        #[arg(long, short)]
        output: PathBuf,
        /// Master key file that was in use when the backup was made (default:
        /// RUSTWA_MASTER_KEY_FILE, then RUSTWA_SECONDARY_MASTER_KEY_FILE).
        #[arg(long)]
        key_file: Option<PathBuf>,
    },
    /// Verifikasi integritas audit log dan buat checkpoint.
    #[command(subcommand)]
    Audit(AuditCommand),
    /// Show which master key protects the stored data, or move it to a new master key.
    #[command(subcommand)]
    Keys(KeysCommand),
    /// Kelola akun dari host server.
    #[command(subcommand)]
    User(UserCommand),
    /// Tampilkan versi.
    Version,
}

#[derive(Debug, Subcommand)]
pub enum KeysCommand {
    /// Show which master keys the stored data depends on. Non-zero exit code if one is missing.
    Status,
    /// Protect all stored encryption keys with RUSTWA_MASTER_KEY_FILE, opening them with
    /// RUSTWA_SECONDARY_MASTER_KEY_FILE where needed. Servers can keep running, and it is safe to
    /// interrupt and repeat.
    Rewrap,
}

#[derive(Debug, Subcommand)]
pub enum UserCommand {
    /// Hapus semua faktor kedua sebuah akun dan akhiri semua sesinya. Untuk orang yang kehilangan
    /// passkey dan kode pemulihannya; pastikan dulu identitasnya.
    ResetMfa {
        #[arg(long)]
        email: String,
    },
    /// Buat tautan reset kata sandi (berlaku 1 jam, sekali pakai) dan cetak ke stdout. Untuk
    /// instance tanpa server email; pastikan dulu identitas orangnya.
    PasswordLink {
        #[arg(long)]
        email: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum AuditCommand {
    /// Periksa hash chain dan checkpoint. Exit code bukan nol bila ada kerusakan.
    Verify {
        /// Master key file (default: RUSTWA_MASTER_KEY_FILE and RUSTWA_SECONDARY_MASTER_KEY_FILE).
        /// Repeat it to include older keys.
        #[arg(long)]
        key_file: Vec<PathBuf>,
        /// Salinan checkpoint dari luar database (keluaran `audit checkpoint`). Bisa diulang.
        #[arg(long)]
        checkpoint_file: Vec<PathBuf>,
        /// Gagal juga bila ada rantai yang tidak dijamin checkpoint yang diperiksa.
        #[arg(long)]
        require_checkpoints: bool,
    },
    /// Verifikasi lalu tanda tangani ujung setiap rantai.
    Checkpoint {
        /// Master key file (default: RUSTWA_MASTER_KEY_FILE and RUSTWA_SECONDARY_MASTER_KEY_FILE).
        /// The first one signs, the others only check older checkpoints.
        #[arg(long)]
        key_file: Vec<PathBuf>,
        /// File JSON Lines tempat checkpoint ditambahkan. Simpan di luar server database.
        #[arg(long, short)]
        output: PathBuf,
        /// Sign even if the last checkpoint cannot be checked because its key is lost. Changes
        /// made to the log before now are then no longer detected.
        #[arg(long)]
        accept_unchecked: bool,
    },
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn cli_is_valid() {
        Cli::command().debug_assert();
    }

    #[test]
    fn parses_serve_mode() {
        let cli = Cli::parse_from([
            "rustwa-server",
            "serve",
            "--mode",
            "worker",
            "--port",
            "9000",
        ]);
        match cli.command {
            Command::Serve { mode, port, .. } => {
                assert_eq!(mode.map(Mode::from), Some(Mode::Worker));
                assert_eq!(port, Some(9000));
            }
            other => panic!("unexpected {other:?}"),
        }
    }
}
