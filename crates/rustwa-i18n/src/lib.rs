//! i18n backend sederhana untuk pesan error API (en, id).
//!
//! `code` error selalu stabil berbahasa Inggris; hanya `message` yang dilokalkan berdasarkan
//! header `Accept-Language`. Katalog sengaja berupa tabel statis agar
//! tanpa dependensi; bisa diganti `fluent` bila kebutuhan berkembang (plural, variabel).

use std::fmt;
use std::str::FromStr;

/// Locale yang didukung.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Locale {
    #[default]
    En,
    Id,
}

impl Locale {
    pub const ALL: &'static [Locale] = &[Locale::En, Locale::Id];

    pub const fn as_str(self) -> &'static str {
        match self {
            Locale::En => "en",
            Locale::Id => "id",
        }
    }

    /// Cocokkan satu tag bahasa (mis. `id-ID`, `en_US`, `in`) ke locale yang didukung.
    pub fn from_tag(tag: &str) -> Option<Self> {
        let primary = tag
            .trim()
            .split(['-', '_'])
            .next()
            .unwrap_or_default()
            .to_ascii_lowercase();
        match primary.as_str() {
            "en" => Some(Locale::En),
            // "in" adalah kode lama ISO 639 untuk bahasa Indonesia.
            "id" | "in" => Some(Locale::Id),
            _ => None,
        }
    }

    /// Negosiasi dari nilai header `Accept-Language` (menghormati bobot `q`).
    /// Mengembalikan `None` jika tidak ada bahasa yang didukung.
    pub fn negotiate(accept_language: &str) -> Option<Self> {
        let mut best: Option<(Locale, f32)> = None;
        // Batasi jumlah entri yang diproses (header bisa dikirim penyerang).
        for part in accept_language.split(',').take(16) {
            let mut pieces = part.split(';');
            let tag = pieces.next().unwrap_or_default();
            let q = pieces
                .find_map(|p| p.trim().strip_prefix("q="))
                .and_then(|v| v.trim().parse::<f32>().ok())
                .unwrap_or(1.0);
            // Bobot NaN/<=0 berarti "tidak diterima".
            if q.is_nan() || q <= 0.0 {
                continue;
            }
            if let Some(locale) = Locale::from_tag(tag)
                && best.is_none_or(|(_, bq)| q > bq)
            {
                best = Some((locale, q));
            }
        }
        best.map(|(l, _)| l)
    }
}

impl fmt::Display for Locale {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Error parsing locale.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnsupportedLocale;

impl fmt::Display for UnsupportedLocale {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("unsupported locale (expected: en, id)")
    }
}

impl std::error::Error for UnsupportedLocale {}

impl FromStr for Locale {
    type Err = UnsupportedLocale;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Locale::from_tag(s).ok_or(UnsupportedLocale)
    }
}

/// Pesan error terlokalisasi berdasarkan kode stabil (mis. `"NOT_FOUND"`).
/// Mengembalikan `None` jika kode tidak dikenal di katalog.
pub fn error_message(code: &str, locale: Locale) -> Option<&'static str> {
    let (en, id) = match code {
        "BAD_REQUEST" => ("The request is invalid.", "Permintaan tidak valid."),
        "VALIDATION_ERROR" => (
            "One or more fields are invalid.",
            "Satu atau beberapa field tidak valid.",
        ),
        "INVALID_JSON" => (
            "The request body is not valid JSON.",
            "Body permintaan bukan JSON yang valid.",
        ),
        "UNAUTHORIZED" => ("Authentication is required.", "Autentikasi diperlukan."),
        "FORBIDDEN" => (
            "You do not have permission to perform this action.",
            "Anda tidak memiliki izin untuk melakukan tindakan ini.",
        ),
        "NOT_FOUND" => (
            "The requested resource was not found.",
            "Sumber daya yang diminta tidak ditemukan.",
        ),
        "METHOD_NOT_ALLOWED" => (
            "This HTTP method is not allowed for this endpoint.",
            "Metode HTTP ini tidak diizinkan untuk endpoint ini.",
        ),
        "CONFLICT" => (
            "The request conflicts with the current state.",
            "Permintaan bertentangan dengan kondisi saat ini.",
        ),
        "PAYLOAD_TOO_LARGE" => (
            "The request body is too large.",
            "Body permintaan terlalu besar.",
        ),
        "UNSUPPORTED_MEDIA_TYPE" => (
            "Unsupported content type. Use application/json.",
            "Tipe konten tidak didukung. Gunakan application/json.",
        ),
        "RATE_LIMITED" => (
            "Too many requests. Please slow down.",
            "Terlalu banyak permintaan. Mohon perlambat.",
        ),
        "REQUEST_TIMEOUT" => (
            "The request took too long to process.",
            "Permintaan terlalu lama diproses.",
        ),
        "SETUP_REQUIRED" => (
            "This instance has not been set up yet. Complete setup using the one-time setup token.",
            "Instance ini belum di-setup. Selesaikan setup memakai token setup sekali pakai.",
        ),
        "SETUP_TOKEN_INVALID" => ("The setup token is invalid.", "Token setup tidak valid."),
        "SETUP_TOKEN_EXPIRED" => (
            "The setup token has expired. Generate a new one with `rustwa-server setup-token`.",
            "Token setup sudah kedaluwarsa. Buat token baru dengan `rustwa-server setup-token`.",
        ),
        "SETUP_ALREADY_COMPLETED" => (
            "Setup has already been completed.",
            "Setup sudah diselesaikan.",
        ),
        "INVALID_CREDENTIALS" => (
            "The email or password is incorrect.",
            "Email atau kata sandi salah.",
        ),
        "SESSION_EXPIRED" => (
            "Your session has expired. Please sign in again.",
            "Sesi Anda sudah berakhir. Silakan masuk kembali.",
        ),
        "CSRF_INVALID" => (
            "The security token is missing or invalid. Reload the page and try again.",
            "Token keamanan tidak ada atau tidak valid. Muat ulang halaman lalu coba lagi.",
        ),
        "STEP_UP_REQUIRED" => (
            "Confirm your identity to continue.",
            "Konfirmasi identitas Anda untuk melanjutkan.",
        ),
        "MFA_REQUIRED" => ("A second factor is required.", "Faktor kedua diperlukan."),
        "MFA_INVALID" => (
            "The second factor is wrong or was already used.",
            "Faktor kedua salah atau sudah pernah dipakai.",
        ),
        "MFA_EXPIRED" => (
            "This verification has expired. Start again.",
            "Verifikasi ini sudah kedaluwarsa. Mulai lagi.",
        ),
        "LINK_INVALID" => (
            "This link is no longer valid. Ask for a new one.",
            "Tautan ini tidak berlaku lagi. Minta tautan baru.",
        ),
        "MFA_ENROLLMENT_REQUIRED" => (
            "This workspace requires a second factor. Set one up in your settings.",
            "Workspace ini mewajibkan faktor kedua. Aktifkan di pengaturan Anda.",
        ),
        "PASSKEY_REQUIRED" => (
            "Platform administration requires signing in with a passkey.",
            "Administrasi platform mewajibkan masuk dengan passkey.",
        ),
        "TENANT_SUSPENDED" => (
            "This workspace is suspended. Contact the platform administrator.",
            "Workspace ini ditangguhkan. Hubungi administrator platform.",
        ),
        "WEAK_PASSWORD" => (
            "This password is not acceptable. Use a longer or less common password.",
            "Kata sandi ini tidak dapat diterima. Gunakan yang lebih panjang atau tidak umum.",
        ),
        "QUOTA_EXCEEDED" => (
            "The limit of your plan has been reached.",
            "Batas paket Anda sudah tercapai.",
        ),
        "CAPABILITY_NOT_SUPPORTED" => (
            "This capability is not supported by the selected provider.",
            "Kemampuan ini tidak didukung oleh provider yang dipilih.",
        ),
        "PROVIDER_DISABLED" => (
            "This connection type is turned off on this server.",
            "Jenis koneksi ini dinonaktifkan di server ini.",
        ),
        "PROVIDER_UNAVAILABLE" => (
            "The WhatsApp connection is temporarily unavailable. Try again later.",
            "Koneksi WhatsApp sedang tidak tersedia. Coba lagi nanti.",
        ),
        "PROVIDER_TIMEOUT" => (
            "The WhatsApp connection did not answer in time.",
            "Koneksi WhatsApp tidak menjawab tepat waktu.",
        ),
        "PROVIDER_RATE_LIMITED" => (
            "The sending limit of the WhatsApp connection has been reached. Try again later.",
            "Batas pengiriman koneksi WhatsApp sudah tercapai. Coba lagi nanti.",
        ),
        "PROVIDER_AUTH_FAILED" => (
            "The credentials of this WhatsApp connection were not accepted.",
            "Kredensial koneksi WhatsApp ini tidak diterima.",
        ),
        "SESSION_NOT_CONNECTED" => (
            "This WhatsApp session is not connected.",
            "Sesi WhatsApp ini tidak terhubung.",
        ),
        "SESSION_LOGGED_OUT" => (
            "This WhatsApp session was logged out. Pair it again.",
            "Sesi WhatsApp ini sudah keluar. Hubungkan kembali.",
        ),
        "RECIPIENT_UNREACHABLE" => (
            "The recipient cannot be reached on WhatsApp.",
            "Penerima tidak dapat dihubungi di WhatsApp.",
        ),
        "MESSAGE_REJECTED" => (
            "The message was rejected by the WhatsApp connection.",
            "Pesan ditolak oleh koneksi WhatsApp.",
        ),
        "RESULT_UNKNOWN" => (
            "It is not known whether the message was sent. Check before sending it again.",
            "Belum diketahui apakah pesan terkirim. Periksa dulu sebelum mengirim ulang.",
        ),
        "MESSAGE_EXPIRED" => (
            "The message could not be sent in time and was dropped.",
            "Pesan tidak sempat terkirim pada waktunya dan dibatalkan.",
        ),
        "SERVICE_UNAVAILABLE" => (
            "The service is temporarily unavailable.",
            "Layanan sedang tidak tersedia.",
        ),
        "INTERNAL_ERROR" => ("An internal error occurred.", "Terjadi kesalahan internal."),
        _ => return None,
    };
    Some(match locale {
        Locale::En => en,
        Locale::Id => id,
    })
}

/// Title and text of an alert.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AlertText {
    /// `{subject}` stands for the name of the session or the host of the webhook.
    pub title: &'static str,
    pub text: &'static str,
}

/// Text of an alert by its event type, or of a `"test"`. `None` for unknown types.
pub fn alert_text(event_type: &str, locale: Locale) -> Option<AlertText> {
    let (en, id) = match event_type {
        "session.disconnected" => (
            (
                "\"{subject}\" is disconnected",
                "This WhatsApp session lost its connection. RustWa keeps trying to reconnect it. Messages wait in the queue meanwhile.",
            ),
            (
                "\"{subject}\" terputus",
                "Sesi WhatsApp ini kehilangan koneksi. RustWa terus mencoba menyambungkannya kembali. Sementara itu pesan menunggu di antrean.",
            ),
        ),
        "session.action_required" => (
            (
                "\"{subject}\" needs your attention",
                "This WhatsApp session stopped and does not reconnect on its own. Open it in the dashboard and connect it again. You may have to scan a new QR code.",
            ),
            (
                "\"{subject}\" perlu tindakan Anda",
                "Sesi WhatsApp ini berhenti dan tidak akan tersambung sendiri. Buka di dashboard lalu hubungkan kembali. Anda mungkin perlu memindai kode QR baru.",
            ),
        ),
        "session.recovered" => (
            (
                "\"{subject}\" is connected again",
                "This WhatsApp session is back. There is nothing to do.",
            ),
            (
                "\"{subject}\" tersambung kembali",
                "Sesi WhatsApp ini sudah pulih. Tidak ada yang perlu dilakukan.",
            ),
        ),
        "webhook.disabled" => (
            (
                "The webhook to \"{subject}\" was turned off",
                "Every delivery to this webhook failed for a day, so it no longer receives events. Check your server, then turn the webhook on again in the dashboard.",
            ),
            (
                "Webhook ke \"{subject}\" dinonaktifkan",
                "Semua pengiriman ke webhook ini gagal selama sehari, jadi webhook tidak lagi menerima event. Periksa server Anda, lalu aktifkan kembali webhook di dashboard.",
            ),
        ),
        "test" => (
            (
                "Test notification",
                "This is a test. Alerts for your workspace will arrive here.",
            ),
            (
                "Notifikasi uji",
                "Ini hanya uji coba. Peringatan untuk ruang kerja Anda akan masuk ke sini.",
            ),
        ),
        _ => return None,
    };
    let (title, text) = match locale {
        Locale::En => en,
        Locale::Id => id,
    };
    Some(AlertText { title, text })
}

/// Labels of the details below the text of an alert: time and reason.
pub const fn alert_labels(locale: Locale) -> (&'static str, &'static str) {
    match locale {
        Locale::En => ("Time", "Reason"),
        Locale::Id => ("Waktu", "Alasan"),
    }
}

/// Pesan fallback bila kode tidak dikenal.
pub fn fallback_error_message(locale: Locale) -> &'static str {
    match locale {
        Locale::En => "An error occurred.",
        Locale::Id => "Terjadi kesalahan.",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn negotiate_respects_quality() {
        assert_eq!(
            Locale::negotiate("id-ID,id;q=0.9,en;q=0.8"),
            Some(Locale::Id)
        );
        assert_eq!(
            Locale::negotiate("en-US,en;q=0.9,id;q=0.8"),
            Some(Locale::En)
        );
        assert_eq!(
            Locale::negotiate("fr-FR, id;q=0.5, en;q=0.7"),
            Some(Locale::En)
        );
        assert_eq!(Locale::negotiate("fr, de"), None);
        assert_eq!(Locale::negotiate("en;q=0, id;q=0.1"), Some(Locale::Id));
        assert_eq!(Locale::negotiate(""), None);
        assert_eq!(Locale::negotiate("*"), None);
    }

    #[test]
    fn parse_locale() {
        assert_eq!("id".parse::<Locale>(), Ok(Locale::Id));
        assert_eq!("EN-gb".parse::<Locale>(), Ok(Locale::En));
        assert!("fr".parse::<Locale>().is_err());
    }

    #[test]
    fn messages_localized() {
        assert_eq!(
            error_message("NOT_FOUND", Locale::Id),
            Some("Sumber daya yang diminta tidak ditemukan.")
        );
        assert_ne!(
            error_message("NOT_FOUND", Locale::En),
            error_message("NOT_FOUND", Locale::Id)
        );
        assert_eq!(error_message("NOPE", Locale::En), None);
    }
}
