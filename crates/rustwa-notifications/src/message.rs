//! What the emails say.

use rustwa_core::SecretString;
use rustwa_i18n::Locale;

/// One email to one person.
#[derive(Debug, Clone)]
pub struct Email {
    pub to: String,
    pub locale: Locale,
    pub message: Message,
}

#[derive(Debug, Clone)]
pub enum Message {
    Invitation {
        tenant: String,
        inviter: String,
        /// Contains the token.
        link: SecretString,
    },
    PasswordReset {
        /// Contains the token.
        link: SecretString,
    },
    /// Something security-relevant happened to the account.
    Security {
        notice: Notice,
        activity: Activity,
        /// Page where the person can react.
        link: String,
    },
    /// Something happened in a tenant. Already in the language of the recipient.
    Alert { title: String, text: String },
}

/// Where and when something happened.
#[derive(Debug, Clone)]
pub struct Activity {
    /// Already formatted, with the time zone.
    pub at: String,
    pub device: Option<String>,
    pub ip: Option<String>,
}

/// Security events that people are told about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Notice {
    NewSignIn,
    PasswordChanged,
    PasswordReset,
    PasskeyAdded,
    PasskeyRemoved,
    TotpEnabled,
    TotpDisabled,
    RecoveryCodesReplaced,
    MfaReset,
}

impl Notice {
    pub const ALL: &'static [Notice] = &[
        Notice::NewSignIn,
        Notice::PasswordChanged,
        Notice::PasswordReset,
        Notice::PasskeyAdded,
        Notice::PasskeyRemoved,
        Notice::TotpEnabled,
        Notice::TotpDisabled,
        Notice::RecoveryCodesReplaced,
        Notice::MfaReset,
    ];

    /// Stable name, stored in job payloads.
    pub const fn as_str(self) -> &'static str {
        match self {
            Notice::NewSignIn => "new_sign_in",
            Notice::PasswordChanged => "password_changed",
            Notice::PasswordReset => "password_reset",
            Notice::PasskeyAdded => "passkey_added",
            Notice::PasskeyRemoved => "passkey_removed",
            Notice::TotpEnabled => "totp_enabled",
            Notice::TotpDisabled => "totp_disabled",
            Notice::RecoveryCodesReplaced => "recovery_codes_replaced",
            Notice::MfaReset => "mfa_reset",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|n| n.as_str() == s)
    }

    /// Subject and first sentence.
    const fn text(self, locale: Locale) -> (&'static str, &'static str) {
        let (en, id) = match self {
            Notice::NewSignIn => (
                (
                    "New sign-in to your account",
                    "Someone signed in to your account from a device or network we have not seen before.",
                ),
                (
                    "Login baru ke akun Anda",
                    "Ada yang masuk ke akun Anda dari perangkat atau jaringan yang belum pernah kami lihat.",
                ),
            ),
            Notice::PasswordChanged => (
                (
                    "Your password was changed",
                    "The password of your account was changed. All other sessions were ended.",
                ),
                (
                    "Kata sandi Anda diganti",
                    "Kata sandi akun Anda diganti. Semua sesi lain diakhiri.",
                ),
            ),
            Notice::PasswordReset => (
                (
                    "Your password was reset",
                    "The password of your account was reset with a link. All sessions were ended.",
                ),
                (
                    "Kata sandi Anda direset",
                    "Kata sandi akun Anda direset lewat tautan. Semua sesi diakhiri.",
                ),
            ),
            Notice::PasskeyAdded => (
                (
                    "A passkey was added",
                    "A passkey was added to your account.",
                ),
                (
                    "Passkey ditambahkan",
                    "Sebuah passkey ditambahkan ke akun Anda.",
                ),
            ),
            Notice::PasskeyRemoved => (
                (
                    "A passkey was removed",
                    "A passkey was removed from your account.",
                ),
                ("Passkey dihapus", "Sebuah passkey dihapus dari akun Anda."),
            ),
            Notice::TotpEnabled => (
                (
                    "Authenticator app added",
                    "An authenticator app was added to your account.",
                ),
                (
                    "Aplikasi autentikator ditambahkan",
                    "Sebuah aplikasi autentikator ditambahkan ke akun Anda.",
                ),
            ),
            Notice::TotpDisabled => (
                (
                    "Authenticator app removed",
                    "The authenticator app was removed from your account.",
                ),
                (
                    "Aplikasi autentikator dihapus",
                    "Aplikasi autentikator dihapus dari akun Anda.",
                ),
            ),
            Notice::RecoveryCodesReplaced => (
                (
                    "New recovery codes were created",
                    "New recovery codes were created for your account. The old ones no longer work.",
                ),
                (
                    "Kode pemulihan baru dibuat",
                    "Kode pemulihan baru dibuat untuk akun Anda. Kode lama tidak berlaku lagi.",
                ),
            ),
            Notice::MfaReset => (
                (
                    "Two-step sign-in was reset",
                    "The server operator removed every second factor from your account and ended all sessions.",
                ),
                (
                    "Masuk dua langkah direset",
                    "Operator server menghapus semua faktor kedua dari akun Anda dan mengakhiri semua sesi.",
                ),
            ),
        };
        match locale {
            Locale::En => en,
            Locale::Id => id,
        }
    }
}

const fn pick<'a>(locale: Locale, en: &'a str, id: &'a str) -> &'a str {
    match locale {
        Locale::En => en,
        Locale::Id => id,
    }
}

impl Email {
    pub fn subject(&self) -> String {
        let l = self.locale;
        let text = match &self.message {
            Message::Invitation { tenant, .. } => match l {
                Locale::En => format!("Invitation to join \"{tenant}\""),
                Locale::Id => format!("Undangan bergabung ke \"{tenant}\""),
            },
            Message::PasswordReset { .. } => {
                pick(l, "Reset your password", "Reset kata sandi Anda").to_owned()
            }
            Message::Security { notice, .. } => notice.text(l).0.to_owned(),
            Message::Alert { title, .. } => title.clone(),
        };
        format!("{text} - RustWa")
    }

    pub fn body(&self) -> String {
        let l = self.locale;
        let text = match &self.message {
            Message::Invitation {
                tenant,
                inviter,
                link,
            } => {
                let link = link.expose();
                match l {
                    Locale::En => format!(
                        "{inviter} invited you to the workspace \"{tenant}\" on RustWa.\n\n\
                         Open this link to accept. It works once and expires in 7 days:\n{link}\n\n\
                         If you did not expect this, you can ignore this email."
                    ),
                    Locale::Id => format!(
                        "{inviter} mengundang Anda ke ruang kerja \"{tenant}\" di RustWa.\n\n\
                         Buka tautan ini untuk menerima. Berlaku satu kali dan kedaluwarsa dalam 7 hari:\n{link}\n\n\
                         Jika Anda tidak menunggu undangan ini, abaikan saja email ini."
                    ),
                }
            }
            Message::PasswordReset { link } => {
                let link = link.expose();
                match l {
                    Locale::En => format!(
                        "Someone asked to reset the password of your account.\n\n\
                         Open this link to choose a new one. It works once and expires within 1 hour:\n{link}\n\n\
                         If this was not you, ignore this email. Your password stays the same."
                    ),
                    Locale::Id => format!(
                        "Ada yang meminta reset kata sandi akun Anda.\n\n\
                         Buka tautan ini untuk memilih kata sandi baru. Berlaku satu kali dan kedaluwarsa dalam 1 jam:\n{link}\n\n\
                         Jika bukan Anda, abaikan email ini. Kata sandi Anda tidak berubah."
                    ),
                }
            }
            Message::Security {
                notice,
                activity,
                link,
            } => {
                let mut out = format!("{}\n\n", notice.text(l).1);
                let rows = [
                    (pick(l, "Time", "Waktu"), Some(&activity.at)),
                    (pick(l, "Device", "Perangkat"), activity.device.as_ref()),
                    (pick(l, "IP address", "Alamat IP"), activity.ip.as_ref()),
                ];
                for (label, value) in rows {
                    if let Some(value) = value {
                        out.push_str(&format!("{label}: {value}\n"));
                    }
                }
                out.push('\n');
                out.push_str(pick(
                    l,
                    "If this was you, there is nothing to do. If not, reset your password right away and check your sessions and sign-in methods:",
                    "Jika ini Anda, tidak perlu melakukan apa pun. Jika bukan, segera reset kata sandi lalu periksa sesi dan metode masuk Anda:",
                ));
                out.push('\n');
                out.push_str(link);
                out
            }
            Message::Alert { text, .. } => text.clone(),
        };
        format!(
            "{text}\n\n--\n{}\nhttps://sumberdev.com/?ref=rustwa&utm_source=email\n",
            rustwa_core::ATTRIBUTION
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn all_messages() -> Vec<Message> {
        let mut all = vec![
            Message::Invitation {
                tenant: "Acme".into(),
                inviter: "Olive".into(),
                link: "https://wa.example.com/invite#token=t1".into(),
            },
            Message::PasswordReset {
                link: "https://wa.example.com/reset-password#token=t1".into(),
            },
        ];
        all.extend(Notice::ALL.iter().map(|n| Message::Security {
            notice: *n,
            activity: Activity {
                at: "2026-12-24 10:00 (UTC)".into(),
                device: Some("Chrome on macOS".into()),
                ip: None,
            },
            link: "https://wa.example.com/settings".into(),
        }));
        all
    }

    #[test]
    fn every_message_is_translated_and_attributed() {
        for message in all_messages() {
            let [en, id] = [Locale::En, Locale::Id].map(|locale| Email {
                to: "a@example.com".into(),
                locale,
                message: message.clone(),
            });
            assert_ne!(en.subject(), id.subject());
            assert_ne!(en.body(), id.body());
            for mail in [en, id] {
                assert!(mail.body().contains("https://wa.example.com/"));
                assert!(mail.body().contains(rustwa_core::ATTRIBUTION));
            }
        }
    }

    #[test]
    fn links_with_tokens_are_not_printed_by_debug() {
        for message in &all_messages()[..2] {
            assert!(!format!("{message:?}").contains("t1"));
        }
    }

    #[test]
    fn notice_names_round_trip() {
        for n in Notice::ALL {
            assert_eq!(Notice::parse(n.as_str()), Some(*n));
        }
        assert_eq!(Notice::parse("nope"), None);
    }
}
