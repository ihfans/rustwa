//! ID UUIDv7 dengan prefiks tampilan (mis. `ten_01JF...`).
//!
//! Di database ID disimpan sebagai `uuid` biasa. Di API, ID ditampilkan sebagai
//! `<prefiks>_<26 karakter Crockford base32>` - terurut berdasarkan waktu, aman di URL,
//! dan mudah dikenali jenisnya. UUIDv7 **bukan rahasia**: otorisasi tetap wajib.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use uuid::Uuid;

/// Membuat UUIDv7 baru (dibuat di aplikasi, bukan di database).
pub fn new_uuid() -> Uuid {
    Uuid::now_v7()
}

/// Prefiks ID yang dikenal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum IdPrefix {
    Tenant,
    Reseller,
    User,
    Session,
    Message,
    Campaign,
    Contact,
    Template,
    Webhook,
    Event,
    Request,
    Job,
    ApiKey,
    Audit,
    /// Dashboard login session (`Session` is a WhatsApp session).
    LoginSession,
    Passkey,
    Invitation,
    ProviderAccount,
    Conversation,
    WebhookDelivery,
    NotificationChannel,
    Notification,
    Media,
}

impl IdPrefix {
    pub const ALL: &'static [IdPrefix] = &[
        IdPrefix::Tenant,
        IdPrefix::Reseller,
        IdPrefix::User,
        IdPrefix::Session,
        IdPrefix::Message,
        IdPrefix::Campaign,
        IdPrefix::Contact,
        IdPrefix::Template,
        IdPrefix::Webhook,
        IdPrefix::Event,
        IdPrefix::Request,
        IdPrefix::Job,
        IdPrefix::ApiKey,
        IdPrefix::Audit,
        IdPrefix::LoginSession,
        IdPrefix::Passkey,
        IdPrefix::Invitation,
        IdPrefix::ProviderAccount,
        IdPrefix::Conversation,
        IdPrefix::WebhookDelivery,
        IdPrefix::NotificationChannel,
        IdPrefix::Notification,
        IdPrefix::Media,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            IdPrefix::Tenant => "ten",
            IdPrefix::Reseller => "rsl",
            IdPrefix::User => "usr",
            IdPrefix::Session => "ses",
            IdPrefix::Message => "msg",
            IdPrefix::Campaign => "cmp",
            IdPrefix::Contact => "con",
            IdPrefix::Template => "tpl",
            IdPrefix::Webhook => "whk",
            IdPrefix::Event => "evt",
            IdPrefix::Request => "req",
            IdPrefix::Job => "job",
            IdPrefix::ApiKey => "key",
            IdPrefix::Audit => "aud",
            IdPrefix::LoginSession => "lgn",
            IdPrefix::Passkey => "psk",
            IdPrefix::Invitation => "inv",
            IdPrefix::ProviderAccount => "prv",
            IdPrefix::Conversation => "cnv",
            IdPrefix::WebhookDelivery => "dlv",
            IdPrefix::NotificationChannel => "nch",
            IdPrefix::Notification => "ntf",
            IdPrefix::Media => "med",
        }
    }

    fn from_str_opt(s: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|p| p.as_str() == s)
    }
}

impl fmt::Display for IdPrefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Error saat mengurai ID berprefiks.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ParseIdError {
    #[error("missing '_' separator")]
    MissingSeparator,
    #[error("unknown id prefix")]
    UnknownPrefix,
    #[error("unexpected id prefix: expected {expected}")]
    WrongPrefix { expected: &'static str },
    #[error("invalid id body")]
    InvalidBody,
}

/// ID berprefiks: pasangan prefiks + UUID.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PrefixedId {
    prefix: IdPrefix,
    uuid: Uuid,
}

impl PrefixedId {
    /// ID baru (UUIDv7 sekarang) dengan prefiks.
    pub fn new(prefix: IdPrefix) -> Self {
        Self::from_uuid(prefix, new_uuid())
    }

    pub fn from_uuid(prefix: IdPrefix, uuid: Uuid) -> Self {
        Self { prefix, uuid }
    }

    pub fn prefix(&self) -> IdPrefix {
        self.prefix
    }

    pub fn uuid(&self) -> Uuid {
        self.uuid
    }

    /// Urai dan pastikan prefiks sesuai harapan.
    pub fn parse_with(expected: IdPrefix, s: &str) -> Result<Uuid, ParseIdError> {
        let id: PrefixedId = s.parse()?;
        if id.prefix() != expected {
            return Err(ParseIdError::WrongPrefix {
                expected: expected.as_str(),
            });
        }
        Ok(id.uuid)
    }
}

impl fmt::Display for PrefixedId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}_{}",
            self.prefix().as_str(),
            encode_base32(self.uuid.as_u128())
        )
    }
}

impl FromStr for PrefixedId {
    type Err = ParseIdError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (prefix, body) = s.split_once('_').ok_or(ParseIdError::MissingSeparator)?;
        let prefix = IdPrefix::from_str_opt(prefix).ok_or(ParseIdError::UnknownPrefix)?;
        let value = decode_base32(body).ok_or(ParseIdError::InvalidBody)?;
        Ok(Self::from_uuid(prefix, Uuid::from_u128(value)))
    }
}

impl Serialize for PrefixedId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for PrefixedId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

const CROCKFORD: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const ENCODED_LEN: usize = 26;

fn encode_base32(mut value: u128) -> String {
    let mut buf = [b'0'; ENCODED_LEN];
    for slot in buf.iter_mut().rev() {
        // `value & 31` selalu < 32, aman sebagai indeks.
        *slot = CROCKFORD[(value & 31) as usize];
        value >>= 5;
    }
    buf.iter().map(|&b| char::from(b)).collect()
}

fn decode_base32(s: &str) -> Option<u128> {
    if s.len() != ENCODED_LEN {
        return None;
    }
    let mut value: u128 = 0;
    for (i, c) in s.bytes().enumerate() {
        let digit = match c.to_ascii_uppercase() {
            b'O' => 0,
            b'I' | b'L' => 1,
            up => u128::try_from(CROCKFORD.iter().position(|&x| x == up)?).ok()?,
        };
        // 26 * 5 = 130 bit; karakter pertama hanya boleh 0..=7 agar muat 128 bit.
        if i == 0 && digit > 7 {
            return None;
        }
        value = (value << 5) | digit;
    }
    Some(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_all_prefixes() {
        for p in IdPrefix::ALL {
            let id = PrefixedId::new(*p);
            let s = id.to_string();
            assert!(s.starts_with(&format!("{}_", p.as_str())));
            assert_eq!(s.len(), p.as_str().len() + 1 + ENCODED_LEN);
            let back: PrefixedId = s.parse().unwrap();
            assert_eq!(back, id);
        }
    }

    #[test]
    fn new_ids_are_v7_and_time_sortable() {
        let a = PrefixedId::new(IdPrefix::Request);
        std::thread::sleep(std::time::Duration::from_millis(2));
        let b = PrefixedId::new(IdPrefix::Request);
        assert_eq!(a.uuid().get_version_num(), 7);
        assert!(a.to_string() < b.to_string());
    }

    #[test]
    fn max_and_min_values() {
        assert_eq!(encode_base32(0), "0".repeat(26));
        assert_eq!(decode_base32(&encode_base32(u128::MAX)), Some(u128::MAX));
        assert_eq!(decode_base32(&format!("8{}", "0".repeat(25))), None);
    }

    #[test]
    fn parse_errors() {
        assert_eq!(
            "nope".parse::<PrefixedId>(),
            Err(ParseIdError::MissingSeparator)
        );
        assert_eq!(
            "zzz_00000000000000000000000000".parse::<PrefixedId>(),
            Err(ParseIdError::UnknownPrefix)
        );
        assert_eq!(
            "ten_short".parse::<PrefixedId>(),
            Err(ParseIdError::InvalidBody)
        );
        let id = PrefixedId::new(IdPrefix::Tenant).to_string();
        assert_eq!(
            PrefixedId::parse_with(IdPrefix::Session, &id),
            Err(ParseIdError::WrongPrefix { expected: "ses" })
        );
        assert!(PrefixedId::parse_with(IdPrefix::Tenant, &id).is_ok());
    }

    #[test]
    fn serde_as_string() {
        let id = PrefixedId::new(IdPrefix::Job);
        let json = serde_json::to_string(&id).unwrap();
        assert_eq!(json, format!("\"{id}\""));
        let back: PrefixedId = serde_json::from_str(&json).unwrap();
        assert_eq!(back, id);
    }
}
