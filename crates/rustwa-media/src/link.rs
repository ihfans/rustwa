//! Links that give one file to whoever has them, for a short time.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rustwa_crypto::MacKey;
use time::OffsetDateTime;
use uuid::Uuid;

const PAYLOAD: usize = 16 + 16 + 8;

/// Signs and checks links. What a valid link says was written by this instance.
#[derive(Debug)]
pub struct LinkKey(MacKey);

impl LinkKey {
    pub fn new(key: MacKey) -> Self {
        Self(key)
    }

    pub fn sign(&self, tenant_id: Uuid, media_id: Uuid, expires_at: OffsetDateTime) -> String {
        let mut token = Vec::with_capacity(PAYLOAD + 32);
        token.extend_from_slice(tenant_id.as_bytes());
        token.extend_from_slice(media_id.as_bytes());
        token.extend_from_slice(&expires_at.unix_timestamp().to_be_bytes());
        let tag = self.0.tag(&token);
        token.extend_from_slice(&tag);
        URL_SAFE_NO_PAD.encode(token)
    }

    /// Tenant and file of a link that is genuine and not expired.
    pub fn open(&self, token: &str, now: OffsetDateTime) -> Option<(Uuid, Uuid)> {
        let raw = URL_SAFE_NO_PAD.decode(token).ok()?;
        let (payload, tag) = raw.split_at_checked(PAYLOAD)?;
        if !self.0.verify(payload, tag) {
            return None;
        }
        let expires_at = i64::from_be_bytes(payload[32..].try_into().ok()?);
        (now.unix_timestamp() < expires_at).then_some((
            Uuid::from_slice(&payload[..16]).ok()?,
            Uuid::from_slice(&payload[16..32]).ok()?,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustwa_crypto::MasterKey;
    use time::Duration;

    fn key(b: u8) -> LinkKey {
        let encoded = base64::engine::general_purpose::STANDARD.encode([b; 32]);
        let master = MasterKey::from_base64(encoded.as_bytes()).unwrap();
        LinkKey::new(master.media_link_key())
    }

    #[test]
    fn only_genuine_links_open_and_only_for_a_while() {
        let (tenant, media) = (Uuid::from_u128(1), Uuid::from_u128(2));
        let now = OffsetDateTime::now_utc();
        let token = key(1).sign(tenant, media, now + Duration::minutes(5));
        assert_eq!(key(1).open(&token, now), Some((tenant, media)));
        assert_eq!(key(1).open(&token, now + Duration::minutes(5)), None);
        assert_eq!(key(2).open(&token, now), None);
        assert_eq!(key(1).open("", now), None);
        assert_eq!(key(1).open("not a token", now), None);
        let raw = URL_SAFE_NO_PAD.decode(&token).unwrap();
        for at in 0..raw.len() {
            let mut forged = raw.clone();
            forged[at] ^= 1;
            assert_eq!(key(1).open(&URL_SAFE_NO_PAD.encode(forged), now), None);
        }
    }
}
