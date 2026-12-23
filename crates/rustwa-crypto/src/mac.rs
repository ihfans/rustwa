use std::fmt;

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

/// Kunci HMAC-SHA256 beserta ID publiknya. Verifikasi memakai perbandingan constant-time.
pub struct MacKey {
    id: String,
    key: Zeroizing<[u8; 32]>,
}

impl MacKey {
    pub(crate) fn new(id: String, key: Zeroizing<[u8; 32]>) -> Self {
        Self { id, key }
    }

    /// ID kunci (tidak rahasia).
    pub fn id(&self) -> &str {
        &self.id
    }

    fn mac(&self, message: &[u8]) -> Hmac<Sha256> {
        // HMAC menerima kunci dengan panjang berapa pun, jadi ini tidak bisa gagal.
        let mut mac = Hmac::<Sha256>::new_from_slice(self.key.as_slice())
            .expect("HMAC accepts keys of any length");
        mac.update(message);
        mac
    }

    pub fn tag(&self, message: &[u8]) -> [u8; 32] {
        self.mac(message).finalize().into_bytes().into()
    }

    pub fn verify(&self, message: &[u8], tag: &[u8]) -> bool {
        self.mac(message).verify_slice(tag).is_ok()
    }
}

impl fmt::Debug for MacKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MacKey")
            .field("id", &self.id)
            .field("key", &"[REDACTED]")
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verifies_only_the_exact_message_and_key() {
        let k = MacKey::new("a".into(), Zeroizing::new([1; 32]));
        let other = MacKey::new("a".into(), Zeroizing::new([2; 32]));
        let tag = k.tag(b"m");
        assert!(k.verify(b"m", &tag));
        assert!(!k.verify(b"n", &tag));
        assert!(!k.verify(b"m", &tag[..31]));
        assert!(!other.verify(b"m", &tag));
        assert!(format!("{k:?}").contains("REDACTED"));
    }
}
