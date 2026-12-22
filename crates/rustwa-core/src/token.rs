//! Utilitas token rahasia: pembangkitan CSPRNG, hash SHA-256, dan perbandingan constant-time.

use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

/// Jumlah byte acak default untuk token (256 bit).
pub const DEFAULT_TOKEN_BYTES: usize = 32;

/// Membangkitkan token acak `prefix` + hex(`bytes` byte acak) memakai CSPRNG (ChaCha, seed dari OS).
pub fn generate_token(prefix: &str, bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    rand::fill(buf.as_mut_slice());
    let mut out = String::with_capacity(prefix.len() + bytes * 2);
    out.push_str(prefix);
    out.push_str(&hex::encode(&buf));
    out
}

/// Hash SHA-256 dari token. Token berentropi tinggi tidak memerlukan KDF lambat.
pub fn hash_token(token: &str) -> [u8; 32] {
    let digest = Sha256::digest(token.as_bytes());
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Perbandingan constant-time (via `subtle`). Panjang berbeda langsung `false`
/// (panjang hash bukan rahasia).
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

/// Verifikasi token terhadap hash tersimpan secara constant-time.
pub fn verify_token(token: &str, expected_hash: &[u8]) -> bool {
    constant_time_eq(&hash_token(token), expected_hash)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_unique_prefixed_tokens() {
        let a = generate_token("rwsetup_", DEFAULT_TOKEN_BYTES);
        let b = generate_token("rwsetup_", DEFAULT_TOKEN_BYTES);
        assert!(a.starts_with("rwsetup_"));
        assert_eq!(a.len(), "rwsetup_".len() + 64);
        assert_ne!(a, b);
    }

    #[test]
    fn verify_roundtrip() {
        let t = generate_token("x_", 16);
        let h = hash_token(&t);
        assert!(verify_token(&t, &h));
        assert!(!verify_token("x_wrong", &h));
        assert!(!verify_token(&t, &h[..31]));
    }
}
