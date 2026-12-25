use std::fmt;
use std::path::Path;

use base64::Engine as _;
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::{CryptoError, MacKey};

/// Salt HKDF tetap; pemisahan antar kegunaan dilakukan lewat `info`.
const HKDF_SALT: &[u8] = b"rustwa/master-key/hkdf-sha256/v1";
const INFO_KEK: &[u8] = b"rustwa/kek/v1";
const INFO_KEK_ID: &[u8] = b"rustwa/kek-id/v1";
const INFO_AUDIT: &[u8] = b"rustwa/audit-checkpoint/v1";
const INFO_MEDIA_LINK: &[u8] = b"rustwa/media-link/v1";
const INFO_MEDIA_LINK_ID: &[u8] = b"rustwa/media-link-id/v1";
const INFO_AUDIT_ID: &[u8] = b"rustwa/audit-checkpoint-id/v1";

/// Master key 256-bit dari file secret. Tidak pernah dipakai langsung: setiap kegunaan mendapat
/// turunan HKDF-SHA256 dengan label sendiri, sehingga KEK, kunci MAC audit, dan kunci backup
/// (`SHA-256("rustwa-backup-v1" || master)`) saling independen.
pub struct MasterKey(Zeroizing<[u8; 32]>);

impl MasterKey {
    /// Baca file berisi base64 standar dari 32 byte (format `openssl rand -base64 32`).
    /// Izin file diperiksa terpisah oleh `rustwa-config`.
    pub fn from_file(path: &Path) -> Result<Self, CryptoError> {
        let content = Zeroizing::new(std::fs::read(path).map_err(CryptoError::MasterKeyFile)?);
        Self::from_base64(&content)
    }

    pub fn from_base64(encoded: &[u8]) -> Result<Self, CryptoError> {
        let raw = Zeroizing::new(
            base64::engine::general_purpose::STANDARD
                .decode(encoded.trim_ascii())
                .map_err(|_| CryptoError::MasterKeyFormat)?,
        );
        let mut key = Zeroizing::new([0u8; 32]);
        if raw.len() != key.len() {
            return Err(CryptoError::MasterKeyFormat);
        }
        key.copy_from_slice(&raw);
        Ok(Self(key))
    }

    fn derive<const N: usize>(&self, info: &[u8]) -> Zeroizing<[u8; N]> {
        let mut out = Zeroizing::new([0u8; N]);
        Hkdf::<Sha256>::new(Some(HKDF_SALT), self.0.as_slice())
            .expand(info, out.as_mut_slice())
            // Hanya gagal bila N > 255 * 32; semua pemanggil memakai N <= 32.
            .expect("HKDF output length is a small constant");
        out
    }

    pub(crate) fn kek(&self) -> Zeroizing<[u8; 32]> {
        self.derive(INFO_KEK)
    }

    /// Sidik jari KEK yang tidak rahasia (turunan satu arah terpisah).
    pub(crate) fn kek_fingerprint(&self) -> String {
        hex::encode(self.derive::<16>(INFO_KEK_ID).as_slice())
    }

    /// Kunci MAC untuk checkpoint audit.
    pub fn audit_checkpoint_key(&self) -> MacKey {
        MacKey::new(
            hex::encode(self.derive::<16>(INFO_AUDIT_ID).as_slice()),
            self.derive(INFO_AUDIT),
        )
    }

    /// Signs short-lived links to media files.
    pub fn media_link_key(&self) -> MacKey {
        MacKey::new(
            hex::encode(self.derive::<16>(INFO_MEDIA_LINK_ID).as_slice()),
            self.derive(INFO_MEDIA_LINK),
        )
    }
}

impl fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MasterKey([REDACTED])")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::Digest;

    fn master(b: u8) -> MasterKey {
        let encoded = base64::engine::general_purpose::STANDARD.encode([b; 32]);
        MasterKey::from_base64(encoded.as_bytes()).unwrap()
    }

    #[test]
    fn derived_keys_are_separated() {
        let m = master(7);
        let backup = Sha256::new()
            .chain_update(b"rustwa-backup-v1")
            .chain_update([7u8; 32])
            .finalize();
        let kek = m.kek();
        assert_ne!(kek.as_slice(), &backup[..]);
        assert_ne!(kek.as_slice(), &[7u8; 32]);
        assert_ne!(kek.as_slice(), m.derive::<32>(INFO_AUDIT).as_slice());
        assert_ne!(
            m.derive::<32>(INFO_MEDIA_LINK).as_slice(),
            m.derive::<32>(INFO_AUDIT).as_slice()
        );
        assert_ne!(kek.as_slice(), master(8).kek().as_slice());
        assert_eq!(kek.as_slice(), master(7).kek().as_slice());
        assert!(!hex::encode(kek.as_slice()).contains(&m.kek_fingerprint()));
    }

    /// Mengunci derivasi: perubahan tak sengaja membuat semua DEK tersimpan tidak terbaca.
    /// Nilai dihitung independen dengan HMAC-SHA256 (RFC 5869).
    #[test]
    fn derivation_is_stable() {
        assert_eq!(
            hex::encode(master(7).kek().as_slice()),
            "0ee8ed51ffe6a2fe6b17566e8fc0a2ff8300b7a02b1c30fc0d168b308076f103"
        );
        assert_eq!(
            master(7).kek_fingerprint(),
            "c7988693600be11937fd9214f1ff80f5"
        );
    }

    #[test]
    fn rejects_bad_files() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("key");
        assert!(matches!(
            MasterKey::from_file(&path),
            Err(CryptoError::MasterKeyFile(_))
        ));
        std::fs::write(&path, "not base64!").unwrap();
        assert!(matches!(
            MasterKey::from_file(&path),
            Err(CryptoError::MasterKeyFormat)
        ));
        std::fs::write(&path, "c2hvcnQ=").unwrap();
        assert!(matches!(
            MasterKey::from_file(&path),
            Err(CryptoError::MasterKeyFormat)
        ));
        let ok = base64::engine::general_purpose::STANDARD.encode([1u8; 32]);
        std::fs::write(&path, format!("{ok}\n")).unwrap();
        let key = MasterKey::from_file(&path).unwrap();
        assert_eq!(format!("{key:?}"), "MasterKey([REDACTED])");
    }
}
