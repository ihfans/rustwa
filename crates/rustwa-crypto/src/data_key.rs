use std::fmt;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use rand::TryRng;
use rand::rngs::SysRng;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{CryptoError, FieldContext};

/// Versi format ciphertext.
pub const FORMAT_V1: u8 = 1;
/// ID algoritma XChaCha20-Poly1305 (nonce acak 192-bit).
pub const ALG_XCHACHA20POLY1305: u8 = 1;

const NONCE_LEN: usize = 24;
const TAG_LEN: usize = 16;
/// versi (1) || algoritma (1) || key_id (16)
const HEADER_LEN: usize = 18;

/// Data encryption key mentah (256-bit). Dihapus dari memori saat di-drop.
#[derive(Clone)]
pub struct Dek(Zeroizing<[u8; 32]>);

impl Dek {
    /// Bangkitkan DEK baru langsung dari RNG sistem operasi.
    pub fn generate() -> Result<Self, CryptoError> {
        let mut key = Zeroizing::new([0u8; 32]);
        fill_random(key.as_mut_slice())?;
        Ok(Self(key))
    }

    pub(crate) fn from_slice(bytes: &[u8]) -> Result<Self, CryptoError> {
        let mut key = Zeroizing::new([0u8; 32]);
        if bytes.len() != key.len() {
            return Err(CryptoError::Malformed);
        }
        key.copy_from_slice(bytes);
        Ok(Self(key))
    }

    pub(crate) fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for Dek {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Dek([REDACTED])")
    }
}

/// DEK beserta identitasnya, siap dipakai mengenkripsi kolom.
///
/// Format ciphertext: `versi (1) || algoritma (1) || key_id (16) || nonce (24) || data || tag (16)`.
#[derive(Clone)]
pub struct DataKey {
    id: Uuid,
    tenant_id: Option<Uuid>,
    dek: Dek,
}

impl DataKey {
    pub fn new(id: Uuid, tenant_id: Option<Uuid>, dek: Dek) -> Self {
        Self { id, tenant_id, dek }
    }

    pub fn id(&self) -> Uuid {
        self.id
    }

    pub fn tenant_id(&self) -> Option<Uuid> {
        self.tenant_id
    }

    /// Enkripsi satu nilai untuk lokasi `context`.
    pub fn encrypt(
        &self,
        context: &FieldContext<'_>,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        if context.tenant_id != self.tenant_id {
            return Err(CryptoError::ScopeMismatch);
        }
        let mut out = Vec::with_capacity(HEADER_LEN + NONCE_LEN + plaintext.len() + TAG_LEN);
        out.push(FORMAT_V1);
        out.push(ALG_XCHACHA20POLY1305);
        out.extend_from_slice(self.id.as_bytes());
        let aad = context.to_aad(&out);
        seal(self.dek.as_bytes(), &aad, plaintext, &mut out)?;
        Ok(out)
    }

    /// Dekripsi satu nilai. Konteks harus sama persis dengan saat enkripsi.
    pub fn decrypt(
        &self,
        context: &FieldContext<'_>,
        ciphertext: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        let key_id = key_id_of(ciphertext)?;
        if key_id != self.id {
            return Err(CryptoError::WrongKeyId(key_id));
        }
        if context.tenant_id != self.tenant_id {
            return Err(CryptoError::ScopeMismatch);
        }
        let (header, body) = ciphertext.split_at(HEADER_LEN);
        open(self.dek.as_bytes(), &context.to_aad(header), body)
    }
}

impl fmt::Debug for DataKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DataKey")
            .field("id", &self.id)
            .field("tenant_id", &self.tenant_id)
            .field("dek", &self.dek)
            .finish()
    }
}

/// Baca `key_id` dari ciphertext (belum terautentikasi; hanya untuk memilih kunci).
pub fn key_id_of(ciphertext: &[u8]) -> Result<Uuid, CryptoError> {
    match ciphertext {
        [] => return Err(CryptoError::Malformed),
        [v, ..] if *v != FORMAT_V1 => return Err(CryptoError::UnsupportedVersion(*v)),
        [_, a, ..] if *a != ALG_XCHACHA20POLY1305 => {
            return Err(CryptoError::UnsupportedAlgorithm(*a));
        }
        _ => {}
    }
    if ciphertext.len() < HEADER_LEN + NONCE_LEN + TAG_LEN {
        return Err(CryptoError::Malformed);
    }
    Uuid::from_slice(&ciphertext[2..HEADER_LEN]).map_err(|_| CryptoError::Malformed)
}

/// Tambahkan `nonce || ciphertext || tag` ke `out`.
pub(crate) fn seal(
    key: &[u8; 32],
    aad: &[u8],
    plaintext: &[u8],
    out: &mut Vec<u8>,
) -> Result<(), CryptoError> {
    let mut nonce = [0u8; NONCE_LEN];
    fill_random(&mut nonce)?;
    let sealed = XChaCha20Poly1305::new(key.into())
        .encrypt(
            &XNonce::from(nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| CryptoError::Encrypt)?;
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&sealed);
    Ok(())
}

/// Buka `nonce || ciphertext || tag`.
pub(crate) fn open(
    key: &[u8; 32],
    aad: &[u8],
    body: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let (nonce, sealed) = body
        .split_first_chunk::<NONCE_LEN>()
        .ok_or(CryptoError::Malformed)?;
    XChaCha20Poly1305::new(key.into())
        .decrypt(&XNonce::from(*nonce), Payload { msg: sealed, aad })
        .map(Zeroizing::new)
        .map_err(|_| CryptoError::Decrypt)
}

fn fill_random(buf: &mut [u8]) -> Result<(), CryptoError> {
    SysRng.try_fill_bytes(buf).map_err(|_| CryptoError::Random)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx(tenant: Option<Uuid>, record_id: Uuid) -> FieldContext<'static> {
        FieldContext {
            tenant_id: tenant,
            table: "webhook_endpoints",
            column: "secret",
            record_id,
        }
    }

    fn key(tenant: Option<Uuid>) -> DataKey {
        DataKey::new(Uuid::now_v7(), tenant, Dek::generate().unwrap())
    }

    #[test]
    fn round_trip_with_random_nonce() {
        let tenant = Some(Uuid::now_v7());
        let k = key(tenant);
        let c = ctx(tenant, Uuid::now_v7());
        for plain in [&b""[..], b"hunter2", &[7u8; 5000]] {
            let a = k.encrypt(&c, plain).unwrap();
            let b = k.encrypt(&c, plain).unwrap();
            assert_ne!(a, b);
            assert_eq!(key_id_of(&a).unwrap(), k.id());
            assert_eq!(k.decrypt(&c, &a).unwrap().as_slice(), plain);
        }
    }

    #[test]
    fn wrong_aad_fails_for_every_component() {
        let tenant = Some(Uuid::now_v7());
        let k = key(tenant);
        let good = ctx(tenant, Uuid::now_v7());
        let ct = k.encrypt(&good, b"secret").unwrap();
        let wrong = [
            FieldContext {
                table: "other",
                ..good
            },
            FieldContext {
                column: "other",
                ..good
            },
            FieldContext {
                record_id: Uuid::now_v7(),
                ..good
            },
            // Pergeseran batas antar bagian tidak boleh menghasilkan AAD yang sama.
            FieldContext {
                table: "webhook_endpointss",
                column: "ecret",
                ..good
            },
        ];
        for c in wrong {
            assert!(matches!(k.decrypt(&c, &ct), Err(CryptoError::Decrypt)));
        }
        // Tenant diikat oleh AAD juga, bukan hanya oleh pemeriksaan pemilik kunci.
        let other = Some(Uuid::now_v7());
        let relabelled = DataKey::new(k.id(), other, k.dek.clone());
        let moved = FieldContext {
            tenant_id: other,
            ..good
        };
        assert!(matches!(
            relabelled.decrypt(&moved, &ct),
            Err(CryptoError::Decrypt)
        ));
        assert!(matches!(
            k.decrypt(&moved, &ct),
            Err(CryptoError::ScopeMismatch)
        ));
        assert!(matches!(
            k.encrypt(&moved, b"x"),
            Err(CryptoError::ScopeMismatch)
        ));
    }

    #[test]
    fn wrong_key_fails() {
        let k = key(None);
        let c = ctx(None, Uuid::now_v7());
        let ct = k.encrypt(&c, b"secret").unwrap();
        assert!(
            matches!(key(None).decrypt(&c, &ct), Err(CryptoError::WrongKeyId(id)) if id == k.id())
        );
        let same_id = DataKey::new(k.id(), None, Dek::generate().unwrap());
        assert!(matches!(
            same_id.decrypt(&c, &ct),
            Err(CryptoError::Decrypt)
        ));
    }

    #[test]
    fn every_flipped_byte_and_truncation_is_rejected() {
        let k = key(None);
        let c = ctx(None, Uuid::now_v7());
        let ct = k.encrypt(&c, b"secret").unwrap();
        for i in 0..ct.len() {
            let mut bad = ct.clone();
            bad[i] ^= 1;
            assert!(k.decrypt(&c, &bad).is_err(), "byte {i}");
            assert!(k.decrypt(&c, &ct[..i]).is_err(), "length {i}");
        }
        let mut longer = ct;
        longer.push(0);
        assert!(k.decrypt(&c, &longer).is_err());
    }

    #[test]
    fn debug_does_not_leak() {
        let k = DataKey::new(Uuid::nil(), None, Dek::from_slice(&[0xAB; 32]).unwrap());
        let out = format!("{k:?}");
        assert!(out.contains("REDACTED"));
        assert!(!out.contains("171") && !out.to_lowercase().contains("abab"));
    }
}
