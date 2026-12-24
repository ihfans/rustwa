use std::fmt;
use std::future::Future;
use std::path::Path;
use std::pin::Pin;

use uuid::Uuid;
use zeroize::Zeroizing;

use crate::aad::AadBuilder;
use crate::data_key::{ALG_XCHACHA20POLY1305, FORMAT_V1, open, seal};
use crate::{CryptoError, Dek, MasterKey};

/// Nama provider untuk kolom `encryption_keys.kms_provider`.
pub const FILE_PROVIDER: &str = "file";

/// Future yang dikembalikan provider (trait tetap `dyn`-compatible untuk KMS jaringan).
pub type KmsFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, CryptoError>> + Send + 'a>>;

/// Identitas DEK yang diikat ke hasil wrap, sehingga DEK terbungkus tidak bisa ditukar antar baris.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WrapContext<'a> {
    pub key_id: Uuid,
    pub tenant_id: Option<Uuid>,
    pub purpose: &'a str,
    pub version: i32,
}

/// Pemegang KEK. KEK sendiri tidak pernah keluar dari provider.
pub trait KeyManagementProvider: Send + Sync {
    /// Jenis provider, mis. `file`.
    fn provider(&self) -> &'static str;
    /// Referensi KEK yang tidak rahasia dan berubah bila KEK berganti.
    fn key_ref(&self) -> &str;
    /// Whether [`Self::unwrap`] can open keys wrapped by this KEK. Only a [`KeyRing`] opens more
    /// than its own.
    fn can_unwrap(&self, provider: &str, key_ref: &str) -> bool {
        self.provider() == provider && self.key_ref() == key_ref
    }
    fn wrap<'a>(&'a self, dek: &'a Dek, context: WrapContext<'a>) -> KmsFuture<'a, Vec<u8>>;
    fn unwrap<'a>(&'a self, wrapped: &'a [u8], context: WrapContext<'a>) -> KmsFuture<'a, Dek>;
}

/// KMS berbasis file master key (self-host).
///
/// Format DEK terbungkus: `versi (1) || algoritma (1) || nonce (24) || DEK terenkripsi || tag (16)`.
pub struct FileKms {
    kek: Zeroizing<[u8; 32]>,
    key_ref: String,
}

impl FileKms {
    pub fn new(master: &MasterKey) -> Self {
        Self {
            kek: master.kek(),
            key_ref: master.kek_fingerprint(),
        }
    }

    pub fn from_file(path: &Path) -> Result<Self, CryptoError> {
        Ok(Self::new(&MasterKey::from_file(path)?))
    }

    fn aad(&self, header: &[u8], c: WrapContext<'_>) -> Vec<u8> {
        let mut aad = AadBuilder::new(b"rustwa/dek-wrap/v1");
        aad.bytes(header);
        aad.bytes(self.key_ref.as_bytes());
        aad.bytes(c.key_id.as_bytes());
        aad.tenant(c.tenant_id);
        aad.bytes(c.purpose.as_bytes());
        aad.bytes(&c.version.to_be_bytes());
        aad.finish()
    }

    fn wrap_sync(&self, dek: &Dek, context: WrapContext<'_>) -> Result<Vec<u8>, CryptoError> {
        let mut out = vec![FORMAT_V1, ALG_XCHACHA20POLY1305];
        let aad = self.aad(&out, context);
        seal(&self.kek, &aad, dek.as_bytes(), &mut out)?;
        Ok(out)
    }

    fn unwrap_sync(&self, wrapped: &[u8], context: WrapContext<'_>) -> Result<Dek, CryptoError> {
        let (header, body) = wrapped
            .split_first_chunk::<2>()
            .ok_or(CryptoError::Malformed)?;
        match *header {
            [FORMAT_V1, ALG_XCHACHA20POLY1305] => {}
            [FORMAT_V1, alg] => return Err(CryptoError::UnsupportedAlgorithm(alg)),
            [version, _] => return Err(CryptoError::UnsupportedVersion(version)),
        }
        Dek::from_slice(&open(&self.kek, &self.aad(header, context), body)?)
    }
}

impl KeyManagementProvider for FileKms {
    fn provider(&self) -> &'static str {
        FILE_PROVIDER
    }

    fn key_ref(&self) -> &str {
        &self.key_ref
    }

    fn wrap<'a>(&'a self, dek: &'a Dek, context: WrapContext<'a>) -> KmsFuture<'a, Vec<u8>> {
        Box::pin(async move { self.wrap_sync(dek, context) })
    }

    fn unwrap<'a>(&'a self, wrapped: &'a [u8], context: WrapContext<'a>) -> KmsFuture<'a, Dek> {
        Box::pin(async move { self.unwrap_sync(wrapped, context) })
    }
}

impl fmt::Debug for FileKms {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FileKms")
            .field("key_ref", &self.key_ref)
            .field("kek", &"[REDACTED]")
            .finish()
    }
}

/// The current KEK plus a second one that only opens keys, for changing the master key while
/// servers run. New and rewrapped keys always use the current KEK.
pub struct KeyRing {
    current: Box<dyn KeyManagementProvider>,
    secondary: Box<dyn KeyManagementProvider>,
}

impl KeyRing {
    pub fn new(
        current: impl KeyManagementProvider + 'static,
        secondary: impl KeyManagementProvider + 'static,
    ) -> Self {
        Self {
            current: Box::new(current),
            secondary: Box::new(secondary),
        }
    }
}

impl KeyManagementProvider for KeyRing {
    fn provider(&self) -> &'static str {
        self.current.provider()
    }

    fn key_ref(&self) -> &str {
        self.current.key_ref()
    }

    fn can_unwrap(&self, provider: &str, key_ref: &str) -> bool {
        self.current.can_unwrap(provider, key_ref) || self.secondary.can_unwrap(provider, key_ref)
    }

    fn wrap<'a>(&'a self, dek: &'a Dek, context: WrapContext<'a>) -> KmsFuture<'a, Vec<u8>> {
        self.current.wrap(dek, context)
    }

    /// The wrapped form does not name its KEK, but it is authenticated: the wrong KEK fails.
    fn unwrap<'a>(&'a self, wrapped: &'a [u8], context: WrapContext<'a>) -> KmsFuture<'a, Dek> {
        Box::pin(async move {
            match self.current.unwrap(wrapped, context).await {
                Err(CryptoError::Decrypt) => self.secondary.unwrap(wrapped, context).await,
                result => result,
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;

    fn kms(b: u8) -> FileKms {
        let encoded = base64::engine::general_purpose::STANDARD.encode([b; 32]);
        FileKms::new(&MasterKey::from_base64(encoded.as_bytes()).unwrap())
    }

    fn ctx() -> WrapContext<'static> {
        WrapContext {
            key_id: Uuid::now_v7(),
            tenant_id: Some(Uuid::now_v7()),
            purpose: "data",
            version: 1,
        }
    }

    #[tokio::test]
    async fn wrap_round_trip_and_rewrap_keep_the_dek() {
        let (old, new) = (kms(1), kms(2));
        assert_ne!(old.key_ref(), new.key_ref());
        let (dek, c) = (Dek::generate().unwrap(), ctx());
        let wrapped = old.wrap(&dek, c).await.unwrap();
        let opened = old.unwrap(&wrapped, c).await.unwrap();
        let rewrapped = new.wrap(&opened, c).await.unwrap();
        assert_eq!(
            new.unwrap(&rewrapped, c).await.unwrap().as_bytes(),
            dek.as_bytes()
        );
        assert!(matches!(
            old.unwrap(&rewrapped, c).await,
            Err(CryptoError::Decrypt)
        ));
        assert!(!format!("{old:?}").contains(&hex::encode(old.kek.as_slice())));
    }

    #[tokio::test]
    async fn key_ring_opens_both_and_wraps_with_the_current_key() {
        let c = ctx();
        let dek = Dek::generate().unwrap();
        let ring = KeyRing::new(kms(2), kms(1));
        assert_eq!(ring.key_ref(), kms(2).key_ref());
        for b in [1, 2, 3] {
            let one = kms(b);
            let wrapped = one.wrap(&dek, c).await.unwrap();
            assert_eq!(ring.can_unwrap(FILE_PROVIDER, one.key_ref()), b != 3);
            assert_eq!(ring.unwrap(&wrapped, c).await.is_ok(), b != 3);
        }
        assert!(!ring.can_unwrap("other", kms(1).key_ref()));
        let wrapped = ring.wrap(&dek, c).await.unwrap();
        assert!(kms(2).unwrap(&wrapped, c).await.is_ok());
        assert!(kms(1).unwrap(&wrapped, c).await.is_err());
    }

    #[tokio::test]
    async fn wrapped_dek_is_bound_to_its_row_and_rejects_tampering() {
        let (k, c) = (kms(1), ctx());
        let wrapped = k.wrap(&Dek::generate().unwrap(), c).await.unwrap();
        for bad in [
            WrapContext {
                key_id: Uuid::now_v7(),
                ..c
            },
            WrapContext {
                tenant_id: None,
                ..c
            },
            WrapContext {
                purpose: "other",
                ..c
            },
            WrapContext { version: 2, ..c },
        ] {
            assert!(matches!(
                k.unwrap(&wrapped, bad).await,
                Err(CryptoError::Decrypt)
            ));
        }
        for i in 0..wrapped.len() {
            let mut bad = wrapped.clone();
            bad[i] ^= 1;
            assert!(k.unwrap(&bad, c).await.is_err(), "byte {i}");
            assert!(k.unwrap(&wrapped[..i], c).await.is_err(), "length {i}");
        }
    }
}
