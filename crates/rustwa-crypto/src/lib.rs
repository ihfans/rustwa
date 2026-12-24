//! Envelope encryption RustWa (lihat `docs/adr/0004-key-hierarchy-envelope-encryption.md`).
//!
//! ```text
//! master key (file) --HKDF--> KEK --wrap--> DEK per tenant --AEAD--> data kolom
//!                   \-HKDF--> kunci MAC checkpoint audit
//! ```
//!
//! Crate ini murni kriptografi: tidak mengenal database, HTTP, maupun konfigurasi.
//! `rustwa-storage` bergantung pada crate ini (menyimpan DEK terbungkus dan checkpoint),
//! tidak pernah sebaliknya, sehingga kode kripto bisa direview dan diuji tersendiri.

mod aad;
mod data_key;
mod error;
mod kms;
mod mac;
mod root_key;

pub use aad::FieldContext;
pub use data_key::{ALG_XCHACHA20POLY1305, DataKey, Dek, FORMAT_V1, key_id_of};
pub use error::CryptoError;
pub use kms::{FILE_PROVIDER, FileKms, KeyManagementProvider, KeyRing, KmsFuture, WrapContext};
pub use mac::MacKey;
pub use root_key::MasterKey;

/// Nama algoritma DEK yang disimpan di kolom `encryption_keys.algorithm`.
pub const DEK_ALGORITHM: &str = "xchacha20poly1305";
