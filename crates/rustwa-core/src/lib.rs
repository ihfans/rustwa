//! Tipe dasar RustWa: error dengan kode stabil, ID UUIDv7 berprefiks, pembungkus secret,
//! dan utilitas token. Crate ini sengaja tidak bergantung pada detail HTTP atau database.

pub mod error;
pub mod id;
pub mod secret;
pub mod token;

pub use error::{Error, ErrorCode, Result};
pub use id::{IdPrefix, ParseIdError, PrefixedId, new_uuid};
pub use secret::{SecretBytes, SecretString};

/// Teks atribusi wajib.
pub const ATTRIBUTION: &str = "by:sumberdev (https://sumberdev.com)";

/// Nama produk (nama kerja).
pub const PRODUCT_NAME: &str = "rustwa";
