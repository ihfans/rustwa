//! Media files: what is accepted, where the bytes are, and who may have them.
//!
//! A file goes through [`MediaService::save`], whether a person uploads it or a contact sends it:
//! its type is read from the contents, a malware scanner looks at it when there is one, and the
//! storage quota is checked before anything is written. The database row comes first and the
//! object second, so an object never exists without a row that leads to it.

pub mod files;
mod inspect;
mod link;
mod scan;
mod service;
mod store;

pub use files::{MediaFile, Origin};
pub use inspect::default_name;
pub use link::LinkKey;
pub use scan::Scanner;
pub use service::{Incoming, MediaService, Rejected};
pub use store::{S3, Store};

use rustwa_core::{Error, ErrorCode};

fn conflict(reason: &str) -> Error {
    Error::new(ErrorCode::Conflict).with_details(serde_json::json!({ "reason": reason }))
}
