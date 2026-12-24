//! Outgoing email: message texts (en, id) and SMTP delivery.
//!
//! Messages are plain text. Names in them come from people, so they are never interpreted as
//! markup, and every link points to this instance.

mod message;
mod smtp;

pub use message::{Activity, Email, Message, Notice};
pub use smtp::{MailError, Mailer, SmtpSettings, is_deliverable_address};
