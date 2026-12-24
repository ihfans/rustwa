//! Signature of a delivery.
//!
//! `X-RustWa-Signature: v1=<hex>`, where `<hex>` is the HMAC-SHA256 of
//! `{timestamp}.{event_id}.{body}` under the secret as it was shown, including `whsec_`. While
//! a rotated secret still counts there are two signatures separated by a comma, one per secret;
//! one match is enough.

use std::time::Duration;

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;

const VERSION: &str = "v1=";

fn mac(secret: &str, timestamp: i64, event_id: &str, body: &[u8]) -> Hmac<Sha256> {
    let mut mac =
        Hmac::<Sha256>::new_from_slice(secret.as_bytes()).expect("HMAC takes keys of any length");
    mac.update(format!("{timestamp}.{event_id}.").as_bytes());
    mac.update(body);
    mac
}

/// Value of the signature header, with one signature per secret.
pub fn sign<'a>(
    secrets: impl IntoIterator<Item = &'a str>,
    timestamp: i64,
    event_id: &str,
    body: &[u8],
) -> String {
    let signatures: Vec<String> = secrets
        .into_iter()
        .map(|secret| {
            let tag = mac(secret, timestamp, event_id, body).finalize();
            format!("{VERSION}{}", hex::encode(tag.into_bytes()))
        })
        .collect();
    signatures.join(",")
}

/// How a receiver checks a delivery: the signature in constant time, and the age of the
/// timestamp in both directions, so that an old delivery cannot be replayed forever. Signatures
/// of unknown versions are ignored.
pub fn verify(
    secret: &str,
    header: &str,
    timestamp: i64,
    event_id: &str,
    body: &[u8],
    now: i64,
    tolerance: Duration,
) -> bool {
    if now.abs_diff(timestamp) > tolerance.as_secs() {
        return false;
    }
    let expected = mac(secret, timestamp, event_id, body);
    header
        .split(',')
        .filter_map(|part| part.trim().strip_prefix(VERSION))
        .filter_map(|tag| hex::decode(tag).ok())
        // `verify_slice` compares in constant time.
        .any(|tag| expected.clone().verify_slice(&tag).is_ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &str = "whsec_000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
    const EVENT: &str = "evt_01JFZ8Y3W1N4V9Q2K7T5M6R0AB";
    const TIME: i64 = 1_766_534_400;
    const BODY: &[u8] = br#"{"id":"evt_01JFZ8Y3W1N4V9Q2K7T5M6R0AB","type":"webhook.test"}"#;
    const MINUTES: Duration = Duration::from_secs(300);

    fn check(header: &str, now: i64) -> bool {
        verify(SECRET, header, TIME, EVENT, BODY, now, MINUTES)
    }

    /// Computed with OpenSSL. Receivers depend on this: it must never change.
    #[test]
    fn fixed_vector() {
        assert_eq!(
            sign([SECRET], TIME, EVENT, BODY),
            "v1=c131532faec90c946596186a01e30ed095774dc2c874a753e4260143cc56fc1f"
        );
    }

    #[test]
    fn verification() {
        let header = sign([SECRET], TIME, EVENT, BODY);
        assert!(check(&header, TIME));
        assert!(check(&header, TIME + 300) && check(&header, TIME - 300));
        assert!(!check(&header, TIME + 301) && !check(&header, TIME - 301));
        assert!(!verify(
            "whsec_x", &header, TIME, EVENT, BODY, TIME, MINUTES
        ));
        assert!(!verify(
            SECRET,
            &header,
            TIME + 1,
            EVENT,
            BODY,
            TIME,
            MINUTES
        ));
        assert!(!verify(SECRET, &header, TIME, "evt_x", BODY, TIME, MINUTES));
        assert!(!verify(SECRET, &header, TIME, EVENT, b"{}", TIME, MINUTES));
        for bad in ["", "v1=", "v1=00", "v1=zz", &header[3..], &header[..60]] {
            assert!(!check(bad, TIME), "{bad}");
        }
        assert!(!check(&header.replace("v1=", "v2="), TIME));
    }

    #[test]
    fn either_secret_is_enough_during_a_rotation() {
        let header = sign(["whsec_new", SECRET], TIME, EVENT, BODY);
        assert_eq!(header.matches("v1=").count(), 2);
        assert!(check(&header, TIME));
        assert!(verify(
            "whsec_new",
            &header,
            TIME,
            EVENT,
            BODY,
            TIME,
            MINUTES
        ));
        assert!(!verify(
            "whsec_old",
            &header,
            TIME,
            EVENT,
            BODY,
            TIME,
            MINUTES
        ));
    }
}
