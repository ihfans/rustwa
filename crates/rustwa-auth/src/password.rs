//! Argon2id password hashing (off the async executor, bounded) and the password policy.

use std::sync::Arc;
use std::time::Duration;

use argon2::password_hash::phc::PasswordHash;
use argon2::password_hash::{PasswordHasher as _, PasswordVerifier};
use argon2::{Algorithm, Argon2, Params, Version};
use rustwa_core::{Error, ErrorCode, SecretString};
use sha2::{Digest, Sha256};
use tokio::sync::Semaphore;

/// Memory in KiB, iterations, and lanes. Review yearly; existing hashes are upgraded at login.
const M_COST: u32 = 19 * 1024;
const T_COST: u32 = 2;
const P_COST: u32 = 1;

/// How long a request may wait for a hashing slot before it gets `SERVICE_UNAVAILABLE`.
const SLOT_TIMEOUT: Duration = Duration::from_secs(10);

pub const MIN_PASSWORD_CHARS: usize = 12;
pub const MAX_PASSWORD_CHARS: usize = 128;

/// Sorted 8-byte SHA-256 prefixes, see `data/README.txt`.
static COMMON: &[u8] = include_bytes!("../data/common-passwords.bin");
const COMMON_ENTRY: usize = 8;

fn argon2() -> Result<Argon2<'static>, Error> {
    let params = Params::new(M_COST, T_COST, P_COST, None).map_err(internal)?;
    Ok(Argon2::new(Algorithm::Argon2id, Version::V0x13, params))
}

fn internal(e: impl std::fmt::Display) -> Error {
    Error::internal(format!("password hashing: {e}"))
}

fn hash_blocking(password: &str) -> Result<String, Error> {
    let hash: PasswordHash = argon2()?
        .hash_password(password.as_bytes())
        .map_err(internal)?;
    Ok(hash.to_string())
}

/// Hashes and verifies passwords on the blocking pool with bounded concurrency, so a login burst
/// can exhaust neither memory nor the async workers.
#[derive(Clone)]
pub struct PasswordHasher {
    slots: Arc<Semaphore>,
    /// Hash of a random value with current parameters, verified when an account does not exist.
    dummy: Arc<str>,
}

impl Default for PasswordHasher {
    fn default() -> Self {
        Self::new()
    }
}

/// Result of a verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Verified {
    pub ok: bool,
    /// The stored hash uses outdated parameters.
    pub needs_rehash: bool,
}

impl PasswordHasher {
    pub fn new() -> Self {
        let slots = std::thread::available_parallelism().map_or(2, |n| n.get().clamp(2, 8));
        let secret = rustwa_core::token::generate_token("", 32);
        // Hashing with constant, valid parameters fails only without a system random source,
        // and then no token could be generated either.
        let dummy = hash_blocking(&secret).expect("argon2 parameters are valid");
        Self {
            slots: Arc::new(Semaphore::new(slots)),
            dummy: dummy.into(),
        }
    }

    async fn run<T: Send + 'static>(
        &self,
        f: impl FnOnce() -> Result<T, Error> + Send + 'static,
    ) -> Result<T, Error> {
        let permit = tokio::time::timeout(SLOT_TIMEOUT, self.slots.clone().acquire_owned())
            .await
            .map_err(|_| Error::new(ErrorCode::ServiceUnavailable))?
            .map_err(internal)?;
        tokio::task::spawn_blocking(move || {
            // Released when hashing ends, even if the request was cancelled meanwhile.
            let _permit = permit;
            f()
        })
        .await
        .map_err(internal)?
    }

    pub async fn hash(&self, password: &SecretString) -> Result<String, Error> {
        let password = password.clone();
        self.run(move || hash_blocking(password.expose())).await
    }

    /// Verify against `stored`. Without a stored hash the same work is done on a dummy hash and
    /// the result is always negative.
    pub async fn verify(
        &self,
        password: &SecretString,
        stored: Option<String>,
    ) -> Result<Verified, Error> {
        let password = password.clone();
        let known = stored.is_some();
        let stored = stored.unwrap_or_else(|| self.dummy.to_string());
        self.run(move || {
            let hash = PasswordHash::new(&stored).map_err(internal)?;
            let ok = argon2()?
                .verify_password(password.expose().as_bytes(), &hash)
                .is_ok();
            let current = format!("$m={M_COST},t={T_COST},p={P_COST}$");
            Ok(Verified {
                ok: ok && known,
                needs_rehash: !stored.contains(&current),
            })
        })
        .await
    }
}

/// Why a password was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasswordPolicyError {
    TooShort,
    TooLong,
    Common,
}

impl PasswordPolicyError {
    pub const fn as_str(self) -> &'static str {
        match self {
            PasswordPolicyError::TooShort => "too_short",
            PasswordPolicyError::TooLong => "too_long",
            PasswordPolicyError::Common => "common",
        }
    }
}

impl From<PasswordPolicyError> for Error {
    fn from(e: PasswordPolicyError) -> Self {
        Error::new(ErrorCode::WeakPassword).with_details(serde_json::json!({
            "reason": e.as_str(),
            "min_length": MIN_PASSWORD_CHARS,
            "max_length": MAX_PASSWORD_CHARS,
        }))
    }
}

/// Length and blocklist checks in the spirit of NIST SP 800-63B: no composition rules.
/// `context` holds words an attacker would try first (email, name, workspace).
pub fn check_policy(password: &str, context: &[&str]) -> Result<(), PasswordPolicyError> {
    let chars = password.chars().count();
    if chars < MIN_PASSWORD_CHARS {
        return Err(PasswordPolicyError::TooShort);
    }
    if chars > MAX_PASSWORD_CHARS {
        return Err(PasswordPolicyError::TooLong);
    }
    let lower = password.to_lowercase();
    if is_listed(&lower) || is_padded_common_word(&lower) || is_trivial(&lower) {
        return Err(PasswordPolicyError::Common);
    }
    if context.iter().any(|c| is_mostly(&lower, c)) || is_mostly(&lower, "rustwa") {
        return Err(PasswordPolicyError::Common);
    }
    Ok(())
}

fn is_listed(lower: &str) -> bool {
    let digest = Sha256::digest(lower.as_bytes());
    let key = &digest[..COMMON_ENTRY];
    let (mut lo, mut hi) = (0, COMMON.len() / COMMON_ENTRY);
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        let entry = &COMMON[mid * COMMON_ENTRY..(mid + 1) * COMMON_ENTRY];
        match entry.cmp(key) {
            std::cmp::Ordering::Equal => return true,
            std::cmp::Ordering::Less => lo = mid + 1,
            std::cmp::Ordering::Greater => hi = mid,
        }
    }
    false
}

/// `password1234!`: a listed word padded with up to six digits or symbols.
fn is_padded_common_word(lower: &str) -> bool {
    let core = lower.trim_matches(|c: char| !c.is_alphabetic());
    let padding = lower.chars().count() - core.chars().count();
    (1..=6).contains(&padding) && core.len() >= 5 && is_listed(core)
}

/// Few distinct characters, a repeated short block, or one long ascending/descending run.
fn is_trivial(lower: &str) -> bool {
    let chars: Vec<char> = lower.chars().collect();
    let mut distinct = chars.clone();
    distinct.sort_unstable();
    distinct.dedup();
    if distinct.len() < 5 {
        return true;
    }
    if (1..=4).any(|n| chars.iter().zip(chars.iter().skip(n)).all(|(a, b)| a == b)) {
        return true;
    }
    let step = |a: char, b: char| i64::from(u32::from(b)) - i64::from(u32::from(a));
    let sequential = chars
        .windows(2)
        .filter(|w| matches!(step(w[0], w[1]), 1 | -1))
        .count();
    sequential + 2 >= chars.len()
}

/// The password is little more than `word`: at most six other characters.
fn is_mostly(lower: &str, word: &str) -> bool {
    let word = word.trim().to_lowercase();
    if word.chars().count() < 5 {
        return false;
    }
    let rest = lower.replace(&word, "");
    rest.len() != lower.len() && rest.chars().count() <= 6
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocklist_is_sorted() {
        assert_eq!(COMMON.len() % COMMON_ENTRY, 0);
        let entries: Vec<&[u8]> = COMMON.chunks(COMMON_ENTRY).collect();
        assert!(entries.len() > 30_000);
        assert!(entries.windows(2).all(|w| w[0] < w[1]));
    }

    #[test]
    fn policy() {
        use PasswordPolicyError::*;
        let check = |p: &str| check_policy(p, &["owner@example.com", "Toko Sinar"]);
        assert_eq!(check("short"), Err(TooShort));
        assert_eq!(check(&"x9".repeat(65)), Err(TooLong));
        for p in [
            "qwerty123456",
            "QWERTY123456",
            "Password1234!",
            "aaaaaaaaaaaaaaaa",
            "abcabcabcabcabc",
            "abcdefghijklmnop",
            "owner@example.com1",
            "Toko Sinar 2026",
            "rustwarustwa1",
        ] {
            assert_eq!(check(p), Err(Common), "{p}");
        }
        for p in [
            "correct horse battery staple",
            "kopi pagi di teras rumah",
            "vT9#qLm2!xRz7",
            "ünïcödé pässwörd ok",
        ] {
            assert_eq!(check(p), Ok(()), "{p}");
        }
    }

    #[tokio::test]
    async fn hash_and_verify() {
        let h = PasswordHasher::new();
        let pw = SecretString::from("correct horse battery staple");
        let hash = h.hash(&pw).await.unwrap();
        assert!(
            hash.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"),
            "{hash}"
        );
        let v = h.verify(&pw, Some(hash.clone())).await.unwrap();
        assert!(v.ok && !v.needs_rehash);
        assert!(!h.verify(&"nope".into(), Some(hash)).await.unwrap().ok);
        assert!(!h.verify(&pw, None).await.unwrap().ok);
    }

    #[test]
    fn dummy_hash_costs_the_same_as_a_real_one() {
        let h = PasswordHasher::new();
        assert!(h.dummy.contains("$m=19456,t=2,p=1$"));
    }
}
