//! Kebijakan backoff eksponensial dengan jitter.

use std::time::Duration;

use rand::RngExt;

/// Backoff: `base * 2^(attempt-1)`, dibatasi `max`, lalu diberi *equal jitter*
/// (hasil berada di `[d/2, d]`) agar retry massal tidak serempak.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackoffPolicy {
    pub base: Duration,
    pub max: Duration,
    pub jitter: bool,
}

impl Default for BackoffPolicy {
    fn default() -> Self {
        Self {
            base: Duration::from_secs(5),
            max: Duration::from_secs(60 * 60),
            jitter: true,
        }
    }
}

impl BackoffPolicy {
    /// Delay deterministik (tanpa jitter) untuk percobaan ke-`attempt` (mulai 1).
    pub fn base_delay(&self, attempt: u32) -> Duration {
        let exp = attempt.saturating_sub(1).min(30);
        let factor = 1u32 << exp;
        self.base.saturating_mul(factor).min(self.max)
    }

    /// Delay efektif (dengan jitter bila aktif).
    pub fn delay(&self, attempt: u32) -> Duration {
        let d = self.base_delay(attempt);
        if !self.jitter || d.is_zero() {
            return d;
        }
        let half = d / 2;
        let extra_ms = u64::try_from(half.as_millis()).unwrap_or(u64::MAX);
        let jitter = if extra_ms == 0 {
            0
        } else {
            rand::rng().random_range(0..=extra_ms)
        };
        half + Duration::from_millis(jitter)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exponential_and_capped() {
        let p = BackoffPolicy {
            base: Duration::from_secs(2),
            max: Duration::from_secs(60),
            jitter: false,
        };
        assert_eq!(p.base_delay(0), Duration::from_secs(2));
        assert_eq!(p.base_delay(1), Duration::from_secs(2));
        assert_eq!(p.base_delay(2), Duration::from_secs(4));
        assert_eq!(p.base_delay(3), Duration::from_secs(8));
        assert_eq!(p.base_delay(6), Duration::from_secs(60));
        assert_eq!(p.base_delay(u32::MAX), Duration::from_secs(60));
        assert_eq!(p.delay(3), Duration::from_secs(8));
    }

    #[test]
    fn jitter_stays_in_bounds() {
        let p = BackoffPolicy {
            base: Duration::from_secs(1),
            max: Duration::from_secs(3600),
            jitter: true,
        };
        for attempt in 1..12 {
            let d = p.base_delay(attempt);
            for _ in 0..50 {
                let j = p.delay(attempt);
                assert!(
                    j >= d / 2 && j <= d,
                    "attempt {attempt}: {j:?} not in [{:?}, {d:?}]",
                    d / 2
                );
            }
        }
    }

    #[test]
    fn zero_base_means_immediate_retry() {
        let p = BackoffPolicy {
            base: Duration::ZERO,
            max: Duration::from_secs(1),
            jitter: true,
        };
        assert_eq!(p.delay(5), Duration::ZERO);
    }
}
