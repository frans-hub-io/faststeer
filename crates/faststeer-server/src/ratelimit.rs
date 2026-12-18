//! Per-replica token buckets: session creates per principal (`limits.createsPerSecond`,
//! `limits.createsBurst`) and session-token failures per client address and per session id
//! (`limits.tokenFailuresPerMinute`).

use std::collections::HashMap;
use std::sync::Mutex;

use tokio::time::Instant;

/// Most keys a bucket set keeps; full buckets are dropped first when it is reached.
pub const MAX_KEYS: usize = 10_000;

#[derive(Clone, Copy, Debug)]
struct Bucket {
    tokens: f64,
    at: Instant,
}

/// A set of token buckets keyed by string.
#[derive(Debug)]
pub struct Buckets {
    per_second: f64,
    burst: f64,
    map: Mutex<HashMap<String, Bucket>>,
}

impl Buckets {
    /// Buckets refilled at `per_second` up to `burst`.
    pub fn new(per_second: f64, burst: u32) -> Self {
        Self {
            per_second: per_second.max(f64::MIN_POSITIVE),
            burst: f64::from(burst.max(1)),
            map: Mutex::new(HashMap::new()),
        }
    }

    /// `per_minute` events a minute with a burst of the same size.
    pub fn per_minute(per_minute: u32) -> Self {
        Self::new(f64::from(per_minute.max(1)) / 60.0, per_minute)
    }

    fn refill(&self, b: &mut Bucket, now: Instant) {
        let dt = now.saturating_duration_since(b.at).as_secs_f64();
        b.tokens = (b.tokens + dt * self.per_second).min(self.burst);
        b.at = now;
    }

    fn with<R>(&self, key: &str, f: impl FnOnce(&mut Bucket, f64) -> R) -> R {
        let now = Instant::now();
        let mut map = self.map.lock().unwrap_or_else(|e| e.into_inner());
        if map.len() >= MAX_KEYS && !map.contains_key(key) {
            let burst = self.burst;
            let rate = self.per_second;
            map.retain(|_, b| {
                b.tokens + now.saturating_duration_since(b.at).as_secs_f64() * rate < burst
            });
            if map.len() >= MAX_KEYS
                && let Some(k) = map.keys().next().cloned()
            {
                map.remove(&k);
            }
        }
        let b = map.entry(key.to_string()).or_insert(Bucket {
            tokens: self.burst,
            at: now,
        });
        self.refill(b, now);
        f(b, self.per_second)
    }

    fn wait_for_one(tokens: f64, rate: f64) -> u64 {
        let secs = ((1.0 - tokens) / rate).ceil();
        if secs.is_finite() && secs >= 1.0 {
            secs as u64
        } else {
            1
        }
    }

    /// Takes one token; `Err(seconds)` until one is available.
    pub fn take(&self, key: &str) -> Result<(), u64> {
        self.with(key, |b, rate| {
            if b.tokens >= 1.0 {
                b.tokens -= 1.0;
                Ok(())
            } else {
                Err(Self::wait_for_one(b.tokens, rate))
            }
        })
    }

    /// `Some(seconds)` when the bucket is empty, without taking anything.
    pub fn exhausted(&self, key: &str) -> Option<u64> {
        self.with(key, |b, rate| {
            (b.tokens < 1.0).then(|| Self::wait_for_one(b.tokens, rate))
        })
    }

    /// Takes one token if there is one (a failure is recorded even when already limited).
    pub fn spend(&self, key: &str) {
        self.with(key, |b, _| b.tokens = (b.tokens - 1.0).max(0.0));
    }

    /// Returns one token taken by [`Self::take`], up to the burst.
    pub fn give_back(&self, key: &str) {
        self.with(key, |b, _| b.tokens = (b.tokens + 1.0).min(self.burst));
    }

    /// Keys currently held (tests).
    pub fn len(&self) -> usize {
        self.map.lock().map(|m| m.len()).unwrap_or(0)
    }

    /// Whether no key is held.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// The broker's rate limits.
#[derive(Debug)]
pub struct RateLimits {
    /// New sessions per principal.
    pub creates: Buckets,
    /// Session-token failures per client address (`a:<ip>`) and per session id (`s:<id>`).
    pub token_failures: Buckets,
}

impl RateLimits {
    /// From `limits`.
    pub fn new(l: &faststeer_core::config::LimitsConfig) -> Self {
        Self {
            creates: Buckets::new(f64::from(l.creates_per_second), l.creates_burst),
            token_failures: Buckets::per_minute(l.token_failures_per_minute),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[tokio::test(start_paused = true)]
    async fn buckets_refill() {
        let b = Buckets::new(1.0, 2);
        assert!(b.take("a").is_ok());
        assert!(b.take("a").is_ok());
        assert_eq!(b.take("a"), Err(1));
        assert!(b.take("b").is_ok());
        tokio::time::advance(Duration::from_millis(1100)).await;
        assert!(b.take("a").is_ok());
        assert_eq!(b.take("a"), Err(1));
    }

    #[tokio::test(start_paused = true)]
    async fn failures_per_minute() {
        let b = Buckets::per_minute(3);
        for _ in 0..3 {
            assert_eq!(b.exhausted("a:198.51.100.7"), None);
            b.spend("a:198.51.100.7");
        }
        assert_eq!(b.exhausted("a:198.51.100.7"), Some(20));
        tokio::time::advance(Duration::from_secs(20)).await;
        assert_eq!(b.exhausted("a:198.51.100.7"), None);
    }

    #[tokio::test(start_paused = true)]
    async fn key_count_is_bounded() {
        let b = Buckets::new(1.0, 1);
        for i in 0..(MAX_KEYS + 10) {
            let _ = b.take(&format!("k{i}"));
        }
        assert!(b.len() <= MAX_KEYS);
    }
}
