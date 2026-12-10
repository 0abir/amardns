// Copyright (c) 2026 AmarDNS Contributors.
// SPDX-License-Identifier: MIT
//
// src/security/rate_limit.rs
//
// Z+ Security Rate Limiter — Two-Level Composite-Identity Token Bucket
// =====================================================================
//
// Design:
//   • Identity = (IpAddr, Option<device_id>). Each distinct device/client ID
//     behind the same IP gets its OWN per-identity bucket, preventing a single
//     client from being unfairly capped by noisy neighbours sharing its IP.
//
//   • Two-level enforcement (BOTH must pass):
//       1. Per-identity bucket   — 60 tokens cap, 20 tok/s refill  (individual client)
//       2. Per-IP ceiling bucket — 500 tokens cap, 200 tok/s refill (entire IP/NAT)
//     A request is denied if either bucket is exhausted.
//
//   • Only loopback is exempt. LAN and proxy-addressed clients share the same bounds.
//
//   • Fixed admission limits per shard and periodic pruning of idle buckets.
//
//   • Thread-safe via `parking_lot::Mutex` (no poisoning, faster than std::Mutex).
//
// Public API:
//   RateLimiter::new(identity_cap, identity_refill, ip_cap, ip_refill) -> Self
//   .check(&self, ip: IpAddr) -> bool                              (IP-only identity)
//   .check_with_identity(&self, ip: IpAddr, device_id: Option<&str>) -> bool
//   .get_soft_limit_hits(&self) -> u64
//   .get_blocked_count(&self) -> u64

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use parking_lot::Mutex;

// ── Internal key type ──────────────────────────────────────────────────────────

/// Composite key: (IP address, optional device/client identifier).
/// Using `String` so we can own arbitrary client IDs without lifetime gymnastics.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct IdentityKey {
    ip: IpAddr,
    /// `None`  =>  no device ID provided; the key degenerates to IP-only.
    device_id: Option<String>,
}

/// Normalize client-supplied labels before using them in rate limits or telemetry.
pub fn device_label(value: &str) -> Option<&str> {
    let value = value.trim();
    if value.is_empty() || value.chars().any(char::is_control) {
        return None;
    }
    Some(&value[..value.floor_char_boundary(64)])
}

impl IdentityKey {
    #[inline]
    fn new(ip: IpAddr, device_id: Option<&str>) -> Self {
        Self {
            ip: ip.to_canonical(),
            device_id: device_id.and_then(device_label).map(str::to_owned),
        }
    }
}

// ── Single token bucket ────────────────────────────────────────────────────────

/// A refilling token bucket updated lazily on each access.
#[derive(Debug)]
struct TokenBucket {
    /// Current token level (fractional).
    tokens: f64,
    /// Wall-clock instant of the last token-count update.
    last_refill: Instant,
    /// Maximum token level (burst capacity).
    capacity: f64,
    /// Token refill rate in tokens per second.
    refill_rate: f64,
}

impl TokenBucket {
    fn new(capacity: f64, refill_rate: f64) -> Self {
        Self {
            tokens: capacity,
            last_refill: Instant::now(),
            capacity,
            refill_rate,
        }
    }

    /// Lazily refills the bucket based on elapsed time, then attempts to consume
    /// one token.  Returns `true` if a token was available, `false` if exhausted.
    fn try_consume(&mut self, now: Instant) -> bool {
        let elapsed = now.duration_since(self.last_refill).as_secs_f64();
        self.tokens = (self.tokens + elapsed * self.refill_rate).min(self.capacity);
        self.last_refill = now.max(self.last_refill);

        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }

    /// Returns the wall-clock time of the last access (used for pruning).
    #[inline]
    fn last_seen(&self) -> Instant {
        self.last_refill
    }
}

// ── Rate-limiter configuration ─────────────────────────────────────────────────

/// Builder/configuration value for [`RateLimiter`].
#[derive(Debug, Clone, Copy)]
pub struct RateLimitConfig {
    /// Max burst tokens for a single composite identity.
    pub identity_capacity: f64,
    /// Refill rate (tokens/s) for a single composite identity.
    pub identity_refill: f64,
    /// Max burst tokens shared across all identities from the same IP.
    pub ip_ceiling_capacity: f64,
    /// Refill rate (tokens/s) for the per-IP ceiling bucket.
    pub ip_ceiling_refill: f64,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            identity_capacity: 60.0,
            identity_refill: 20.0,
            ip_ceiling_capacity: 500.0,
            ip_ceiling_refill: 200.0,
        }
    }
}

// ── Inner maps (held behind a Mutex each) ─────────────────────────────────────

struct IdentityMap {
    buckets: HashMap<IdentityKey, TokenBucket>,
}

struct IpCeilingMap {
    buckets: HashMap<IpAddr, TokenBucket>,
}

const STRIPE_COUNT: usize = 32;
// Fixed per-shard limits bound retained client strings and hash table allocation.
const MAX_IDENTITIES_PER_STRIPE: usize = 512;
const MAX_IPS_PER_STRIPE: usize = 256;

#[inline]
fn stripe_for_identity(key: &IdentityKey) -> usize {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    key.hash(&mut hasher);
    (hasher.finish() as usize) % STRIPE_COUNT
}

#[inline]
fn stripe_for_ip(ip: IpAddr) -> usize {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    ip.hash(&mut hasher);
    (hasher.finish() as usize) % STRIPE_COUNT
}

// ── Public RateLimiter ─────────────────────────────────────────────────────────

/// Two-level composite-identity token-bucket rate limiter.
///
/// Thread-safe via 32-way striped [`parking_lot::Mutex`] partitions to eliminate lock contention.
pub struct RateLimiter {
    config: RateLimitConfig,

    /// 32-way striped Per-identity (IP + device_id) buckets.
    identity_stripes: [Mutex<IdentityMap>; STRIPE_COUNT],

    /// 32-way striped Per-IP ceiling buckets (shared by all identities from that IP).
    ip_ceiling_stripes: [Mutex<IpCeilingMap>; STRIPE_COUNT],

    /// Counter: requests that were explicitly *blocked* (returned `false`).
    blocked_count: AtomicU64,

    /// Counter: requests where the per-identity bucket was exhausted.
    /// Incremented even if the request was ultimately blocked by the ceiling.
    soft_limit_hits: AtomicU64,
}

impl RateLimiter {
    // ── Construction ──────────────────────────────────────────────────────────

    /// Create a new `RateLimiter` with explicit capacity/refill parameters.
    pub fn new(
        identity_capacity: f64,
        identity_refill: f64,
        ip_ceiling_capacity: f64,
        ip_ceiling_refill: f64,
    ) -> Self {
        Self {
            config: RateLimitConfig {
                identity_capacity,
                identity_refill,
                ip_ceiling_capacity,
                ip_ceiling_refill,
            },
            identity_stripes: std::array::from_fn(|_| {
                Mutex::new(IdentityMap {
                    buckets: HashMap::new(),
                })
            }),
            ip_ceiling_stripes: std::array::from_fn(|_| {
                Mutex::new(IpCeilingMap {
                    buckets: HashMap::new(),
                })
            }),
            blocked_count: AtomicU64::new(0),
            soft_limit_hits: AtomicU64::new(0),
        }
    }

    /// Convenience constructor from a [`RateLimitConfig`].
    #[allow(dead_code)]
    pub fn from_config(cfg: RateLimitConfig) -> Self {
        Self::new(
            cfg.identity_capacity,
            cfg.identity_refill,
            cfg.ip_ceiling_capacity,
            cfg.ip_ceiling_refill,
        )
    }

    // ── Public check API ──────────────────────────────────────────────────────

    /// Backward-compatible check keyed solely on IP (no device identifier).
    ///
    /// Equivalent to `check_with_identity(ip, None)`.
    #[inline]
    #[allow(dead_code)]
    pub fn check(&self, ip: IpAddr) -> bool {
        self.check_with_identity(ip, None)
    }

    /// Full composite-identity check.
    ///
    /// Returns `true` if both the per-identity and per-IP ceiling buckets have
    /// at least one token; `false` (and increments [`blocked_count`]) otherwise.
    /// Loopback clients are exempt.
    pub fn check_with_identity(&self, ip: IpAddr, device_id: Option<&str>) -> bool {
        // Do not create buckets for local process calls.
        if is_exempt(ip) {
            return true;
        }

        let now = Instant::now();
        let cfg = &self.config;
        let ip = ip.to_canonical();
        let ceiling_ok = {
            let mut stripe = self.ip_ceiling_stripes[stripe_for_ip(ip)].lock();
            if stripe.buckets.len() >= MAX_IPS_PER_STRIPE && !stripe.buckets.contains_key(&ip) {
                false
            } else {
                stripe
                    .buckets
                    .entry(ip)
                    .or_insert_with(|| {
                        TokenBucket::new(cfg.ip_ceiling_capacity, cfg.ip_ceiling_refill)
                    })
                    .try_consume(now)
            }
        };
        if !ceiling_ok {
            self.blocked_count.fetch_add(1, Ordering::Relaxed);
            return false;
        }

        let key = IdentityKey::new(ip, device_id);
        let mut stripe = self.identity_stripes[stripe_for_identity(&key)].lock();
        let allowed = if stripe.buckets.len() >= MAX_IDENTITIES_PER_STRIPE
            && !stripe.buckets.contains_key(&key)
        {
            false
        } else {
            stripe
                .buckets
                .entry(key)
                .or_insert_with(|| TokenBucket::new(cfg.identity_capacity, cfg.identity_refill))
                .try_consume(now)
        };
        if !allowed {
            self.soft_limit_hits.fetch_add(1, Ordering::Relaxed);
            self.blocked_count.fetch_add(1, Ordering::Relaxed);
        }

        allowed
    }

    // ── Metrics ───────────────────────────────────────────────────────────────

    /// Returns the number of times a request exceeded the per-identity quota.
    pub fn get_soft_limit_hits(&self) -> u64 {
        self.soft_limit_hits.load(Ordering::Relaxed)
    }

    /// Returns the total number of requests that were **denied** (returned `false`).
    pub fn get_blocked_count(&self) -> u64 {
        self.blocked_count.load(Ordering::Relaxed)
    }

    /// Prunes token buckets across all 32 partitions that have not been accessed in the last 60 seconds.
    pub fn prune_idle(&self) {
        let now = Instant::now();
        for stripe in &self.identity_stripes {
            let mut map = stripe.lock();
            map.buckets
                .retain(|_, b| now.duration_since(b.last_seen()).as_secs() < 60);
        }
        for stripe in &self.ip_ceiling_stripes {
            let mut map = stripe.lock();
            map.buckets
                .retain(|_, b| now.duration_since(b.last_seen()).as_secs() < 60);
        }
    }

    /// Clears all rate-limiter buckets across all 32 partitions to immediately release memory during pressure.
    pub fn clear(&self) {
        for stripe in &self.identity_stripes {
            stripe.lock().buckets = HashMap::new();
        }
        for stripe in &self.ip_ceiling_stripes {
            stripe.lock().buckets = HashMap::new();
        }
    }
}

/// Local processes are exempt. Treat private networks like any other client network.
#[inline]
pub fn is_exempt(ip: IpAddr) -> bool {
    ip.to_canonical().is_loopback()
}

// ── Unit tests ─────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    // ── Helpers ───────────────────────────────────────────────────────────────

    fn public_ip(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(a, b, c, d))
    }

    /// Limiter with zero refill so tokens are NOT replenished between calls.
    fn tight_limiter(identity_cap: f64, ip_cap: f64) -> RateLimiter {
        RateLimiter::new(identity_cap, 0.0, ip_cap, 0.0)
    }

    // ── Exemption tests ───────────────────────────────────────────────────────

    #[test]
    fn only_loopback_ips_are_exempt() {
        let limiter = tight_limiter(1.0, 1.0);
        for ip in ["127.0.0.1", "::1", "::ffff:127.0.0.1"] {
            let ip = ip.parse().unwrap();
            assert!(limiter.check(ip));
            assert!(limiter.check(ip));
        }
        for ip in [
            "192.168.1.100",
            "10.1.2.3",
            "172.16.0.1",
            "169.254.1.2",
            "fdaa::1",
            "fc00::1",
            "fe80::1",
        ] {
            let ip = ip.parse().unwrap();
            assert!(limiter.check(ip));
            assert!(!limiter.check(ip));
        }
    }

    #[test]
    fn identity_labels_are_bounded_on_utf8_boundaries() {
        let label = format!("{}é", "x".repeat(63));
        assert_eq!(device_label(&label).unwrap().len(), 63);
        assert_eq!(device_label("  phone  "), Some("phone"));
        assert_eq!(device_label("laptop\nphone"), None);
        assert_eq!(device_label("   "), None);
        let limiter = tight_limiter(2.0, 1.0);
        let ip = "192.0.2.100".parse().unwrap();
        assert!(limiter.check_with_identity(ip, Some(&label)));
        assert!(!limiter.check_with_identity(ip, Some("another")));
        assert_eq!(
            limiter
                .identity_stripes
                .iter()
                .map(|s| s.lock().buckets.len())
                .sum::<usize>(),
            1
        );
    }

    #[test]
    fn non_private_ips_outside_rfc1918_are_not_exempt() {
        // 172.15.x is NOT in the 172.16-31.x range -> public -> must be rate-limited.
        let limiter = tight_limiter(1.0, 10.0);
        let ip = IpAddr::V4(Ipv4Addr::new(172, 15, 0, 1));

        assert!(limiter.check(ip)); // first call consumes the 1 token
        assert!(!limiter.check(ip)); // second call: no tokens left -> blocked
        assert_eq!(limiter.get_blocked_count(), 1);
    }

    #[test]
    fn test_ipv4_mapped_ipv6_exemption_and_identity_parity() {
        let limiter = tight_limiter(1.0, 1.0);
        // IPv4-mapped addresses share a canonical identity.
        let mapped_private: IpAddr = "::ffff:172.16.65.82".parse().unwrap();
        let mapped_loopback: IpAddr = "::ffff:127.0.0.1".parse().unwrap();
        assert!(limiter.check(mapped_private));
        assert!(limiter.check(mapped_loopback));
        assert_eq!(limiter.get_blocked_count(), 0);

        // Identity key equality between IPv4 and IPv4-mapped IPv6
        let v4: IpAddr = "103.187.94.29".parse().unwrap();
        let mapped_v4: IpAddr = "::ffff:103.187.94.29".parse().unwrap();
        let k1 = IdentityKey::new(v4, Some("dev-1"));
        let k2 = IdentityKey::new(mapped_v4, Some("dev-1"));
        assert_eq!(k1, k2);
    }

    // ── Per-identity enforcement ──────────────────────────────────────────────

    #[test]
    fn single_identity_blocked_after_quota_exhausted() {
        // 5 identity tokens, no refill, large IP ceiling -> identity is the bottleneck.
        let limiter = RateLimiter::new(5.0, 0.0, 10_000.0, 0.0);
        let ip = public_ip(1, 2, 3, 4);

        for i in 0..5 {
            assert!(
                limiter.check(ip),
                "Call {i} should be allowed while tokens remain"
            );
        }

        // 6th call must be blocked.
        assert!(!limiter.check(ip), "6th call must be blocked");
        assert_eq!(limiter.get_blocked_count(), 1);
        // Identity bucket was exhausted once -> soft_limit_hits = 1.
        assert_eq!(limiter.get_soft_limit_hits(), 1);
    }

    #[test]
    fn distinct_device_ids_under_same_ip_get_independent_buckets() {
        // 3 identity tokens each, no refill, generous IP ceiling (50 >= 3 devices x 3 tokens).
        let limiter = RateLimiter::new(3.0, 0.0, 50.0, 0.0);
        let ip = public_ip(5, 6, 7, 8);

        let devices = ["device-A", "device-B", "device-C"];

        // Each device should be allowed its own independent 3-token quota.
        for dev in &devices {
            for i in 0..3 {
                assert!(
                    limiter.check_with_identity(ip, Some(dev)),
                    "Device {dev} call {i} should be allowed"
                );
            }
        }

        // Each device is now exhausted — next call per device must fail.
        for dev in &devices {
            assert!(
                !limiter.check_with_identity(ip, Some(dev)),
                "Device {dev} should be blocked after quota"
            );
        }

        assert_eq!(limiter.get_blocked_count(), 3);
    }

    #[test]
    fn device_id_none_and_device_id_some_are_separate_buckets() {
        // IP-only identity (None) and a named device must not share tokens.
        let limiter = RateLimiter::new(2.0, 0.0, 100.0, 0.0);
        let ip = public_ip(9, 9, 9, 9);

        // Exhaust the IP-only identity bucket.
        assert!(limiter.check_with_identity(ip, None));
        assert!(limiter.check_with_identity(ip, None));
        assert!(!limiter.check_with_identity(ip, None)); // blocked

        // Named device should have its own full 2-token quota untouched.
        assert!(limiter.check_with_identity(ip, Some("gadget-1")));
        assert!(limiter.check_with_identity(ip, Some("gadget-1")));
        assert!(!limiter.check_with_identity(ip, Some("gadget-1"))); // blocked

        assert_eq!(limiter.get_blocked_count(), 2);
    }

    // ── Per-IP ceiling enforcement ────────────────────────────────────────────

    #[test]
    fn ip_ceiling_hard_caps_even_when_identity_bucket_full() {
        // IP ceiling = 4 tokens. Each device identity has 10 tokens (plenty).
        // After 4 allowed requests across ALL devices, the IP ceiling blocks the rest.
        let limiter = RateLimiter::new(10.0, 0.0, 4.0, 0.0);
        let ip = public_ip(20, 20, 20, 20);

        let mut allowed = 0u32;
        let mut blocked = 0u32;

        // Issue 8 requests across 4 different devices (2 per device).
        let devices = ["d1", "d2", "d3", "d4"];
        for dev in &devices {
            for _ in 0..2 {
                if limiter.check_with_identity(ip, Some(dev)) {
                    allowed += 1;
                } else {
                    blocked += 1;
                }
            }
        }

        // Exactly 4 should be allowed (IP ceiling capacity), the remaining 4 blocked.
        assert_eq!(
            allowed, 4,
            "IP ceiling must allow exactly 4 requests total; got {allowed}"
        );
        assert_eq!(
            blocked, 4,
            "IP ceiling must block the remaining 4; got {blocked}"
        );
        assert_eq!(limiter.get_blocked_count(), 4);
    }

    #[test]
    fn ip_ceiling_shared_by_all_identities_under_same_ip() {
        // 1-token IP ceiling, many identity tokens -- every request after the first must fail.
        let limiter = RateLimiter::new(100.0, 0.0, 1.0, 0.0);
        let ip = public_ip(30, 30, 30, 30);

        assert!(limiter.check_with_identity(ip, Some("alpha"))); // ceiling token consumed
        assert!(!limiter.check_with_identity(ip, Some("beta"))); // ceiling empty
        assert!(!limiter.check_with_identity(ip, Some("gamma"))); // ceiling still empty
        assert!(!limiter.check(ip)); // IP-only identity

        assert_eq!(limiter.get_blocked_count(), 3);
    }

    // ── Metrics ───────────────────────────────────────────────────────────────

    #[test]
    fn blocked_count_increments_on_each_rejection() {
        let limiter = tight_limiter(2.0, 100.0);
        let ip = public_ip(50, 0, 0, 1);

        assert_eq!(limiter.get_blocked_count(), 0);

        limiter.check(ip); // allowed
        limiter.check(ip); // allowed
        limiter.check(ip); // blocked -> count = 1
        assert_eq!(limiter.get_blocked_count(), 1);

        limiter.check(ip); // blocked -> count = 2
        assert_eq!(limiter.get_blocked_count(), 2);
    }

    #[test]
    fn soft_limit_hits_counts_identity_exhaustion() {
        let limiter = RateLimiter::new(2.0, 0.0, 10_000.0, 0.0);
        let ip = public_ip(60, 0, 0, 1);

        limiter.check(ip); // ok, 1 token left
        limiter.check(ip); // ok, 0 tokens left
        assert_eq!(limiter.get_soft_limit_hits(), 0);

        limiter.check(ip); // identity exhausted -> soft_limit_hits = 1
        assert_eq!(limiter.get_soft_limit_hits(), 1);

        limiter.check(ip); // again -> soft_limit_hits = 2
        assert_eq!(limiter.get_soft_limit_hits(), 2);
    }
}
