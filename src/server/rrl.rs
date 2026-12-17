//! Response rate limiting for plain UDP, against amplification.
//!
//! A token bucket per client prefix. Over the limit, every `slip`-th
//! response goes out as an empty truncated (TC) reply so a real client
//! retries over TCP; the rest are dropped. Clients with a valid server
//! cookie are not spoofed and get their own, larger bucket.

use std::collections::HashMap;
use std::hash::{BuildHasher, RandomState};
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::Duration;

use super::acl::{canonical, mask};
use crate::clock::SharedClock;
use crate::sync::MutexExt;

#[derive(Debug, Clone, PartialEq)]
pub struct RateLimitConfig {
    /// Prefix length clients are grouped by. The defaults track single
    /// hosts, because on a LAN a whole office shares one /24, and an IPv6
    /// LAN is one /64.
    pub ipv4_prefix: u8,
    pub ipv6_prefix: u8,
    /// Sustained responses per second per prefix.
    pub rate: f64,
    /// Bucket size: responses allowed in a burst.
    pub burst: f64,
    /// Rate and burst multiplier for clients with a valid server cookie.
    pub cookie_multiplier: f64,
    /// Every n-th limited response is sent truncated instead of dropped;
    /// 0 drops them all.
    pub slip: u32,
    /// Upper bound on tracked prefixes (memory bound).
    pub max_entries: usize,
}

impl Default for RateLimitConfig {
    fn default() -> RateLimitConfig {
        RateLimitConfig {
            ipv4_prefix: 32,
            ipv6_prefix: 128,
            rate: 100.0,
            burst: 400.0,
            cookie_multiplier: 10.0,
            slip: 2,
            max_entries: 16384,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Allow,
    /// Send an empty response with TC set.
    Slip,
    Drop,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct Key {
    prefix: IpAddr,
    cookie: bool,
}

struct Bucket {
    tokens: f64,
    last: Duration,
    limited: u32,
}

const SHARDS: usize = 16;

pub struct RateLimiter {
    cfg: RateLimitConfig,
    shards: Box<[Mutex<HashMap<Key, Bucket>>]>,
    hasher: RandomState,
    clock: SharedClock,
}

impl RateLimiter {
    pub fn new(cfg: RateLimitConfig, clock: SharedClock) -> RateLimiter {
        RateLimiter {
            cfg,
            shards: (0..SHARDS).map(|_| Mutex::new(HashMap::new())).collect(),
            hasher: RandomState::new(),
            clock,
        }
    }

    pub fn check(&self, client: IpAddr, valid_cookie: bool) -> Verdict {
        let client = canonical(client);
        let prefix = match client {
            IpAddr::V4(_) => mask(client, self.cfg.ipv4_prefix),
            IpAddr::V6(_) => mask(client, self.cfg.ipv6_prefix),
        };
        let key = Key {
            prefix,
            cookie: valid_cookie,
        };
        let (rate, burst) = if valid_cookie {
            (
                self.cfg.rate * self.cfg.cookie_multiplier,
                self.cfg.burst * self.cfg.cookie_multiplier,
            )
        } else {
            (self.cfg.rate, self.cfg.burst)
        };
        let shard = &self.shards[self.hasher.hash_one(key) as usize % SHARDS];
        let mut map = shard.locked();
        // Read the clock under the lock: read before it, a query that lost
        // the race for the lock would see buckets updated after its time.
        // The subtractions saturate all the same.
        let now = self.clock.monotonic();

        let per_shard = self.cfg.max_entries.div_ceil(SHARDS).max(1);
        if !map.contains_key(&key) && map.len() >= per_shard {
            // Forget prefixes whose bucket has refilled: they are idle.
            map.retain(|k, b| {
                let (r, cap) = if k.cookie {
                    (
                        self.cfg.rate * self.cfg.cookie_multiplier,
                        self.cfg.burst * self.cfg.cookie_multiplier,
                    )
                } else {
                    (self.cfg.rate, self.cfg.burst)
                };
                b.tokens + now.saturating_sub(b.last).as_secs_f64() * r < cap
            });
            if map.len() >= per_shard {
                // Table full of active prefixes (a flood of distinct
                // sources, none of them concentrated): don't track.
                return Verdict::Allow;
            }
        }

        let bucket = map.entry(key).or_insert(Bucket {
            tokens: burst,
            last: now,
            limited: 0,
        });
        let elapsed = now.saturating_sub(bucket.last).as_secs_f64();
        bucket.tokens = (bucket.tokens + elapsed * rate).min(burst);
        bucket.last = bucket.last.max(now);
        if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            bucket.limited = 0;
            return Verdict::Allow;
        }
        bucket.limited = bucket.limited.wrapping_add(1);
        if self.cfg.slip > 0 && bucket.limited.is_multiple_of(self.cfg.slip) {
            Verdict::Slip
        } else {
            Verdict::Drop
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::MockClock;
    use std::sync::Arc;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn limiter(cfg: RateLimitConfig) -> (RateLimiter, Arc<MockClock>) {
        let clock = MockClock::new(0);
        (RateLimiter::new(cfg, clock.clone()), clock)
    }

    fn small() -> RateLimitConfig {
        RateLimitConfig {
            rate: 10.0,
            burst: 20.0,
            cookie_multiplier: 5.0,
            slip: 2,
            ..RateLimitConfig::default()
        }
    }

    fn count(rl: &RateLimiter, client: &str, cookie: bool, n: usize) -> (usize, usize, usize) {
        let (mut allow, mut slip, mut drop) = (0, 0, 0);
        for _ in 0..n {
            match rl.check(ip(client), cookie) {
                Verdict::Allow => allow += 1,
                Verdict::Slip => slip += 1,
                Verdict::Drop => drop += 1,
            }
        }
        (allow, slip, drop)
    }

    #[test]
    fn amplification_burst_then_limit_with_slip() {
        let (rl, _) = limiter(small());
        assert_eq!(count(&rl, "192.0.2.1", false, 20), (20, 0, 0));
        // Over the limit: every second response slips, the rest drop.
        assert_eq!(count(&rl, "192.0.2.1", false, 10), (0, 5, 5));
    }

    #[test]
    fn amplification_refills_at_rate() {
        let (rl, clock) = limiter(small());
        count(&rl, "192.0.2.1", false, 25);
        clock.advance(Duration::from_millis(500));
        // 0.5 s at 10/s = 5 tokens.
        assert_eq!(count(&rl, "192.0.2.1", false, 6).0, 5);
        clock.advance(Duration::from_secs(60));
        assert_eq!(count(&rl, "192.0.2.1", false, 25).0, 20, "capped at burst");
    }

    #[test]
    fn amplification_valid_cookie_gets_larger_bucket() {
        let (rl, _) = limiter(small());
        count(&rl, "192.0.2.1", false, 30);
        // A spoofer exhausting the plain bucket doesn't hurt the real
        // client, which proves its address with a cookie.
        assert_eq!(count(&rl, "192.0.2.1", true, 100).0, 100);
        assert_eq!(count(&rl, "192.0.2.1", true, 10).0, 0);
    }

    #[test]
    fn prefixes_group_clients() {
        let (rl, _) = limiter(RateLimitConfig {
            ipv4_prefix: 24,
            ipv6_prefix: 56,
            ..small()
        });
        assert_eq!(count(&rl, "192.0.2.1", false, 10).0, 10);
        assert_eq!(
            count(&rl, "192.0.2.2", false, 20).0,
            10,
            "same /24 shares the bucket"
        );
        assert_eq!(count(&rl, "192.0.3.1", false, 20).0, 20);
        assert_eq!(count(&rl, "2001:db8:0:1::1", false, 15).0, 15);
        assert_eq!(count(&rl, "2001:db8:0:2::1", false, 15).0, 5, "same /56");
        // IPv4-mapped addresses count as their IPv4 address.
        assert_eq!(count(&rl, "::ffff:192.0.3.1", false, 1).0, 0);
    }

    #[test]
    fn default_tracks_single_hosts() {
        let (rl, _) = limiter(small());
        count(&rl, "192.168.1.10", false, 30);
        assert_eq!(count(&rl, "192.168.1.11", false, 20).0, 20);
        // An IPv6 LAN is one /64: its hosts must not share a bucket.
        count(&rl, "fd00:1:2:3::10", false, 30);
        assert_eq!(count(&rl, "fd00:1:2:3::11", false, 20).0, 20);
    }

    /// Two queries race: the one that read the clock first takes the lock
    /// second, so it sees a bucket updated "in its future".
    struct Racing(std::sync::atomic::AtomicU64);

    impl crate::clock::Clock for Racing {
        fn monotonic(&self) -> Duration {
            // 10 s, 9 s, 8 s, ...: every read is older than the last.
            let n = self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Duration::from_secs(10u64.saturating_sub(n))
        }
        fn unix_secs(&self) -> u64 {
            1_700_000_000
        }
    }

    #[test]
    fn hostile_concurrent_queries_with_racing_clock_reads_dont_panic() {
        let rl = RateLimiter::new(
            RateLimitConfig {
                max_entries: 16,
                ..small()
            },
            Arc::new(Racing(Default::default())),
        );
        for i in 0..40 {
            // Same client (the bucket path) and many (the eviction path).
            rl.check(ip("192.0.2.1"), false);
            rl.check(ip(&format!("192.0.2.{}", i + 2)), false);
        }
    }

    #[test]
    fn slip_zero_drops_everything() {
        let (rl, _) = limiter(RateLimitConfig { slip: 0, ..small() });
        count(&rl, "192.0.2.1", false, 20);
        assert_eq!(count(&rl, "192.0.2.1", false, 10), (0, 0, 10));
    }

    #[test]
    fn hostile_source_flood_stays_bounded() {
        let (rl, clock) = limiter(RateLimitConfig {
            max_entries: 64,
            ..small()
        });
        for i in 0..10_000u32 {
            let addr = IpAddr::V4(std::net::Ipv4Addr::from(0x0a00_0000u32 + i));
            rl.check(addr, false);
        }
        let tracked: usize = rl.shards.iter().map(|s| s.locked().len()).sum();
        assert!(tracked <= 64 + SHARDS, "tracked {tracked}");
        // Once buckets refill, idle entries make room for new clients.
        clock.advance(Duration::from_secs(10));
        count(&rl, "192.0.2.99", false, 25);
        assert_eq!(
            count(&rl, "192.0.2.99", false, 1).0,
            0,
            "new client is tracked"
        );
    }
}
