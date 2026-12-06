// SPDX-License-Identifier: AGPL-3.0-only
//! Limits that keep one party from exhausting a hub (THREAT T19–T21).
//!
//! Spec:
//! - New sessions: at most `SESSIONS_PER_MIN` per minute from one network (an IPv6 /64, or one
//!   IPv4 address), with that many in reserve; on top of the overall session cap.
//! - Frames: each session may send `FRAMES_PER_SEC` frames a second on average, bursting to
//!   `FRAME_BURST`; frames beyond that are dropped, and the session is told at most once a second.
//! - Storage: a pool the owner shares the hub with may store at most `guest_quota_mb` (default
//!   1024) of messages and attachments; the owner's pool has no quota.
//! - Pool logs: at most `MAX_LOG_OPS` operations and `MAX_LOG_BYTES` bytes.

use std::collections::HashMap;
use std::net::IpAddr;
use std::time::Instant;

pub const SESSIONS_PER_MIN: f64 = 20.0;
pub const FRAMES_PER_SEC: f64 = 300.0;
pub const FRAME_BURST: f64 = 600.0;
pub const MAX_LOG_OPS: usize = 10_000;
pub const MAX_LOG_BYTES: usize = 4 * 1024 * 1024;
pub const DEFAULT_GUEST_QUOTA_MB: u64 = 1024;

/// A token bucket: `rate` tokens a second, holding at most `burst`.
#[derive(Clone, Debug)]
pub struct Bucket {
    tokens: f64,
    last: Instant,
    rate: f64,
    burst: f64,
}

impl Bucket {
    pub fn new(rate: f64, burst: f64, now: Instant) -> Bucket {
        Bucket {
            tokens: burst,
            last: now,
            rate,
            burst,
        }
    }
    /// Takes one token if there is one.
    pub fn take(&mut self, now: Instant) -> bool {
        let dt = now.saturating_duration_since(self.last).as_secs_f64();
        self.last = now;
        self.tokens = (self.tokens + dt * self.rate).min(self.burst);
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

/// The network a session comes from: an IPv6 /64, or an IPv4 address.
pub fn network(ip: IpAddr) -> [u8; 8] {
    match ip {
        IpAddr::V6(a) => a.octets()[..8].try_into().unwrap(),
        IpAddr::V4(a) => {
            let o = a.octets();
            [0, 0, 0, 0, o[0], o[1], o[2], o[3]]
        }
    }
}

/// New-session buckets per network.
#[derive(Default)]
pub struct SessionLimit {
    nets: HashMap<[u8; 8], Bucket>,
}

impl SessionLimit {
    pub fn allow(&mut self, ip: IpAddr, now: Instant) -> bool {
        if self.nets.len() > 10_000 {
            // Forget networks that have had time to refill.
            self.nets
                .retain(|_, b| now.saturating_duration_since(b.last).as_secs() < 60);
        }
        self.nets
            .entry(network(ip))
            .or_insert_with(|| Bucket::new(SESSIONS_PER_MIN / 60.0, SESSIONS_PER_MIN, now))
            .take(now)
    }
}

/// Whether a pool log is within the caps.
pub fn log_ok(ops: usize, bytes: usize) -> bool {
    ops <= MAX_LOG_OPS && bytes <= MAX_LOG_BYTES
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn buckets_allow_bursts_then_the_rate() {
        let t0 = Instant::now();
        let mut b = Bucket::new(10.0, 5.0, t0);
        assert!((0..5).all(|_| b.take(t0)));
        assert!(!b.take(t0), "the burst is spent");
        assert!(
            b.take(t0 + Duration::from_millis(100)),
            "a token a tenth of a second"
        );
        assert!(!b.take(t0 + Duration::from_millis(100)));
    }

    #[test]
    fn sessions_are_limited_per_network() {
        let t0 = Instant::now();
        let mut l = SessionLimit::default();
        let a: IpAddr = "2001:db8:1:2::10".parse().unwrap();
        let same: IpAddr = "2001:db8:1:2::99".parse().unwrap();
        let other: IpAddr = "2001:db8:1:3::10".parse().unwrap();
        for _ in 0..SESSIONS_PER_MIN as usize {
            assert!(l.allow(a, t0));
        }
        assert!(!l.allow(same, t0), "the same /64 shares the limit");
        assert!(l.allow(other, t0), "another /64 doesn't");
        assert!(l.allow(a, t0 + Duration::from_secs(4)), "it refills");
    }

    #[test]
    fn logs_are_capped() {
        assert!(log_ok(10, 1000));
        assert!(!log_ok(MAX_LOG_OPS + 1, 10));
        assert!(!log_ok(1, MAX_LOG_BYTES + 1));
    }
}
