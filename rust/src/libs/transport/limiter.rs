//! Small sans-IO rate limiters driven by a caller-supplied monotonic clock.

use std::collections::HashMap;
use std::net::IpAddr;
use std::time::Duration;

use tokio::time::Instant;

/// Classic token bucket.
#[derive(Debug, Clone)]
pub(super) struct TokenBucket {
    capacity: f64,
    refill_per_sec: f64,
    tokens: f64,
    last: Instant,
}

impl TokenBucket {
    pub fn new(capacity: u32, refill_per_sec: u32, now: Instant) -> Self {
        Self {
            capacity: f64::from(capacity),
            refill_per_sec: f64::from(refill_per_sec),
            tokens: f64::from(capacity),
            last: now,
        }
    }

    /// Take one token; `false` when the bucket is empty.
    pub fn allow(&mut self, now: Instant) -> bool {
        self.refill(now);
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }

    /// Whether a token is available now, without taking it.
    pub fn has_token(&mut self, now: Instant) -> bool {
        self.refill(now);
        self.tokens >= 1.0
    }

    /// Take up to `n` tokens; returns how many were granted.
    pub fn take_up_to(&mut self, now: Instant, n: usize) -> usize {
        self.refill(now);
        let granted = (self.tokens.floor().max(0.0) as usize).min(n);
        self.tokens -= granted as f64;
        granted
    }

    fn refill(&mut self, now: Instant) {
        let elapsed = now.saturating_duration_since(self.last).as_secs_f64();
        self.last = self.last.max(now);
        self.tokens = (self.tokens + elapsed * self.refill_per_sec).min(self.capacity);
    }

    pub fn idle_since(&self) -> Instant {
        self.last
    }
}

/// Rate-limit key for a source address. IPv6 sources are grouped by /64 (one
/// subscriber normally owns a whole /64, so per-address keys would let one
/// host mint unlimited buckets); IPv4-mapped IPv6 is treated as IPv4.
pub(super) fn bucket_key(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(v6) => {
            let masked = u128::from(v6) & !u128::from(u64::MAX);
            IpAddr::V6(masked.into())
        }
        v4 => v4,
    }
}

/// One bucket per source network, bounded in memory.
///
/// The table never refuses a source: when it is full an arbitrary entry is
/// evicted to make room. A flood from many (spoofed) sources can therefore
/// only reset other sources' buckets, never lock them out.
#[derive(Debug)]
pub(super) struct IpLimiter {
    buckets: HashMap<IpAddr, TokenBucket>,
    capacity: u32,
    refill_per_sec: u32,
    max_entries: usize,
}

/// Idle buckets older than this are dropped by [`IpLimiter::prune`].
const IP_BUCKET_IDLE: Duration = Duration::from_secs(10);

impl IpLimiter {
    pub fn new(capacity: u32, refill_per_sec: u32, max_entries: usize) -> Self {
        Self {
            buckets: HashMap::new(),
            capacity,
            refill_per_sec,
            max_entries: max_entries.max(1),
        }
    }

    /// Take one token for `ip`'s network.
    pub fn allow(&mut self, ip: IpAddr, now: Instant) -> bool {
        let key = bucket_key(ip);
        if let Some(b) = self.buckets.get_mut(&key) {
            return b.allow(now);
        }
        if self.buckets.len() >= self.max_entries {
            // `HashMap` iteration order is randomised per map, so this is an
            // arbitrary, attacker-independent victim. O(1) amortised.
            if let Some(victim) = self.buckets.keys().next().copied() {
                self.buckets.remove(&victim);
            }
        }
        let mut b = TokenBucket::new(self.capacity, self.refill_per_sec, now);
        let ok = b.allow(now);
        self.buckets.insert(key, b);
        ok
    }

    /// Forget buckets idle for [`IP_BUCKET_IDLE`].
    pub fn prune(&mut self, now: Instant) {
        self.buckets
            .retain(|_, b| now.saturating_duration_since(b.idle_since()) < IP_BUCKET_IDLE);
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.buckets.len()
    }
}

/// Failed-check burst and refill per second for one source (IP or IPv6 /64).
pub(super) const SOURCE_FAILURE_BURST: u32 = 20;
pub(super) const SOURCE_FAILURES_PER_SEC: u32 = 5;
/// Session-wide failed-check burst and refill per second. HMAC-SHA1 over a
/// STUN message costs about a microsecond, so this is generous.
pub(super) const SESSION_FAILURE_BURST: u32 = 200;
pub(super) const SESSION_FAILURES_PER_SEC: u32 = 100;
/// Sources tracked per session (least recently used is evicted).
pub(super) const MAX_FAILURE_SOURCES: usize = 16;
/// While the session-wide budget is empty, one in this many requests from a
/// source with budget left is still verified.
pub(super) const SAMPLE_ODDS: u32 = 16;

/// Budget for failed STUN integrity checks of one session.
///
/// Every source gets its own small budget, so an attacker that sends bad
/// checks (or replays the peer's valid ones) from its own address only drains
/// *its own* budget. A session-wide cap bounds the total HMAC work when many
/// sources are involved; while it is empty a new source is still verified
/// with probability `1 / SAMPLE_ODDS`, so a real client (which retransmits)
/// gets through. Only failures consume budget; a good check never does.
#[derive(Debug)]
pub(super) struct FailureBudgets {
    sources: Vec<(IpAddr, TokenBucket)>,
    session: TokenBucket,
}

impl FailureBudgets {
    pub fn new(now: Instant) -> Self {
        Self {
            sources: Vec::new(),
            session: TokenBucket::new(SESSION_FAILURE_BURST, SESSION_FAILURES_PER_SEC, now),
        }
    }

    /// Whether a request from `ip` may be verified. `sample` is asked only
    /// when the session-wide budget is empty (inject a CSPRNG in production).
    pub fn admit(&mut self, ip: IpAddr, now: Instant, sample: impl FnOnce() -> bool) -> bool {
        if !self.source(ip, now).has_token(now) {
            return false;
        }
        self.session.has_token(now) || sample()
    }

    /// A check from `ip` failed verification.
    pub fn record_failure(&mut self, ip: IpAddr, now: Instant) {
        self.source(ip, now).allow(now);
        self.session.allow(now);
    }

    fn source(&mut self, ip: IpAddr, now: Instant) -> &mut TokenBucket {
        let key = bucket_key(ip);
        let idx = match self.sources.iter().position(|(k, _)| *k == key) {
            Some(i) => i,
            None => {
                if self.sources.len() >= MAX_FAILURE_SOURCES {
                    self.evict_least_recent();
                }
                let bucket = TokenBucket::new(SOURCE_FAILURE_BURST, SOURCE_FAILURES_PER_SEC, now);
                self.sources.push((key, bucket));
                self.sources.len() - 1
            }
        };
        &mut self.sources[idx].1
    }

    fn evict_least_recent(&mut self) {
        if let Some(i) = self
            .sources
            .iter()
            .enumerate()
            .min_by_key(|(_, (_, b))| b.idle_since())
            .map(|(i, _)| i)
        {
            self.sources.swap_remove(i);
        }
    }
}

/// Coalescing gate for keyframe requests (PLI/FIR) about one publisher SSRC:
/// at most one request per interval; extra ones set `pending` and are
/// released by the tick loop once the interval has passed.
#[derive(Debug, Default, Clone, Copy)]
pub(super) struct KeyframeGate {
    last_sent: Option<Instant>,
    pending: bool,
}

impl KeyframeGate {
    /// `true` if the request may be sent now; otherwise it is coalesced.
    pub fn request(&mut self, now: Instant, min_interval: Duration) -> bool {
        if self.interval_elapsed(now, min_interval) {
            self.last_sent = Some(now);
            self.pending = false;
            true
        } else {
            self.pending = true;
            false
        }
    }

    /// `true` once if a coalesced request is waiting and the interval passed.
    pub fn take_pending(&mut self, now: Instant, min_interval: Duration) -> bool {
        if self.pending && self.interval_elapsed(now, min_interval) {
            self.pending = false;
            self.last_sent = Some(now);
            return true;
        }
        false
    }

    /// A released request was not sent: make it due again.
    pub fn requeue(&mut self) {
        self.pending = true;
        self.last_sent = None;
    }

    pub fn is_stale(&self, now: Instant, older_than: Duration) -> bool {
        !self.pending
            && self
                .last_sent
                .is_none_or(|t| now.saturating_duration_since(t) > older_than)
    }

    fn interval_elapsed(&self, now: Instant, min_interval: Duration) -> bool {
        self.last_sent
            .is_none_or(|t| now.saturating_duration_since(t) >= min_interval)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bucket_refills_over_time() {
        let t0 = Instant::now();
        let mut b = TokenBucket::new(2, 1, t0);
        assert!(b.allow(t0) && b.allow(t0) && !b.allow(t0));
        assert!(b.allow(t0 + Duration::from_millis(1100)));
        assert!(!b.allow(t0 + Duration::from_millis(1100)));
    }

    #[test]
    fn take_up_to_grants_partially() {
        let t0 = Instant::now();
        let mut b = TokenBucket::new(5, 1, t0);
        assert_eq!(b.take_up_to(t0, 3), 3);
        assert_eq!(b.take_up_to(t0, 10), 2);
        assert_eq!(b.take_up_to(t0, 1), 0);
        assert_eq!(b.take_up_to(t0 + Duration::from_secs(2), 10), 2);
    }

    #[test]
    fn bucket_survives_clock_going_backwards() {
        let t0 = Instant::now() + Duration::from_secs(5);
        let mut b = TokenBucket::new(1, 1, t0);
        assert!(b.allow(t0));
        // An earlier instant must not underflow or refill.
        assert!(!b.allow(t0 - Duration::from_secs(3)));
    }

    #[test]
    fn ip_limiter_is_per_network_and_bounded() {
        let t0 = Instant::now();
        let mut l = IpLimiter::new(1, 0, 2);
        let (a, b): (IpAddr, IpAddr) = ("10.0.0.1".parse().unwrap(), "10.0.0.2".parse().unwrap());
        assert!(l.allow(a, t0) && !l.allow(a, t0));
        assert!(l.allow(b, t0));
        l.prune(t0 + Duration::from_secs(11));
        assert_eq!(l.len(), 0);
    }

    #[test]
    fn full_table_evicts_instead_of_locking_out_new_sources() {
        let t0 = Instant::now();
        let mut l = IpLimiter::new(1, 0, 64);
        for i in 0..10_000u32 {
            let ip = IpAddr::from([10, (i >> 16) as u8, (i >> 8) as u8, i as u8]);
            assert!(l.allow(ip, t0), "a new source is always admitted");
        }
        assert!(l.len() <= 64, "memory stays bounded");
        let legit: IpAddr = "203.0.113.9".parse().unwrap();
        assert!(
            l.allow(legit, t0),
            "a legitimate new client is not locked out"
        );
    }

    #[test]
    fn ipv6_sources_share_a_bucket_per_64() {
        let t0 = Instant::now();
        let mut l = IpLimiter::new(1, 0, 8);
        let a: IpAddr = "2001:db8:1:2::1".parse().unwrap();
        let same_64: IpAddr = "2001:db8:1:2:ffff::9".parse().unwrap();
        let other_64: IpAddr = "2001:db8:1:3::1".parse().unwrap();
        assert!(l.allow(a, t0));
        assert!(!l.allow(same_64, t0), "same /64 shares the budget");
        assert!(l.allow(other_64, t0));
        let mapped: IpAddr = "::ffff:192.0.2.1".parse().unwrap();
        assert_eq!(bucket_key(mapped), "192.0.2.1".parse::<IpAddr>().unwrap());
    }

    fn ip(n: u8) -> IpAddr {
        IpAddr::from([10, 0, 0, n])
    }

    #[test]
    fn an_attacker_only_drains_its_own_failure_budget() {
        let t0 = Instant::now();
        let mut b = FailureBudgets::new(t0);
        for _ in 0..SOURCE_FAILURE_BURST {
            assert!(b.admit(ip(9), t0, || false));
            b.record_failure(ip(9), t0);
        }
        assert!(!b.admit(ip(9), t0, || true), "its own budget is empty");
        assert!(b.admit(ip(1), t0, || false), "a new source is unaffected");
        // Budget refills over time.
        assert!(b.admit(ip(9), t0 + Duration::from_secs(1), || false));
    }

    #[test]
    fn empty_session_budget_still_samples_new_sources() {
        let t0 = Instant::now();
        let mut b = FailureBudgets::new(t0);
        // Many sources together drain the session-wide budget.
        for round in 0..SESSION_FAILURE_BURST {
            let attacker = ip((round % 200) as u8 + 20);
            b.record_failure(attacker, t0);
        }
        assert!(!b.admit(ip(1), t0, || false), "not sampled: refused");
        assert!(b.admit(ip(1), t0, || true), "sampled: verified");
        // A source that drained itself stays refused even if sampled.
        for _ in 0..SOURCE_FAILURE_BURST {
            b.record_failure(ip(2), t0);
        }
        assert!(!b.admit(ip(2), t0, || true));
    }

    #[test]
    fn failure_sources_are_bounded_and_evict_the_least_recent() {
        let t0 = Instant::now();
        let mut b = FailureBudgets::new(t0);
        for n in 0..(MAX_FAILURE_SOURCES as u8 + 8) {
            let t = t0 + Duration::from_millis(u64::from(n));
            b.record_failure(ip(n + 1), t);
        }
        assert!(b.sources.len() <= MAX_FAILURE_SOURCES);
    }

    #[test]
    fn keyframe_requests_are_coalesced() {
        let t0 = Instant::now();
        let iv = Duration::from_millis(500);
        let mut g = KeyframeGate::default();
        assert!(g.request(t0, iv));
        assert!(!g.request(t0 + Duration::from_millis(100), iv));
        assert!(!g.take_pending(t0 + Duration::from_millis(200), iv));
        assert!(g.take_pending(t0 + Duration::from_millis(600), iv));
        assert!(!g.take_pending(t0 + Duration::from_millis(700), iv));
    }
}
