//! Periodic work: session expiry, receiver reports, coalesced keyframe
//! requests, stats events and limiter housekeeping.
//!
//! All deadlines use the monotonic [`tokio::time::Instant`] and
//! `saturating_duration_since`, so a wall-clock step (NTP, VM or WSL
//! suspend) can neither mass-close sessions nor underflow. Wall-clock time
//! appears only in NTP fields of RTCP.

use std::sync::atomic::Ordering;
use std::sync::{Arc, Weak};
use std::time::Duration;

use tokio::time::Instant;

use super::egress::KEYFRAME_MIN_INTERVAL;
use super::events::ServerEvent;
use super::locks::{lock, read_lock};
use super::server::Inner;
use super::session::Session;
use super::stats::TransportStats;
use crate::libs::monitor::{CloseReason, ConnectionState};
use crate::libs::rtp::{build_pli, build_receiver_report};

const TICK: Duration = Duration::from_millis(250);

/// Which periodic jobs are due on this tick.
struct Due {
    rtcp: bool,
    stats: bool,
}

/// Last run of the interval-based jobs.
struct Schedule {
    last_rtcp: Option<Instant>,
    last_stats: Instant,
}

impl Schedule {
    fn due(&self, now: Instant, rtcp_every: Duration, stats_every: Option<Duration>) -> Due {
        let elapsed = |t: Instant| now.saturating_duration_since(t);
        Due {
            rtcp: self.last_rtcp.is_none_or(|t| elapsed(t) >= rtcp_every),
            stats: stats_every.is_some_and(|d| elapsed(self.last_stats) >= d),
        }
    }

    fn record(&mut self, due: &Due, now: Instant) {
        if due.rtcp {
            self.last_rtcp = Some(now);
        }
        if due.stats {
            self.last_stats = now;
        }
    }
}

/// Timer loop. Holds only a `Weak<Inner>`, upgraded per tick.
pub(super) async fn tick_loop(inner: Weak<Inner>) {
    let mut schedule = Schedule {
        last_rtcp: None,
        last_stats: Instant::now(),
    };
    loop {
        tokio::time::sleep(TICK).await;
        let Some(this) = inner.upgrade() else { return };
        if this.shutdown.load(Ordering::Acquire) {
            return;
        }
        this.tick(&mut schedule, Instant::now()).await;
    }
}

/// Facts the expiry policy looks at.
#[derive(Debug, Clone, Copy)]
struct ExpiryInputs {
    state: ConnectionState,
    /// A check has been accepted, so an address is selected.
    has_remote: bool,
    /// The selected address, or a nominated candidate, has fresh consent.
    viable_path: bool,
    /// Time since the first authenticated check (the connect window).
    connecting_for: Duration,
    /// Time since the session was created.
    age: Duration,
}

#[derive(Debug, Clone, Copy)]
struct ExpiryLimits {
    connect_timeout: Duration,
    abandon_timeout: Duration,
}

/// Why a session should be closed now. Pure so the policy is unit tested.
fn expiry_reason(i: ExpiryInputs, limits: ExpiryLimits) -> Option<CloseReason> {
    if i.has_remote
        && i.state != ConnectionState::Connected
        && i.connecting_for > limits.connect_timeout
    {
        return Some(CloseReason::IceTimeout);
    }
    if i.has_remote && !i.viable_path {
        return Some(CloseReason::ConsentExpired);
    }
    // Never contacted us (abandoned signaling).
    if i.state == ConnectionState::New && i.age > limits.abandon_timeout {
        return Some(CloseReason::IceTimeout);
    }
    None
}

/// RTCP to send for one session this tick.
#[derive(Default)]
struct TickWork {
    keyframes: Vec<u32>,
    report: Option<Vec<u8>>,
}

enum SessionTick {
    Close(CloseReason),
    Work(TickWork),
}

impl Inner {
    async fn tick(self: &Arc<Self>, schedule: &mut Schedule, now: Instant) {
        self.check_core_locks();
        let sessions: Vec<Arc<Session>> = read_lock(&self.registry)
            .sessions
            .values()
            .cloned()
            .collect();
        let stats_every = (self.config.stats_interval_ms > 0)
            .then(|| Duration::from_millis(self.config.stats_interval_ms));
        let due = schedule.due(
            now,
            Duration::from_millis(self.config.rtcp_interval_ms),
            stats_every,
        );
        for s in &sessions {
            self.tick_session(s, &due, now).await;
        }
        schedule.record(&due, now);
        lock(&self.ip_limiter).prune(now);
    }

    /// One session's share of the tick. A panic here is contained to that
    /// session: it is closed and counted instead of killing the tick loop
    /// (a "poison pill" session must not burn everyone's restarts).
    async fn tick_session(self: &Arc<Self>, s: &Arc<Session>, due: &Due, now: Instant) {
        let prepared = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.prepare_session(s, due, now)
        }));
        match prepared {
            Err(_) => self.on_session_panic(s, "tick"),
            Ok(SessionTick::Close(reason)) => self.close_in_background(s.id, reason),
            Ok(SessionTick::Work(work)) => self.send_work(s, work, now).await,
        }
    }

    /// Everything that needs no `.await`: expiry, pruning, report building.
    fn prepare_session(&self, s: &Arc<Session>, due: &Due, now: Instant) -> SessionTick {
        if s.any_lock_poisoned() {
            tracing::error!(
                session = s.id,
                "a session lock is poisoned; closing the session"
            );
            return SessionTick::Close(CloseReason::Kicked);
        }
        if let Some(reason) = self.reap_if_expired(s, now) {
            return SessionTick::Close(reason);
        }
        self.prune_addresses(s, now);
        if due.stats {
            self.emit(ServerEvent::Stats {
                session: self.snapshot(s),
            });
        }
        let report = (due.rtcp && s.is_connected())
            .then(|| self.receiver_report(s))
            .flatten();
        SessionTick::Work(TickWork {
            keyframes: s.take_pending_keyframes(now, KEYFRAME_MIN_INTERVAL),
            report,
        })
    }

    /// Send the prepared RTCP on its own task, so a panic while protecting or
    /// sending closes this session only.
    async fn send_work(self: &Arc<Self>, s: &Arc<Session>, work: TickWork, now: Instant) {
        if work.keyframes.is_empty() && work.report.is_none() {
            return;
        }
        let (this, session) = (self.clone(), s.clone());
        let task = self
            .runtime
            .spawn(async move { this.send_tick_rtcp(&session, work, now).await });
        if let Err(e) = task.await {
            if e.is_panic() {
                self.on_session_panic(s, "send");
            }
        }
    }

    pub(super) fn on_session_panic(&self, s: &Session, phase: &str) {
        let n = TransportStats::bump(&self.stats.session_panics);
        tracing::error!(
            session = s.id,
            phase,
            count = n,
            "panic while serving a session; closing it"
        );
        self.close_in_background(s.id, CloseReason::Kicked);
    }

    fn reap_if_expired(&self, s: &Session, now: Instant) -> Option<CloseReason> {
        let (viable_path, first_check) = {
            let path = lock(&s.path);
            (
                path.has_viable_path(now, self.consent_timeout),
                path.first_check(),
            )
        };
        let since = |t: Instant| now.saturating_duration_since(t);
        let inputs = ExpiryInputs {
            state: *lock(&s.state),
            has_remote: s.has_remote.load(Ordering::Acquire),
            viable_path,
            connecting_for: first_check.map_or(Duration::ZERO, since),
            age: since(s.created),
        };
        let limits = ExpiryLimits {
            connect_timeout: Duration::from_millis(self.config.connect_timeout_ms),
            abandon_timeout: Duration::from_millis(self.config.abandon_timeout_ms()),
        };
        expiry_reason(inputs, limits)
    }

    /// Forget addresses whose consent lapsed (never the selected one).
    fn prune_addresses(&self, s: &Arc<Session>, now: Instant) {
        let removed = lock(&s.path).prune(now, self.consent_timeout);
        self.remove_routes(s, &removed);
    }

    /// Send the prepared RTCP. A keyframe request that could not be sent (no
    /// consent yet) stays pending for the next tick.
    async fn send_tick_rtcp(&self, s: &Session, work: TickWork, now: Instant) {
        for ssrc in work.keyframes {
            let pli = build_pli(s.rtcp_ssrc, ssrc);
            if !self.send_rtcp(s, &pli, now).await {
                s.requeue_keyframe(ssrc);
            }
        }
        if let Some(report) = work.report {
            let _sent = self.send_rtcp(s, &report, now).await;
        }
    }

    fn receiver_report(&self, s: &Session) -> Option<Vec<u8>> {
        let mono = self.mono_ms();
        let blocks: Vec<_> = lock(&s.inbound)
            .values_mut()
            .map(|st| st.report_block(mono))
            .collect();
        (!blocks.is_empty()).then(|| build_receiver_report(s.rtcp_ssrc, &blocks))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIMITS: ExpiryLimits = ExpiryLimits {
        connect_timeout: Duration::from_secs(20),
        abandon_timeout: Duration::from_secs(60),
    };

    fn reason(
        state: ConnectionState,
        remote: bool,
        viable: bool,
        connecting_s: u64,
        age_s: u64,
    ) -> Option<CloseReason> {
        expiry_reason(
            ExpiryInputs {
                state,
                has_remote: remote,
                viable_path: viable,
                connecting_for: Duration::from_secs(connecting_s),
                age: Duration::from_secs(age_s),
            },
            LIMITS,
        )
    }

    #[test]
    fn connected_session_with_a_viable_path_lives() {
        assert_eq!(
            reason(ConnectionState::Connected, true, true, 3600, 3600),
            None
        );
    }

    #[test]
    fn lapsed_consent_without_a_nominated_candidate_expires() {
        assert_eq!(
            reason(ConnectionState::Connected, true, false, 100, 100),
            Some(CloseReason::ConsentExpired)
        );
    }

    #[test]
    fn connect_window_starts_at_the_first_check_not_creation() {
        // Old session, but its first check was only 5 s ago.
        assert_eq!(reason(ConnectionState::Checking, true, true, 5, 600), None);
        assert_eq!(
            reason(ConnectionState::Connecting, true, true, 21, 21),
            Some(CloseReason::IceTimeout)
        );
        assert_eq!(
            reason(ConnectionState::Connecting, true, true, 19, 19),
            None
        );
    }

    #[test]
    fn abandoned_signaling_is_reaped_late() {
        assert_eq!(reason(ConnectionState::New, false, false, 0, 59), None);
        assert_eq!(
            reason(ConnectionState::New, false, false, 0, 61),
            Some(CloseReason::IceTimeout)
        );
    }

    #[test]
    fn schedule_survives_instants_in_the_past() {
        let t0 = Instant::now() + Duration::from_secs(10);
        let s = Schedule {
            last_rtcp: Some(t0),
            last_stats: t0,
        };
        let due = s.due(
            t0 - Duration::from_secs(5),
            Duration::from_secs(1),
            Some(Duration::from_secs(1)),
        );
        assert!(!due.rtcp && !due.stats, "no underflow, nothing due");
    }
}
