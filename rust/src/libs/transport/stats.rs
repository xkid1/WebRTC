//! Server-wide transport counters that do not fit the per-stream
//! [`Counters`](crate::libs::monitor::Counters): drops, rate limits and
//! security events. Lock-free; read through [`TransportStats::snapshot`].

use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};

/// Live counters (internal).
#[derive(Debug, Default)]
pub(super) struct TransportStats {
    pub srtp_send_errors: AtomicU64,
    pub unknown_ssrc_drops: AtomicU64,
    pub stun_rate_limited: AtomicU64,
    pub address_changes: AtomicU64,
    pub address_switches_deferred: AtomicU64,
    pub address_claims_refused: AtomicU64,
    pub feedback_unauthorized: AtomicU64,
    pub feedback_coalesced: AtomicU64,
    pub feedback_capped: AtomicU64,
    pub no_consent_drops: AtomicU64,
    pub send_errors: AtomicU64,
    pub recv_errors: AtomicU64,
    pub task_panics: AtomicU64,
    pub session_panics: AtomicU64,
    pub pre_auth_panics: AtomicU64,
    pub degraded_events: AtomicU64,
    pub stun_unauth_dropped: AtomicU64,
}

impl TransportStats {
    /// Increment `c` and return the new value (used for sampled logging).
    pub fn bump(c: &AtomicU64) -> u64 {
        c.fetch_add(1, Ordering::Relaxed).saturating_add(1)
    }

    pub fn snapshot(&self, events_dropped: u64) -> TransportCounters {
        let g = |c: &AtomicU64| c.load(Ordering::Relaxed);
        TransportCounters {
            events_dropped,
            srtp_send_errors: g(&self.srtp_send_errors),
            unknown_ssrc_drops: g(&self.unknown_ssrc_drops),
            stun_rate_limited: g(&self.stun_rate_limited),
            address_changes: g(&self.address_changes),
            address_switches_deferred: g(&self.address_switches_deferred),
            address_claims_refused: g(&self.address_claims_refused),
            feedback_unauthorized: g(&self.feedback_unauthorized),
            feedback_coalesced: g(&self.feedback_coalesced),
            feedback_capped: g(&self.feedback_capped),
            no_consent_drops: g(&self.no_consent_drops),
            send_errors: g(&self.send_errors),
            recv_errors: g(&self.recv_errors),
            task_panics: g(&self.task_panics),
            session_panics: g(&self.session_panics),
            pre_auth_panics: g(&self.pre_auth_panics),
            degraded_events: g(&self.degraded_events),
            stun_unauth_dropped: g(&self.stun_unauth_dropped),
            ..Default::default()
        }
    }
}

/// `true` for the 1st, 2nd, 4th, 8th... occurrence: exponential sampling so a
/// persistent error logs a handful of lines instead of one per packet.
pub(super) fn should_log(count: u64) -> bool {
    count.is_power_of_two()
}

/// Point-in-time copy of the server-wide transport counters (JSON camelCase).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct TransportCounters {
    /// Events discarded because the consumer is too slow (stats first).
    pub events_dropped: u64,
    /// `protect_rtp` / `protect_rtcp` failures (reused index, rekey due...).
    pub srtp_send_errors: u64,
    /// Inbound RTP dropped because its SSRC was not negotiated.
    pub unknown_ssrc_drops: u64,
    /// STUN requests/responses suppressed by the per-IP or per-session limit.
    pub stun_rate_limited: u64,
    /// Selected remote address changes (each is logged as a security event).
    pub address_changes: u64,
    /// Address switches postponed by the 2 s per-session rate limit.
    pub address_switches_deferred: u64,
    /// STUN checks refused because the address belongs to a live session.
    pub address_claims_refused: u64,
    /// Feedback from a session that does not subscribe to the media SSRC.
    pub feedback_unauthorized: u64,
    /// Keyframe requests merged into an earlier one (per-SSRC rate limit).
    pub feedback_coalesced: u64,
    /// Feedback items beyond the per-compound-packet cap.
    pub feedback_capped: u64,
    /// Packets not sent because the selected address has no fresh consent.
    pub no_consent_drops: u64,
    /// UDP `send_to` failures.
    pub send_errors: u64,
    /// UDP `recv_from` failures.
    pub recv_errors: u64,
    /// Panics caught in the receive/tick loops (each loop is restarted).
    pub task_panics: u64,
    /// Panics while serving one session; the session was closed.
    pub session_panics: u64,
    /// Panics while handling a datagram that mapped to no session (before
    /// authentication); the datagram was dropped.
    pub pre_auth_panics: u64,
    /// Times the server entered the degraded state (it can recover).
    pub degraded_events: u64,
    /// STUN requests dropped before the HMAC check because the session's
    /// failed-check budget was spent and the source was unknown.
    pub stun_unauth_dropped: u64,
    /// Poisoned locks recovered (process-wide). Non-zero means a panic left
    /// state possibly half-applied.
    pub lock_poisoned: u64,
    /// A core loop gave up or a core lock is poisoned; the server refuses
    /// new sessions until the loop has run stably again.
    pub degraded: bool,
    /// UDP receive workers still running.
    pub recv_workers_alive: u64,
}
