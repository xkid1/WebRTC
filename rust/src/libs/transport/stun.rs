//! STUN / ICE-lite handling: connectivity checks, consent and the per-source
//! and per-session response limits. Path rules live in `path.rs`.

use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;

use tokio::time::Instant;

use super::limiter::SAMPLE_ODDS;
use super::locks::{lock, read_lock, write_lock};
use super::path::{CheckKind, CheckUpdate};
use super::server::Inner;
use super::session::Session;
use super::stats::{should_log, TransportStats};
use crate::libs::ice::{BindingOutcome, IceLiteAgent};
use crate::libs::monitor::{ConnectionState, Counters};
use crate::libs::stun::{Class, Message};
use crate::utils::helpers::random;

/// An authenticated, fresh connectivity check.
#[derive(Debug, Clone, Copy)]
pub(super) struct Check {
    /// Worker (socket) the check arrived on.
    pub idx: usize,
    pub from: SocketAddr,
    pub kind: CheckKind,
}

impl Inner {
    pub(super) async fn on_stun(
        self: &Arc<Self>,
        idx: usize,
        pkt: &[u8],
        from: SocketAddr,
        now: Instant,
    ) {
        let Some((msg, session)) = self.stun_target(idx, pkt) else {
            return;
        };
        // Per-source limit before the HMAC check: bounds the CPU and the
        // reflection potential of any one network.
        if !lock(&self.ip_limiter).allow(from.ip(), now) {
            return self.note_stun_limited(from);
        }
        if !self.may_verify(&session, from, now) {
            return;
        }
        let Some(outcome) = self.authenticate_check(&session, &msg, from, now) else {
            return;
        };
        // Per-session limit after authentication, so only a holder of valid
        // credentials can consume it.
        if !lock(&session.stun_limiter).allow(now) {
            return self.note_stun_limited(from);
        }
        if outcome.response.is_empty() {
            return tracing::warn!(session = session.id, "STUN response could not be encoded");
        }
        self.send_raw(idx, &outcome.response, from).await;
        if outcome.authenticated {
            Counters::add(&session.counters.stun_requests, 1);
            let kind = CheckKind::from_nominated(outcome.nominated);
            self.register_check(&session, Check { idx, from, kind }, now);
        }
    }

    /// Decode a request and find the session its ufrag names. Unknown ufrags
    /// are dropped here, before any limiter state is touched, so spoofed
    /// sources that do not know a live ufrag cannot consume or churn the
    /// per-source table.
    fn stun_target(&self, idx: usize, pkt: &[u8]) -> Option<(Message, Arc<Session>)> {
        let msg = Message::decode(pkt).ok()?;
        if msg.class != Class::Request {
            return None;
        }
        Counters::add(&self.counters.stun_requests, 1);
        let ufrag = IceLiteAgent::target_ufrag(&msg)?;
        let session = read_lock(&self.registry).by_ufrag.get(ufrag).cloned()?;
        let usable = session.worker == idx && !session.closed.load(Ordering::Acquire);
        usable.then_some((msg, session))
    }

    /// Pre-auth budget: one valid ufrag plus many spoofed sources must not
    /// buy unlimited HMAC work, and must not lock the real peer out either.
    /// Every source has its own failure budget (see `FailureBudgets`), so an
    /// attacker drains only its own; a session-wide cap bounds the total, and
    /// while it is empty new sources are still verified with probability
    /// `1/SAMPLE_ODDS` (ICE retransmits). A known address is always verified,
    /// so a good check from the real peer is never refused.
    fn may_verify(&self, session: &Session, from: SocketAddr, now: Instant) -> bool {
        let known = lock(&session.path).knows(from);
        if known {
            return true;
        }
        let sampled = || random::u32().is_multiple_of(SAMPLE_ODDS);
        let admitted = lock(&session.stun_fail_budget).admit(from.ip(), now, sampled);
        if admitted {
            return true;
        }
        let n = TransportStats::bump(&self.stats.stun_unauth_dropped);
        if should_log(n) {
            tracing::warn!(target: "rtcstack::security", session = session.id, source = %from.ip(), count = n, "STUN failure budget spent; unverified source dropped");
        }
        false
    }

    /// Run the ICE agent. Unauthenticated or replayed requests get no reply
    /// and spend the session's failure budget.
    fn authenticate_check(
        &self,
        session: &Session,
        msg: &Message,
        from: SocketAddr,
        now: Instant,
    ) -> Option<BindingOutcome> {
        match lock(&session.ice).handle(msg, from) {
            Ok(outcome) => Some(outcome),
            Err(e) => {
                lock(&session.stun_fail_budget).record_failure(from.ip(), now);
                tracing::debug!(session = session.id, %from, reason = %e, "STUN request ignored");
                None
            }
        }
    }

    fn note_stun_limited(&self, from: SocketAddr) {
        let n = TransportStats::bump(&self.stats.stun_rate_limited);
        if should_log(n) {
            tracing::warn!(target: "rtcstack::security", source = %from.ip(), count = n, "STUN rate limit hit");
        }
    }

    /// An authenticated, fresh check: refresh its consent, maybe select it,
    /// and start DTLS on the first one.
    fn register_check(self: &Arc<Self>, session: &Arc<Session>, check: Check, now: Instant) {
        if !self.may_claim_address(session, &check, now) {
            return;
        }
        let applied = session.apply_check(check.from, check.kind, now, |update| {
            self.update_routes(session, &check, update);
        });
        let Some(update) = applied else { return };
        if let Some(sel) = update.selected {
            match sel.previous {
                None => {
                    tracing::debug!(session = session.id, addr = %sel.current, "remote address selected")
                }
                Some(prev) => {
                    let why = "nomination before DTLS confirmation";
                    self.log_address_change(session, prev, sel.current, why);
                }
            }
        }
        if *lock(&session.state) == ConnectionState::New {
            self.set_state(session, ConnectionState::Checking);
        }
        if !session.dtls_started.swap(true, Ordering::AcqRel) {
            self.start_dtls(session.clone());
        }
    }

    /// A live session keeps its addresses: another session may not take over
    /// the address while the owner still has consent for it. (Without this a
    /// peer that knows another's address could redirect its media.)
    fn may_claim_address(&self, session: &Arc<Session>, check: &Check, now: Instant) -> bool {
        let owner = read_lock(&self.by_addr)
            .get(&(check.idx, check.from))
            .cloned();
        let Some(owner) = owner else { return true };
        if Arc::ptr_eq(&owner, session)
            || owner.closed.load(Ordering::Acquire)
            || !lock(&owner.path).consent_fresh(check.from, now, self.consent_timeout)
        {
            return true;
        }
        let n = TransportStats::bump(&self.stats.address_claims_refused);
        if should_log(n) {
            tracing::warn!(target: "rtcstack::security", session = session.id, from = %check.from, "address claimed by another live session; check ignored");
        }
        false
    }

    /// Runs inside the session's path lock (order: see `locks.rs`).
    pub(super) fn update_routes(
        &self,
        session: &Arc<Session>,
        check: &Check,
        update: &CheckUpdate,
    ) {
        let mut map = write_lock(&self.by_addr);
        map.insert((check.idx, check.from), session.clone());
        for gone in &update.evicted {
            let key = (check.idx, *gone);
            if map.get(&key).is_some_and(|s| Arc::ptr_eq(s, session)) {
                map.remove(&key);
            }
        }
    }

    pub(super) fn log_address_change(
        &self,
        session: &Session,
        from: SocketAddr,
        to: SocketAddr,
        why: &str,
    ) {
        TransportStats::bump(&self.stats.address_changes);
        tracing::warn!(
            target: "rtcstack::security",
            event = "selected_address_changed",
            session = session.id,
            room = %session.room,
            from = %from,
            to = %to,
            why,
            "remote address changed"
        );
    }
}
