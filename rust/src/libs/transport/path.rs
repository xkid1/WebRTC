//! Selected network path of one session (sans-IO, injected monotonic clock).
//!
//! This is the single source of truth for "where do we send media". The ICE
//! agent's own `selected()` is advisory and never read by the transport: a
//! STUN nomination is not proof of anything (a captured check can be replayed
//! from another address), so the rules here are stricter than ICE's:
//!
//! 1. **Consent is per address** (RFC 7675): each address that sent an
//!    authenticated, fresh check has its own timestamp. We only send to the
//!    selected address while *its* consent is fresh; checks from other
//!    addresses never keep it alive.
//! 2. **First selection** is the first authenticated check. Until the path
//!    is *confirmed* (DTLS handshake done or SRTP authenticated from the
//!    selected address) a nominated check may still re-select, because there
//!    are no keys to protect yet and browsers nominate after their first
//!    check. Such re-selections obey the same [`MIN_SWITCH_INTERVAL`] as later
//!    switches and are capped at [`MAX_PRE_CONFIRM_RESELECTIONS`] per session.
//! 3. **After confirmation** a nomination only makes its address a
//!    *candidate*. The selection moves only once that address delivers a
//!    packet that passed SRTP/SRTCP authentication and replay checks.
//!    The old address stays known (and keeps receiving media) until then.
//! 4. Switches are rate limited to one per [`MIN_SWITCH_INTERVAL`].
//!
//! A DTLS record from a candidate is not accepted as proof: the DTLS crate
//! does not expose per-record authentication.

use std::net::SocketAddr;
use std::time::Duration;

use tokio::time::Instant;

/// Minimum time between two address changes of one session.
pub(super) const MIN_SWITCH_INTERVAL: Duration = Duration::from_secs(2);
/// Nomination-driven re-selections allowed before the path is confirmed.
pub(super) const MAX_PRE_CONFIRM_RESELECTIONS: u8 = 3;
/// Addresses tracked per session (selected + candidates + recent).
pub(super) const MAX_KNOWN_ADDRESSES: usize = 4;

#[derive(Debug, Clone, Copy)]
struct Known {
    addr: SocketAddr,
    last_consent: Instant,
    nominated: bool,
}

/// Whether a connectivity check carried USE-CANDIDATE.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum CheckKind {
    Plain,
    Nominating,
}

impl CheckKind {
    pub fn from_nominated(nominated: bool) -> Self {
        if nominated {
            Self::Nominating
        } else {
            Self::Plain
        }
    }

    fn is_nominating(self) -> bool {
        self == Self::Nominating
    }
}

/// An address change of the selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Selection {
    pub previous: Option<SocketAddr>,
    pub current: SocketAddr,
}

/// What a fresh authenticated STUN check changed.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct CheckUpdate {
    /// The selection moved.
    pub selected: Option<Selection>,
    /// Addresses evicted from the table (drop their routing entries).
    pub evicted: Vec<SocketAddr>,
}

/// Result of authenticated media from an address.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum MediaVerdict {
    /// Nothing to do (already selected and confirmed, or not a candidate).
    None,
    /// The selected address delivered authenticated media for the first time.
    Confirmed,
    /// A nominated candidate proved itself and became the selection.
    Switched(Selection),
    /// A switch is warranted but the rate limit postponed it.
    Deferred,
}

#[derive(Debug, Default)]
pub(super) struct PathState {
    selected: Option<SocketAddr>,
    confirmed: bool,
    known: Vec<Known>,
    last_switch: Option<Instant>,
    pre_confirm_reselections: u8,
    first_check: Option<Instant>,
}

impl PathState {
    pub fn selected(&self) -> Option<SocketAddr> {
        self.selected
    }

    pub fn is_confirmed(&self) -> bool {
        self.confirmed
    }

    /// `addr` has already passed an authenticated check for this session.
    pub fn knows(&self, addr: SocketAddr) -> bool {
        self.known.iter().any(|k| k.addr == addr)
    }

    /// Every address with a routing entry for this session.
    pub fn addresses(&self) -> Vec<SocketAddr> {
        self.known.iter().map(|k| k.addr).collect()
    }

    /// An authenticated, non-retransmitted STUN check arrived from `from`.
    pub fn on_check(&mut self, from: SocketAddr, kind: CheckKind, now: Instant) -> CheckUpdate {
        let nominated = kind.is_nominating();
        let mut update = CheckUpdate::default();
        self.first_check.get_or_insert(now);
        match self.known.iter_mut().find(|k| k.addr == from) {
            Some(k) => {
                k.last_consent = now;
                k.nominated |= nominated;
            }
            None => {
                if self.known.len() >= MAX_KNOWN_ADDRESSES {
                    update.evicted.extend(self.evict_oldest());
                }
                self.known.push(Known {
                    addr: from,
                    last_consent: now,
                    nominated,
                });
            }
        }
        match self.selected {
            None => {
                self.selected = Some(from);
                update.selected = Some(Selection {
                    previous: None,
                    current: from,
                });
            }
            Some(cur) if cur != from && nominated && self.may_reselect_unconfirmed(now) => {
                self.selected = Some(from);
                self.last_switch = Some(now);
                self.pre_confirm_reselections += 1;
                update.selected = Some(Selection {
                    previous: Some(cur),
                    current: from,
                });
            }
            Some(_) => {}
        }
        update
    }

    fn may_reselect_unconfirmed(&self, now: Instant) -> bool {
        !self.confirmed
            && self.pre_confirm_reselections < MAX_PRE_CONFIRM_RESELECTIONS
            && self
                .last_switch
                .is_none_or(|t| now.saturating_duration_since(t) >= MIN_SWITCH_INTERVAL)
    }

    fn evict_oldest(&mut self) -> Option<SocketAddr> {
        let idx = self
            .known
            .iter()
            .enumerate()
            .filter(|(_, k)| Some(k.addr) != self.selected)
            .min_by_key(|(_, k)| k.last_consent)
            .map(|(i, _)| i)?;
        Some(self.known.swap_remove(idx).addr)
    }

    /// Authenticated SRTP/SRTCP (passed auth and replay checks) from `from`.
    pub fn on_authenticated_media(
        &mut self,
        from: SocketAddr,
        now: Instant,
        consent_timeout: Duration,
    ) -> MediaVerdict {
        if self.selected == Some(from) {
            return if std::mem::replace(&mut self.confirmed, true) {
                MediaVerdict::None
            } else {
                MediaVerdict::Confirmed
            };
        }
        let eligible = self
            .known
            .iter()
            .any(|k| k.addr == from && k.nominated && fresh(k.last_consent, now, consent_timeout));
        if !eligible {
            return MediaVerdict::None;
        }
        if self
            .last_switch
            .is_some_and(|t| now.saturating_duration_since(t) < MIN_SWITCH_INTERVAL)
        {
            return MediaVerdict::Deferred;
        }
        let previous = self.selected.replace(from);
        self.confirmed = true;
        self.last_switch = Some(now);
        MediaVerdict::Switched(Selection {
            previous,
            current: from,
        })
    }

    /// The DTLS handshake finished over the selected path.
    pub fn mark_confirmed(&mut self) {
        self.confirmed = true;
    }

    /// Where media may be sent: the selected address, only while its own
    /// consent is fresh.
    pub fn send_target(&self, now: Instant, consent_timeout: Duration) -> Option<SocketAddr> {
        let sel = self.selected?;
        self.consent_fresh(sel, now, consent_timeout).then_some(sel)
    }

    pub fn consent_fresh(&self, addr: SocketAddr, now: Instant, timeout: Duration) -> bool {
        self.known
            .iter()
            .any(|k| k.addr == addr && fresh(k.last_consent, now, timeout))
    }

    /// Time of the first authenticated check: the start of the connect
    /// window (a session that never sends one is judged by its creation time).
    pub fn first_check(&self) -> Option<Instant> {
        self.first_check
    }

    /// The session can still carry media: the selected address has fresh
    /// consent, or a *nominated* candidate does (it may take over once it
    /// authenticates). Un-nominated addresses do not keep a session alive.
    pub fn has_viable_path(&self, now: Instant, timeout: Duration) -> bool {
        self.known.iter().any(|k| {
            fresh(k.last_consent, now, timeout) && (k.nominated || Some(k.addr) == self.selected)
        })
    }

    /// Drop non-selected addresses whose consent expired; returns them.
    pub fn prune(&mut self, now: Instant, timeout: Duration) -> Vec<SocketAddr> {
        let selected = self.selected;
        let mut removed = Vec::new();
        self.known.retain(|k| {
            let keep = Some(k.addr) == selected || fresh(k.last_consent, now, timeout);
            if !keep {
                removed.push(k.addr);
            }
            keep
        });
        removed
    }
}

fn fresh(last: Instant, now: Instant, timeout: Duration) -> bool {
    now.saturating_duration_since(last) <= timeout
}

#[cfg(test)]
mod tests {
    use super::*;

    const TIMEOUT: Duration = Duration::from_secs(30);

    fn addr(port: u16) -> SocketAddr {
        SocketAddr::from(([192, 0, 2, 1], port))
    }

    fn secs(t0: Instant, s: u64) -> Instant {
        t0 + Duration::from_secs(s)
    }

    #[test]
    fn first_check_selects() {
        let t0 = Instant::now();
        let mut p = PathState::default();
        let u = p.on_check(addr(1), CheckKind::Plain, t0);
        assert_eq!(u.selected.unwrap().current, addr(1));
        assert_eq!(p.send_target(t0, TIMEOUT), Some(addr(1)));
    }

    #[test]
    fn nomination_before_confirmation_reselects() {
        let t0 = Instant::now();
        let mut p = PathState::default();
        p.on_check(addr(1), CheckKind::Plain, t0);
        let u = p.on_check(addr(2), CheckKind::Nominating, t0);
        assert_eq!(u.selected.unwrap().previous, Some(addr(1)));
        assert_eq!(p.selected(), Some(addr(2)));
    }

    #[test]
    fn unconfirmed_reselection_is_rate_limited_and_capped() {
        let t0 = Instant::now();
        let mut p = PathState::default();
        p.on_check(addr(1), CheckKind::Plain, t0);
        assert!(
            p.on_check(addr(2), CheckKind::Nominating, t0)
                .selected
                .is_some(),
            "first one is immediate"
        );
        assert!(
            p.on_check(addr(3), CheckKind::Nominating, secs(t0, 1))
                .selected
                .is_none(),
            "within 2 s of the previous switch"
        );
        assert!(p
            .on_check(addr(3), CheckKind::Nominating, secs(t0, 3))
            .selected
            .is_some());
        assert!(p
            .on_check(addr(4), CheckKind::Nominating, secs(t0, 6))
            .selected
            .is_some());
        assert!(
            p.on_check(addr(5), CheckKind::Nominating, secs(t0, 20))
                .selected
                .is_none(),
            "capped at {MAX_PRE_CONFIRM_RESELECTIONS} re-selections"
        );
        assert_eq!(p.selected(), Some(addr(4)));
    }

    #[test]
    fn replayed_nomination_after_confirmation_only_makes_a_candidate() {
        let t0 = Instant::now();
        let mut p = PathState::default();
        p.on_check(addr(1), CheckKind::Nominating, t0);
        p.mark_confirmed();
        let u = p.on_check(addr(9), CheckKind::Nominating, secs(t0, 1));
        assert!(u.selected.is_none());
        assert_eq!(p.selected(), Some(addr(1)));
        assert!(p.addresses().contains(&addr(9)), "known but not selected");
        assert_eq!(p.send_target(secs(t0, 1), TIMEOUT), Some(addr(1)));
        // Unauthenticated-media from the candidate is simply not reported;
        // authenticated media switches.
        let v = p.on_authenticated_media(addr(9), secs(t0, 2), TIMEOUT);
        assert!(matches!(v, MediaVerdict::Switched(s) if s.previous == Some(addr(1))));
        assert_eq!(p.selected(), Some(addr(9)));
    }

    #[test]
    fn media_from_a_non_nominated_address_never_switches() {
        let t0 = Instant::now();
        let mut p = PathState::default();
        p.on_check(addr(1), CheckKind::Nominating, t0);
        p.mark_confirmed();
        p.on_check(addr(2), CheckKind::Plain, t0);
        assert_eq!(
            p.on_authenticated_media(addr(2), secs(t0, 1), TIMEOUT),
            MediaVerdict::None
        );
        assert_eq!(
            p.on_authenticated_media(addr(3), secs(t0, 1), TIMEOUT),
            MediaVerdict::None
        );
    }

    #[test]
    fn switches_are_rate_limited() {
        let t0 = Instant::now();
        let mut p = PathState::default();
        p.on_check(addr(1), CheckKind::Nominating, t0);
        p.mark_confirmed();
        p.on_check(addr(2), CheckKind::Nominating, secs(t0, 10));
        p.on_check(addr(3), CheckKind::Nominating, secs(t0, 10));
        assert!(matches!(
            p.on_authenticated_media(addr(2), secs(t0, 10), TIMEOUT),
            MediaVerdict::Switched(_)
        ));
        assert_eq!(
            p.on_authenticated_media(addr(3), secs(t0, 11), TIMEOUT),
            MediaVerdict::Deferred
        );
        p.on_check(addr(3), CheckKind::Nominating, secs(t0, 13));
        assert!(matches!(
            p.on_authenticated_media(addr(3), secs(t0, 13), TIMEOUT),
            MediaVerdict::Switched(_)
        ));
    }

    #[test]
    fn consent_is_per_address() {
        let t0 = Instant::now();
        let mut p = PathState::default();
        p.on_check(addr(1), CheckKind::Nominating, t0);
        p.mark_confirmed();
        // Another address keeps checking; the selected one goes quiet.
        p.on_check(addr(2), CheckKind::Plain, secs(t0, 25));
        p.on_check(addr(2), CheckKind::Plain, secs(t0, 40));
        assert_eq!(p.send_target(secs(t0, 40), TIMEOUT), None);
        assert!(
            !p.has_viable_path(secs(t0, 40), TIMEOUT),
            "a plain check from another address does not keep the session alive"
        );
        assert!(!p.consent_fresh(addr(1), secs(t0, 40), TIMEOUT));
    }

    #[test]
    fn only_selected_or_nominated_addresses_keep_the_session_alive() {
        let t0 = Instant::now();
        let mut p = PathState::default();
        p.on_check(addr(1), CheckKind::Plain, t0);
        p.mark_confirmed();
        // The selected address goes quiet; a non-nominated address keeps checking.
        p.on_check(addr(2), CheckKind::Plain, secs(t0, 40));
        assert!(!p.has_viable_path(secs(t0, 40), TIMEOUT));
        p.on_check(addr(3), CheckKind::Nominating, secs(t0, 41));
        assert!(p.has_viable_path(secs(t0, 41), TIMEOUT));
        assert_eq!(p.first_check(), Some(t0));
    }

    #[test]
    fn prune_keeps_selected_and_fresh() {
        let t0 = Instant::now();
        let mut p = PathState::default();
        p.on_check(addr(1), CheckKind::Nominating, t0);
        p.on_check(addr(2), CheckKind::Plain, t0);
        p.on_check(addr(3), CheckKind::Plain, secs(t0, 35));
        let removed = p.prune(secs(t0, 40), TIMEOUT);
        assert_eq!(removed, vec![addr(2)]);
        assert!(p.addresses().contains(&addr(1)) && p.addresses().contains(&addr(3)));
    }

    #[test]
    fn table_is_bounded_and_never_evicts_the_selection() {
        let t0 = Instant::now();
        let mut p = PathState::default();
        p.on_check(addr(1), CheckKind::Nominating, t0);
        let mut evicted = 0;
        for i in 2..40u16 {
            evicted += p
                .on_check(addr(i), CheckKind::Plain, secs(t0, u64::from(i)))
                .evicted
                .len();
        }
        assert_eq!(p.addresses().len(), MAX_KNOWN_ADDRESSES);
        assert!(p.addresses().contains(&addr(1)));
        assert_eq!(evicted, 38 - (MAX_KNOWN_ADDRESSES - 1));
    }

    #[test]
    fn first_authenticated_media_confirms() {
        let t0 = Instant::now();
        let mut p = PathState::default();
        p.on_check(addr(1), CheckKind::Plain, t0);
        assert!(!p.is_confirmed());
        assert_eq!(
            p.on_authenticated_media(addr(1), t0, TIMEOUT),
            MediaVerdict::Confirmed
        );
        assert_eq!(
            p.on_authenticated_media(addr(1), t0, TIMEOUT),
            MediaVerdict::None
        );
    }
}
