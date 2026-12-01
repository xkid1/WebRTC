//! Outbound SSRC pool of one subscriber.
//!
//! Every subscriber m-section (mid) gets one SSRC from a small pool the
//! server owns, instead of reusing the publisher's SSRC. That bounds the
//! subscriber's SRTP send context: publisher churn (republish, SSRC changes,
//! resubscribe) cannot mint ever more outbound SSRCs, and `remove_ssrc` is
//! never needed on the send side. A released SSRC goes back to the pool and
//! keeps its [`Resequencer`], so its sequence numbers and timestamps keep
//! increasing when another track reuses it.
//!
//! The router still routes by the SSRC it announced (the publisher's SSRC at
//! subscribe time, [`Forward::ssrc`](crate::libs::sfu::Forward)). This table
//! translates announced <-> pooled in both directions. The pooled SSRC is
//! what the subscriber's SDP announces, so feedback arrives with it.

use std::collections::{HashMap, HashSet};

use tokio::time::Instant;

use super::resequence::Resequencer;
use crate::utils::error::{Error, Result};
use crate::utils::helpers::random;

/// Pooled SSRCs per subscriber. Far below the SRTP context's 1024 cap, which
/// is shared with the RTCP sender SSRC.
pub(super) const MAX_OUTBOUND_SSRCS: usize = 256;

/// One subscription request: mid, internal track id, router-announced SSRC.
#[derive(Debug, Clone)]
pub(super) struct Wanted {
    pub mid: String,
    pub track_id: String,
    pub announced: u32,
}

#[derive(Debug, Clone)]
struct Slot {
    track_id: String,
    pooled: u32,
    announced: u32,
}

/// Result of [`OutboundSsrcs::plan`], applied by [`OutboundSsrcs::commit`].
#[derive(Debug)]
pub(super) struct Plan {
    slots: HashMap<String, Slot>,
    free: Vec<u32>,
    minted: HashSet<u32>,
    rebind: Vec<u32>,
}

impl Plan {
    /// Pooled SSRC chosen for `mid`.
    pub fn pooled_for(&self, mid: &str) -> Option<u32> {
        self.slots.get(mid).map(|s| s.pooled)
    }
}

/// Outbound SSRC state of one subscriber session.
#[derive(Debug, Default)]
pub(super) struct OutboundSsrcs {
    slots: HashMap<String, Slot>,
    by_announced: HashMap<u32, u32>,
    by_pooled: HashMap<u32, u32>,
    free: Vec<u32>,
    minted: HashSet<u32>,
    streams: HashMap<u32, Resequencer>,
    /// SSRCs that must not be minted (the session's RTCP sender SSRC).
    reserved: u32,
}

impl OutboundSsrcs {
    pub fn new(reserved: u32) -> Self {
        Self {
            reserved,
            ..Default::default()
        }
    }

    /// Decide the pooled SSRC of every wanted subscription without changing
    /// state, so a negotiation that fails later leaves nothing behind.
    pub fn plan(&self, wanted: &[Wanted]) -> Result<Plan> {
        let mut free = self.free.clone();
        let mut minted = self.minted.clone();
        let mut rebind = Vec::new();
        let keep: HashSet<&str> = wanted.iter().map(|w| w.mid.as_str()).collect();
        for (mid, slot) in &self.slots {
            if !keep.contains(mid.as_str()) {
                free.push(slot.pooled);
                rebind.push(slot.pooled);
            }
        }
        let mut slots = HashMap::with_capacity(wanted.len());
        for w in wanted {
            let pooled = match self.slots.get(&w.mid) {
                Some(old) => {
                    if old.track_id != w.track_id {
                        rebind.push(old.pooled);
                    }
                    old.pooled
                }
                None => match free.pop() {
                    Some(p) => p,
                    None => self.mint(&mut minted)?,
                },
            };
            slots.insert(
                w.mid.clone(),
                Slot {
                    track_id: w.track_id.clone(),
                    pooled,
                    announced: w.announced,
                },
            );
        }
        Ok(Plan {
            slots,
            free,
            minted,
            rebind,
        })
    }

    fn mint(&self, minted: &mut HashSet<u32>) -> Result<u32> {
        if minted.len() >= MAX_OUTBOUND_SSRCS {
            return Err(Error::Limit(format!(
                "more than {MAX_OUTBOUND_SSRCS} concurrent subscriptions"
            )));
        }
        loop {
            let ssrc = random::u32();
            if ssrc != 0 && ssrc != self.reserved && minted.insert(ssrc) {
                return Ok(ssrc);
            }
        }
    }

    /// Install a plan (infallible).
    pub fn commit(&mut self, plan: Plan) {
        self.slots = plan.slots;
        self.free = plan.free;
        self.minted = plan.minted;
        self.by_announced = self
            .slots
            .values()
            .map(|s| (s.announced, s.pooled))
            .collect();
        self.by_pooled = self
            .slots
            .values()
            .map(|s| (s.pooled, s.announced))
            .collect();
        for p in plan.rebind {
            if let Some(r) = self.streams.get_mut(&p) {
                r.rebind();
            }
        }
    }

    /// Pooled SSRC for a router-announced one (forwarding path).
    pub fn pooled_for_announced(&self, announced: u32) -> Option<u32> {
        self.by_announced.get(&announced).copied()
    }

    /// Router-announced SSRC for a pooled one (feedback authorisation).
    pub fn announced_for_pooled(&self, pooled: u32) -> Option<u32> {
        self.by_pooled.get(&pooled).copied()
    }

    /// Continuity state of `pooled`, created on first use.
    pub fn stream_mut(&mut self, pooled: u32, now: Instant) -> &mut Resequencer {
        self.streams
            .entry(pooled)
            .or_insert_with(|| Resequencer::new(now))
    }

    /// Continuity state of `pooled` if media was ever sent on it.
    pub fn stream(&self, pooled: u32) -> Option<&Resequencer> {
        self.streams.get(&pooled)
    }

    /// Number of SSRCs ever minted (bounded by [`MAX_OUTBOUND_SSRCS`]).
    #[cfg(test)]
    pub fn minted_count(&self) -> usize {
        self.minted.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn want(mid: &str, track: &str, announced: u32) -> Wanted {
        Wanted {
            mid: mid.into(),
            track_id: track.into(),
            announced,
        }
    }

    fn apply(o: &mut OutboundSsrcs, w: &[Wanted]) -> Plan2 {
        let plan = o.plan(w).unwrap();
        let pooled: Vec<u32> = w.iter().map(|x| plan.pooled_for(&x.mid).unwrap()).collect();
        o.commit(plan);
        Plan2(pooled)
    }
    struct Plan2(Vec<u32>);

    #[test]
    fn mid_keeps_its_ssrc_across_publisher_ssrc_changes() {
        let mut o = OutboundSsrcs::new(1);
        let first = apply(&mut o, &[want("0", "alice:0", 1111)]).0[0];
        let again = apply(&mut o, &[want("0", "alice:0", 2222)]).0[0];
        assert_eq!(first, again);
        assert_eq!(o.pooled_for_announced(2222), Some(first));
        assert_eq!(o.pooled_for_announced(1111), None);
        assert_eq!(o.announced_for_pooled(first), Some(2222));
    }

    #[test]
    fn churn_never_grows_the_pool() {
        let mut o = OutboundSsrcs::new(1);
        for i in 0..5_000u32 {
            apply(&mut o, &[want("0", "alice:0", 10_000 + i)]);
            apply(&mut o, &[]); // unsubscribe
            apply(&mut o, &[want("1", &format!("bob:{i}"), 50_000 + i)]);
        }
        assert!(o.minted_count() <= 2, "minted {}", o.minted_count());
    }

    #[test]
    fn released_slot_is_reused() {
        let mut o = OutboundSsrcs::new(1);
        let a = apply(&mut o, &[want("0", "t1", 5)]).0[0];
        apply(&mut o, &[]);
        let b = apply(&mut o, &[want("7", "t2", 6)]).0[0];
        assert_eq!(a, b);
    }

    #[test]
    fn pool_is_capped_and_failed_plan_changes_nothing() {
        let o = OutboundSsrcs::new(1);
        let many: Vec<Wanted> = (0..=MAX_OUTBOUND_SSRCS as u32)
            .map(|i| want(&i.to_string(), &format!("t{i}"), i + 100))
            .collect();
        assert!(matches!(o.plan(&many), Err(Error::Limit(_))));
        assert_eq!(o.minted_count(), 0);
    }
}
