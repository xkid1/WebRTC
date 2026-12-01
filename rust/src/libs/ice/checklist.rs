use serde::{Deserialize, Serialize};

use super::candidate::Candidate;

/// RFC 8445 §6.1.2.3: pair priority = 2^32*MIN(G,D) + 2*MAX(G,D) + (G>D?1:0).
pub fn pair_priority(controlling: u32, controlled: u32) -> u64 {
    let (g, d) = (controlling as u64, controlled as u64);
    (1u64 << 32) * g.min(d) + 2 * g.max(d) + u64::from(g > d)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PairState {
    Frozen,
    Waiting,
    InProgress,
    Succeeded,
    Failed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CandidatePair {
    pub local: Candidate,
    pub remote: Candidate,
    pub priority: u64,
    pub state: PairState,
    pub nominated: bool,
}

/// Ordered check list (RFC 8445 §6.1.2). Used by full agents and by tests;
/// the ICE-lite server only answers checks and never runs one.
#[derive(Debug, Default, Clone)]
pub struct Checklist {
    pairs: Vec<CandidatePair>,
    pub controlling: bool,
}

impl Checklist {
    pub fn new(controlling: bool) -> Self {
        Self {
            pairs: Vec::new(),
            controlling,
        }
    }

    /// Form pairs for every compatible (same component, same IP family) combination,
    /// sort by priority, prune duplicates, then unfreeze one pair per foundation.
    pub fn form(&mut self, locals: &[Candidate], remotes: &[Candidate]) {
        for l in locals {
            for r in remotes {
                if l.component != r.component || l.address.is_ipv4() != r.address.is_ipv4() {
                    continue;
                }
                let priority = if self.controlling {
                    pair_priority(l.priority, r.priority)
                } else {
                    pair_priority(r.priority, l.priority)
                };
                self.pairs.push(CandidatePair {
                    local: l.clone(),
                    remote: r.clone(),
                    priority,
                    state: PairState::Frozen,
                    nominated: false,
                });
            }
        }
        self.pairs.sort_by_key(|p| std::cmp::Reverse(p.priority));
        let mut seen = std::collections::HashSet::new();
        self.pairs
            .retain(|p| seen.insert((p.local.address, p.remote.address)));
        let mut foundations = std::collections::HashSet::new();
        for p in &mut self.pairs {
            if foundations.insert((p.local.foundation.clone(), p.remote.foundation.clone())) {
                p.state = PairState::Waiting;
            }
        }
    }

    pub fn pairs(&self) -> &[CandidatePair] {
        &self.pairs
    }

    /// Highest-priority pair waiting for a check.
    pub fn next_waiting(&mut self) -> Option<&mut CandidatePair> {
        self.pairs
            .iter_mut()
            .find(|p| p.state == PairState::Waiting)
    }

    pub fn selected(&self) -> Option<&CandidatePair> {
        self.pairs
            .iter()
            .find(|p| p.nominated && p.state == PairState::Succeeded)
    }
}
