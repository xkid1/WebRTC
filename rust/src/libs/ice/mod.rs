//! ICE (RFC 8445): candidates, priorities, candidate-pair check lists,
//! an ICE-lite responder for servers and server-reflexive gathering.

mod candidate;
mod checklist;
mod lite;

#[cfg(feature = "native")]
pub mod gatherer;

pub use candidate::{Candidate, CandidateType, TransportProtocol};
pub use checklist::{pair_priority, CandidatePair, Checklist, PairState};
pub use lite::{BindingOutcome, IceCredentials, IceLiteAgent};

#[cfg(test)]
mod tests;
