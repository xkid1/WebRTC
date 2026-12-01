//! Selective Forwarding Unit routing (sans-IO).
//!
//! Rooms hold participants; participants publish tracks (inbound SSRCs) and
//! subscribe tracks onto their own receive-only m-sections. The router keeps
//! a precomputed forwarding table so the hot path is one hash lookup per
//! packet: `(publisher session, ssrc) -> [Forward]`.

mod router;

pub use router::{Forward, RoomLimits, Router, SessionId, TrackInfo, MAX_ID_LEN};

#[cfg(test)]
mod tests;
