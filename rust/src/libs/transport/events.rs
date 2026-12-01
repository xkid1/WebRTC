//! Events emitted by the server and the snapshot/result types of its API
//! (JSON, camelCase).

use serde::{Deserialize, Serialize};

use crate::libs::monitor::{CloseReason, ConnectionState, CounterSnapshot, InboundStreamSnapshot};
use crate::libs::sfu::TrackInfo;

/// Events emitted by the server (JSON, `type`-tagged, camelCase).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(
    tag = "type",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase"
)]
pub enum ServerEvent {
    /// A session changed connection state; `reason` is set when it closed.
    SessionState {
        /// Opaque session id.
        session_id: String,
        /// Room the session belongs to.
        room: String,
        /// Peer id the session was created with.
        peer_id: String,
        /// New state.
        state: ConnectionState,
        /// Why the session closed (only with `Closed`).
        reason: Option<CloseReason>,
    },
    /// A publisher added a track.
    TrackPublished {
        /// The new track.
        track: TrackInfo,
    },
    /// A publisher removed a track, or left.
    TrackRemoved {
        /// The track that disappeared.
        track: TrackInfo,
    },
    /// Periodic per-session statistics. Dropped first when the consumer lags.
    Stats {
        /// Snapshot at emission time.
        session: SessionSnapshot,
    },
}

/// Point-in-time view of one session.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct SessionSnapshot {
    /// Opaque session id.
    pub session_id: String,
    /// Room the session belongs to.
    pub room: String,
    /// Peer id the session was created with.
    pub peer_id: String,
    /// Current connection state.
    pub state: ConnectionState,
    /// Selected remote address (the transport's authoritative path).
    pub remote_address: Option<String>,
    /// Per-session packet and security counters.
    pub counters: CounterSnapshot,
    /// Reception statistics per inbound stream.
    pub inbound: Vec<InboundStreamSnapshot>,
    /// Estimated MOS (1..5) from worst inbound stream.
    pub quality: f64,
}

/// Outcome of a successful `negotiate` call.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct NegotiateResult {
    /// SDP answer to return to the client.
    pub answer: String,
    /// Tracks this negotiation newly published.
    pub published: Vec<TrackInfo>,
}
