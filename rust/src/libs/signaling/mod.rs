//! Signaling: the JSEP negotiation state machine (RFC 8829 §3.2) and the
//! wire messages exchanged with the media server. Transport-agnostic; the
//! TypeScript package carries these over WebSocket.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use crate::utils::error::{Error, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SignalingState {
    Stable,
    HaveLocalOffer,
    HaveRemoteOffer,
    Closed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SdpAction {
    SetLocalOffer,
    SetRemoteOffer,
    SetLocalAnswer,
    SetRemoteAnswer,
    Rollback,
    Close,
}

/// Validates JSEP transitions so the server can reject out-of-order
/// messages (a classic source of glare bugs) instead of corrupting state.
#[derive(Debug, Clone)]
pub struct Negotiation {
    state: SignalingState,
    /// Monotonic version, incremented on every completed offer/answer.
    pub version: u64,
}

impl Default for Negotiation {
    fn default() -> Self {
        Self {
            state: SignalingState::Stable,
            version: 0,
        }
    }
}

impl Negotiation {
    pub fn state(&self) -> SignalingState {
        self.state
    }

    pub fn apply(&mut self, action: SdpAction) -> Result<SignalingState> {
        use SdpAction::*;
        use SignalingState::*;
        let next = match (self.state, action) {
            (Closed, _) => return Err(Error::State("negotiation closed".into())),
            (_, Close) => Closed,
            (Stable, SetLocalOffer) | (HaveLocalOffer, SetLocalOffer) => HaveLocalOffer,
            (Stable, SetRemoteOffer) | (HaveRemoteOffer, SetRemoteOffer) => HaveRemoteOffer,
            (HaveRemoteOffer, SetLocalAnswer) | (HaveLocalOffer, SetRemoteAnswer) => {
                self.version += 1;
                Stable
            }
            (HaveLocalOffer | HaveRemoteOffer, Rollback) => Stable,
            (s, a) => return Err(Error::State(format!("{a:?} not allowed in {s:?}"))),
        };
        self.state = next;
        Ok(next)
    }
}

/// Messages between a client and the SFU (JSON, `type`-tagged, camelCase).
/// Kept in sync with `package/src/libs/signaling/protocol.ts`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(
    tag = "type",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase"
)]
pub enum SignalMessage {
    Join {
        room: String,
        peer_id: String,
        token: Option<String>,
    },
    Offer {
        sdp: String,
        subscriptions: HashMap<String, String>,
    },
    Answer {
        sdp: String,
    },
    Candidate {
        candidate: String,
        sdp_mid: Option<String>,
    },
    TrackPublished {
        track_id: String,
        peer_id: String,
        kind: String,
    },
    TrackRemoved {
        track_id: String,
    },
    E2eeKey {
        from: String,
        to: String,
        payload: String,
    },
    Leave {
        reason: Option<String>,
    },
    Error {
        code: String,
        message: String,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jsep_transitions() {
        let mut n = Negotiation::default();
        n.apply(SdpAction::SetRemoteOffer).unwrap();
        assert!(n.apply(SdpAction::SetRemoteAnswer).is_err());
        n.apply(SdpAction::SetLocalAnswer).unwrap();
        assert_eq!((n.state(), n.version), (SignalingState::Stable, 1));
        n.apply(SdpAction::SetLocalOffer).unwrap();
        n.apply(SdpAction::Rollback).unwrap();
        n.apply(SdpAction::Close).unwrap();
        assert!(n.apply(SdpAction::SetLocalOffer).is_err());
    }

    #[test]
    fn message_json_shape() {
        let m = SignalMessage::Join {
            room: "r".into(),
            peer_id: "p".into(),
            token: None,
        };
        let j = serde_json::to_string(&m).unwrap();
        assert_eq!(j, r#"{"type":"join","room":"r","peerId":"p","token":null}"#);
        assert_eq!(serde_json::from_str::<SignalMessage>(&j).unwrap(), m);
    }
}
