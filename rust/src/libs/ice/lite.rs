use std::collections::VecDeque;
use std::net::SocketAddr;

use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

use crate::libs::stun::{attr, Class, ErrorCode, Message, MessageBuilder, Method};
use crate::utils::error::{Error, Result};

/// How many recent authenticated transaction ids are remembered per agent.
const RECENT_TRANSACTIONS: usize = 32;

/// Comprehension-required attributes (< 0x8000) a binding request may carry.
/// Anything else in that range makes an authenticated request fail with 420.
const KNOWN_REQUEST_ATTRIBUTES: &[u16] = &[
    attr::MAPPED_ADDRESS,
    attr::USERNAME,
    attr::MESSAGE_INTEGRITY,
    attr::ERROR_CODE,
    attr::UNKNOWN_ATTRIBUTES,
    attr::XOR_MAPPED_ADDRESS,
    attr::PRIORITY,
    attr::USE_CANDIDATE,
];

/// Bounded ring of recently accepted (transaction id, source) pairs.
#[derive(Debug, Default)]
struct RecentTransactions {
    ring: VecDeque<([u8; 12], SocketAddr)>,
}

impl RecentTransactions {
    fn source_of(&self, txid: &[u8; 12]) -> Option<SocketAddr> {
        self.ring.iter().find(|(t, _)| t == txid).map(|(_, a)| *a)
    }

    fn remember(&mut self, txid: [u8; 12], from: SocketAddr) {
        if self.ring.len() == RECENT_TRANSACTIONS {
            self.ring.pop_front();
        }
        self.ring.push_back((txid, from));
    }
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IceCredentials {
    pub ufrag: String,
    pub pwd: String,
}

impl std::fmt::Debug for IceCredentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IceCredentials")
            .field("ufrag", &self.ufrag)
            .field("pwd", &"<redacted>")
            .finish()
    }
}

impl Drop for IceCredentials {
    fn drop(&mut self) {
        self.pwd.zeroize();
    }
}

impl IceCredentials {
    /// Fresh random credentials: 8-char ufrag (≥24 bits), 24-char pwd (≥128 bits).
    #[cfg(feature = "native")]
    pub fn random() -> Self {
        use crate::utils::helpers::random;
        Self {
            ufrag: random::ice_string(8),
            pwd: random::ice_string(24),
        }
    }
}

/// Result of handling an inbound binding request.
#[derive(Debug)]
pub struct BindingOutcome {
    /// Bytes to send back to `from`.
    pub response: Vec<u8>,
    /// The request carried USE-CANDIDATE: the controlling agent nominated `from`.
    /// Never set for a replayed transaction id.
    pub nominated: bool,
    /// Request was valid and fresh (consent-to-send refreshed, RFC 7675).
    /// `false` for error responses and for retransmitted transaction ids.
    pub authenticated: bool,
}

/// Server-side ICE-lite agent (RFC 8445 §2.5). Always controlled; answers
/// connectivity checks and tracks the nominated remote address.
#[derive(Debug)]
pub struct IceLiteAgent {
    pub local: IceCredentials,
    pub remote_ufrag: Option<String>,
    selected: Option<SocketAddr>,
    recent: RecentTransactions,
}

impl IceLiteAgent {
    pub fn new(local: IceCredentials) -> Self {
        Self {
            local,
            remote_ufrag: None,
            selected: None,
            recent: RecentTransactions::default(),
        }
    }

    pub fn set_remote_ufrag(&mut self, ufrag: impl Into<String>) {
        self.remote_ufrag = Some(ufrag.into());
    }

    pub fn selected(&self) -> Option<SocketAddr> {
        self.selected
    }

    /// Extract the local ufrag a request is addressed to (`USERNAME = local:remote`).
    /// Used by the transport to route a check to its session before auth.
    pub fn target_ufrag(msg: &Message) -> Option<&str> {
        msg.username()?.split(':').next()
    }

    /// Handle a binding request addressed to this agent.
    ///
    /// Nothing is ever sent to an unauthenticated source: a request with a
    /// bad or missing FINGERPRINT, missing USERNAME or MESSAGE-INTEGRITY,
    /// wrong ufrag or failing integrity check is dropped by returning `Err`
    /// (RFC 8489 §9.1.2 would allow 400/401 replies, but each is a reflection
    /// primitive for a spoofed source that merely knows a ufrag). The caller
    /// must send nothing on `Err`.
    ///
    /// Authenticated requests get a success response, or an
    /// integrity-protected 420 (unknown comprehension-required attribute) /
    /// 487 (role conflict) error response. Error replies carry no SOFTWARE so
    /// they stay about the size of the request.
    ///
    /// Replay protection: every authenticated transaction id (including those
    /// answered with an error) is remembered (last [`RECENT_TRANSACTIONS`]). A
    /// repeat from the same source is a retransmission and is answered again
    /// but neither nominates nor refreshes consent; a repeat from another
    /// source is dropped (`Err(Error::Replay)`). Short-term credentials carry
    /// no nonce, so ids older than the window cannot be detected.
    pub fn handle(&mut self, msg: &Message, from: SocketAddr) -> Result<BindingOutcome> {
        if msg.method != Method::Binding || msg.class != Class::Request {
            return Err(Error::Unsupported(
                "only binding requests are handled".into(),
            ));
        }
        // Borrowed, not cloned: the password must not be copied into
        // un-zeroized heap memory. Disjoint from the fields mutated below.
        let pwd = self.local.pwd.as_bytes();

        // FINGERPRINT is mandatory for ICE (RFC 8445 §7.1.1 via RFC 7983 demux).
        if !msg.verify_fingerprint()? {
            return Err(Error::Malformed("STUN: FINGERPRINT required".into()));
        }
        let Some(username) = msg.username() else {
            return Err(Error::Malformed("STUN: USERNAME required".into()));
        };
        let (local, remote) = username.split_once(':').unwrap_or((username, ""));
        let local_ok: bool = local.as_bytes().ct_eq(self.local.ufrag.as_bytes()).into();
        let remote_ok = self.remote_ufrag.as_deref().is_none_or(|r| r == remote);
        // verify_integrity also fails when MESSAGE-INTEGRITY is absent.
        if !local_ok || !remote_ok || msg.verify_integrity(pwd).is_err() {
            return Err(Error::Auth("STUN: unauthorized binding request".into()));
        }

        // Authenticated from here on.
        let replay_of = self.recent.source_of(&msg.transaction_id);
        if replay_of.is_some_and(|first| first != from) {
            return Err(Error::Replay);
        }
        let fresh = replay_of.is_none();
        if fresh {
            self.recent.remember(msg.transaction_id, from);
        }
        let unknown = unknown_required_attributes(msg);
        if !unknown.is_empty() {
            return Ok(error_response(
                msg,
                ErrorCode::UNKNOWN_ATTRIBUTE,
                "unknown attribute",
                pwd,
                &unknown,
            ));
        }
        // A lite agent is always controlled; the peer must be controlling.
        if !msg.has(attr::ICE_CONTROLLING) {
            return Ok(error_response(
                msg,
                ErrorCode::ROLE_CONFLICT,
                "role conflict",
                pwd,
                &[],
            ));
        }

        let nominated = fresh && msg.has(attr::USE_CANDIDATE);
        // The first authenticated check also selects its source even without
        // USE-CANDIDATE: a lite agent never sends checks of its own, so this
        // is the only way it learns where to send media before the controlling
        // peer nominates (regular nomination). A later nomination overrides it.
        if nominated || (fresh && self.selected.is_none()) {
            self.selected = Some(from);
        }
        let response = MessageBuilder::response_to(msg, Class::Success)
            .xor_mapped_address(from)
            .integrity(pwd)
            .fingerprint()
            .build();
        Ok(BindingOutcome {
            response,
            nominated,
            authenticated: fresh,
        })
    }
}

/// Comprehension-required attribute types we do not understand, among the
/// attributes covered by MESSAGE-INTEGRITY.
fn unknown_required_attributes(msg: &Message) -> Vec<u16> {
    let mut unknown: Vec<u16> = Vec::new();
    for a in msg.attributes() {
        if a.kind < 0x8000
            && !KNOWN_REQUEST_ATTRIBUTES.contains(&a.kind)
            && !unknown.contains(&a.kind)
        {
            unknown.push(a.kind);
        }
    }
    unknown
}

/// Integrity-protected error response for an authenticated request. No
/// SOFTWARE, so it is never meaningfully larger than the request.
fn error_response(
    msg: &Message,
    code: u16,
    reason: &str,
    key: &[u8],
    unknown: &[u16],
) -> BindingOutcome {
    let mut b = MessageBuilder::response_to(msg, Class::Error).error(code, reason);
    if code == ErrorCode::UNKNOWN_ATTRIBUTE {
        b = b.unknown_attributes(unknown);
    }
    BindingOutcome {
        response: b.integrity(key).fingerprint().build(),
        nominated: false,
        authenticated: false,
    }
}
