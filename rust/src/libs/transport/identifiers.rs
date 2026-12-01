//! Wire identifiers announced to subscribers (`a=msid`, `a=ssrc ... cname`).
//!
//! Internal ids are not valid SDP: a track id is `<peerId>:<mid>` (`:` is
//! not an RFC 4566 token character), peer ids may contain `@`, and a
//! publisher-chosen msid is attacker-controlled. The answer therefore never
//! carries them verbatim. Every wire id is a keyed hash:
//!
//! | wire field  | value |
//! |-------------|-------|
//! | stream id   | `s` + 24 hex chars of `HMAC-SHA256(key, "stream", room, publisher peer id, publisher stream id)` |
//! | track id    | `t` + 24 hex chars of `HMAC-SHA256(key, "track", room, internal track id)` |
//! | cname       | `c` + 24 hex chars of `HMAC-SHA256(key, "cname", room, peer id)` |
//!
//! `key` is a random 256-bit secret generated when the server starts. It is
//! never logged or exposed, so subscribers cannot confirm a guessed peer id
//! or track id offline (the real peer id is published separately, in the
//! track list, only to members of the room). Ids are stable while the
//! server runs and change on restart, which is fine: they are only labels
//! the browser sees during a session. Each field is length-prefixed in the
//! MAC input, so distinct tuples never collide by concatenation, and a
//! publisher's audio and video still share one stream id and cname
//! (`MediaStream` grouping and lip-sync). The JS client keys subscriptions
//! by app-level track id and transceiver, never by msid or cname.

use hmac::{Hmac, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::libs::sfu::TrackInfo;
use crate::utils::helpers::{bytes::to_hex, random};

/// Hex characters kept from a MAC (96 bits).
const HASH_HEX_LEN: usize = 24;

type HmacSha256 = Hmac<Sha256>;

/// Server-secret key for wire ids. Zeroised on drop; `Debug` is redacted.
pub(super) struct WireIdKey(Zeroizing<[u8; 32]>);

impl WireIdKey {
    /// Fresh random key from the OS CSPRNG.
    pub fn random() -> Self {
        // Filled in place: no unzeroised stack copy of the key is left behind.
        let mut key = Zeroizing::new([0u8; 32]);
        random::fill(&mut *key);
        Self(key)
    }

    #[cfg(test)]
    fn fixed(b: u8) -> Self {
        Self(Zeroizing::new([b; 32]))
    }

    fn opaque(&self, prefix: char, parts: &[&str]) -> String {
        // HMAC accepts keys of any length, so construction cannot fail.
        let mut mac = <HmacSha256 as Mac>::new_from_slice(&*self.0)
            .expect("HMAC-SHA256 accepts keys of any length");
        for p in parts {
            mac.update(&(p.len() as u64).to_be_bytes());
            mac.update(p.as_bytes());
        }
        let mut out = String::with_capacity(1 + HASH_HEX_LEN);
        out.push(prefix);
        out.push_str(&to_hex(&mac.finalize().into_bytes())[..HASH_HEX_LEN]);
        out
    }
}

impl std::fmt::Debug for WireIdKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("WireIdKey(<redacted>)")
    }
}

/// SDP-safe identifiers for one published track.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct WireIds {
    pub cname: String,
    pub stream_id: String,
    pub track_id: String,
}

pub(super) fn wire_ids(key: &WireIdKey, track: &TrackInfo) -> WireIds {
    WireIds {
        cname: key.opaque('c', &["cname", &track.room, &track.peer_id]),
        stream_id: key.opaque(
            's',
            &["stream", &track.room, &track.peer_id, &track.stream_id],
        ),
        track_id: key.opaque('t', &["track", &track.room, &track.track_id]),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn track(peer: &str, id: &str, stream: &str) -> TrackInfo {
        TrackInfo {
            track_id: id.into(),
            room: "room".into(),
            peer_id: peer.into(),
            publisher: 1,
            kind: "audio".into(),
            codec: "opus".into(),
            clock_rate: 48_000,
            ssrc: 1,
            stream_id: stream.into(),
        }
    }

    fn is_token(s: &str) -> bool {
        !s.is_empty()
            && s.len() <= 64
            && s.bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`{|}~".contains(&c))
    }

    #[test]
    fn ids_are_token_safe_opaque_and_deterministic() {
        let key = WireIdKey::fixed(1);
        let t = track("alice@example.com", "alice@example.com:0", "streamA");
        let a = wire_ids(&key, &t);
        assert_eq!(a, wire_ids(&key, &t));
        for id in [&a.cname, &a.stream_id, &a.track_id] {
            assert!(is_token(id) && id.len() == 1 + HASH_HEX_LEN, "{id}");
            assert!(!id.contains("alice") && !id.contains(':'));
        }
    }

    #[test]
    fn ids_depend_on_the_server_secret() {
        let t = track("alice", "alice:0", "s");
        let a = wire_ids(&WireIdKey::fixed(1), &t);
        let b = wire_ids(&WireIdKey::fixed(2), &t);
        assert_ne!(a.cname, b.cname);
        assert_ne!(a.stream_id, b.stream_id);
        assert_ne!(a.track_id, b.track_id);
        assert_ne!(
            WireIdKey::random().opaque('c', &["x"]),
            WireIdKey::random().opaque('c', &["x"])
        );
    }

    #[test]
    fn distinct_inputs_give_distinct_ids_and_one_publisher_is_grouped() {
        let key = WireIdKey::fixed(1);
        let a = wire_ids(&key, &track("a", "a:0", "s"));
        let b = wire_ids(&key, &track("a", "a:1", "s"));
        let c = wire_ids(&key, &track("b", "b:0", "s"));
        assert_eq!(a.stream_id, b.stream_id, "same publisher stream is grouped");
        assert_eq!(a.cname, b.cname, "one cname per peer for lip-sync");
        assert_ne!(a.track_id, b.track_id);
        assert_ne!(
            a.stream_id, c.stream_id,
            "same msid from two peers must not merge"
        );
        assert_ne!(a.cname, c.cname);
    }

    #[test]
    fn key_debug_is_redacted() {
        assert_eq!(
            format!("{:?}", WireIdKey::fixed(9)),
            "WireIdKey(<redacted>)"
        );
    }
}
