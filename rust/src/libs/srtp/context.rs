use std::collections::HashMap;

use aes::cipher::KeyInit;
use aes::Aes128;
use hmac::{Hmac, Mac};
use sha1::Sha1;
use zeroize::{Zeroize, ZeroizeOnDrop};

use super::kdf::{aes_cm_keystream_xor, derive, label};
use crate::libs::rtp::RtpHeader;
use crate::utils::error::{malformed, Error, Result};

pub const MASTER_KEY_LEN: usize = 16;
pub const MASTER_SALT_LEN: usize = 14;
pub const AUTH_TAG_LEN: usize = 10;
/// Maximum number of SSRCs tracked per context. When full, the least
/// recently used receive-only SSRC is evicted (see [`SrtpContext`]).
pub(super) const MAX_SSRC_STATES: usize = 1024;
const REPLAY_WINDOW: u64 = 64;
/// Send-state tombstones kept after `remove_ssrc` (see [`SrtpContext`]).
pub(super) const MAX_SEND_TOMBSTONES: usize = 1024;
/// Highest SRTCP index (31 bits, RFC 3711 §3.4); exhausting it needs a rekey.
pub(super) const SRTCP_INDEX_MAX: u32 = 0x7FFF_FFFF;
/// Error message for a send index that would reuse keystream.
pub(super) const SEND_INDEX_USED: &str = "SRTP index already used or too old to send";

type HmacSha1 = Hmac<Sha1>;

/// Master key + salt for one direction, as exported from DTLS (RFC 5764 §4.2).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SrtpKeys {
    pub master_key: [u8; MASTER_KEY_LEN],
    pub master_salt: [u8; MASTER_SALT_LEN],
}

impl std::fmt::Debug for SrtpKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SrtpKeys(<redacted>)")
    }
}

impl SrtpKeys {
    /// Split RFC 5764 keying material
    /// `client_key | server_key | client_salt | server_salt` into (client, server).
    pub fn split_dtls_material(m: &[u8]) -> Result<(SrtpKeys, SrtpKeys)> {
        if m.len() != 2 * (MASTER_KEY_LEN + MASTER_SALT_LEN) {
            return Err(malformed("bad DTLS-SRTP keying material length"));
        }
        let k = MASTER_KEY_LEN;
        let s = MASTER_SALT_LEN;
        let mut ck = SrtpKeys {
            master_key: [0; 16],
            master_salt: [0; 14],
        };
        let mut sk = ck.clone();
        ck.master_key.copy_from_slice(&m[..k]);
        sk.master_key.copy_from_slice(&m[k..2 * k]);
        ck.master_salt.copy_from_slice(&m[2 * k..2 * k + s]);
        sk.master_salt.copy_from_slice(&m[2 * k + s..]);
        Ok((ck, sk))
    }
}

/// 64-entry sliding window over 48-bit (SRTP) or 31-bit (SRTCP) indices
/// (RFC 3711 §3.3.2): the highest index seen plus a bitmap of the 64 before it.
#[derive(Debug, Default, Clone, Copy)]
struct ReplayWindow {
    initialized: bool,
    max_index: u64,
    bitmap: u64,
}

impl ReplayWindow {
    /// True if `index` was not seen yet and is less than 64 behind the highest.
    fn is_fresh(&self, index: u64) -> bool {
        if !self.initialized || index > self.max_index {
            return true;
        }
        let delta = self.max_index - index;
        delta < REPLAY_WINDOW && self.bitmap & (1 << delta) == 0
    }

    fn accept(&mut self, index: u64) {
        if !self.initialized {
            *self = Self {
                initialized: true,
                max_index: index,
                bitmap: 1,
            };
        } else if index > self.max_index {
            let shift = index - self.max_index;
            self.bitmap = if shift >= REPLAY_WINDOW {
                1
            } else {
                (self.bitmap << shift) | 1
            };
            self.max_index = index;
        } else {
            self.bitmap |= 1 << (self.max_index - index);
        }
    }
}

/// RTP index tracking for one direction of one SSRC: (ROC, SEQ) of the
/// highest index plus the window used to reject reused / replayed indices.
#[derive(Debug, Default, Clone, Copy)]
pub(super) struct RtpIndex {
    roc: u32,
    last_seq: u16,
    window: ReplayWindow,
}

impl RtpIndex {
    /// State whose highest index is (`roc`, `last_seq`); for tests.
    #[cfg(test)]
    pub(super) fn at(roc: u32, last_seq: u16) -> Self {
        let mut st = Self::default();
        st.accept(roc, last_seq);
        st
    }

    fn accept(&mut self, roc: u32, seq: u16) {
        let index = rtp_index(roc, seq);
        self.window.accept(index);
        if index == self.window.max_index {
            self.roc = roc;
            self.last_seq = seq;
        }
    }
}

/// Everything needed to keep sending on an SSRC without reusing keystream.
#[derive(Debug, Default, Clone, Copy)]
struct SendState {
    rtp: RtpIndex,
    /// Next SRTCP index to use; `SRTCP_INDEX_MAX + 1` once exhausted.
    rtcp_next: u32,
}

#[derive(Debug, Default, Clone, Copy)]
struct SsrcState {
    recv_rtp: RtpIndex,
    recv_rtcp: ReplayWindow,
    send: SendState,
    /// Set once this SSRC has been protected (sent). Such state is never
    /// evicted or forgotten: restarting its indices would reuse keystream.
    has_sent: bool,
    /// Context tick of the last successful use, for LRU eviction.
    last_used: u64,
}

struct SessionKeys {
    cipher: Aes128,
    /// HMAC-SHA1 already keyed with the session auth key; cloned per packet.
    mac: HmacSha1,
    salt: [u8; 14],
}

impl Drop for SessionKeys {
    fn drop(&mut self) {
        self.salt.zeroize();
    }
}

impl SessionKeys {
    fn derive(keys: &SrtpKeys, enc: u8, auth: u8, salt: u8) -> Self {
        let mut enc_key = derive(&keys.master_key, &keys.master_salt, enc, 16);
        let cipher = Aes128::new(enc_key.as_slice().into());
        enc_key.zeroize();
        let mut auth_key = derive(&keys.master_key, &keys.master_salt, auth, 20);
        // HMAC accepts keys of any length (long keys are hashed, short ones
        // padded), so `new_from_slice` cannot fail for HMAC-SHA1.
        let mac = <HmacSha1 as Mac>::new_from_slice(&auth_key)
            .expect("HMAC-SHA1 accepts keys of any length");
        auth_key.zeroize();
        let mut salt_key = derive(&keys.master_key, &keys.master_salt, salt, 14);
        let mut s = [0u8; 14];
        s.copy_from_slice(&salt_key);
        salt_key.zeroize();
        Self {
            cipher,
            mac,
            salt: s,
        }
    }

    fn iv(&self, ssrc: u32, index: u64) -> [u8; 16] {
        let mut iv = [0u8; 16];
        iv[..14].copy_from_slice(&self.salt);
        for (i, b) in ssrc.to_be_bytes().iter().enumerate() {
            iv[4 + i] ^= b;
        }
        let idx = index.to_be_bytes(); // 8 bytes, top 2 are zero for 48-bit index
        for i in 0..6 {
            iv[8 + i] ^= idx[2 + i];
        }
        iv
    }

    fn keyed_mac(&self, parts: &[&[u8]]) -> HmacSha1 {
        let mut mac = self.mac.clone();
        for p in parts {
            mac.update(p);
        }
        mac
    }

    fn tag(&self, parts: &[&[u8]]) -> [u8; AUTH_TAG_LEN] {
        let full = self.keyed_mac(parts).finalize().into_bytes();
        let mut t = [0u8; AUTH_TAG_LEN];
        t.copy_from_slice(&full[..AUTH_TAG_LEN]);
        t
    }

    fn verify(&self, parts: &[&[u8]], tag: &[u8]) -> Result<()> {
        self.keyed_mac(parts)
            .verify_truncated_left(tag)
            .map_err(|_| Error::Auth("SRTP auth tag".into()))
    }
}

/// One direction of an SRTP session (use two: inbound and outbound).
///
/// Per-SSRC state (rollover counter, replay windows, SRTCP index) is created
/// only after a packet authenticates (inbound) or is protected (outbound), so
/// forged packets cannot consume state. At most 1024 SSRCs are tracked.
///
/// Receive side: when a new SSRC arrives at the cap, the least recently used
/// SSRC that has only been received is evicted. An evicted SSRC that comes
/// back restarts at ROC 0 with an empty replay window; if its real ROC was
/// above 0 its packets fail authentication until
/// [`SrtpContext::remove_ssrc`] is called for it or the context is rekeyed.
///
/// Send side: an SRTP or SRTCP index is never encrypted twice. `protect_*`
/// rejects a reused index or one 64 or more behind the highest sent (use
/// RTX for retransmission), and fails with [`Error::Limit`] when the ROC or
/// SRTCP index is exhausted. Sent SSRCs are never evicted, so a send context
/// at the cap fails with [`Error::Limit`] until `remove_ssrc` frees an entry.
/// Removing a sent SSRC keeps a tombstone of its indices: if it is sent
/// again it continues after them. The only way to reset send state is a new
/// `SrtpContext` with new keys.
pub struct SrtpContext {
    rtp: SessionKeys,
    rtcp: SessionKeys,
    states: HashMap<u32, SsrcState>,
    /// Send indices of removed SSRCs, kept so they are never reused.
    send_tombstones: HashMap<u32, SendState>,
    /// Monotonic use counter driving LRU eviction.
    tick: u64,
}

impl std::fmt::Debug for SrtpContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SrtpContext")
            .field("ssrcs", &self.states.len())
            .field("send_tombstones", &self.send_tombstones.len())
            .finish()
    }
}

impl SrtpContext {
    pub fn new(keys: &SrtpKeys) -> Self {
        Self {
            rtp: SessionKeys::derive(
                keys,
                label::RTP_ENCRYPTION,
                label::RTP_AUTH,
                label::RTP_SALT,
            ),
            rtcp: SessionKeys::derive(
                keys,
                label::RTCP_ENCRYPTION,
                label::RTCP_AUTH,
                label::RTCP_SALT,
            ),
            states: HashMap::new(),
            send_tombstones: HashMap::new(),
            tick: 0,
        }
    }

    /// Stop tracking `ssrc` (e.g. when its track ends), freeing its slot.
    ///
    /// Receive state (ROC, replay windows) is deleted. Send state is kept as
    /// a tombstone (ROC, highest sent index, window, SRTCP index) so that if
    /// the SSRC is protected again it continues after the indices already
    /// used instead of reusing keystream; sequence numbers behind the old
    /// highest index are then rejected. Removing an unknown SSRC is a no-op.
    ///
    /// # Errors
    /// [`Error::Limit`] if `ssrc` has been sent and 1024 tombstones are
    /// already stored; the SSRC then stays tracked. Rekey to reset.
    pub fn remove_ssrc(&mut self, ssrc: u32) -> Result<()> {
        let Some(st) = self.states.get(&ssrc) else {
            return Ok(());
        };
        if st.has_sent {
            if self.send_tombstones.len() >= MAX_SEND_TOMBSTONES {
                return Err(Error::Limit(
                    "too many removed sending SSRCs in SRTP context; rekey required".into(),
                ));
            }
            self.send_tombstones.insert(ssrc, st.send);
        }
        self.states.remove(&ssrc);
        Ok(())
    }

    /// Number of SSRCs currently tracked (at most 1024; tombstones excluded).
    #[must_use]
    pub fn ssrc_count(&self) -> usize {
        self.states.len()
    }

    /// Copy of the state for `ssrc` (restoring a send tombstone), or a fresh
    /// one. Never allocates, so it is safe to call before authentication.
    fn peek(&self, ssrc: u32) -> SsrcState {
        if let Some(st) = self.states.get(&ssrc) {
            return *st;
        }
        match self.send_tombstones.get(&ssrc) {
            Some(send) => SsrcState {
                send: *send,
                has_sent: true,
                ..SsrcState::default()
            },
            None => SsrcState::default(),
        }
    }

    /// Store `st` for `ssrc`, evicting the LRU receive-only SSRC at the cap.
    fn commit(&mut self, ssrc: u32, mut st: SsrcState) -> Result<()> {
        if !self.states.contains_key(&ssrc) && self.states.len() >= MAX_SSRC_STATES {
            let lru = self
                .states
                .iter()
                .filter(|(_, s)| !s.has_sent)
                .min_by_key(|(_, s)| s.last_used)
                .map(|(&k, _)| k)
                .ok_or_else(|| Error::Limit("too many sending SSRCs in SRTP context".into()))?;
            self.states.remove(&lru);
        }
        // `st` was built from the tombstone (see `peek`), so nothing is lost.
        self.send_tombstones.remove(&ssrc);
        self.tick += 1;
        st.last_used = self.tick;
        self.states.insert(ssrc, st);
        Ok(())
    }

    /// Set the send counters of `ssrc` directly; for exhaustion tests.
    #[cfg(test)]
    pub(super) fn set_send_state(&mut self, ssrc: u32, rtp: RtpIndex, rtcp_next: u32) {
        let mut st = self.peek(ssrc);
        st.send = SendState { rtp, rtcp_next };
        st.has_sent = true;
        self.states.insert(ssrc, st);
    }

    /// Encrypt + authenticate an RTP packet in place (appends the tag).
    ///
    /// # Errors
    /// `Error::State("SRTP index already used or too old to send")` if this
    /// SSRC already sent the index or it is 64 or more behind the highest
    /// sent; [`Error::Limit`] when the ROC is exhausted or the context is
    /// full. The packet is unchanged on error.
    pub fn protect_rtp(&mut self, packet: &mut Vec<u8>) -> Result<()> {
        let h = RtpHeader::parse(packet)?;
        let mut st = self.peek(h.ssrc);
        // Estimate against the highest sent index (RFC 3711 §3.3.1) so a
        // packet sent late across the 16-bit wrap keeps its old ROC.
        let roc = match estimate_roc(&st.send.rtp, h.sequence) {
            Ok(roc) => roc,
            Err(RocError::BeforeStart) => return Err(Error::State(SEND_INDEX_USED.into())),
            Err(RocError::Exhausted) => {
                return Err(Error::Limit(
                    "SRTP rollover counter exhausted; rekey required".into(),
                ))
            }
        };
        let index = rtp_index(roc, h.sequence);
        if !st.send.rtp.window.is_fresh(index) {
            return Err(Error::State(SEND_INDEX_USED.into()));
        }
        st.send.rtp.accept(roc, h.sequence);
        st.has_sent = true;
        self.commit(h.ssrc, st)?;
        let iv = self.rtp.iv(h.ssrc, index);
        aes_cm_keystream_xor(&self.rtp.cipher, &iv, &mut packet[h.header_len..]);
        let tag = self.rtp.tag(&[packet, &roc.to_be_bytes()]);
        packet.extend_from_slice(&tag);
        Ok(())
    }

    /// Verify + decrypt an SRTP packet in place (strips the tag).
    pub fn unprotect_rtp(&mut self, packet: &mut Vec<u8>) -> Result<()> {
        if packet.len() < 12 + AUTH_TAG_LEN {
            return Err(malformed("SRTP packet too short"));
        }
        let body_len = packet.len() - AUTH_TAG_LEN;
        let h = RtpHeader::parse(&packet[..body_len])?;
        let mut st = self.peek(h.ssrc);
        let roc = match estimate_roc(&st.recv_rtp, h.sequence) {
            Ok(roc) => roc,
            // Before the first packet of the stream: treat as too old.
            Err(RocError::BeforeStart) => return Err(Error::Replay),
            Err(RocError::Exhausted) => {
                return Err(Error::Limit("SRTP rollover counter exhausted".into()))
            }
        };
        let index = rtp_index(roc, h.sequence);
        if !st.recv_rtp.window.is_fresh(index) {
            return Err(Error::Replay);
        }
        let (body, tag) = packet.split_at(body_len);
        self.rtp.verify(&[body, &roc.to_be_bytes()], tag)?;

        // Authenticated: only now may the SSRC consume state.
        st.recv_rtp.accept(roc, h.sequence);
        self.commit(h.ssrc, st)?;
        packet.truncate(body_len);
        let iv = self.rtp.iv(h.ssrc, index);
        aes_cm_keystream_xor(&self.rtp.cipher, &iv, &mut packet[h.header_len..]);
        Ok(())
    }

    /// SRTCP protect (RFC 3711 §3.4): encrypts after the first 8 bytes,
    /// appends `E|index` and the tag.
    ///
    /// # Errors
    /// [`Error::Limit`] once the 31-bit SRTCP index is exhausted (rekey) or
    /// the context is full. The packet is unchanged on error.
    pub fn protect_rtcp(&mut self, packet: &mut Vec<u8>) -> Result<()> {
        if packet.len() < 8 {
            return Err(malformed("RTCP too short"));
        }
        let ssrc = u32::from_be_bytes([packet[4], packet[5], packet[6], packet[7]]);
        let mut st = self.peek(ssrc);
        let index = st.send.rtcp_next;
        if index > SRTCP_INDEX_MAX {
            return Err(Error::Limit("SRTCP index exhausted; rekey required".into()));
        }
        st.send.rtcp_next = index + 1;
        st.has_sent = true;
        self.commit(ssrc, st)?;
        let iv = self.rtcp.iv(ssrc, u64::from(index));
        aes_cm_keystream_xor(&self.rtcp.cipher, &iv, &mut packet[8..]);
        packet.extend_from_slice(&(0x8000_0000 | index).to_be_bytes());
        let tag = self.rtcp.tag(&[packet]);
        packet.extend_from_slice(&tag);
        Ok(())
    }

    /// SRTCP unprotect: rejects replays, verifies the tag, strips
    /// `E|index` and the tag, and decrypts when the E bit is set.
    pub fn unprotect_rtcp(&mut self, packet: &mut Vec<u8>) -> Result<()> {
        if packet.len() < 8 + 4 + AUTH_TAG_LEN {
            return Err(malformed("SRTCP too short"));
        }
        let tag_at = packet.len() - AUTH_TAG_LEN;
        let e_idx = u32::from_be_bytes([
            packet[tag_at - 4],
            packet[tag_at - 3],
            packet[tag_at - 2],
            packet[tag_at - 1],
        ]);
        let index = u64::from(e_idx & SRTCP_INDEX_MAX);
        let ssrc = u32::from_be_bytes([packet[4], packet[5], packet[6], packet[7]]);
        let mut st = self.peek(ssrc);
        // Cheap replay check first; state changes only after the tag verifies.
        if !st.recv_rtcp.is_fresh(index) {
            return Err(Error::Replay);
        }
        let (authed, tag) = packet.split_at(tag_at);
        self.rtcp.verify(&[authed], tag)?;
        st.recv_rtcp.accept(index);
        self.commit(ssrc, st)?;
        packet.truncate(tag_at - 4);
        if e_idx & 0x8000_0000 != 0 {
            let iv = self.rtcp.iv(ssrc, index);
            aes_cm_keystream_xor(&self.rtcp.cipher, &iv, &mut packet[8..]);
        }
        Ok(())
    }
}

/// 48-bit SRTP packet index `2^16 * ROC + SEQ` (RFC 3711 §3.3.1).
fn rtp_index(roc: u32, seq: u16) -> u64 {
    (u64::from(roc) << 16) | u64::from(seq)
}

/// Why no ROC could be estimated for a sequence number.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum RocError {
    /// The packet belongs to ROC -1, i.e. precedes the first packet.
    BeforeStart,
    /// The packet would need ROC 2^32; the 48-bit index space is used up.
    Exhausted,
}

/// RFC 3711 Appendix A rollover-counter guess relative to the highest index.
pub(super) fn estimate_roc(st: &RtpIndex, seq: u16) -> std::result::Result<u32, RocError> {
    if !st.window.initialized {
        return Ok(0);
    }
    let (s_l, seq) = (i32::from(st.last_seq), i32::from(seq));
    if s_l < 32768 {
        if seq - s_l > 32768 {
            st.roc.checked_sub(1).ok_or(RocError::BeforeStart)
        } else {
            Ok(st.roc)
        }
    } else if s_l - 32768 > seq {
        st.roc.checked_add(1).ok_or(RocError::Exhausted)
    } else {
        Ok(st.roc)
    }
}
