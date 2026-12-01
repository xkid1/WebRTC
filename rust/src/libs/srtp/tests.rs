use hmac::{Hmac, Mac};
use sha1::Sha1;

use super::context::{
    estimate_roc, RocError, RtpIndex, MAX_SEND_TOMBSTONES, MAX_SSRC_STATES, SEND_INDEX_USED,
    SRTCP_INDEX_MAX,
};
use super::kdf::label;
use super::*;
use crate::libs::rtp::{build_pli, RtpHeader};
use crate::utils::helpers::bytes::from_hex;
use crate::Error;

fn arr<const N: usize>(hex: &str) -> [u8; N] {
    from_hex(hex).unwrap().try_into().unwrap()
}

/// RFC 3711 Appendix B.3 key derivation test vectors.
#[test]
fn rfc3711_key_derivation() {
    let key = arr::<16>("E1F97A0D3E018BE0D64FA32C06DE4139");
    let salt = arr::<14>("0EC675AD498AFEEBB6960B3AABE6");
    assert_eq!(
        derive(&key, &salt, label::RTP_ENCRYPTION, 16),
        from_hex("C61E7A93744F39EE10734AFE3FF7A087").unwrap()
    );
    assert_eq!(
        derive(&key, &salt, label::RTP_SALT, 14),
        from_hex("30CBBC08863D8C85D49DB34A9AE1").unwrap()
    );
    assert_eq!(
        derive(&key, &salt, label::RTP_AUTH, 20),
        from_hex("CEBE321F6FF7716B6FD4AB49AF256A156D38BAA4").unwrap()
    );
}

/// RFC 3711 Appendix B.2 AES-CM keystream.
#[test]
fn rfc3711_aes_cm_keystream() {
    use aes::cipher::KeyInit;
    let cipher = aes::Aes128::new(&arr::<16>("2B7E151628AED2A6ABF7158809CF4F3C").into());
    let iv = arr::<16>("F0F1F2F3F4F5F6F7F8F9FAFBFCFD0000");
    let mut ks = [0u8; 32];
    aes_cm_keystream_xor(&cipher, &iv, &mut ks);
    assert_eq!(
        ks.to_vec(),
        from_hex("E03EAD0935C95E80E166B16DD92B4EB4D23513162B02D0F72A43A2FE4A5F97AB").unwrap()
    );
}

fn keys() -> SrtpKeys {
    SrtpKeys {
        master_key: [7; 16],
        master_salt: [9; 14],
    }
}

fn rtp(seq: u16) -> Vec<u8> {
    rtp_from(0x1234, seq)
}

fn rtp_from(ssrc: u32, seq: u16) -> Vec<u8> {
    RtpHeader {
        marker: false,
        payload_type: 111,
        sequence: seq,
        timestamp: 0,
        ssrc,
        csrc_count: 0,
        has_extension: false,
        padding: false,
        header_len: 12,
    }
    .write(b"hello opus frame")
}

#[test]
fn rtp_roundtrip_and_replay() {
    let mut tx = SrtpContext::new(&keys());
    let mut rx = SrtpContext::new(&keys());
    let plain = rtp(100);
    let mut p = plain.clone();
    tx.protect_rtp(&mut p).unwrap();
    assert_ne!(&p[12..28], &plain[12..28]);
    let wire = p.clone();
    rx.unprotect_rtp(&mut p).unwrap();
    assert_eq!(p, plain);
    let mut again = wire;
    assert_eq!(rx.unprotect_rtp(&mut again), Err(Error::Replay));
}

#[test]
fn rtp_tamper_detected() {
    let mut tx = SrtpContext::new(&keys());
    let mut rx = SrtpContext::new(&keys());
    let mut p = rtp(1);
    tx.protect_rtp(&mut p).unwrap();
    p[14] ^= 0xff;
    assert!(matches!(rx.unprotect_rtp(&mut p), Err(Error::Auth(_))));
}

#[test]
fn rtp_rollover_and_reordering() {
    let mut tx = SrtpContext::new(&keys());
    let mut rx = SrtpContext::new(&keys());
    let seqs = [65533u16, 65534, 65535, 1, 0, 2, 3];
    let mut wire: Vec<Vec<u8>> = Vec::new();
    for s in [65533u16, 65534, 65535, 0, 1, 2, 3] {
        let mut p = rtp(s);
        tx.protect_rtp(&mut p).unwrap();
        wire.push(p);
    }
    // deliver with 0 and 1 swapped
    let order = [0usize, 1, 2, 4, 3, 5, 6];
    for (i, &o) in order.iter().enumerate() {
        let mut p = wire[o].clone();
        rx.unprotect_rtp(&mut p)
            .unwrap_or_else(|e| panic!("seq {} failed: {e}", seqs[i]));
        assert_eq!(RtpHeader::parse(&p).unwrap().sequence, seqs[i]);
    }
}

#[test]
fn rtcp_roundtrip() {
    let mut tx = SrtpContext::new(&keys());
    let mut rx = SrtpContext::new(&keys());
    let plain = build_pli(0xAAAA, 0xBBBB);
    let mut p = plain.clone();
    tx.protect_rtcp(&mut p).unwrap();
    assert_eq!(p.len(), plain.len() + 4 + AUTH_TAG_LEN);
    let wire = p.clone();
    rx.unprotect_rtcp(&mut p).unwrap();
    assert_eq!(p, plain);
    let mut again = wire;
    assert_eq!(rx.unprotect_rtcp(&mut again), Err(Error::Replay));
}

#[test]
fn split_dtls_material() {
    let m: Vec<u8> = (0..60u8).collect();
    let (c, s) = SrtpKeys::split_dtls_material(&m).unwrap();
    assert_eq!(c.master_key[0], 0);
    assert_eq!(s.master_key[0], 16);
    assert_eq!(c.master_salt[0], 32);
    assert_eq!(s.master_salt[0], 46);
}

/// Deterministic xorshift64 so the forged-packet test needs no RNG crate.
fn xorshift(state: &mut u64) -> u64 {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    *state
}

fn protect(tx: &mut SrtpContext, ssrc: u32, seq: u16) -> Vec<u8> {
    let mut p = rtp_from(ssrc, seq);
    tx.protect_rtp(&mut p).unwrap();
    p
}

#[test]
fn rtp_send_side_reorder_across_wrap_keeps_old_roc() {
    let mut tx = SrtpContext::new(&keys());
    let mut rx = SrtpContext::new(&keys());
    for seq in [65534u16, 0, 65535] {
        let mut p = protect(&mut tx, 0x1234, seq);
        rx.unprotect_rtp(&mut p)
            .unwrap_or_else(|e| panic!("seq {seq} failed: {e}"));
        assert_eq!(p, rtp(seq));
    }
    // The stream continues in ROC 1 after the late packet.
    let mut p = protect(&mut tx, 0x1234, 1);
    rx.unprotect_rtp(&mut p).unwrap();
}

#[test]
fn rtp_send_side_reorder_decrypts_when_receiver_sees_sorted_order() {
    let mut tx = SrtpContext::new(&keys());
    let mut rx = SrtpContext::new(&keys());
    let wire: Vec<Vec<u8>> = [65534u16, 0, 65535]
        .iter()
        .map(|&s| protect(&mut tx, 0x1234, s))
        .collect();
    for i in [0usize, 2, 1] {
        let mut p = wire[i].clone();
        rx.unprotect_rtp(&mut p).unwrap();
    }
}

#[test]
fn forged_packets_do_not_consume_ssrc_state() {
    let mut tx = SrtpContext::new(&keys());
    let mut rx = SrtpContext::new(&keys());
    let mut rng = 0x9E37_79B9_7F4A_7C15u64;
    for _ in 0..2000 {
        let ssrc = xorshift(&mut rng) as u32;
        let mut forged = rtp_from(ssrc, xorshift(&mut rng) as u16);
        forged.extend_from_slice(&xorshift(&mut rng).to_be_bytes());
        forged.extend_from_slice(&[0xA5; 2]);
        assert!(matches!(rx.unprotect_rtp(&mut forged), Err(Error::Auth(_))));
    }
    assert_eq!(rx.ssrc_count(), 0);

    let mut p = protect(&mut tx, 0xC0FF_EE00, 10);
    rx.unprotect_rtp(&mut p).unwrap();
    assert_eq!(p, rtp_from(0xC0FF_EE00, 10));
    assert_eq!(rx.ssrc_count(), 1);
}

#[test]
fn forged_rtcp_does_not_consume_ssrc_state() {
    let mut rx = SrtpContext::new(&keys());
    let mut forged = build_pli(0xAAAA, 0xBBBB);
    forged.extend_from_slice(&0x8000_0001u32.to_be_bytes());
    forged.extend_from_slice(&[0; AUTH_TAG_LEN]);
    assert!(matches!(
        rx.unprotect_rtcp(&mut forged),
        Err(Error::Auth(_))
    ));
    assert_eq!(rx.ssrc_count(), 0);
}

#[test]
fn receive_side_evicts_least_recently_used_ssrc_past_the_cap() {
    let mut rx = SrtpContext::new(&keys());
    let first = protect(&mut SrtpContext::new(&keys()), 0, 1);
    let mut p = first.clone();
    rx.unprotect_rtp(&mut p).unwrap();

    // Fill to the cap and well past it with distinct senders; SSRC 0 stays
    // recently used, so other SSRCs are evicted instead.
    let total = MAX_SSRC_STATES as u32 + 500;
    for ssrc in 1..=total {
        let mut tx = SrtpContext::new(&keys());
        let mut p = protect(&mut tx, ssrc, 1);
        rx.unprotect_rtp(&mut p)
            .unwrap_or_else(|e| panic!("ssrc {ssrc} failed: {e}"));
        if ssrc % 100 == 0 {
            let mut keepalive = protect(&mut tx, 0, ssrc as u16 + 1);
            rx.unprotect_rtp(&mut keepalive).unwrap();
        }
        assert!(rx.ssrc_count() <= MAX_SSRC_STATES);
    }
    assert_eq!(rx.ssrc_count(), MAX_SSRC_STATES);

    // SSRC 0 survived: its replay window still rejects the first packet.
    let mut replay = first;
    assert_eq!(rx.unprotect_rtp(&mut replay), Err(Error::Replay));
}

#[test]
fn send_side_never_evicts_and_hits_limit_until_ssrc_removed() {
    let mut tx = SrtpContext::new(&keys());
    for ssrc in 0..MAX_SSRC_STATES as u32 {
        protect(&mut tx, ssrc, 1);
    }
    let mut extra = rtp_from(0xFFFF_0000, 1);
    let before = extra.clone();
    assert!(matches!(tx.protect_rtp(&mut extra), Err(Error::Limit(_))));
    assert_eq!(extra, before, "packet must be untouched on error");

    tx.remove_ssrc(7).unwrap();
    assert_eq!(tx.ssrc_count(), MAX_SSRC_STATES - 1);
    tx.protect_rtp(&mut extra).unwrap();
}

#[test]
fn remove_ssrc_clears_rtp_and_rtcp_state() {
    let mut tx = SrtpContext::new(&keys());
    let mut rx = SrtpContext::new(&keys());
    let mut rtcp = build_pli(0x1234, 0xBBBB);
    tx.protect_rtcp(&mut rtcp).unwrap();
    let rtcp_wire = rtcp.clone();
    rx.unprotect_rtcp(&mut rtcp).unwrap();
    let rtp_wire = protect(&mut tx, 0x1234, 5);
    rx.unprotect_rtp(&mut rtp_wire.clone()).unwrap();
    assert_eq!(rx.ssrc_count(), 1);

    rx.remove_ssrc(0x1234).unwrap();
    rx.remove_ssrc(0xDEAD).unwrap(); // unknown SSRC is a no-op
    assert_eq!(rx.ssrc_count(), 0);
    // Both replay windows were forgotten together with the SSRC.
    rx.unprotect_rtp(&mut rtp_wire.clone()).unwrap();
    rx.unprotect_rtcp(&mut rtcp_wire.clone()).unwrap();
}

#[test]
fn malformed_and_short_packets_return_err() {
    let mut tx = SrtpContext::new(&keys());
    let mut rx = SrtpContext::new(&keys());
    let mut bad_version = rtp(1);
    bad_version[0] = 0x40;
    let mut csrc_overrun = rtp(1);
    csrc_overrun[0] |= 0x0F;
    let mut ext_overrun = rtp(1);
    ext_overrun[0] |= 0x10;
    ext_overrun.extend_from_slice(&[0; AUTH_TAG_LEN]);
    let inputs: Vec<Vec<u8>> = vec![
        Vec::new(),
        vec![0x80],
        vec![0x80; 11],
        vec![0x80; 12 + AUTH_TAG_LEN - 1],
        bad_version,
        csrc_overrun,
        ext_overrun,
    ];
    for input in &inputs {
        assert!(rx.unprotect_rtp(&mut input.clone()).is_err());
        assert!(rx.unprotect_rtcp(&mut input.clone()).is_err());
        if input.len() < 12 {
            assert!(tx.protect_rtp(&mut input.clone()).is_err());
        }
    }
    assert!(tx.protect_rtcp(&mut vec![0x80; 7]).is_err());
    assert!(rx
        .unprotect_rtcp(&mut vec![0x80; 8 + 4 + AUTH_TAG_LEN - 1])
        .is_err());
    assert_eq!(rx.ssrc_count(), 0);
}

#[test]
fn srtcp_replay_rejected_in_and_beyond_window() {
    let mut tx = SrtpContext::new(&keys());
    let mut rx = SrtpContext::new(&keys());
    let wire: Vec<Vec<u8>> = (0..70)
        .map(|_| {
            let mut p = build_pli(0xAAAA, 0xBBBB);
            tx.protect_rtcp(&mut p).unwrap();
            p
        })
        .collect();
    // Out-of-order but fresh: accepted.
    rx.unprotect_rtcp(&mut wire[1].clone()).unwrap();
    rx.unprotect_rtcp(&mut wire[0].clone()).unwrap();
    assert_eq!(rx.unprotect_rtcp(&mut wire[0].clone()), Err(Error::Replay));
    rx.unprotect_rtcp(&mut wire[69].clone()).unwrap();
    // Index 2 was never seen but is now older than the 64-packet window.
    assert_eq!(rx.unprotect_rtcp(&mut wire[2].clone()), Err(Error::Replay));
    rx.unprotect_rtcp(&mut wire[10].clone()).unwrap();
    assert_eq!(rx.unprotect_rtcp(&mut wire[10].clone()), Err(Error::Replay));
}

fn libsrtp_keys() -> SrtpKeys {
    SrtpKeys {
        master_key: arr::<16>("E1F97A0D3E018BE0D64FA32C06DE4139"),
        master_salt: arr::<14>("0EC675AD498AFEEBB6960B3AABE6"),
    }
}

fn send_index_used() -> Error {
    Error::State(SEND_INDEX_USED.into())
}

fn pli_for(ssrc: u32) -> Vec<u8> {
    build_pli(ssrc, 0xBBBB)
}

/// Known-answer test, AES_CM_128_HMAC_SHA1_80 SRTP. Source: libsrtp
/// `test/srtp_driver.c` (`test_key`, `srtp_plaintext_ref`, `srtp_ciphertext`).
/// The bytes were written offline from that suite and confirmed byte-for-byte
/// against this implementation, whose KDF and AES-CM pass RFC 3711 App. B.
#[test]
fn libsrtp_known_answer_srtp() {
    let plain = from_hex("800F1234DECAFBADCAFEBABEABABABABABABABABABABABABABABABAB").unwrap();
    let cipher = from_hex(concat!(
        "800F1234DECAFBADCAFEBABE",
        "4E55DC4CE79978D88CA4D215949D2402",
        "B78D6ACC99EA179B8DBB"
    ))
    .unwrap();
    let mut p = plain.clone();
    SrtpContext::new(&libsrtp_keys())
        .protect_rtp(&mut p)
        .unwrap();
    assert_eq!(p, cipher);
    SrtpContext::new(&libsrtp_keys())
        .unprotect_rtp(&mut p)
        .unwrap();
    assert_eq!(p, plain);
}

/// Known-answer test, AES_CM_128_HMAC_SHA1_80 SRTCP. Source: libsrtp
/// `test/srtp_driver.c` (`srtcp_plaintext_ref`, `srtcp_ciphertext`), which
/// uses SRTCP index 1. Same provenance note as the SRTP vector above.
#[test]
fn libsrtp_known_answer_srtcp() {
    let plain = from_hex("81C8000BCAFEBABEABABABABABABABABABABABABABABABAB").unwrap();
    let cipher = from_hex(concat!(
        "81C8000BCAFEBABE",
        "7128035BE487B9BDBEF89041F977A5A8",
        "80000001",
        "993E08CD54D6C1230798"
    ))
    .unwrap();
    let mut p = cipher.clone();
    SrtpContext::new(&libsrtp_keys())
        .unprotect_rtcp(&mut p)
        .unwrap();
    assert_eq!(p, plain);

    let mut tx = SrtpContext::new(&libsrtp_keys());
    tx.set_send_state(0xCAFE_BABE, RtpIndex::default(), 1);
    let mut p = plain;
    tx.protect_rtcp(&mut p).unwrap();
    assert_eq!(p, cipher);
}

#[test]
fn estimate_roc_edge_cases() {
    // First packet: always ROC 0.
    assert_eq!(estimate_roc(&RtpIndex::default(), 65535), Ok(0));
    // Highest seq near 0.
    let low = RtpIndex::at(0, 5);
    assert_eq!(estimate_roc(&low, 10), Ok(0));
    assert_eq!(estimate_roc(&low, 5 + 32768), Ok(0));
    assert_eq!(estimate_roc(&low, 5 + 32769), Err(RocError::BeforeStart));
    assert_eq!(estimate_roc(&low, 65530), Err(RocError::BeforeStart));
    assert_eq!(estimate_roc(&RtpIndex::at(3, 5), 65530), Ok(2));
    // Highest seq near 65535.
    let high = RtpIndex::at(0, 65530);
    assert_eq!(estimate_roc(&high, 65535), Ok(0));
    assert_eq!(estimate_roc(&high, 65530 - 32768), Ok(0));
    assert_eq!(estimate_roc(&high, 65530 - 32769), Ok(1));
    assert_eq!(estimate_roc(&high, 3), Ok(1));
    assert_eq!(
        estimate_roc(&RtpIndex::at(u32::MAX, 65530), 3),
        Err(RocError::Exhausted)
    );
}

#[test]
fn rtp_before_stream_start_is_not_roc_max() {
    let mut tx = SrtpContext::new(&keys());
    let mut rx = SrtpContext::new(&keys());
    let mut first = protect(&mut tx, 5, 100);
    // Sender refuses a seq that would need ROC -1.
    let mut early = rtp_from(5, 40000);
    assert_eq!(tx.protect_rtp(&mut early), Err(send_index_used()));

    rx.unprotect_rtp(&mut first).unwrap();
    // A receiver at ROC 0 treats such a seq as older than the stream.
    let mut other = protect(&mut SrtpContext::new(&keys()), 5, 40000);
    assert_eq!(rx.unprotect_rtp(&mut other), Err(Error::Replay));
    let mut next = protect(&mut tx, 5, 101);
    rx.unprotect_rtp(&mut next).unwrap();
}

#[test]
fn rtp_replay_window_boundary() {
    let mut tx = SrtpContext::new(&keys());
    let mut rx = SrtpContext::new(&keys());
    let wire: Vec<Vec<u8>> = (1000..=1064u16).map(|s| protect(&mut tx, 1, s)).collect();
    rx.unprotect_rtp(&mut wire[64].clone()).unwrap();
    rx.unprotect_rtp(&mut wire[1].clone()).unwrap(); // delta 63
    assert_eq!(rx.unprotect_rtp(&mut wire[0].clone()), Err(Error::Replay)); // delta 64
}

#[test]
fn srtcp_replay_window_boundary() {
    let mut tx = SrtpContext::new(&keys());
    let mut rx = SrtpContext::new(&keys());
    let wire: Vec<Vec<u8>> = (0..=64)
        .map(|_| {
            let mut p = pli_for(1);
            tx.protect_rtcp(&mut p).unwrap();
            p
        })
        .collect();
    rx.unprotect_rtcp(&mut wire[64].clone()).unwrap();
    rx.unprotect_rtcp(&mut wire[1].clone()).unwrap(); // delta 63
    assert_eq!(rx.unprotect_rtcp(&mut wire[0].clone()), Err(Error::Replay)); // delta 64
}

#[test]
fn forged_packets_leave_initialised_ssrc_state_unchanged() {
    let mut tx = SrtpContext::new(&keys());
    let mut rx = SrtpContext::new(&keys());
    let first = protect(&mut tx, 9, 100);
    rx.unprotect_rtp(&mut first.clone()).unwrap();
    let mut rtcp = pli_for(9);
    tx.protect_rtcp(&mut rtcp).unwrap();
    rx.unprotect_rtcp(&mut rtcp).unwrap();

    // Forgeries that would advance the index or ROC if state were committed.
    for seq in [101u16, 30_000, 40_000, 65_535, 0] {
        let mut forged = rtp_from(9, seq);
        forged.extend_from_slice(&[0x5A; AUTH_TAG_LEN]);
        // 40000 would need ROC -1, so it is rejected as too old before the MAC.
        assert!(matches!(
            rx.unprotect_rtp(&mut forged),
            Err(Error::Auth(_) | Error::Replay)
        ));
    }
    let mut forged_rtcp = pli_for(9);
    forged_rtcp.extend_from_slice(&0x8000_0040u32.to_be_bytes());
    forged_rtcp.extend_from_slice(&[0x5A; AUTH_TAG_LEN]);
    assert!(matches!(
        rx.unprotect_rtcp(&mut forged_rtcp),
        Err(Error::Auth(_))
    ));

    assert_eq!(rx.unprotect_rtp(&mut first.clone()), Err(Error::Replay));
    let mut next = protect(&mut tx, 9, 101);
    rx.unprotect_rtp(&mut next).unwrap();
    let mut rtcp = pli_for(9);
    tx.protect_rtcp(&mut rtcp).unwrap();
    rx.unprotect_rtcp(&mut rtcp).unwrap();
}

#[test]
fn srtcp_unencrypted_e0_packet_is_authenticated_not_decrypted() {
    let k = keys();
    let auth_key = derive(&k.master_key, &k.master_salt, label::RTCP_AUTH, 20);
    let plain = pli_for(0x77);
    let mut packet = plain.clone();
    packet.extend_from_slice(&5u32.to_be_bytes()); // E = 0, index 5
    let mut mac = <Hmac<Sha1> as Mac>::new_from_slice(&auth_key).unwrap();
    mac.update(&packet);
    packet.extend_from_slice(&mac.finalize().into_bytes()[..AUTH_TAG_LEN]);

    let mut rx = SrtpContext::new(&k);
    let mut p = packet.clone();
    rx.unprotect_rtcp(&mut p).unwrap();
    assert_eq!(p, plain);
    assert_eq!(rx.unprotect_rtcp(&mut packet), Err(Error::Replay));
}

#[test]
fn srtcp_tampering_detected() {
    let mut tx = SrtpContext::new(&keys());
    let mut p = pli_for(0x42);
    tx.protect_rtcp(&mut p).unwrap();
    let e_bit_at = p.len() - AUTH_TAG_LEN - 4;
    for (at, mask) in [(9usize, 0x01u8), (e_bit_at, 0x80), (e_bit_at + 3, 0x01)] {
        let mut rx = SrtpContext::new(&keys());
        let mut bad = p.clone();
        bad[at] ^= mask;
        assert!(matches!(rx.unprotect_rtcp(&mut bad), Err(Error::Auth(_))));
        assert_eq!(rx.ssrc_count(), 0);
    }
}

#[test]
fn send_duplicate_and_stale_seq_rejected_without_touching_packet() {
    let mut tx = SrtpContext::new(&keys());
    protect(&mut tx, 1, 1000);
    protect(&mut tx, 1, 1064);
    for seq in [1000u16, 1064, 1000 - 1] {
        let mut p = rtp_from(1, seq);
        assert_eq!(tx.protect_rtp(&mut p), Err(send_index_used()), "seq {seq}");
        assert_eq!(p, rtp_from(1, seq));
    }
    // Never-sent and 63 behind the highest: still allowed.
    let mut p = rtp_from(1, 1001);
    tx.protect_rtp(&mut p).unwrap();
}

#[test]
fn send_after_remove_ssrc_continues_without_reuse() {
    let mut tx = SrtpContext::new(&keys());
    let mut rx = SrtpContext::new(&keys());
    let mut first = protect(&mut tx, 3, 500);
    rx.unprotect_rtp(&mut first).unwrap();
    let mut rtcp = pli_for(3);
    tx.protect_rtcp(&mut rtcp).unwrap();

    tx.remove_ssrc(3).unwrap();
    assert_eq!(tx.ssrc_count(), 0);
    let mut reused = rtp_from(3, 500);
    assert_eq!(tx.protect_rtp(&mut reused), Err(send_index_used()));

    let mut next = protect(&mut tx, 3, 501);
    rx.unprotect_rtp(&mut next).unwrap();
    let mut rtcp = pli_for(3);
    tx.protect_rtcp(&mut rtcp).unwrap();
    let idx_at = rtcp.len() - AUTH_TAG_LEN - 4;
    assert_eq!(rtcp[idx_at..idx_at + 4], 0x8000_0001u32.to_be_bytes());
}

#[test]
fn send_tombstones_are_bounded_and_never_forgotten() {
    let mut tx = SrtpContext::new(&keys());
    for ssrc in 0..MAX_SEND_TOMBSTONES as u32 {
        protect(&mut tx, ssrc, 1);
        tx.remove_ssrc(ssrc).unwrap();
    }
    protect(&mut tx, 0xF000, 1);
    assert!(matches!(tx.remove_ssrc(0xF000), Err(Error::Limit(_))));
    assert_eq!(tx.ssrc_count(), 1, "send state kept when no tombstone fits");

    // Sending a tombstoned SSRC again revives it and frees its tombstone.
    protect(&mut tx, 0, 2);
    tx.remove_ssrc(0xF000).unwrap();
}

#[test]
fn send_srtcp_index_and_roc_exhaustion_return_limit() {
    let mut tx = SrtpContext::new(&keys());
    tx.set_send_state(1, RtpIndex::default(), SRTCP_INDEX_MAX);
    let mut last = pli_for(1);
    tx.protect_rtcp(&mut last).unwrap();
    let idx_at = last.len() - AUTH_TAG_LEN - 4;
    assert_eq!(last[idx_at..idx_at + 4], 0xFFFF_FFFFu32.to_be_bytes());
    let mut p = pli_for(1);
    assert!(matches!(tx.protect_rtcp(&mut p), Err(Error::Limit(_))));
    assert_eq!(p, pli_for(1));

    tx.set_send_state(2, RtpIndex::at(u32::MAX, 65530), 0);
    let mut wrap = rtp_from(2, 3);
    assert!(matches!(tx.protect_rtp(&mut wrap), Err(Error::Limit(_))));
    protect(&mut tx, 2, 65531);
}
