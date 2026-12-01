use super::*;
use crate::utils::helpers::bytes::{from_hex, to_hex};
use crate::Error;

#[test]
fn header_encoding() {
    assert_eq!(encode_header(0, 0), vec![0x00]);
    assert_eq!(encode_header(7, 7), vec![0x77]);
    assert_eq!(encode_header(8, 0), vec![0x80, 0x08]);
    assert_eq!(
        encode_header(0x1234, 0x10000),
        vec![0x9A, 0x12, 0x34, 0x01, 0x00, 0x00]
    );
    for (k, c) in [(0, 0), (7, 9), (300, 1), (u64::MAX, u64::MAX)] {
        let h = encode_header(k, c);
        assert_eq!(decode_header(&h).unwrap(), (k, c, h.len()));
    }
    assert!(decode_header(&[0x9A, 0x12]).is_err());
}

#[test]
fn roundtrip_with_clear_prefix() {
    let base = [1u8; 16];
    let mut tx = SframeSender::new(3, &base).unwrap();
    let mut rx = SframeReceiver::new();
    rx.set_key(3, &base).unwrap();
    let frame = b"\x90\x80\x00 keyframe payload bytes".to_vec();
    let ct = tx.encrypt(&frame, 3).unwrap();
    assert_eq!(&ct[..3], &frame[..3], "prefix is left in clear");
    assert!(!ct.windows(8).any(|w| w == b"keyframe"));
    let (kid, pt) = rx.decrypt(&ct, 3).unwrap();
    assert_eq!((kid, pt), (3, frame));
    assert_eq!(rx.decrypt(&ct, 3).unwrap_err(), Error::Replay);
}

#[test]
fn tamper_and_wrong_key() {
    let mut tx = SframeSender::new(1, &[1u8; 16]).unwrap();
    let mut rx = SframeReceiver::new();
    rx.set_key(1, &[2u8; 16]).unwrap();
    let ct = tx.encrypt(b"secret", 0).unwrap();
    assert!(matches!(rx.decrypt(&ct, 0), Err(Error::Auth(_))));
    rx.set_key(1, &[1u8; 16]).unwrap();
    let mut bad = ct.clone();
    *bad.last_mut().unwrap() ^= 1;
    assert!(matches!(rx.decrypt(&bad, 0), Err(Error::Auth(_))));
    assert!(rx.decrypt(&ct, 0).is_ok());
}

/// Known-answer test shared with the TypeScript test-suite
/// (`RUST_VECTOR` in package/test/e2ee.test.ts). Changing this output is a
/// wire-format break.
#[test]
fn interop_vector() {
    let mut tx = SframeSender::new(5, &[0x42u8; 16]).unwrap();
    let _ = tx.encrypt(b"skip ctr 0", 0).unwrap();
    let ct = tx.encrypt(b"rtcstack", 1).unwrap();
    assert_eq!(
        to_hex(&ct),
        "72515fa6ef65c69b1f76047eb04f4048e582f82ad3649c4bbd"
    );
    let mut rx = SframeReceiver::new();
    rx.set_key(5, &[0x42u8; 16]).unwrap();
    assert_eq!(rx.decrypt(&ct, 1).unwrap(), (5, b"rtcstack".to_vec()));
}

/// RFC 9605 Appendix C.3, cipher suite 0x0004: key schedule and header.
#[test]
fn rfc9605_key_schedule_and_header_vector() {
    let base_key = from_hex("000102030405060708090a0b0c0d0e0f").unwrap();
    let (key, salt) = derive_key_salt(&base_key, 0x123);
    assert_eq!(to_hex(&key), "d34f547f4ca4f9a7447006fe7fcbf768");
    assert_eq!(to_hex(&salt), "75234edefe07819026751816");
    assert_eq!(to_hex(&encode_header(0x123, 0x4567)), "9901234567");
}

#[test]
fn decrypt_rejects_overflowing_clear_prefix() {
    let mut rx = SframeReceiver::new();
    rx.set_key(1, &[1u8; 16]).unwrap();
    let data = [0u8; 64];
    for prefix in [usize::MAX, usize::MAX - 16, usize::MAX - 17] {
        assert!(matches!(
            rx.decrypt(&data, prefix),
            Err(Error::Malformed(_))
        ));
    }
}

#[test]
fn short_base_key_is_rejected() {
    let short = [7u8; MIN_BASE_KEY_LEN - 1];
    assert!(matches!(
        SframeSender::new(1, &short),
        Err(Error::Malformed(_))
    ));
    assert!(matches!(
        SframeReceiver::new().set_key(1, &short),
        Err(Error::Malformed(_))
    ));
    let mut tx = SframeSender::new(1, &[7u8; 16]).unwrap();

    assert!(matches!(tx.rotate(2, &short), Err(Error::Malformed(_))));
    assert_eq!(tx.kid(), 1, "sender unchanged on error");
}

#[test]
fn rotate_requires_strictly_increasing_kid() {
    let mut tx = SframeSender::new(5, &[1u8; 16]).unwrap();
    let _ = tx.encrypt(b"ctr 0", 0).unwrap();

    assert!(matches!(tx.rotate(5, &[2u8; 16]), Err(Error::State(_))));
    assert!(matches!(tx.rotate(4, &[2u8; 16]), Err(Error::State(_))));
    let ct = tx.encrypt(b"ctr 1", 0).unwrap();
    assert_eq!(decode_header(&ct).unwrap().1, 1, "counter not restarted");

    tx.rotate(6, &[2u8; 16]).unwrap();
    assert_eq!(tx.kid(), 6);
    let ct = tx.encrypt(b"new epoch", 0).unwrap();
    let (kid, ctr, _) = decode_header(&ct).unwrap();
    assert_eq!((kid, ctr), (6, 0));
}

#[test]
fn sender_fingerprint_identifies_kid_and_key() {
    let fp = sender_fingerprint(1, &[1u8; 16]);

    assert_eq!(fp, sender_fingerprint(1, &[1u8; 16]));
    assert_ne!(fp, sender_fingerprint(2, &[1u8; 16]));
    assert_ne!(fp, sender_fingerprint(1, &[2u8; 16]));
    assert!(!to_hex(&fp).contains(&to_hex(&derive_key_salt(&[1u8; 16], 1).0)));
}

/// Pins the input layout `label || kid (8-byte BE) || derived key || salt`
/// so other implementations (the TS package) can match it byte for byte.
#[test]
fn sender_fingerprint_input_layout() {
    use sha2::{Digest, Sha256};
    let base_key = from_hex("000102030405060708090a0b0c0d0e0f").unwrap();
    let (key, salt) = derive_key_salt(&base_key, 0x123);
    let mut input = b"rtcstack sframe key fingerprint v1".to_vec();
    input.extend_from_slice(&0x123u64.to_be_bytes());
    input.extend_from_slice(&key);
    input.extend_from_slice(&salt);

    let expected: [u8; 32] = Sha256::digest(&input).into();

    assert_eq!(sender_fingerprint(0x123, &base_key), expected);
}

#[test]
fn set_key_with_same_key_keeps_replay_window() {
    let mut tx = SframeSender::new(2, &[7u8; 16]).unwrap();
    let mut rx = SframeReceiver::new();
    rx.set_key(2, &[7u8; 16]).unwrap();
    let ct = tx.encrypt(b"frame", 0).unwrap();
    rx.decrypt(&ct, 0).unwrap();

    rx.set_key(2, &[7u8; 16]).unwrap();

    assert_eq!(rx.decrypt(&ct, 0).unwrap_err(), Error::Replay);
}

#[test]
fn set_key_with_new_key_resets_replay_window() {
    let mut rx = SframeReceiver::new();
    rx.set_key(2, &[7u8; 16]).unwrap();
    let mut old_tx = SframeSender::new(2, &[7u8; 16]).unwrap();
    for _ in 0..3 {
        rx.decrypt(&old_tx.encrypt(b"old", 0).unwrap(), 0).unwrap();
    }

    rx.set_key(2, &[8u8; 16]).unwrap();
    let mut new_tx = SframeSender::new(2, &[8u8; 16]).unwrap();

    assert!(rx.decrypt(&new_tx.encrypt(b"new", 0).unwrap(), 0).is_ok());
}

/// One fresh protected frame (counter 0) for `kid` under `[key; 16]`.
fn frame_for(kid: u64, key: u8) -> Vec<u8> {
    SframeSender::new(kid, &[key; 16])
        .unwrap()
        .encrypt(b"x", 0)
        .unwrap()
}

#[test]
fn set_key_evicts_least_recently_used_when_full() {
    let mut rx = SframeReceiver::new();
    for kid in 0..256u64 {
        rx.set_key(kid, &[kid as u8; 16]).unwrap();
    }
    // Re-installing kid 0 makes kid 1 the least recently used.
    rx.set_key(0, &[0u8; 16]).unwrap();

    rx.set_key(1000, &[9u8; 16]).unwrap();

    assert!(matches!(
        rx.decrypt(&frame_for(1, 1), 0),
        Err(Error::NotFound(_))
    ));
    assert!(rx.decrypt(&frame_for(0, 0), 0).is_ok());
    assert!(rx.decrypt(&frame_for(2, 2), 0).is_ok());
    assert!(rx.decrypt(&frame_for(1000, 9), 0).is_ok());
}

#[test]
fn active_key_survives_many_new_keys() {
    let mut rx = SframeReceiver::new();
    rx.set_key(0, &[0xA0; 16]).unwrap();
    let mut active = SframeSender::new(0, &[0xA0; 16]).unwrap();
    rx.decrypt(&active.encrypt(b"f", 0).unwrap(), 0).unwrap();

    for kid in 1..=256u64 {
        if kid % 32 == 0 {
            rx.decrypt(&active.encrypt(b"f", 0).unwrap(), 0).unwrap();
        }
        rx.set_key(kid, &[kid as u8; 16]).unwrap();
    }

    assert!(rx.decrypt(&active.encrypt(b"f", 0).unwrap(), 0).is_ok());
    assert!(matches!(
        rx.decrypt(&frame_for(1, 1), 0),
        Err(Error::NotFound(_))
    ));
}

#[test]
fn reinstalled_evicted_key_keeps_replay_window() {
    let mut rx = SframeReceiver::new();
    rx.set_key(0, &[0xA0; 16]).unwrap();
    let old = frame_for(0, 0xA0);
    rx.decrypt(&old, 0).unwrap();
    for kid in 1..=256u64 {
        rx.set_key(kid, &[kid as u8; 16]).unwrap();
    }
    assert!(matches!(rx.decrypt(&old, 0), Err(Error::NotFound(_))));

    rx.set_key(0, &[0xA0; 16]).unwrap();
    assert_eq!(rx.decrypt(&old, 0).unwrap_err(), Error::Replay);

    rx.set_key(0, &[0xC0; 16]).unwrap();
    assert!(
        rx.decrypt(&frame_for(0, 0xC0), 0).is_ok(),
        "different key starts fresh"
    );
}

#[test]
fn rotation_back_to_previous_key_keeps_its_replay_window() {
    let mut rx = SframeReceiver::new();
    rx.set_key(3, &[0xA0; 16]).unwrap();
    let frame_a = frame_for(3, 0xA0);
    rx.decrypt(&frame_a, 0).unwrap();
    rx.set_key(3, &[0xB0; 16]).unwrap();
    let frame_b = frame_for(3, 0xB0);
    rx.decrypt(&frame_b, 0).unwrap();

    rx.set_key(3, &[0xA0; 16]).unwrap();
    assert_eq!(rx.decrypt(&frame_a, 0).unwrap_err(), Error::Replay);
    rx.set_key(3, &[0xB0; 16]).unwrap();
    assert_eq!(rx.decrypt(&frame_b, 0).unwrap_err(), Error::Replay);
}

#[test]
fn removed_key_keeps_replay_window_when_reinstalled() {
    let mut rx = SframeReceiver::new();
    rx.set_key(4, &[0xA0; 16]).unwrap();
    let old = frame_for(4, 0xA0);
    rx.decrypt(&old, 0).unwrap();

    rx.remove_key(4);
    rx.set_key(4, &[0xA0; 16]).unwrap();

    assert_eq!(rx.decrypt(&old, 0).unwrap_err(), Error::Replay);
}

/// Documents the inherent limit: only the last 256 retired keys are remembered.
#[test]
fn retired_replay_state_is_bounded() {
    let mut rx = SframeReceiver::new();
    rx.set_key(0, &[0xA0; 16]).unwrap();
    let old = frame_for(0, 0xA0);
    rx.decrypt(&old, 0).unwrap();
    rx.remove_key(0);
    for kid in 1..=256u64 {
        rx.set_key(kid, &[kid as u8; 16]).unwrap();
        rx.remove_key(kid);
    }

    rx.set_key(0, &[0xA0; 16]).unwrap();

    assert!(rx.decrypt(&old, 0).is_ok());
}

#[test]
fn debug_output_has_no_key_material() {
    let pair = KeyPair::from_seed([0xAB; 32]);
    let secret_hex = to_hex(pair.secret_bytes().as_slice());
    let pairwise = derive_pairwise_secret(&pair, &KeyPair::from_seed([2u8; 32]).public).unwrap();
    let rendered = format!(
        "{pair:?} {pairwise:?} {:?} {:?}",
        SframeSender::new(1, &[0xAB; 16]).unwrap(),
        SframeReceiver::new()
    );
    assert!(!rendered.contains(&secret_hex));
    assert!(!rendered.contains(&to_hex(pairwise.as_slice())));
}

#[test]
fn key_agreement_is_symmetric() {
    let a = KeyPair::from_seed([1u8; 32]);
    let b = KeyPair::from_seed([2u8; 32]);
    assert_eq!(
        derive_pairwise_secret(&a, &b.public).unwrap(),
        derive_pairwise_secret(&b, &a.public).unwrap()
    );
    assert!(
        derive_pairwise_secret(&a, &[0u8; 32]).is_err(),
        "low-order point rejected"
    );
    let sn = safety_number(&a.public, &b.public);
    assert_eq!(sn, safety_number(&b.public, &a.public));
    assert_eq!(sn.split(' ').count(), 12);
    assert_ne!(*ratchet(&[1u8; 16]), [1u8; 16]);
}
