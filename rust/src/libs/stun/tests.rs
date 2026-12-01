use super::*;
use crate::utils::helpers::bytes::from_hex;

/// RFC 5769 §2.1 "Sample Request".
const RFC5769_REQUEST: &str = concat!(
    "000100582112a442b7e7a701bc34d686fa87dfae",
    "802200105354554e207465737420636c69656e74",
    "002400046e0001ff80290008932ff9b151263b36",
    "000600096576746a3a68367659202020",
    "000800149aeaa70cbfd8cb56781ef2b5b2d3f249c1b571a2",
    "80280004e57a3bcf"
);

#[test]
fn rfc5769_sample_request() {
    let raw = from_hex(RFC5769_REQUEST).unwrap();
    let m = Message::decode(&raw).unwrap();
    assert_eq!(m.class, Class::Request);
    assert_eq!(m.method, Method::Binding);
    assert_eq!(m.username(), Some("evtj:h6vY"));
    assert_eq!(m.priority(), Some(0x6e0001ff));
    assert_eq!(m.ice_tiebreaker(), Some((false, 0x932ff9b151263b36)));
    m.verify_integrity(b"VOkJxbRl1RmTxUk/WvJxBt").unwrap();
    assert!(m.verify_fingerprint().unwrap());
    assert!(m.verify_integrity(b"wrong").is_err());
}

#[test]
fn build_roundtrip_with_integrity() {
    let txid = [7u8; 12];
    let addr: std::net::SocketAddr = "192.0.2.1:32853".parse().unwrap();
    let bytes = MessageBuilder::new(Class::Success, Method::Binding, txid)
        .xor_mapped_address(addr)
        .software("rtcstack")
        .integrity(b"secret")
        .fingerprint()
        .build();
    assert!(is_stun(&bytes));
    let m = Message::decode(&bytes).unwrap();
    assert_eq!(m.class, Class::Success);
    assert_eq!(m.xor_mapped_address(), Some(addr));
    m.verify_integrity(b"secret").unwrap();
    assert!(m.verify_fingerprint().unwrap());
}

#[test]
fn ipv6_xor_address() {
    let addr: std::net::SocketAddr = "[2001:db8:1234:5678:11:2233:4455:6677]:32853"
        .parse()
        .unwrap();
    let bytes = MessageBuilder::new(Class::Success, Method::Binding, [3u8; 12])
        .xor_mapped_address(addr)
        .build();
    assert_eq!(
        Message::decode(&bytes).unwrap().xor_mapped_address(),
        Some(addr)
    );
}

#[test]
fn rejects_tampered_and_truncated() {
    let mut raw = from_hex(RFC5769_REQUEST).unwrap();
    raw[30] ^= 1;
    let m = Message::decode(&raw).unwrap();
    assert!(m.verify_integrity(b"VOkJxbRl1RmTxUk/WvJxBt").is_err());
    assert!(Message::decode(&raw[..25]).is_err());
}

/// RFC 5769 §2.2 "Sample IPv4 Response".
const RFC5769_RESPONSE_IPV4: &str = concat!(
    "0101003c2112a442b7e7a701bc34d686fa87dfae",
    "8022000b7465737420766563746f7220",
    "002000080001a147e112a643",
    "000800142b91f599fd9e90c38c7489f92af9ba53f06be7d7",
    "80280004c07d4c96"
);

/// RFC 5769 §2.3 "Sample IPv6 Response".
const RFC5769_RESPONSE_IPV6: &str = concat!(
    "010100482112a442b7e7a701bc34d686fa87dfae",
    "8022000b7465737420766563746f7220",
    "002000140002a1470113a9faa5d3f179bc25f4b5bed2b9d9",
    "00080014a382954e4be67bf11784c97c8292c275bfe3ed41",
    "80280004c8fb0b4c"
);

const RFC5769_PASSWORD: &[u8] = b"VOkJxbRl1RmTxUk/WvJxBt";
const RFC5769_TXID: [u8; 12] = [
    0xb7, 0xe7, 0xa7, 0x01, 0xbc, 0x34, 0xd6, 0x86, 0xfa, 0x87, 0xdf, 0xae,
];

#[test]
fn rfc5769_sample_ipv4_response() {
    let m = Message::decode(&from_hex(RFC5769_RESPONSE_IPV4).unwrap()).unwrap();
    assert_eq!(m.class, Class::Success);
    assert_eq!(m.transaction_id, RFC5769_TXID);
    assert_eq!(
        m.xor_mapped_address(),
        Some("192.0.2.1:32853".parse().unwrap())
    );
    m.verify_integrity(RFC5769_PASSWORD).unwrap();
    assert!(m.verify_fingerprint().unwrap());
}

#[test]
fn rfc5769_sample_ipv6_response() {
    let m = Message::decode(&from_hex(RFC5769_RESPONSE_IPV6).unwrap()).unwrap();
    assert_eq!(m.class, Class::Success);
    assert_eq!(
        m.xor_mapped_address(),
        Some(
            "[2001:db8:1234:5678:11:2233:4455:6677]:32853"
                .parse()
                .unwrap()
        )
    );
    m.verify_integrity(RFC5769_PASSWORD).unwrap();
    assert!(m.verify_fingerprint().unwrap());
}

#[test]
fn builder_ipv6_response_verifies() {
    let addr = "[2001:db8:1234:5678:11:2233:4455:6677]:32853"
        .parse()
        .unwrap();
    let built = MessageBuilder::new(Class::Success, Method::Binding, RFC5769_TXID)
        .software("test vector")
        .xor_mapped_address(addr)
        .integrity(RFC5769_PASSWORD)
        .fingerprint()
        .build();
    // The RFC vector pads SOFTWARE with spaces, we pad with zeros: compare
    // the decoded values and that our own bytes verify.
    let m = Message::decode(&built).unwrap();
    assert_eq!(m.xor_mapped_address(), Some(addr));
    m.verify_integrity(RFC5769_PASSWORD).unwrap();
    assert!(m.verify_fingerprint().unwrap());
}

/// Append `extra` after MESSAGE-INTEGRITY and recompute FINGERPRINT, the way
/// an on-path attacker would.
fn forge_after_integrity(signed: &[u8], extra: &[u8]) -> Vec<u8> {
    let mut out = signed.to_vec();
    out.extend_from_slice(extra);
    let len = (out.len() - 20 + 8) as u16;
    out[2..4].copy_from_slice(&len.to_be_bytes());
    let crc = crate::utils::helpers::crc32(&out) ^ 0x5354_554E;
    out.extend_from_slice(&[0x80, 0x28, 0x00, 0x04]);
    out.extend_from_slice(&crc.to_be_bytes());
    out
}

#[test]
fn attributes_after_integrity_are_not_visible() {
    let signed = MessageBuilder::new(Class::Request, Method::Binding, [5u8; 12])
        .username("srv:cli")
        .priority(7)
        .integrity(b"secret")
        .build();
    // USE-CANDIDATE (0x0025, empty) and a forged PRIORITY after MI.
    let forged = forge_after_integrity(
        &signed,
        &[0x00, 0x25, 0x00, 0x00, 0x00, 0x24, 0x00, 0x04, 0, 0, 0, 99],
    );
    let m = Message::decode(&forged).unwrap();
    m.verify_integrity(b"secret").unwrap();
    assert!(m.verify_fingerprint().unwrap(), "attacker fixed the CRC");
    assert!(!m.has(attr::USE_CANDIDATE));
    assert_eq!(m.priority(), Some(7), "the signed PRIORITY wins");
    assert_eq!(m.username(), Some("srv:cli"));
    assert!(m.attributes().all(|a| a.kind != attr::USE_CANDIDATE));
    assert!(m
        .all_attributes_untrusted()
        .iter()
        .any(|a| a.kind == attr::USE_CANDIDATE));
    assert!(m.has(attr::FINGERPRINT), "FINGERPRINT stays visible");
}

#[test]
fn truncation_at_every_length_never_panics() {
    for hex in [
        RFC5769_REQUEST,
        RFC5769_RESPONSE_IPV4,
        RFC5769_RESPONSE_IPV6,
    ] {
        let raw = from_hex(hex).unwrap();
        for n in 0..raw.len() {
            // Plain truncation: header length no longer matches.
            assert!(Message::decode(&raw[..n]).is_err(), "len {n}");
            // Truncation with a consistent header length, so the attribute
            // parser itself sees the cut-off TLV.
            if n >= 20 {
                let mut cut = raw[..n].to_vec();
                let body = ((n - 20) / 4 * 4) as u16;
                cut.truncate(20 + body as usize);
                cut[2..4].copy_from_slice(&body.to_be_bytes());
                if let Ok(m) = Message::decode(&cut) {
                    let _ = m.verify_integrity(RFC5769_PASSWORD);
                    let _ = m.verify_fingerprint();
                    let _ = (m.username(), m.priority(), m.xor_mapped_address());
                    let _ = (m.ice_tiebreaker(), m.error_code());
                }
            }
        }
    }
}

#[test]
fn oversized_attributes_fail_instead_of_truncating() {
    let huge = vec![0u8; 70_000];
    let b = || MessageBuilder::new(Class::Request, Method::Binding, [1u8; 12]);
    assert!(matches!(
        b().attr(0x8022, huge.clone()).try_build(),
        Err(crate::Error::Limit(_))
    ));
    // Many individually valid attributes whose total overflows the body length.
    let mut many = b();
    for _ in 0..20 {
        many = many.attr(0x8022, vec![0u8; 4_000]);
    }
    assert!(many.try_build().is_err());
    assert!(b().attr(0x8022, huge).build().is_empty());
}

#[test]
fn error_code_reason_is_capped_and_code_clamped() {
    let long = "é".repeat(500);
    let bytes = MessageBuilder::new(Class::Error, Method::Binding, [1u8; 12])
        .error(420, &long)
        .try_build()
        .unwrap();
    let ec = Message::decode(&bytes).unwrap().error_code().unwrap();
    assert_eq!(ec.code, 420);
    assert!(ec.reason.len() <= ErrorCode::MAX_REASON_BYTES);
    assert!(
        ec.reason.chars().all(|c| c == 'é'),
        "cut on a char boundary"
    );
    let encoded = ErrorCode {
        code: 9999,
        reason: String::new(),
    }
    .encode();
    assert_eq!(ErrorCode::decode(&encoded).unwrap().code, 699);
}
