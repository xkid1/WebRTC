use super::*;
use crate::libs::stun::{Class, Message, MessageBuilder, Method};
use crate::utils::error::Error;

fn creds() -> IceCredentials {
    IceCredentials {
        ufrag: "srvU".into(),
        pwd: "0123456789abcdefghijklmn".into(),
    }
}

#[test]
fn priority_formula() {
    // RFC 8445 example: host, local pref 65535, component 1.
    assert_eq!(
        Candidate::compute_priority(CandidateType::Host, 65535, 1),
        2_130_706_431
    );
    assert!(pair_priority(10, 5) > pair_priority(5, 10));
}

#[test]
fn candidate_roundtrip() {
    let s = "842163049 1 udp 1677729535 198.51.100.7 61021 typ srflx raddr 10.0.0.2 rport 61021";
    let c = Candidate::parse(&format!("candidate:{s}")).unwrap();
    assert_eq!(c.kind, CandidateType::Srflx);
    assert_eq!(c.related.unwrap().to_string(), "10.0.0.2:61021");
    assert_eq!(c.to_string(), s);
    assert!(Candidate::parse("candidate:1 1 udp 1 abcd.local 5000 typ host").is_err());
}

#[test]
fn checklist_orders_and_unfreezes() {
    let l = vec![Candidate::host("10.0.0.1:1000".parse().unwrap(), 65535)];
    let r = vec![
        Candidate::host("10.0.0.2:2000".parse().unwrap(), 65535),
        Candidate::server_reflexive(
            "203.0.113.9:3000".parse().unwrap(),
            "10.0.0.2:2000".parse().unwrap(),
            65535,
        ),
        Candidate::host("[::1]:4000".parse().unwrap(), 65535),
    ];
    let mut cl = Checklist::new(true);
    cl.form(&l, &r);
    assert_eq!(
        cl.pairs().len(),
        2,
        "IPv6 remote not paired with IPv4 local"
    );
    assert_eq!(cl.pairs()[0].remote.kind, CandidateType::Host);
    assert!(cl.pairs().iter().all(|p| p.state == PairState::Waiting));
}

const PWD: &[u8] = b"0123456789abcdefghijklmn";

fn check_with(
    txid: [u8; 12],
    username: &str,
    pwd: &[u8],
    controlling: bool,
    use_candidate: bool,
) -> Message {
    let mut b = MessageBuilder::new(Class::Request, Method::Binding, txid)
        .username(username)
        .priority(1);
    b = if controlling {
        b.ice_controlling(42)
    } else {
        b.ice_controlled(42)
    };
    if use_candidate {
        b = b.use_candidate();
    }
    Message::decode(&b.integrity(pwd).fingerprint().build()).unwrap()
}

fn check(username: &str, pwd: &[u8], controlling: bool, use_candidate: bool) -> Message {
    check_with([9u8; 12], username, pwd, controlling, use_candidate)
}

fn agent() -> IceLiteAgent {
    let mut agent = IceLiteAgent::new(creds());
    agent.set_remote_ufrag("cliU");
    agent
}

fn error_code(out: &BindingOutcome) -> u16 {
    Message::decode(&out.response)
        .unwrap()
        .error_code()
        .unwrap()
        .code
}

#[test]
fn lite_agent_accepts_valid_check_and_nominates() {
    let mut agent = agent();
    let from = "198.51.100.1:5000".parse().unwrap();
    let out = agent
        .handle(&check("srvU:cliU", PWD, true, true), from)
        .unwrap();
    assert!(out.authenticated && out.nominated);
    assert_eq!(agent.selected(), Some(from));
    let resp = Message::decode(&out.response).unwrap();
    assert_eq!(resp.class, Class::Success);
    assert_eq!(resp.xor_mapped_address(), Some(from));
    resp.verify_integrity(PWD).unwrap();
}

#[test]
fn bad_integrity_or_ufrag_gets_no_response() {
    let mut agent = agent();
    let from = "198.51.100.1:5000".parse().unwrap();
    for msg in [
        check("srvU:cliU", b"wrong-password-xxxxxxxx", true, false),
        check("evil:cliU", PWD, true, false),
        check("srvU:other", PWD, true, false),
    ] {
        assert!(
            matches!(agent.handle(&msg, from), Err(Error::Auth(_))),
            "must be dropped silently, not answered"
        );
    }
    assert_eq!(agent.selected(), None);
}

#[test]
fn missing_credentials_get_no_response() {
    let mut agent = agent();
    let from = "198.51.100.1:5000".parse().unwrap();
    let decode = |raw: Vec<u8>| Message::decode(&raw).unwrap();
    // USERNAME present (so it routes) but no MESSAGE-INTEGRITY.
    let no_integrity = decode(
        MessageBuilder::new(Class::Request, Method::Binding, [1u8; 12])
            .username("srvU:cliU")
            .ice_controlling(1)
            .fingerprint()
            .build(),
    );
    // No USERNAME at all.
    let no_username = decode(
        MessageBuilder::new(Class::Request, Method::Binding, [1u8; 12])
            .fingerprint()
            .build(),
    );
    // Missing FINGERPRINT is not an ICE check.
    let no_fingerprint = decode(
        MessageBuilder::new(Class::Request, Method::Binding, [1u8; 12])
            .username("srvU:cliU")
            .integrity(PWD)
            .build(),
    );
    for msg in [no_integrity, no_username, no_fingerprint] {
        assert!(agent.handle(&msg, from).is_err(), "must not be answered");
    }
}

#[test]
fn role_conflict_is_authenticated_and_integrity_protected() {
    let mut agent = agent();
    let from = "198.51.100.1:5000".parse().unwrap();
    let out = agent
        .handle(&check("srvU:cliU", PWD, false, false), from)
        .unwrap();
    assert_eq!(error_code(&out), 487);
    assert!(!out.authenticated);
    let resp = Message::decode(&out.response).unwrap();
    resp.verify_integrity(PWD).unwrap();
    assert!(
        !resp.has(crate::libs::stun::attr::SOFTWARE),
        "no amplification"
    );
    assert_eq!(agent.selected(), None);
}

fn wire_len(msg: &Message) -> usize {
    20 + msg
        .all_attributes_untrusted()
        .iter()
        .map(|a| 4 + a.value.len().div_ceil(4) * 4)
        .sum::<usize>()
}

#[test]
fn error_replies_do_not_amplify() {
    let from = "198.51.100.1:5000".parse().unwrap();
    for msg in [
        check("srvU:cliU", PWD, false, false),
        check_unknown_attr(PWD),
    ] {
        let out = agent().handle(&msg, from).unwrap();
        assert!(
            out.response.len() <= wire_len(&msg),
            "{} > {}",
            out.response.len(),
            wire_len(&msg)
        );
    }
}

#[test]
fn error_replies_are_replay_protected() {
    let from = "198.51.100.1:5000".parse().unwrap();
    let other = "203.0.113.66:6000".parse().unwrap();
    let mut agent = agent();
    for msg in [
        check("srvU:cliU", PWD, false, false),
        check_unknown_attr(PWD),
    ] {
        assert_eq!(error_code(&agent.handle(&msg, from).unwrap()) / 100, 4);
        assert!(matches!(agent.handle(&msg, other), Err(Error::Replay)));
        // The legitimate sender may still retransmit.
        assert!(agent.handle(&msg, from).is_ok());
    }
}

#[test]
fn replayed_transaction_id_does_not_renominate() {
    let mut agent = agent();
    let first = "198.51.100.1:5000".parse().unwrap();
    let other = "203.0.113.66:6000".parse().unwrap();
    let plain = check_with([1u8; 12], "srvU:cliU", PWD, true, false);
    assert!(agent.handle(&plain, first).unwrap().authenticated);
    let nominate = check_with([2u8; 12], "srvU:cliU", PWD, true, true);
    assert!(agent.handle(&nominate, first).unwrap().nominated);
    // Attacker replays the captured nominating check from elsewhere.
    assert!(matches!(agent.handle(&nominate, other), Err(Error::Replay)));
    assert_eq!(agent.selected(), Some(first));
    // A genuine retransmit from the same source is answered but inert.
    let again = agent.handle(&nominate, first).unwrap();
    assert!(!again.nominated && !again.authenticated);
    assert_eq!(
        Message::decode(&again.response).unwrap().class,
        Class::Success
    );
}

#[test]
fn replay_window_boundary_is_exactly_32_entries() {
    let mut agent = agent();
    let from = "198.51.100.1:5000".parse().unwrap();
    let other = "203.0.113.66:6000".parse().unwrap();
    let msg = |i: u8| check_with([i; 12], "srvU:cliU", PWD, true, false);
    // 32 entries (ids 0..=31): the oldest is still inside the window.
    for i in 0..32u8 {
        assert!(agent.handle(&msg(i), from).unwrap().authenticated);
    }
    assert!(matches!(agent.handle(&msg(0), other), Err(Error::Replay)));
    // The 33rd entry evicts id 0 only; id 1 is still protected.
    assert!(agent.handle(&msg(32), from).unwrap().authenticated);
    assert!(matches!(agent.handle(&msg(1), other), Err(Error::Replay)));
    assert!(agent.handle(&msg(0), other).unwrap().authenticated);
}

fn check_unknown_attr(key: &[u8]) -> Message {
    let raw = MessageBuilder::new(Class::Request, Method::Binding, [4u8; 12])
        .username("srvU:cliU")
        .ice_controlling(1)
        .attr(0x7F01, vec![1, 2, 3, 4])
        .attr(0x8FFF, vec![0; 4]) // comprehension-optional: ignored
        .integrity(key)
        .fingerprint()
        .build();
    Message::decode(&raw).unwrap()
}

#[test]
fn unknown_required_attribute_gets_420_only_when_authenticated() {
    let from = "198.51.100.1:5000".parse().unwrap();
    let build = check_unknown_attr;
    let out = agent().handle(&build(PWD), from).unwrap();
    assert_eq!(error_code(&out), 420);
    let resp = Message::decode(&out.response).unwrap();
    assert_eq!(
        resp.get(crate::libs::stun::attr::UNKNOWN_ATTRIBUTES),
        Some(&[0x7F, 0x01][..])
    );
    resp.verify_integrity(PWD).unwrap();
    // Unauthenticated: silence, so the attribute list is not an oracle.
    assert!(agent()
        .handle(&build(b"wrong-password-xxxxxxxx"), from)
        .is_err());
}

#[test]
fn attribute_appended_after_integrity_cannot_nominate() {
    let from = "198.51.100.1:5000".parse().unwrap();
    let signed = MessageBuilder::new(Class::Request, Method::Binding, [6u8; 12])
        .username("srvU:cliU")
        .ice_controlling(1)
        .integrity(PWD)
        .build();
    let mut forged = signed.clone();
    forged.extend_from_slice(&[0x00, 0x25, 0x00, 0x00]); // USE-CANDIDATE
    let len = (forged.len() - 20 + 8) as u16;
    forged[2..4].copy_from_slice(&len.to_be_bytes());
    let crc = crate::utils::helpers::crc32(&forged) ^ 0x5354_554E;
    forged.extend_from_slice(&[0x80, 0x28, 0x00, 0x04]);
    forged.extend_from_slice(&crc.to_be_bytes());
    let out = agent()
        .handle(&Message::decode(&forged).unwrap(), from)
        .unwrap();
    assert!(out.authenticated && !out.nominated);
}
