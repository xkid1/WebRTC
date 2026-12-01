use super::*;

#[test]
fn rtp_parse_and_rewrite() {
    let h = RtpHeader {
        marker: true,
        payload_type: 96,
        sequence: 7,
        timestamp: 9000,
        ssrc: 0xAABBCCDD,
        csrc_count: 0,
        has_extension: false,
        padding: false,
        header_len: 12,
    };
    let mut pkt = h.write(b"payload");
    assert!(is_rtp_or_rtcp(&pkt) && !is_rtcp(&pkt));
    let p = RtpHeader::parse(&pkt).unwrap();
    assert_eq!(
        (p.marker, p.payload_type, p.sequence, p.ssrc, p.header_len),
        (true, 96, 7, 0xAABBCCDD, 12)
    );
    RtpHeader::set_payload_type(&mut pkt, 100);
    RtpHeader::set_ssrc(&mut pkt, 1);
    let p = RtpHeader::parse(&pkt).unwrap();
    assert_eq!((p.marker, p.payload_type, p.ssrc), (true, 100, 1));
}

#[test]
fn rtp_with_extension_header() {
    let mut pkt = vec![
        0x90, 96, 0, 1, 0, 0, 0, 1, 0, 0, 0, 2, 0xBE, 0xDE, 0, 1, 1, 2, 3, 4, 0xFF,
    ];
    assert_eq!(RtpHeader::parse(&pkt).unwrap().header_len, 20);
    pkt.truncate(17);
    assert!(RtpHeader::parse(&pkt).is_err());
}

#[test]
fn rtcp_compound_iteration() {
    let block = ReportBlock {
        ssrc: 5,
        fraction_lost: 25,
        cumulative_lost: -3,
        highest_sequence: 1000,
        jitter: 12,
        last_sr: 0,
        delay_since_last_sr: 0,
    };
    let mut compound = build_receiver_report(1, &[block]);
    compound.extend(build_pli(1, 0xCAFE));
    assert!(is_rtcp(&compound));
    let pkts: Vec<_> = RtcpIter::new(&compound).collect::<Result<_, _>>().unwrap();
    assert_eq!(pkts.len(), 2);
    assert_eq!(pkts[0].kind, RtcpType::ReceiverReport);
    assert_eq!(ReportBlock::parse(&pkts[0].raw[8..]).unwrap(), block);
    assert!(pkts[1].is_keyframe_request());
    assert_eq!(pkts[1].media_ssrc(), Some(0xCAFE));
}

#[test]
fn rtcp_rejects_bad_length() {
    let mut pli = build_pli(1, 2);
    pli[3] = 50;
    assert!(RtcpIter::new(&pli).next().unwrap().is_err());
}
