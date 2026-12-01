//! In-place RTP rewrites and RTCP builders for forwarded traffic. Everything
//! forwarded is rebuilt from validated fields; subscriber-controlled SSRCs
//! and report blocks are never copied through.

use crate::utils::helpers::ByteWriter;

/// Set the RTP sequence number of `packet` (no-op if too short).
pub(super) fn set_sequence(packet: &mut [u8], seq: u16) {
    if packet.len() >= 4 {
        packet[2..4].copy_from_slice(&seq.to_be_bytes());
    }
}

/// Set the RTP timestamp of `packet` (no-op if too short).
pub(super) fn set_timestamp(packet: &mut [u8], ts: u32) {
    if packet.len() >= 8 {
        packet[4..8].copy_from_slice(&ts.to_be_bytes());
    }
}

/// Length of an RTCP sender report without report blocks.
const SR_INFO_LEN: usize = 28;
/// NACK header (4) + sender SSRC (4) + media SSRC (4).
const NACK_HEADER_LEN: usize = 12;

/// Re-issue a publisher's sender report for one subscriber: keeps NTP time
/// and counters, rewrites the SSRC and RTP timestamp, and drops report
/// blocks and extensions (they describe the publisher's other streams).
pub(super) fn forwarded_sender_report(
    sr: &[u8],
    out_ssrc: u32,
    out_rtp_ts: u32,
) -> Option<Vec<u8>> {
    let info = sr.get(..SR_INFO_LEN)?;
    let mut w = ByteWriter::with_capacity(SR_INFO_LEN);
    w.u8(0x80).u8(200).u16(6).u32(out_ssrc);
    w.bytes(&info[8..16]); // NTP timestamp
    w.u32(out_rtp_ts);
    w.bytes(&info[20..28]); // packet and octet counts
    Some(w.finish())
}

/// One generic-NACK FCI entry: packet id plus the bitmask of the 16 following.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct NackEntry {
    pub pid: u16,
    pub blp: [u8; 2],
}

/// Translate the FCI entries of a generic NACK with `to_source_seq`, which
/// returns `None` for packet ids that are not a recent packet of the current
/// source stream (those entries are dropped). At most `max_entries` entries
/// are returned.
pub(super) fn translate_nack(
    nack: &[u8],
    to_source_seq: impl Fn(u16) -> Option<u16>,
    max_entries: usize,
) -> Vec<NackEntry> {
    let Some(fci) = nack.get(NACK_HEADER_LEN..) else {
        return Vec::new();
    };
    fci.as_chunks::<4>()
        .0
        .iter()
        .filter_map(|e| {
            let pid = to_source_seq(u16::from_be_bytes([e[0], e[1]]))?;
            Some(NackEntry {
                pid,
                blp: [e[2], e[3]], // relative to the PID, so unchanged
            })
        })
        .take(max_entries)
        .collect()
}

/// Build a generic NACK carrying our sender SSRC and the publisher's current
/// media SSRC. `None` if there is nothing to send.
pub(super) fn build_nack(
    sender_ssrc: u32,
    media_ssrc: u32,
    entries: &[NackEntry],
) -> Option<Vec<u8>> {
    if entries.is_empty() {
        return None;
    }
    let mut w = ByteWriter::with_capacity(NACK_HEADER_LEN + 4 * entries.len());
    let words = u16::try_from(2 + entries.len()).ok()?;
    w.u8(0x81)
        .u8(205)
        .u16(words)
        .u32(sender_ssrc)
        .u32(media_ssrc);
    for e in entries {
        w.u16(e.pid).bytes(&e.blp);
    }
    Some(w.finish())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::libs::rtp::{RtcpIter, RtcpType};

    #[test]
    fn sequence_and_timestamp_setters() {
        let mut p = vec![0x80, 111, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3];
        set_sequence(&mut p, 0xABCD);
        set_timestamp(&mut p, 0x0102_0304);
        assert_eq!(&p[2..8], &[0xAB, 0xCD, 1, 2, 3, 4]);
        set_sequence(&mut [0u8; 2], 1); // too short: no panic
    }

    #[test]
    fn sender_report_is_rebuilt_without_blocks() {
        let mut sr = vec![0x81, 200, 0, 12]; // RC=1 + one report block
        sr.extend_from_slice(&5u32.to_be_bytes()); // ssrc
        sr.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]); // ntp
        sr.extend_from_slice(&1000u32.to_be_bytes()); // rtp ts
        sr.extend_from_slice(&[0, 0, 0, 9, 0, 0, 0, 10]); // counts
        sr.extend_from_slice(&[0xEE; 24]); // report block
        let out = forwarded_sender_report(&sr, 77, 4242).unwrap();
        assert_eq!(out.len(), 28);
        let pkt = RtcpIter::new(&out).next().unwrap().unwrap();
        assert_eq!(pkt.kind, RtcpType::SenderReport);
        assert_eq!(pkt.sender_ssrc(), Some(77));
        assert_eq!(&out[8..16], &[1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(&out[16..20], &4242u32.to_be_bytes());
        assert!(forwarded_sender_report(&sr[..20], 1, 1).is_none());
    }

    #[test]
    fn nack_is_rebuilt_with_translated_ids_and_cap() {
        let mut nack = vec![0x81, 205, 0, 5];
        nack.extend_from_slice(&0xDEAD_BEEFu32.to_be_bytes()); // attacker sender ssrc
        nack.extend_from_slice(&0x1111u32.to_be_bytes());
        for pid in [100u16, 200, 300] {
            nack.extend_from_slice(&pid.to_be_bytes());
            nack.extend_from_slice(&[0, 3]);
        }
        let entries = translate_nack(&nack, |s| Some(s - 10), 2);
        assert_eq!(entries.len(), 2, "capped at two entries");
        let out = build_nack(0xAAAA, 0xBBBB, &entries).unwrap();
        let pkt = RtcpIter::new(&out).next().unwrap().unwrap();
        assert!(pkt.is_nack());
        assert_eq!(pkt.sender_ssrc(), Some(0xAAAA));
        assert_eq!(pkt.media_ssrc(), Some(0xBBBB));
        assert_eq!(out.len(), 12 + 8);
        assert_eq!(u16::from_be_bytes([out[12], out[13]]), 90);
        assert_eq!(&out[14..16], &[0, 3]);
        assert!(translate_nack(&nack[..12], Some, 8).is_empty());
        assert!(build_nack(1, 2, &[]).is_none());
    }

    #[test]
    fn untranslatable_entries_are_dropped() {
        let mut nack = vec![0x81, 205, 0, 4];
        nack.extend_from_slice(&[0; 8]);
        for pid in [100u16, 200] {
            nack.extend_from_slice(&pid.to_be_bytes());
            nack.extend_from_slice(&[0, 0]);
        }
        let entries = translate_nack(&nack, |s| (s == 200).then_some(7), 8);
        assert_eq!(
            entries,
            vec![NackEntry {
                pid: 7,
                blp: [0, 0]
            }]
        );
    }
}
