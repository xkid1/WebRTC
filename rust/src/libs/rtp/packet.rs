use crate::utils::error::{malformed, Result};
use crate::utils::helpers::ByteReader;

/// RFC 7983: 128..=191 is RTP/RTCP.
pub fn is_rtp_or_rtcp(p: &[u8]) -> bool {
    p.len() >= 12 && (128..=191).contains(&p[0])
}

/// RFC 5761 §4: RTCP packet types 192..=223 when muxed with RTP.
pub fn is_rtcp(p: &[u8]) -> bool {
    p.len() >= 8 && (192..=223).contains(&p[1])
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RtpHeader {
    pub marker: bool,
    pub payload_type: u8,
    pub sequence: u16,
    pub timestamp: u32,
    pub ssrc: u32,
    pub csrc_count: u8,
    pub has_extension: bool,
    pub padding: bool,
    /// Offset of the payload from the start of the packet.
    pub header_len: usize,
}

impl RtpHeader {
    pub fn parse(p: &[u8]) -> Result<Self> {
        let mut r = ByteReader::new(p);
        let b0 = r.u8()?;
        if b0 >> 6 != 2 {
            return Err(malformed("RTP: version != 2"));
        }
        let b1 = r.u8()?;
        let sequence = r.u16()?;
        let timestamp = r.u32()?;
        let ssrc = r.u32()?;
        let csrc_count = b0 & 0x0f;
        r.skip(csrc_count as usize * 4)?;
        let has_extension = b0 & 0x10 != 0;
        if has_extension {
            r.skip(2)?;
            let words = r.u16()? as usize;
            r.skip(words * 4)?;
        }
        Ok(Self {
            marker: b1 & 0x80 != 0,
            payload_type: b1 & 0x7f,
            sequence,
            timestamp,
            ssrc,
            csrc_count,
            has_extension,
            padding: b0 & 0x20 != 0,
            header_len: r.position(),
        })
    }

    /// Minimal 12-byte header (used by tests and synthetic sources).
    pub fn write(&self, payload: &[u8]) -> Vec<u8> {
        let mut v = Vec::with_capacity(12 + payload.len());
        v.push(0x80);
        v.push((u8::from(self.marker) << 7) | (self.payload_type & 0x7f));
        v.extend_from_slice(&self.sequence.to_be_bytes());
        v.extend_from_slice(&self.timestamp.to_be_bytes());
        v.extend_from_slice(&self.ssrc.to_be_bytes());
        v.extend_from_slice(payload);
        v
    }

    pub fn set_payload_type(packet: &mut [u8], pt: u8) {
        if packet.len() > 1 {
            packet[1] = (packet[1] & 0x80) | (pt & 0x7f);
        }
    }

    pub fn set_ssrc(packet: &mut [u8], ssrc: u32) {
        if packet.len() >= 12 {
            packet[8..12].copy_from_slice(&ssrc.to_be_bytes());
        }
    }
}
