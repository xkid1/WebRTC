use crate::utils::error::{malformed, Result};
use crate::utils::helpers::{ByteReader, ByteWriter};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RtcpType {
    SenderReport,
    ReceiverReport,
    SourceDescription,
    Goodbye,
    App,
    /// Transport-layer feedback (205): fmt 1 = generic NACK, 15 = transport-cc.
    TransportFeedback,
    /// Payload-specific feedback (206): fmt 1 = PLI, 4 = FIR, 15 = REMB.
    PayloadFeedback,
    Other(u8),
}

impl From<u8> for RtcpType {
    fn from(v: u8) -> Self {
        match v {
            200 => Self::SenderReport,
            201 => Self::ReceiverReport,
            202 => Self::SourceDescription,
            203 => Self::Goodbye,
            204 => Self::App,
            205 => Self::TransportFeedback,
            206 => Self::PayloadFeedback,
            o => Self::Other(o),
        }
    }
}

/// One packet inside a compound RTCP datagram (borrowed).
#[derive(Debug, Clone, Copy)]
pub struct RtcpPacket<'a> {
    pub kind: RtcpType,
    /// Count / FMT field (low 5 bits of the first byte).
    pub fmt: u8,
    pub raw: &'a [u8],
}

impl<'a> RtcpPacket<'a> {
    pub fn sender_ssrc(&self) -> Option<u32> {
        self.raw
            .get(4..8)
            .map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    /// Media source SSRC of a feedback message (RFC 4585 §6.1).
    pub fn media_ssrc(&self) -> Option<u32> {
        match self.kind {
            RtcpType::TransportFeedback | RtcpType::PayloadFeedback => {
                // FIR carries the target SSRC in its FCI instead (RFC 5104 §4.3.1).
                let range = if self.kind == RtcpType::PayloadFeedback && self.fmt == 4 {
                    12..16
                } else {
                    8..12
                };
                self.raw
                    .get(range)
                    .map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
            }
            _ => None,
        }
    }

    pub fn is_keyframe_request(&self) -> bool {
        self.kind == RtcpType::PayloadFeedback && (self.fmt == 1 || self.fmt == 4)
    }

    pub fn is_nack(&self) -> bool {
        self.kind == RtcpType::TransportFeedback && self.fmt == 1
    }
}

/// Iterator over a compound RTCP packet. Stops (and yields an error) on the
/// first malformed sub-packet so callers never read past a bad length.
#[derive(Debug)]
pub struct RtcpIter<'a> {
    buf: &'a [u8],
}

impl<'a> RtcpIter<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf }
    }
}

impl<'a> Iterator for RtcpIter<'a> {
    type Item = Result<RtcpPacket<'a>>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.buf.len() < 4 {
            return None;
        }
        let b0 = self.buf[0];
        if b0 >> 6 != 2 {
            self.buf = &[];
            return Some(Err(malformed("RTCP: version != 2")));
        }
        let len = (u16::from_be_bytes([self.buf[2], self.buf[3]]) as usize + 1) * 4;
        if len > self.buf.len() {
            self.buf = &[];
            return Some(Err(malformed("RTCP: length exceeds datagram")));
        }
        let (raw, rest) = self.buf.split_at(len);
        self.buf = rest;
        Some(Ok(RtcpPacket {
            kind: RtcpType::from(raw[1]),
            fmt: b0 & 0x1f,
            raw,
        }))
    }
}

/// RFC 3550 §6.4.1 report block.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ReportBlock {
    pub ssrc: u32,
    pub fraction_lost: u8,
    /// 24-bit signed cumulative loss.
    pub cumulative_lost: i32,
    pub highest_sequence: u32,
    pub jitter: u32,
    pub last_sr: u32,
    pub delay_since_last_sr: u32,
}

impl ReportBlock {
    pub fn parse(b: &[u8]) -> Result<Self> {
        let mut r = ByteReader::new(b);
        let ssrc = r.u32()?;
        let lost = r.u32()?;
        let cum = (lost & 0x00FF_FFFF) as i32;
        Ok(Self {
            ssrc,
            fraction_lost: (lost >> 24) as u8,
            cumulative_lost: if cum & 0x80_0000 != 0 {
                cum - 0x100_0000
            } else {
                cum
            },
            highest_sequence: r.u32()?,
            jitter: r.u32()?,
            last_sr: r.u32()?,
            delay_since_last_sr: r.u32()?,
        })
    }
}

pub fn build_receiver_report(sender_ssrc: u32, blocks: &[ReportBlock]) -> Vec<u8> {
    let blocks = &blocks[..blocks.len().min(31)];
    let mut w = ByteWriter::with_capacity(8 + 24 * blocks.len());
    w.u8(0x80 | blocks.len() as u8)
        .u8(201)
        .u16((1 + 6 * blocks.len()) as u16)
        .u32(sender_ssrc);
    for b in blocks {
        let cum = (b.cumulative_lost.clamp(-0x80_0000, 0x7F_FFFF) as u32) & 0x00FF_FFFF;
        w.u32(b.ssrc)
            .u32(((b.fraction_lost as u32) << 24) | cum)
            .u32(b.highest_sequence)
            .u32(b.jitter)
            .u32(b.last_sr)
            .u32(b.delay_since_last_sr);
    }
    w.finish()
}

/// Picture Loss Indication (RFC 4585 §6.3.1).
pub fn build_pli(sender_ssrc: u32, media_ssrc: u32) -> Vec<u8> {
    let mut w = ByteWriter::with_capacity(12);
    w.u8(0x81).u8(206).u16(2).u32(sender_ssrc).u32(media_ssrc);
    w.finish()
}
