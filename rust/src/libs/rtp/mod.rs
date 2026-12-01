//! RTP (RFC 3550) and RTCP (RFC 3550, 4585, 5104) parsing and building.
//! Zero-copy: headers are parsed from slices, rewrites happen in place.

mod packet;
mod rtcp;

pub use packet::{is_rtcp, is_rtp_or_rtcp, RtpHeader};
pub use rtcp::{build_pli, build_receiver_report, ReportBlock, RtcpIter, RtcpPacket, RtcpType};

#[cfg(test)]
mod tests;
