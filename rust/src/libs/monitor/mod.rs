//! Monitoring and termination: per-stream reception statistics
//! (RFC 3550 Appendix A), connection states, close reasons and a quality score.

use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};

use crate::libs::rtp::ReportBlock;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ConnectionState {
    New,
    Checking,
    Connecting,
    Connected,
    Failed,
    Closed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CloseReason {
    Normal,
    /// No valid STUN check within the consent window (RFC 7675).
    ConsentExpired,
    IceTimeout,
    DtlsFailed,
    Kicked,
    ServerShutdown,
}

/// RFC 3550 A.1: largest forward sequence jump still treated as in order.
const MAX_DROPOUT: u16 = 3000;
/// RFC 3550 A.1: largest backward jump treated as a late/duplicate packet.
const MAX_MISORDER: u16 = 100;
const RTP_SEQ_MOD: u32 = 1 << 16;

/// Inbound RTP stream statistics, RFC 3550 A.1 / A.3 / A.8.
///
/// Sequence validation follows A.1 (`MAX_DROPOUT` / `MAX_MISORDER`, re-sync
/// after two sequential packets following a large jump) without the
/// `MIN_SEQUENTIAL` probation period, so the first packet is counted.
/// A re-sync restarts the counters: `cumulative_lost` and
/// `highest_sequence` in later report blocks start over, so the extended
/// highest sequence number can go backwards.
#[derive(Debug, Clone, Default)]
pub struct StreamStats {
    pub ssrc: u32,
    pub clock_rate: u32,
    base_seq: u16,
    max_seq: u16,
    /// Expected next sequence after a large jump (`seq + 1`); a value
    /// above `u16::MAX` means "none".
    bad_seq: u32,
    /// Sequence-number wraps times 2^16, modulo 2^32 as in RFC 3550.
    cycles: u32,
    received: u64,
    expected_prior: u64,
    received_prior: u64,
    initialized: bool,
    /// Last relative transit time in RTP units, modulo 2^32.
    transit: u32,
    has_transit: bool,
    jitter: f64,
    pub bytes: u64,
    pub last_sr_compact: u32,
    pub last_sr_arrival_ms: u64,
}

impl StreamStats {
    pub fn new(ssrc: u32, clock_rate: u32) -> Self {
        Self {
            ssrc,
            clock_rate: clock_rate.max(1),
            ..Default::default()
        }
    }

    pub fn on_packet(&mut self, seq: u16, rtp_ts: u32, arrival_ms: u64, bytes: usize) {
        if !self.initialized {
            self.init_seq(seq);
        } else if !self.update_seq(seq) {
            return;
        }
        self.bytes = self.bytes.saturating_add(bytes as u64);
        self.received = self.received.saturating_add(1);
        self.update_jitter(rtp_ts, arrival_ms);
    }

    /// RFC 3550 A.1 `init_seq`.
    fn init_seq(&mut self, seq: u16) {
        self.initialized = true;
        self.base_seq = seq;
        self.max_seq = seq;
        self.bad_seq = u32::from(u16::MAX) + 2;
        self.cycles = 0;
        self.received = 0;
        self.received_prior = 0;
        self.expected_prior = 0;
        // The sender restarted: its timestamp base is unrelated to the old one.
        self.has_transit = false;
    }

    /// RFC 3550 A.1 `update_seq` (minus probation). Returns `false` for a
    /// packet that must not be counted (first packet after a large jump).
    fn update_seq(&mut self, seq: u16) -> bool {
        let udelta = seq.wrapping_sub(self.max_seq);
        if udelta < MAX_DROPOUT {
            if seq < self.max_seq {
                self.cycles = self.cycles.wrapping_add(RTP_SEQ_MOD);
            }
            self.max_seq = seq;
        } else if udelta <= u16::MAX - MAX_MISORDER + 1 {
            // Very large jump: only re-sync if the next packet confirms it.
            if u32::from(seq) != self.bad_seq {
                self.bad_seq = u32::from(seq.wrapping_add(1));
                return false;
            }
            self.init_seq(seq);
        }
        // Otherwise a duplicate or reordered packet: counted, no state change.
        true
    }

    /// RFC 3550 A.8 interarrival jitter, in RTP timestamp units. Transit
    /// times are compared modulo 2^32 so an RTP timestamp wrap is not a spike.
    fn update_jitter(&mut self, rtp_ts: u32, arrival_ms: u64) {
        // u128 cannot overflow (u64 * u32); truncating to u32 keeps the value
        // modulo 2^32, the same arithmetic RTP timestamps use.
        let arrival = (u128::from(arrival_ms) * u128::from(self.clock_rate) / 1000) as u32;
        let transit = arrival.wrapping_sub(rtp_ts);
        if self.has_transit {
            // Reinterpreting as i32 yields the signed difference modulo 2^32.
            let d = f64::from((transit.wrapping_sub(self.transit) as i32).unsigned_abs());
            self.jitter += (d - self.jitter) / 16.0;
        }
        self.transit = transit;
        self.has_transit = true;
    }

    /// Extended highest sequence number (RTCP field, modulo 2^32).
    pub fn extended_max(&self) -> u32 {
        self.cycles.wrapping_add(u32::from(self.max_seq))
    }

    pub fn expected(&self) -> u64 {
        if !self.initialized {
            return 0;
        }
        // Modulo 2^32 like the RTCP field (RFC 3550 A.3).
        u64::from(self.extended_max().wrapping_sub(u32::from(self.base_seq))) + 1
    }

    pub fn packets_received(&self) -> u64 {
        self.received
    }

    pub fn packets_lost(&self) -> i64 {
        let expected = i64::try_from(self.expected()).unwrap_or(i64::MAX);
        let received = i64::try_from(self.received).unwrap_or(i64::MAX);
        expected.saturating_sub(received)
    }

    pub fn jitter_ms(&self) -> f64 {
        self.jitter * 1000.0 / f64::from(self.clock_rate.max(1))
    }

    /// Build an RR report block and advance the interval counters.
    pub fn report_block(&mut self, now_ms: u64) -> ReportBlock {
        let expected = self.expected();
        let expected_interval = expected.saturating_sub(self.expected_prior);
        let received_interval = self.received.saturating_sub(self.received_prior);
        self.expected_prior = expected;
        self.received_prior = self.received;
        let fraction_lost = fraction_lost(expected_interval, received_interval);
        let dlsr = if self.last_sr_arrival_ms == 0 {
            0
        } else {
            // DLSR is in units of 1/65536 s.
            let elapsed_ms = u128::from(now_ms.saturating_sub(self.last_sr_arrival_ms));
            u32::try_from(elapsed_ms * 65536 / 1000).unwrap_or(u32::MAX)
        };
        ReportBlock {
            ssrc: self.ssrc,
            fraction_lost,
            cumulative_lost: self.packets_lost().clamp(-0x80_0000, 0x7F_FFFF) as i32,
            highest_sequence: self.extended_max(),
            jitter: self.jitter as u32,
            last_sr: self.last_sr_compact,
            delay_since_last_sr: dlsr,
        }
    }
}

/// RFC 3550 A.3 loss fraction in 1/256 units; 100% loss saturates at 255.
fn fraction_lost(expected_interval: u64, received_interval: u64) -> u8 {
    if expected_interval == 0 {
        return 0;
    }
    let lost_interval = expected_interval.saturating_sub(received_interval);
    // lost <= expected, so the quotient is at most 256; clamp to 8 bits.
    let fraction = (u128::from(lost_interval) << 8) / u128::from(expected_interval);
    u8::try_from(fraction).unwrap_or(u8::MAX)
}

/// Lock-free counters for the hot path.
#[derive(Debug, Default)]
pub struct Counters {
    pub packets_in: AtomicU64,
    pub packets_out: AtomicU64,
    pub bytes_in: AtomicU64,
    pub bytes_out: AtomicU64,
    pub srtp_auth_failures: AtomicU64,
    pub replays: AtomicU64,
    pub stun_requests: AtomicU64,
    pub keyframe_requests: AtomicU64,
    pub nacks: AtomicU64,
}

impl Counters {
    pub fn add(c: &AtomicU64, v: u64) {
        c.fetch_add(v, Ordering::Relaxed);
    }

    pub fn snapshot(&self) -> CounterSnapshot {
        let g = |c: &AtomicU64| c.load(Ordering::Relaxed);
        CounterSnapshot {
            packets_in: g(&self.packets_in),
            packets_out: g(&self.packets_out),
            bytes_in: g(&self.bytes_in),
            bytes_out: g(&self.bytes_out),
            srtp_auth_failures: g(&self.srtp_auth_failures),
            replays: g(&self.replays),
            stun_requests: g(&self.stun_requests),
            keyframe_requests: g(&self.keyframe_requests),
            nacks: g(&self.nacks),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CounterSnapshot {
    pub packets_in: u64,
    pub packets_out: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub srtp_auth_failures: u64,
    pub replays: u64,
    pub stun_requests: u64,
    pub keyframe_requests: u64,
    pub nacks: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct InboundStreamSnapshot {
    pub ssrc: u32,
    pub packets_received: u64,
    pub packets_lost: i64,
    pub bytes: u64,
    pub jitter_ms: f64,
}

impl From<&StreamStats> for InboundStreamSnapshot {
    fn from(s: &StreamStats) -> Self {
        Self {
            ssrc: s.ssrc,
            packets_received: s.received,
            packets_lost: s.packets_lost(),
            bytes: s.bytes,
            jitter_ms: s.jitter_ms(),
        }
    }
}

/// Quality on a 1..=5 MOS-like scale from loss %, jitter and RTT (ms),
/// using a simplified ITU-T G.107 E-model. A non-finite input (NaN or
/// infinite) counts as the worst value and yields the minimum score, 1.0.
pub fn quality_score(loss_pct: f64, jitter_ms: f64, rtt_ms: f64) -> f64 {
    // f64::clamp passes NaN through, so reject non-finite input up front.
    if !(loss_pct.is_finite() && jitter_ms.is_finite() && rtt_ms.is_finite()) {
        return 1.0;
    }
    let effective_latency = rtt_ms / 2.0 + jitter_ms * 2.0 + 10.0;
    let mut r = if effective_latency < 160.0 {
        93.2 - effective_latency / 40.0
    } else {
        93.2 - (effective_latency - 120.0) / 10.0
    };
    r -= loss_pct.clamp(0.0, 100.0) * 2.5;
    let r = r.clamp(0.0, 100.0);
    let mos = 1.0 + 0.035 * r + 0.000007 * r * (r - 60.0) * (100.0 - r);
    (mos.clamp(1.0, 5.0) * 100.0).round() / 100.0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loss_and_wraparound() {
        let mut s = StreamStats::new(1, 90_000);
        let seqs = [65530u16, 65531, 65533, 65534, 65535, 0, 1, 3];
        for (i, q) in seqs.iter().enumerate() {
            s.on_packet(*q, i as u32 * 3000, i as u64 * 33, 100);
        }
        assert_eq!(s.expected(), 10);
        assert_eq!(s.packets_lost(), 2);
        let rb = s.report_block(1000);
        assert_eq!(rb.cumulative_lost, 2);
        assert_eq!(rb.fraction_lost, (2 * 256 / 10) as u8);
        assert_eq!(rb.highest_sequence, (1 << 16) + 3);
        assert_eq!(s.report_block(2000).fraction_lost, 0, "interval reset");
    }

    #[test]
    fn single_large_jump_does_not_inflate_loss() {
        let mut s = StreamStats::new(1, 90_000);
        for q in 0..10u16 {
            s.on_packet(q, u32::from(q) * 3000, u64::from(q) * 33, 100);
        }

        s.on_packet(30_000, 0, 400, 100);

        assert_eq!(s.packets_received(), 10, "stray packet not counted");
        assert_eq!(s.packets_lost(), 0);
        assert_eq!(s.extended_max(), 9);
    }

    #[test]
    fn two_sequential_packets_after_jump_resync() {
        let mut s = StreamStats::new(1, 90_000);
        for q in 0..10u16 {
            s.on_packet(q, u32::from(q) * 3000, u64::from(q) * 33, 100);
        }

        s.on_packet(30_000, 0, 400, 100);
        s.on_packet(30_001, 3000, 433, 100);

        assert_eq!(s.expected(), 1);
        assert_eq!(s.packets_received(), 1);
        assert_eq!(s.packets_lost(), 0);
        assert_eq!(s.extended_max(), 30_001);
    }

    #[test]
    fn late_packet_within_misorder_does_not_move_max() {
        let mut s = StreamStats::new(1, 90_000);
        for q in [100u16, 101, 103, 102] {
            s.on_packet(q, 0, 0, 100);
        }

        assert_eq!(s.extended_max(), 103);
        assert_eq!(s.packets_lost(), 0);
    }

    #[test]
    fn jitter_is_stable_across_rtp_timestamp_wrap() {
        let mut s = StreamStats::new(1, 90_000);
        let start_ts = u32::MAX - 3000 * 5;
        for i in 0..10u32 {
            let ts = start_ts.wrapping_add(i * 3000);
            s.on_packet(i as u16, ts, 1_000_000 + u64::from(i) * 33, 100);
        }

        // Arrivals in whole ms (33 ms vs 33.33 ms of media) skew transit by
        // 30 units per packet, far below 1 ms (90 units at 90 kHz).
        assert!(s.jitter_ms() < 1.0, "jitter spiked: {}", s.jitter_ms());
    }

    #[test]
    fn extreme_clock_rate_and_arrival_do_not_overflow() {
        let mut s = StreamStats::new(1, u32::MAX);
        s.on_packet(0, 0, u64::MAX, 1);
        s.on_packet(1, u32::MAX, 0, 1);
        s.on_packet(2, 0x8000_0000, u64::MAX / 2, 1);

        assert!(s.jitter_ms().is_finite());
    }

    #[test]
    fn report_block_tolerates_clock_going_backwards() {
        let mut s = StreamStats::new(1, 90_000);
        s.on_packet(0, 0, 0, 100);
        s.last_sr_arrival_ms = 5_000;

        assert_eq!(s.report_block(1_000).delay_since_last_sr, 0);
        assert_eq!(s.report_block(u64::MAX).delay_since_last_sr, u32::MAX);
    }

    #[test]
    fn duplicate_packet_is_counted_without_moving_max() {
        let mut s = StreamStats::new(1, 90_000);
        s.on_packet(10, 0, 0, 100);
        s.on_packet(11, 3000, 33, 100);

        s.on_packet(11, 3000, 34, 100);

        assert_eq!(s.packets_received(), 3);
        assert_eq!(s.extended_max(), 11);
        assert_eq!(s.packets_lost(), -1, "RFC 3550 counts duplicates");
    }

    #[test]
    fn rejected_packet_bytes_are_not_counted() {
        let mut s = StreamStats::new(1, 90_000);
        s.on_packet(0, 0, 0, 100);

        s.on_packet(30_000, 0, 33, 1_000);

        assert_eq!(s.bytes, 100);
    }

    #[test]
    fn fraction_lost_saturates_at_full_loss() {
        assert_eq!(fraction_lost(10, 0), 255);
        assert_eq!(fraction_lost(10, 10), 0);
        assert_eq!(fraction_lost(10, 11), 0, "duplicates");
        assert_eq!(fraction_lost(0, 0), 0);
    }

    #[test]
    fn heavy_loss_then_resync_restarts_counters() {
        let mut s = StreamStats::new(1, 90_000);
        s.on_packet(0, 0, 0, 100);
        let _ = s.report_block(0);
        s.on_packet(256, 0, 33, 100);
        let lossy = s.report_block(1_000);
        assert_eq!(lossy.fraction_lost, 255, "255 of 256 lost");
        assert_eq!(lossy.cumulative_lost, 255);

        s.on_packet(40_000, 0, 2_000, 100);
        s.on_packet(40_001, 3000, 2_033, 100);
        let after = s.report_block(3_000);

        assert_eq!(after.fraction_lost, 0);
        assert_eq!(after.cumulative_lost, 0);
        assert_eq!(after.highest_sequence, 40_001);
    }

    #[test]
    fn jitter_ms_with_zero_clock_rate_is_finite() {
        let mut s = StreamStats::default();
        s.on_packet(0, 0, 0, 1);
        s.on_packet(1, 90_000, 1_000, 1);

        assert!(s.jitter_ms().is_finite());
    }

    #[test]
    fn quality_treats_non_finite_input_as_worst() {
        for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            assert_eq!(quality_score(bad, 5.0, 50.0), 1.0);
            assert_eq!(quality_score(0.0, bad, 50.0), 1.0);
            assert_eq!(quality_score(0.0, 5.0, bad), 1.0);
        }
    }

    #[test]
    fn quality_monotonic() {
        assert!(quality_score(0.0, 5.0, 50.0) > 4.0);
        assert!(quality_score(10.0, 50.0, 400.0) < quality_score(1.0, 10.0, 100.0));
    }
}
