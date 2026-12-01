//! Per-outbound-SSRC sequence and timestamp continuity.
//!
//! The SRTP send context never accepts an index twice (that would reuse
//! keystream), and a receiver treats a sudden sequence jump as loss or as a
//! stale stream. If a publisher republishes or changes its SSRC, its new
//! stream starts at an unrelated sequence number. A [`Resequencer`] maps each
//! source stream onto one continuous outbound stream:
//!
//! * `out_seq = in_seq + seq_offset`, `out_ts = in_ts + ts_offset` (wrapping);
//! * when the source SSRC changes (or the slot is re-bound to another track),
//!   the offsets are re-anchored so the first packet of the new source
//!   continues right after the last one sent. The timestamp advances by the
//!   elapsed monotonic time in clock units, so playout keeps its pacing.
//!
//! The router forwards only the publisher's *current* SSRC (the forwarding
//! key is `(publisher, current ssrc)`), so late packets of an old source SSRC
//! never reach `rewrite` and cannot flip-flop the anchor.
//!
//! The offset is also used to translate sender-report timestamps forward and
//! NACK sequence numbers backward. Only the current offset is kept: a NACK
//! for a packet sent before a re-anchor maps to a wrong, harmless number.

use std::time::Duration;

use tokio::time::Instant;

/// How far behind the newest outbound packet a NACK may reach.
pub(super) const NACK_WINDOW: u16 = 1024;

/// Largest timestamp step used when re-anchoring (half the 32-bit range, so
/// the receiver's wrap-around arithmetic still sees "forward").
const MAX_TS_STEP: u64 = 0x7FFF_FFFF;

/// Identity of one source packet: its stream and its numbers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct SourceRtp {
    pub ssrc: u32,
    pub seq: u16,
    pub ts: u32,
}

/// Continuity state for one outbound SSRC of one subscriber.
#[derive(Debug, Clone, Copy)]
pub(super) struct Resequencer {
    /// At least one packet has been sent on this outbound SSRC.
    sent: bool,
    /// The next packet must re-anchor even if the source SSRC is unchanged.
    rebind: bool,
    source_ssrc: u32,
    seq_offset: u16,
    ts_offset: u32,
    /// Packets sent since the latest anchor (saturating): bounds how far
    /// back a NACK may reach even after the 16-bit sequence has wrapped.
    sent_since_anchor: u32,
    last_out_seq: u16,
    last_out_ts: u32,
    last_out_at: Instant,
}

impl Resequencer {
    pub fn new(now: Instant) -> Self {
        Self {
            sent: false,
            rebind: false,
            source_ssrc: 0,
            seq_offset: 0,
            ts_offset: 0,
            sent_since_anchor: 0,
            last_out_seq: 0,
            last_out_ts: 0,
            last_out_at: now,
        }
    }

    /// Map one source packet to its outbound `(sequence, timestamp)`.
    pub fn rewrite(&mut self, src: SourceRtp, now: Instant, clock_rate: u32) -> (u16, u32) {
        let SourceRtp {
            ssrc: source_ssrc,
            seq,
            ts,
        } = src;
        let anchoring = !self.sent || source_ssrc != self.source_ssrc || self.rebind;
        if !self.sent {
            self.source_ssrc = source_ssrc;
            self.seq_offset = 0;
            self.ts_offset = 0;
        } else if anchoring {
            self.reanchor(src, now, clock_rate);
        }
        self.rebind = false;
        let out_seq = seq.wrapping_add(self.seq_offset);
        self.sent_since_anchor = if anchoring {
            1
        } else {
            self.sent_since_anchor.saturating_add(1)
        };
        let out_ts = ts.wrapping_add(self.ts_offset);
        // Track the newest value only, so a reordered packet does not move
        // the anchor backwards.
        if !self.sent || out_seq.wrapping_sub(self.last_out_seq) < 0x8000 {
            self.last_out_seq = out_seq;
            self.last_out_at = now;
        }
        if !self.sent || out_ts.wrapping_sub(self.last_out_ts) < 0x8000_0000 {
            self.last_out_ts = out_ts;
        }
        self.sent = true;
        (out_seq, out_ts)
    }

    fn reanchor(&mut self, src: SourceRtp, now: Instant, clock_rate: u32) {
        let SourceRtp {
            ssrc: source_ssrc,
            seq,
            ts,
        } = src;
        let step = ts_step(now.saturating_duration_since(self.last_out_at), clock_rate);
        self.source_ssrc = source_ssrc;
        self.seq_offset = self.last_out_seq.wrapping_add(1).wrapping_sub(seq);
        self.ts_offset = self.last_out_ts.wrapping_add(step).wrapping_sub(ts);
    }

    /// The outbound SSRC now carries a different track: the next packet
    /// continues the numbering instead of following the new source's.
    pub fn rebind(&mut self) {
        self.rebind = true;
    }

    /// Sender-report RTP timestamp for the outbound stream, or `None` if the
    /// report comes from a source that has not been anchored yet.
    pub fn map_sender_ts(&self, source_ssrc: u32, ts: u32) -> Option<u32> {
        if !self.sent {
            return Some(ts);
        }
        (!self.rebind && source_ssrc == self.source_ssrc).then(|| ts.wrapping_add(self.ts_offset))
    }

    /// Translate an outbound sequence number (from a NACK) back to the
    /// source stream's numbering. `None` unless it is one of the last
    /// [`NACK_WINDOW`] packets sent *since the latest anchor*: older numbers
    /// belong to another source stream (or to nothing), and asking the
    /// publisher for them would be meaningless.
    ///
    /// The reach is `min(NACK_WINDOW, packets since anchor - 1)`, which stays
    /// correct however many times the 16-bit sequence has wrapped (source
    /// gaps make the real distance larger than the packet count, which keeps
    /// the bound safe against reaching before the anchor; duplicate source
    /// packets also bump the count, which makes it slightly generous).
    pub fn out_to_source_seq(&self, out_seq: u16) -> Option<u16> {
        if !self.sent {
            return None;
        }
        let reach = u32::from(NACK_WINDOW).min(self.sent_since_anchor.saturating_sub(1));
        let behind_last = u32::from(self.last_out_seq.wrapping_sub(out_seq));
        (behind_last <= reach).then(|| out_seq.wrapping_sub(self.seq_offset))
    }
}

fn ts_step(elapsed: Duration, clock_rate: u32) -> u32 {
    let units = elapsed.as_millis() * u128::from(clock_rate) / 1000;
    let units = u64::try_from(units).unwrap_or(MAX_TS_STEP);
    // At least 1, so timestamps stay strictly increasing across the switch.
    u32::try_from(units.clamp(1, MAX_TS_STEP)).unwrap_or(u32::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    const CLOCK: u32 = 90_000;

    #[test]
    fn first_source_passes_through_unchanged() {
        let t0 = Instant::now();
        let mut r = Resequencer::new(t0);
        assert_eq!(
            r.rewrite(
                SourceRtp {
                    ssrc: 1,
                    seq: 100,
                    ts: 5000
                },
                t0,
                CLOCK
            ),
            (100, 5000)
        );
        assert_eq!(
            r.rewrite(
                SourceRtp {
                    ssrc: 1,
                    seq: 101,
                    ts: 8000
                },
                t0,
                CLOCK
            ),
            (101, 8000)
        );
    }

    #[test]
    fn source_change_continues_numbering() {
        let t0 = Instant::now();
        let mut r = Resequencer::new(t0);
        r.rewrite(
            SourceRtp {
                ssrc: 1,
                seq: 65_534,
                ts: 1000,
            },
            t0,
            CLOCK,
        );
        r.rewrite(
            SourceRtp {
                ssrc: 1,
                seq: 65_535,
                ts: 4000,
            },
            t0,
            CLOCK,
        );
        // New SSRC starts at an unrelated sequence number, 100 ms later.
        let t1 = t0 + Duration::from_millis(100);
        let (s, ts) = r.rewrite(
            SourceRtp {
                ssrc: 2,
                seq: 20_000,
                ts: 7_000_000,
            },
            t1,
            CLOCK,
        );
        assert_eq!(s, 0, "continues across the 16-bit wrap");
        assert_eq!(ts, 4000 + 9000, "advances by the elapsed time");
        assert_eq!(
            r.rewrite(
                SourceRtp {
                    ssrc: 2,
                    seq: 20_001,
                    ts: 7_003_000
                },
                t1,
                CLOCK
            ),
            (1, 16_000)
        );
    }

    #[test]
    fn reorder_does_not_move_the_anchor_back() {
        let t0 = Instant::now();
        let mut r = Resequencer::new(t0);
        r.rewrite(
            SourceRtp {
                ssrc: 1,
                seq: 10,
                ts: 100,
            },
            t0,
            CLOCK,
        );
        r.rewrite(
            SourceRtp {
                ssrc: 1,
                seq: 12,
                ts: 300,
            },
            t0,
            CLOCK,
        );
        r.rewrite(
            SourceRtp {
                ssrc: 1,
                seq: 11,
                ts: 200,
            },
            t0,
            CLOCK,
        ); // late
        let (s, _) = r.rewrite(
            SourceRtp {
                ssrc: 2,
                seq: 5,
                ts: 50,
            },
            t0,
            CLOCK,
        );
        assert_eq!(s, 13);
    }

    #[test]
    fn rebind_reanchors_even_for_the_same_source() {
        let t0 = Instant::now();
        let mut r = Resequencer::new(t0);
        r.rewrite(
            SourceRtp {
                ssrc: 1,
                seq: 10,
                ts: 100,
            },
            t0,
            CLOCK,
        );
        r.rebind();
        // Publisher advanced 40_000 packets while the slot was unused.
        let (s, ts) = r.rewrite(
            SourceRtp {
                ssrc: 1,
                seq: 40_010,
                ts: 9_999_999,
            },
            t0,
            CLOCK,
        );
        assert_eq!(s, 11);
        assert!(ts > 100);
    }

    #[test]
    fn nack_after_a_reanchor_only_reaches_the_current_source() {
        let t0 = Instant::now();
        let mut r = Resequencer::new(t0);
        for seq in 10..=12u16 {
            r.rewrite(
                SourceRtp {
                    ssrc: 1,
                    seq,
                    ts: 0,
                },
                t0,
                CLOCK,
            );
        }
        let (a, _) = r.rewrite(
            SourceRtp {
                ssrc: 2,
                seq: 500,
                ts: 0,
            },
            t0,
            CLOCK,
        ); // anchors at out 13
        assert_eq!(a, 13);
        let (b, _) = r.rewrite(
            SourceRtp {
                ssrc: 2,
                seq: 501,
                ts: 0,
            },
            t0,
            CLOCK,
        );
        assert_eq!(r.out_to_source_seq(11), None, "sent before the anchor");
        assert_eq!(r.out_to_source_seq(13), Some(500));
        assert_eq!(r.out_to_source_seq(b), Some(501));
        assert_eq!(r.out_to_source_seq(b + 1), None, "never sent");
        assert_eq!(r.out_to_source_seq(b.wrapping_add(30_000)), None);
    }

    #[test]
    fn nack_reach_survives_sequence_wraps() {
        let t0 = Instant::now();
        let mut r = Resequencer::new(t0);
        for i in 0..70_000u32 {
            r.rewrite(
                SourceRtp {
                    ssrc: 1,
                    seq: i as u16,
                    ts: 0,
                },
                t0,
                CLOCK,
            );
        }
        let newest = (69_999u32 % 65_536) as u16;
        assert_eq!(
            r.out_to_source_seq(newest.wrapping_sub(10)),
            Some(newest.wrapping_sub(10))
        );
        assert_eq!(
            r.out_to_source_seq(newest.wrapping_sub(NACK_WINDOW)),
            Some(newest.wrapping_sub(NACK_WINDOW))
        );
        assert_eq!(
            r.out_to_source_seq(newest.wrapping_sub(NACK_WINDOW + 1)),
            None
        );
        assert_eq!(r.out_to_source_seq(newest.wrapping_add(1)), None);
    }

    #[test]
    fn nack_window_is_bounded() {
        let t0 = Instant::now();
        let mut r = Resequencer::new(t0);
        for seq in 0..3000u16 {
            r.rewrite(
                SourceRtp {
                    ssrc: 1,
                    seq,
                    ts: 0,
                },
                t0,
                CLOCK,
            );
        }
        assert_eq!(r.out_to_source_seq(2999), Some(2999));
        assert_eq!(
            r.out_to_source_seq(2999 - NACK_WINDOW),
            Some(2999 - NACK_WINDOW)
        );
        assert_eq!(r.out_to_source_seq(2999 - NACK_WINDOW - 1), None);
    }

    #[test]
    fn timestamps_wrap_across_u32() {
        let t0 = Instant::now();
        let mut r = Resequencer::new(t0);
        let near = u32::MAX - 500;
        assert_eq!(
            r.rewrite(
                SourceRtp {
                    ssrc: 1,
                    seq: 1,
                    ts: near
                },
                t0,
                CLOCK
            )
            .1,
            near
        );
        let (_, wrapped) = r.rewrite(
            SourceRtp {
                ssrc: 1,
                seq: 2,
                ts: near.wrapping_add(1000),
            },
            t0,
            CLOCK,
        );
        assert_eq!(wrapped, 499, "plain wrapping add");
        // Re-anchor right at the wrap: the new source continues forward.
        let t1 = t0 + Duration::from_millis(20);
        let (_, ts) = r.rewrite(
            SourceRtp {
                ssrc: 2,
                seq: 900,
                ts: 5,
            },
            t1,
            CLOCK,
        );
        assert_eq!(ts.wrapping_sub(wrapped), 1800, "20 ms at 90 kHz");
    }

    #[test]
    fn reorder_across_the_sequence_wrap_keeps_the_anchor() {
        let t0 = Instant::now();
        let mut r = Resequencer::new(t0);
        r.rewrite(
            SourceRtp {
                ssrc: 1,
                seq: 65_534,
                ts: 0,
            },
            t0,
            CLOCK,
        );
        r.rewrite(
            SourceRtp {
                ssrc: 1,
                seq: 0,
                ts: 0,
            },
            t0,
            CLOCK,
        ); // wrapped, newest
        r.rewrite(
            SourceRtp {
                ssrc: 1,
                seq: 65_535,
                ts: 0,
            },
            t0,
            CLOCK,
        ); // late, belongs before 0
        let (s, _) = r.rewrite(
            SourceRtp {
                ssrc: 2,
                seq: 7,
                ts: 0,
            },
            t0,
            CLOCK,
        );
        assert_eq!(
            s, 1,
            "continues after the newest (0), not after the late 65535"
        );
    }

    #[test]
    fn timestamp_step_is_at_least_one_and_bounded() {
        assert_eq!(ts_step(Duration::ZERO, CLOCK), 1);
        assert_eq!(ts_step(Duration::from_secs(10_000_000), CLOCK), 0x7FFF_FFFF);
    }

    #[test]
    fn nack_and_sender_report_translation() {
        let t0 = Instant::now();
        let mut r = Resequencer::new(t0);
        assert_eq!(r.map_sender_ts(9, 77), Some(77), "before any media");
        r.rewrite(
            SourceRtp {
                ssrc: 1,
                seq: 10,
                ts: 100,
            },
            t0,
            CLOCK,
        );
        r.rewrite(
            SourceRtp {
                ssrc: 2,
                seq: 500,
                ts: 1000,
            },
            t0,
            CLOCK,
        );
        let (out_seq, _) = r.rewrite(
            SourceRtp {
                ssrc: 2,
                seq: 501,
                ts: 1100,
            },
            t0,
            CLOCK,
        );
        assert_eq!(r.out_to_source_seq(out_seq), Some(501));
        assert_eq!(r.map_sender_ts(1, 5), None, "stale source");
        assert!(r.map_sender_ts(2, 1100).is_some());
    }
}
