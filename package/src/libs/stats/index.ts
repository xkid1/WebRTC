/**
 * Monitoring: turn `RTCStatsReport` snapshots into a compact quality report,
 * and poll on an interval. Platform neutral: you pass a `getStats` function.
 */
import type { Logger, QualityReport } from '../../types/index.js';
import { TypedEmitter } from '../../utils/helpers/emitter.js';
import { RtcError } from '../../utils/helpers/errors.js';

/** Simplified ITU-T G.107 E-model → MOS (1..5). Identical to the Rust `quality_score`. */
export function qualityScore(lossPct: number, jitterMs: number, rttMs: number): number {
  const latency = rttMs / 2 + jitterMs * 2 + 10;
  let r = latency < 160 ? 93.2 - latency / 40 : 93.2 - (latency - 120) / 10;
  r -= Math.min(Math.max(lossPct, 0), 100) * 2.5;
  r = Math.min(Math.max(r, 0), 100);
  const mos = 1 + 0.035 * r + 0.000007 * r * (r - 60) * (100 - r);
  return Math.round(Math.min(Math.max(mos, 1), 5) * 100) / 100;
}

type Stat = Record<string, unknown> & { type: string; id: string };

/** Anything iterable as `[id, stat]` pairs, e.g. an `RTCStatsReport`. */
export type StatsLike =
  Iterable<[string, unknown]> | { forEach(cb: (value: unknown) => void): void };

/** Cumulative counters of one RTP stream, as reported by `getStats()`. */
export interface StreamCounter {
  bytes: number;
  packets: number;
  lost: number;
}

/**
 * Opaque baseline passed from one `summarizeStats` call to the next. Counters are kept
 * per stream id so a stream that vanishes, reappears or restarts cannot skew the rates.
 */
export interface StatsTotals {
  ts: number;
  bytesIn: number;
  bytesOut: number;
  received: number;
  lost: number;
  inbound: ReadonlyMap<string, StreamCounter>;
  outbound: ReadonlyMap<string, StreamCounter>;
}

// ---------------------------------------------------------------- input normalisation

const num = (v: unknown): number | null =>
  typeof v === 'number' && Number.isFinite(v) ? v : null;

/** A finite number >= 0, else `null` (negative RTT/bytes/jitter are bogus). */
const nonNegative = (v: unknown): number | null => {
  const n = num(v);
  return n !== null && n >= 0 ? n : null;
};

/** Counter value: bogus or negative readings count as 0 (`packetsLost` may go negative per RFC 3550). */
const count = (v: unknown): number => nonNegative(v) ?? 0;

function isStat(v: unknown): v is Stat {
  if (typeof v !== 'object' || v === null) return false;
  const s = v as Record<string, unknown>;
  return typeof s.type === 'string' && typeof s.id === 'string';
}

/** Flatten a report into an array, skipping malformed entries instead of throwing. */
function collect(report: StatsLike): Stat[] {
  const out: Stat[] = [];
  const add = (v: unknown): void => {
    if (isStat(v)) out.push(v);
  };
  if (Symbol.iterator in report) for (const [, v] of report) add(v);
  else report.forEach(add);
  return out;
}

function latestTimestamp(stats: readonly Stat[]): number {
  return stats.reduce((latest, s) => Math.max(latest, count(s.timestamp)), 0);
}

function compareStrings(a: string, b: string): number {
  if (a < b) return -1;
  return a > b ? 1 : 0;
}

// ---------------------------------------------------------------- per-stream accumulation

function accumulateInbound(stats: readonly Stat[]): {
  streams: Map<string, StreamCounter>;
  jitterMs: number | null;
} {
  const streams = new Map<string, StreamCounter>();
  let jitterMs: number | null = null;
  for (const s of stats) {
    if (s.type !== 'inbound-rtp') continue;
    streams.set(s.id, {
      bytes: count(s.bytesReceived),
      packets: count(s.packetsReceived),
      lost: count(s.packetsLost),
    });
    const jitterSec = nonNegative(s.jitter);
    if (jitterSec !== null) jitterMs = Math.max(jitterMs ?? 0, jitterSec * 1000);
  }
  return { streams, jitterMs };
}

function accumulateOutbound(stats: readonly Stat[]): Map<string, StreamCounter> {
  const streams = new Map<string, StreamCounter>();
  for (const s of stats) {
    if (s.type === 'outbound-rtp')
      streams.set(s.id, { bytes: count(s.bytesSent), packets: 0, lost: 0 });
  }
  return streams;
}

function sumCounters(streams: ReadonlyMap<string, StreamCounter>): StreamCounter {
  const total: StreamCounter = { bytes: 0, packets: 0, lost: 0 };
  for (const c of streams.values()) {
    total.bytes += c.bytes;
    total.packets += c.packets;
    total.lost += c.lost;
  }
  return total;
}

// ---------------------------------------------------------------- selected candidate pair

/** Path facts read from the selected candidate pair. */
interface PathInfo {
  rttMs: number | null;
  availableKbps: number | null;
  candidateType: string | null;
}

const NO_PATH: PathInfo = { rttMs: null, availableKbps: null, candidateType: null };

/** Higher is better: `selected` beats `nominated`. */
function pairFlagRank(s: Stat): number {
  return (s.selected === true ? 2 : 0) + (s.nominated === true ? 1 : 0);
}

function pairRecency(s: Stat): number {
  return Math.max(count(s.lastPacketReceivedTimestamp), count(s.lastPacketSentTimestamp));
}

/** Total order, best first: flags, then most recent traffic, then id (never insertion order). */
function comparePairs(a: Stat, b: Stat): number {
  return (
    pairFlagRank(b) - pairFlagRank(a) ||
    pairRecency(b) - pairRecency(a) ||
    compareStrings(a.id, b.id)
  );
}

/** Spec path: `RTCTransportStats.selectedCandidatePairId` (lowest transport pair id wins if several). */
function pairFromTransport(
  stats: readonly Stat[],
  byId: ReadonlyMap<string, Stat>,
): Stat | null {
  const ids: string[] = [];
  for (const s of stats) {
    const pairId = s.selectedCandidatePairId;
    if (s.type === 'transport' && typeof pairId === 'string') ids.push(pairId);
  }
  ids.sort(compareStrings);
  for (const id of ids) {
    const pair = byId.get(id);
    if (pair?.type === 'candidate-pair') return pair;
  }
  return null;
}

/** Fallback for engines without `selectedCandidatePairId`: best-ranked `succeeded` pair, single pass. */
function pairFromFlags(stats: readonly Stat[]): Stat | null {
  let best: Stat | null = null;
  for (const s of stats) {
    const isLive =
      s.type === 'candidate-pair' &&
      s.state === 'succeeded' &&
      (s.nominated === true || s.selected === true);
    if (isLive && (best === null || comparePairs(s, best) < 0)) best = s;
  }
  return best;
}

/**
 * Selected pair precedence: (1) the transport's `selectedCandidatePairId`;
 * (2) otherwise the best `succeeded` pair that is `selected`/`nominated`. After an ICE
 * restart several pairs can be nominated, hence the deterministic ranking.
 */
function pickSelectedPair(
  stats: readonly Stat[],
  byId: ReadonlyMap<string, Stat>,
): Stat | null {
  return pairFromTransport(stats, byId) ?? pairFromFlags(stats);
}

function describePath(pair: Stat | null, byId: ReadonlyMap<string, Stat>): PathInfo {
  if (!pair) return NO_PATH;
  const rttSec = nonNegative(pair.currentRoundTripTime);
  const bitrate = nonNegative(pair.availableOutgoingBitrate);
  const localId = pair.localCandidateId;
  const local = typeof localId === 'string' ? byId.get(localId) : undefined;
  return {
    rttMs: rttSec === null ? null : rttSec * 1000,
    availableKbps: bitrate === null ? null : bitrate / 1000,
    candidateType: typeof local?.candidateType === 'string' ? local.candidateType : null,
  };
}

/** Largest RTCP-derived RTT across `remote-inbound-rtp` streams (conservative). */
function remoteInboundRttMs(stats: readonly Stat[]): number | null {
  let rttMs: number | null = null;
  for (const s of stats) {
    const rttSec = s.type === 'remote-inbound-rtp' ? nonNegative(s.roundTripTime) : null;
    if (rttSec !== null) rttMs = Math.max(rttMs ?? 0, rttSec * 1000);
  }
  return rttMs;
}

/**
 * RTT precedence, independent of report ordering: the selected candidate pair's
 * `currentRoundTripTime` (STUN, measures the actual path) wins; only when it is
 * missing do we fall back to the RTCP-derived `remote-inbound-rtp` RTT.
 */
function pickRttMs(path: PathInfo, stats: readonly Stat[]): number | null {
  return path.rttMs ?? remoteInboundRttMs(stats);
}

// ---------------------------------------------------------------- rates

/** Counter increase; a decrease means the counter restarted, so the new value is the increase. */
function monotonicDelta(current: number, before: number): number {
  return current >= before ? current - before : current;
}

/**
 * Sum of per-stream increases since `previous`. A stream absent from `previous` is
 * baselined (contributes 0) because its history is unknown; without any previous
 * snapshot, counters are cumulative since stream start. Bytes and packets are
 * monotonic, so a decrease means a restart. `lost` is NOT monotonic (RFC 3550:
 * late packets reduce it), so a decrease is clamped to 0 instead.
 */
function deltaSince(
  current: ReadonlyMap<string, StreamCounter>,
  previous: ReadonlyMap<string, StreamCounter> | undefined,
): StreamCounter {
  const delta: StreamCounter = { bytes: 0, packets: 0, lost: 0 };
  for (const [id, now] of current) {
    const before = previous === undefined ? undefined : (previous.get(id) ?? now);
    delta.bytes += monotonicDelta(now.bytes, before?.bytes ?? 0);
    delta.packets += monotonicDelta(now.packets, before?.packets ?? 0);
    delta.lost += Math.max(0, now.lost - (before?.lost ?? 0));
  }
  return delta;
}

function computeRates(
  current: StatsTotals,
  previous: StatsTotals | undefined,
): { inboundKbps: number; outboundKbps: number; lossPct: number } {
  const inbound = deltaSince(current.inbound, previous?.inbound);
  const outbound = deltaSince(current.outbound, previous?.outbound);
  const dtSec = previous ? (current.ts - previous.ts) / 1000 : 0;
  const kbps = (bytes: number): number => (dtSec > 0 ? (bytes * 8) / dtSec / 1000 : 0);
  const expected = inbound.packets + inbound.lost;
  return {
    inboundKbps: kbps(inbound.bytes),
    outboundKbps: kbps(outbound.bytes),
    lossPct: expected > 0 ? (inbound.lost * 100) / expected : 0,
  };
}

function buildTotals(
  ts: number,
  inbound: ReadonlyMap<string, StreamCounter>,
  outbound: ReadonlyMap<string, StreamCounter>,
): StatsTotals {
  const received = sumCounters(inbound);
  return {
    ts,
    bytesIn: received.bytes,
    bytesOut: sumCounters(outbound).bytes,
    received: received.packets,
    lost: received.lost,
    inbound,
    outbound,
  };
}

/**
 * A baseline is only trusted if it has the exact shape `summarizeStats` produces:
 * legacy-shaped or JSON-round-tripped objects (Maps become `{}`) carry no per-stream
 * counters, and treating them as "all streams are new" would yield bogus rates.
 */
function usableBaseline(previous: unknown): StatsTotals | undefined {
  const candidate = previous as Partial<StatsTotals> | null | undefined;
  const isUsable =
    candidate?.inbound instanceof Map &&
    candidate.outbound instanceof Map &&
    Number.isFinite(candidate.ts);
  return isUsable ? (candidate as StatsTotals) : undefined;
}

/**
 * Summarise one stats snapshot. Pass the previous call's `totals` to get rates;
 * without a (valid) baseline, bitrates are 0 and loss is cumulative.
 */
export function summarizeStats(
  report: StatsLike,
  previous?: StatsTotals,
): { report: QualityReport; totals: StatsTotals } {
  const stats = collect(report);
  const byId = new Map(stats.map((s) => [s.id, s]));
  const inbound = accumulateInbound(stats);
  const totals = buildTotals(
    latestTimestamp(stats),
    inbound.streams,
    accumulateOutbound(stats),
  );
  const path = describePath(pickSelectedPair(stats, byId), byId);
  const rttMs = pickRttMs(path, stats);
  const rates = computeRates(totals, usableBaseline(previous));
  return {
    totals,
    report: {
      timestamp: totals.ts,
      rttMs,
      jitterMs: inbound.jitterMs,
      lossPct: Math.round(rates.lossPct * 100) / 100,
      inboundKbps: Math.round(rates.inboundKbps),
      outboundKbps: Math.round(rates.outboundKbps),
      availableOutgoingKbps: path.availableKbps,
      candidateType: path.candidateType,
      mos: qualityScore(rates.lossPct, inbound.jitterMs ?? 0, rttMs ?? 0),
    },
  };
}

// ---------------------------------------------------------------- monitor

export interface StatsMonitorEvents {
  [k: string]: unknown[];
  report: [QualityReport];
  /**
   * MOS fell below the threshold. Edge-triggered: fires once on entering the degraded
   * state, never on the first sample after start (that one only sets the baseline).
   */
  degraded: [QualityReport];
  /** MOS reached `threshold + RECOVERY_MARGIN_MOS` after `degraded` (hysteresis). */
  recovered: [QualityReport];
}

/**
 * Hysteresis: once degraded, MOS must climb this far above the threshold to count as
 * recovered, so a score hovering at the threshold does not flap degraded/recovered.
 */
export const RECOVERY_MARGIN_MOS = 0.1;

/** Let a Node process exit while a monitor timer is pending; a no-op for browser timer ids. */
function unrefTimer(timer: unknown): void {
  if (typeof timer !== 'object' || timer === null) return;
  const { unref } = timer as { unref?: unknown };
  if (typeof unref === 'function') unref.call(timer);
}

export class StatsMonitor extends TypedEmitter<StatsMonitorEvents> {
  #timer: ReturnType<typeof setInterval> | undefined;
  #prev: StatsTotals | undefined;
  #inFlight: Promise<QualityReport | null> | undefined;
  #degraded = false;
  /** Bumped by `stop()` so a sample that finishes after it is discarded. */
  #epoch = 0;

  /**
   * @param getStats source of snapshots, e.g. `() => pc.getStats()`
   * @param intervalMs polling period (> 0)
   * @param degradedBelowMos MOS threshold (finite) for `degraded`; `recovered` needs
   *   `degradedBelowMos + RECOVERY_MARGIN_MOS`
   * @param logger receives debug entries for failed samples
   */
  constructor(
    private readonly getStats: () => Promise<StatsLike>,
    private readonly intervalMs = 2000,
    private readonly degradedBelowMos = 3.0,
    private readonly logger?: Logger,
  ) {
    super();
    if (!Number.isFinite(intervalMs) || intervalMs <= 0)
      throw new RtcError('ERR_MALFORMED', 'StatsMonitor intervalMs must be > 0');
    if (!Number.isFinite(degradedBelowMos))
      throw new RtcError('ERR_MALFORMED', 'StatsMonitor degradedBelowMos must be finite');
  }

  /** Start polling; calling it again while running is a no-op. */
  start(): void {
    if (this.#timer !== undefined) return;
    this.#timer = setInterval(() => {
      this.#tick();
    }, this.intervalMs);
    unrefTimer(this.#timer);
  }

  /**
   * Take one sample now. If one is already in flight (slow `getStats`) the same
   * promise is returned instead of starting an overlapping request.
   * Resolves `null` when `getStats` failed or the monitor was stopped meanwhile.
   */
  sample(): Promise<QualityReport | null> {
    if (this.#inFlight !== undefined) return this.#inFlight;
    const promise: Promise<QualityReport | null> = this.#runSample().finally(() => {
      // A newer sample may have replaced this one after stop(); only clear our own.
      if (this.#inFlight === promise) this.#inFlight = undefined;
    });
    this.#inFlight = promise;
    return promise;
  }

  stop(): void {
    if (this.#timer !== undefined) clearInterval(this.#timer);
    this.#timer = undefined;
    this.#epoch += 1;
    // Forget the pending sample (its result is discarded) so a later sample() starts fresh.
    this.#inFlight = undefined;
    // Drop the baseline so the first sample after a restart does not average over the gap.
    this.#prev = undefined;
    this.#degraded = false;
  }

  #tick(): void {
    if (this.#inFlight !== undefined) {
      this.logger?.debug('stats: previous sample still in flight, skipping tick');
      return;
    }
    void this.sample();
  }

  async #runSample(): Promise<QualityReport | null> {
    const epoch = this.#epoch;
    try {
      const snapshot = await this.getStats();
      if (epoch !== this.#epoch) return null;
      const hadBaseline = this.#prev !== undefined;
      const { report, totals } = summarizeStats(snapshot, this.#prev);
      this.#prev = totals;
      this.emit('report', report);
      // Without a baseline, loss is cumulative since stream start: not a quality signal.
      if (hadBaseline) this.#evaluate(report);
      return report;
    } catch (err) {
      this.logger?.debug('stats: sample failed', {
        error: err instanceof Error ? err.message : String(err),
      });
      return null;
    }
  }

  /** Edge-triggered state machine with hysteresis on the way out. */
  #evaluate(report: QualityReport): void {
    const limit = this.#degraded
      ? this.degradedBelowMos + RECOVERY_MARGIN_MOS
      : this.degradedBelowMos;
    const isDegraded = report.mos < limit;
    if (isDegraded === this.#degraded) return;
    this.#degraded = isDegraded;
    this.emit(isDegraded ? 'degraded' : 'recovered', report);
  }
}
