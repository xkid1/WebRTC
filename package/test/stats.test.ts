import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { isNativeAvailable, loadNative } from '../src/apps/node/native.js';
import {
  qualityScore,
  RECOVERY_MARGIN_MOS,
  StatsMonitor,
  summarizeStats,
  type StatsLike,
} from '../src/libs/stats/index.js';

type Entry = Record<string, unknown> & { id: string };

const toReport = (entries: readonly Entry[]): Map<string, unknown> =>
  new Map<string, unknown>(entries.map((e) => [e.id, e]));

const inbound = (
  id: string,
  t: number,
  bytes: number,
  recv: number,
  lost: number,
): Entry => ({
  id,
  type: 'inbound-rtp',
  timestamp: t,
  bytesReceived: bytes,
  packetsReceived: recv,
  packetsLost: lost,
  jitter: 0.012,
});

const outbound = (id: string, t: number, bytes: number): Entry => ({
  id,
  type: 'outbound-rtp',
  timestamp: t,
  bytesSent: bytes,
});

const pair = (id: string, extra: Record<string, unknown> = {}): Entry => ({
  id,
  type: 'candidate-pair',
  timestamp: 1000,
  state: 'succeeded',
  nominated: true,
  localCandidateId: `lc-${id}`,
  ...extra,
});

const localCandidate = (id: string, candidateType: string): Entry => ({
  id,
  type: 'local-candidate',
  timestamp: 1000,
  candidateType,
});

/** Same entries, every permutation of a few rotations: proves order independence. */
const rotations = <T>(items: readonly T[]): T[][] =>
  items.map((_, i) => [...items.slice(i), ...items.slice(0, i)]);

describe('summarizeStats', () => {
  const mk = (
    t: number,
    bytes: number,
    recv: number,
    lost: number,
  ): Map<string, unknown> =>
    toReport([
      inbound('in', t, bytes, recv, lost),
      outbound('out', t, bytes / 2),
      localCandidate('lc-cp', 'relay'),
      pair('cp', {
        timestamp: t,
        currentRoundTripTime: 0.05,
        availableOutgoingBitrate: 1_500_000,
      }),
    ]);

  it('summarises RTCStatsReport-shaped data and computes rates', () => {
    const first = summarizeStats(mk(1000, 0, 0, 0));
    const { report } = summarizeStats(mk(2000, 125_000, 95, 5), first.totals);
    expect(report).toMatchObject({
      rttMs: 50,
      jitterMs: 12,
      lossPct: 5,
      inboundKbps: 1000,
      outboundKbps: 500,
      availableOutgoingKbps: 1500,
      candidateType: 'relay',
    });
    expect(report.mos).toBeGreaterThan(3);
  });

  it('reports zero rates and cumulative loss without a previous snapshot', () => {
    const { report } = summarizeStats(mk(1000, 9_999, 90, 10));
    expect(report).toMatchObject({ inboundKbps: 0, outboundKbps: 0, lossPct: 10 });
  });

  describe('untrusted baselines', () => {
    const current = mk(2000, 9_999_999_999, 100, 0);
    const legacyShape = { ts: 1000, bytesIn: 0, bytesOut: 0, received: 0, lost: 0 };
    const roundTripped = JSON.parse(
      JSON.stringify(summarizeStats(mk(1000, 0, 0, 0)).totals),
    ) as unknown;

    it.each([
      ['legacy-shaped totals without per-stream maps', legacyShape],
      ['JSON round-tripped totals (Maps became objects)', roundTripped],
      ['null', null],
      ['a primitive', 42],
      [
        'maps but a non-finite timestamp',
        { ...legacyShape, ts: 'x', inbound: new Map(), outbound: new Map() },
      ],
    ])(
      'treats %s as "no baseline" instead of failing or inventing a rate',
      (_name, previous) => {
        const run = (): ReturnType<typeof summarizeStats> =>
          summarizeStats(current, previous as never);
        expect(run).not.toThrow();
        expect(run().report).toMatchObject({ inboundKbps: 0, outboundKbps: 0 });
      },
    );
  });

  it('accepts forEach-only reports and skips malformed entries', () => {
    const entries: unknown[] = [
      inbound('in', 1000, 1, 1, 0),
      null,
      'junk',
      { id: 7, type: 'x' },
      { type: 'inbound-rtp' },
    ];
    const forEachOnly: StatsLike = { forEach: (cb) => entries.forEach((e) => cb(e)) };
    expect(() => summarizeStats(forEachOnly)).not.toThrow();
    expect(summarizeStats(forEachOnly).totals.inbound.size).toBe(1);
  });

  it('ignores negative and non-finite readings', () => {
    const { report } = summarizeStats(
      toReport([
        { ...inbound('in', 1000, 1, 1, -5), jitter: -1 },
        pair('cp', { currentRoundTripTime: Number.NaN, availableOutgoingBitrate: -1 }),
      ]),
    );
    expect(report).toMatchObject({
      lossPct: 0,
      jitterMs: null,
      rttMs: null,
      availableOutgoingKbps: null,
    });
  });

  describe('RTT precedence', () => {
    const remote: Entry = {
      id: 'rir',
      type: 'remote-inbound-rtp',
      timestamp: 1000,
      roundTripTime: 0.2,
    };
    const remoteLow: Entry = { ...remote, id: 'rir2', roundTripTime: 0.1 };

    it.each(rotations([remote, remoteLow, pair('cp', { currentRoundTripTime: 0.03 })]))(
      'prefers the candidate-pair RTT regardless of insertion order (#%#)',
      (...entries) => {
        expect(summarizeStats(toReport(entries)).report.rttMs).toBe(30);
      },
    );

    it.each(rotations([remote, remoteLow, pair('cp')]))(
      'falls back to the largest remote-inbound RTT when the pair has none (#%#)',
      (...entries) => {
        expect(summarizeStats(toReport(entries)).report.rttMs).toBe(200);
      },
    );
  });

  describe('selected candidate pair', () => {
    const pairs = [
      pair('a-old', { currentRoundTripTime: 0.01, lastPacketReceivedTimestamp: 100 }),
      pair('b-new', { currentRoundTripTime: 0.02, lastPacketReceivedTimestamp: 900 }),
      pair('c-sel', { currentRoundTripTime: 0.03, selectedCandidatePairIdMarker: true }),
    ];
    const transport: Entry = {
      id: 'T',
      type: 'transport',
      timestamp: 1000,
      selectedCandidatePairId: 'c-sel',
    };

    it.each(rotations([transport, ...pairs]))(
      'prefers transport.selectedCandidatePairId over other nominated pairs (#%#)',
      (...entries) => {
        expect(summarizeStats(toReport(entries)).report.rttMs).toBe(30);
      },
    );

    it.each(rotations(pairs))(
      'without a transport picks the most recently active pair deterministically (#%#)',
      (...entries) => {
        expect(summarizeStats(toReport(entries)).report.rttMs).toBe(20);
      },
    );

    it('prefers a selected pair over merely nominated ones', () => {
      const entries = [
        ...pairs,
        pair('d', { nominated: false, selected: true, currentRoundTripTime: 0.04 }),
      ];
      expect(summarizeStats(toReport(entries)).report.rttMs).toBe(40);
    });

    it('breaks full ties by id', () => {
      const tied = [
        pair('z', { currentRoundTripTime: 0.09 }),
        pair('m', { currentRoundTripTime: 0.05 }),
      ];
      for (const order of rotations(tied))
        expect(summarizeStats(toReport(order)).report.rttMs).toBe(50);
    });

    it('falls back to flags when the transport points at a missing pair', () => {
      const dangling: Entry = { ...transport, selectedCandidatePairId: 'gone' };
      expect(summarizeStats(toReport([dangling, ...pairs])).report.rttMs).toBe(20);
    });

    it('ignores pairs that are not succeeded or not nominated/selected', () => {
      const entries = [
        pair('x', { state: 'in-progress', currentRoundTripTime: 0.5 }),
        pair('y', { nominated: false, currentRoundTripTime: 0.6 }),
      ];
      expect(summarizeStats(toReport(entries)).report.rttMs).toBeNull();
    });
  });

  describe('counter resets', () => {
    const report = (entries: Entry[]): Map<string, unknown> => toReport(entries);

    it('never yields negative rates when a counter restarts', () => {
      const before = summarizeStats(
        report([
          inbound('in', 1000, 1_000_000, 1000, 10),
          outbound('out', 1000, 500_000),
        ]),
      );
      const after = summarizeStats(
        report([inbound('in', 2000, 125_000, 100, 0), outbound('out', 2000, 62_500)]),
        before.totals,
      );
      expect(after.report.inboundKbps).toBe(1000); // restarted counter: new value is the increase
      expect(after.report.outboundKbps).toBe(500);
      expect(after.report.lossPct).toBe(0);
    });

    it('does not go negative when a stream disappears', () => {
      const before = summarizeStats(
        report([
          inbound('a', 1000, 1_000_000, 1000, 0),
          inbound('b', 1000, 1_000_000, 1000, 0),
        ]),
      );
      const after = summarizeStats(
        report([inbound('a', 2000, 1_125_000, 1100, 0)]),
        before.totals,
      );
      expect(after.report.inboundKbps).toBe(1000); // only stream "a" grew
    });

    it('does not spike when a stream with a long history reappears', () => {
      const t1 = summarizeStats(report([inbound('a', 1000, 100, 1, 0)]));
      const t2 = summarizeStats(report([inbound('a', 2000, 200, 2, 0)]), t1.totals);
      const gone = summarizeStats(report([]), t2.totals);
      const back = summarizeStats(
        report([inbound('b', 3000, 900_000_000, 800_000, 0)]),
        gone.totals,
      );
      expect(back.report.inboundKbps).toBe(0);
      expect(back.report.lossPct).toBe(0);
    });

    it('does not treat a decreasing packetsLost as a counter reset', () => {
      // RFC 3550: cumulative loss can shrink when late packets arrive.
      const first = summarizeStats(report([inbound('in', 1000, 0, 100, 10)]));
      const second = summarizeStats(
        report([inbound('in', 2000, 0, 200, 4)]),
        first.totals,
      );
      expect(second.report.lossPct).toBe(0);
    });

    it('returns zero rates for identical or backwards timestamps', () => {
      const first = summarizeStats(report([inbound('in', 2000, 0, 0, 0)]));
      for (const t of [2000, 1000]) {
        const next = summarizeStats(
          report([inbound('in', t, 9_999, 9, 0)]),
          first.totals,
        );
        expect(next.report.inboundKbps).toBe(0);
      }
    });
  });
});

describe('qualityScore', () => {
  it.skipIf(!isNativeAvailable())('matches the Rust E-model', () => {
    const n = loadNative();
    for (const [l, j, r] of [
      [0, 0, 0],
      [1, 10, 100],
      [5, 30, 300],
      [20, 80, 800],
      [100, 0, 0],
    ] as const) {
      expect(qualityScore(l, j, r)).toBe(n.qualityScore(l, j, r));
    }
  });
});

describe('StatsMonitor', () => {
  const INTERVAL = 1000;

  beforeEach(() => {
    vi.useFakeTimers();
  });
  afterEach(() => {
    vi.useRealTimers();
  });

  /** Cumulative counters chosen so per-interval loss is `lossPct` of 100 packets. */
  const scripted = (lossPercents: readonly number[]): (() => Promise<StatsLike>) => {
    let n = 0;
    let recv = 0;
    let lost = 0;
    return () => {
      const loss = lossPercents[n] ?? 0;
      n += 1;
      lost += loss;
      recv += 100 - loss;
      return Promise.resolve(
        toReport([inbound('in', n * INTERVAL, n * 1000, recv, lost)]),
      );
    };
  };

  it('treats the first sample as baseline only: report, but no degraded', async () => {
    const monitor = new StatsMonitor(scripted([60]), INTERVAL, 3);
    const onReport = vi.fn();
    const onDegraded = vi.fn();
    monitor.on('report', onReport);
    monitor.on('degraded', onDegraded);
    const first = await monitor.sample();
    expect(first?.mos).toBeLessThan(3); // genuinely bad cumulative loss
    expect(onReport).toHaveBeenCalledTimes(1);
    expect(onDegraded).not.toHaveBeenCalled();
  });

  it('emits degraded on a real bad sample after the baseline', async () => {
    const monitor = new StatsMonitor(scripted([0, 60]), INTERVAL, 3);
    const degraded = monitor.waitFor('degraded', 1000);
    await monitor.sample();
    const bad = await monitor.sample();
    expect(bad?.mos).toBeLessThan(3);
    await expect(degraded).resolves.toHaveLength(1);
  });

  it('does not start overlapping samples while getStats is slow', async () => {
    const resolvers: ((r: StatsLike) => void)[] = [];
    const getStats = vi.fn(
      () =>
        new Promise<StatsLike>((resolve) => {
          resolvers.push(resolve);
        }),
    );
    const monitor = new StatsMonitor(getStats, INTERVAL);
    monitor.start();

    await vi.advanceTimersByTimeAsync(INTERVAL * 5);
    expect(getStats).toHaveBeenCalledTimes(1);

    // A manual sample while one is pending shares the in-flight request.
    const manual = monitor.sample();
    expect(getStats).toHaveBeenCalledTimes(1);

    resolvers[0]?.(toReport([inbound('in', 1000, 0, 0, 0)]));
    await expect(manual).resolves.not.toBeNull();

    await vi.advanceTimersByTimeAsync(INTERVAL);
    expect(getStats).toHaveBeenCalledTimes(2);
    monitor.stop();
  });

  it('fires degraded once per episode and recovered on exit', async () => {
    const monitor = new StatsMonitor(scripted([0, 60, 60, 60, 0, 0, 60]), INTERVAL, 3);
    const events: string[] = [];
    monitor.on('report', () => events.push('report'));
    monitor.on('degraded', () => events.push('degraded'));
    monitor.on('recovered', () => events.push('recovered'));

    monitor.start();
    await vi.advanceTimersByTimeAsync(INTERVAL * 7);
    monitor.stop();

    expect(events.filter((e) => e === 'report')).toHaveLength(7);
    expect(events.filter((e) => e !== 'report')).toEqual([
      'degraded',
      'recovered',
      'degraded',
    ]);
    // samples: ok, bad(enter), bad, bad, ok(recover), ok, bad(enter)
    expect(events.indexOf('degraded')).toBe(2); // right after the second report
  });

  it('recovers only after MOS clears the threshold by the hysteresis margin', async () => {
    const mosAt = (lossPct: number): number => qualityScore(lossPct, 12, 0);
    const threshold = mosAt(20) + 0.05;
    const inBand = mosAt(19); // above the threshold, but below threshold + margin
    expect(inBand).toBeGreaterThanOrEqual(threshold);
    expect(inBand).toBeLessThan(threshold + RECOVERY_MARGIN_MOS);

    const monitor = new StatsMonitor(scripted([0, 20, 19, 0]), INTERVAL, threshold);
    const events: string[] = [];
    monitor.on('degraded', () => events.push('degraded'));
    monitor.on('recovered', () => events.push('recovered'));

    await monitor.sample(); // baseline
    await monitor.sample(); // 20% loss
    await monitor.sample(); // 19% loss: inside the band
    expect(events).toEqual(['degraded']);
    await monitor.sample(); // 0% loss
    expect(events).toEqual(['degraded', 'recovered']);
  });

  it('keeps polling after a failed sample', async () => {
    const getStats = vi
      .fn<() => Promise<StatsLike>>()
      .mockRejectedValueOnce(new Error('boom'))
      .mockImplementation(scripted([]));
    const monitor = new StatsMonitor(getStats, INTERVAL);
    monitor.start();
    await vi.advanceTimersByTimeAsync(INTERVAL * 4);
    monitor.stop();
    expect(getStats).toHaveBeenCalledTimes(4);
  });

  it('makes start() idempotent', async () => {
    const getStats = vi.fn(scripted([]));
    const monitor = new StatsMonitor(getStats, INTERVAL);
    monitor.start();
    monitor.start();
    await vi.advanceTimersByTimeAsync(INTERVAL * 3);
    monitor.stop();
    expect(getStats).toHaveBeenCalledTimes(3);
  });

  it('stops calling getStats after stop()', async () => {
    const getStats = vi.fn(scripted([]));
    const monitor = new StatsMonitor(getStats, INTERVAL);
    monitor.start();
    await vi.advanceTimersByTimeAsync(INTERVAL * 2);
    monitor.stop();
    const calls = getStats.mock.calls.length;
    await vi.advanceTimersByTimeAsync(INTERVAL * 10);
    expect(getStats).toHaveBeenCalledTimes(calls);
  });

  it('starts a fresh sample after stop() instead of returning the stale one', async () => {
    const resolvers: ((r: StatsLike) => void)[] = [];
    const getStats = vi.fn(
      () =>
        new Promise<StatsLike>((resolve) => {
          resolvers.push(resolve);
        }),
    );
    const monitor = new StatsMonitor(getStats, INTERVAL);
    const stale = monitor.sample();
    monitor.stop();
    const fresh = monitor.sample();
    expect(getStats).toHaveBeenCalledTimes(2);
    resolvers[0]?.(toReport([inbound('in', 1000, 0, 0, 0)]));
    await expect(stale).resolves.toBeNull();
    // finishing the stale sample must not clear the newer in-flight one
    expect(monitor.sample()).toBe(fresh);
    resolvers[1]?.(toReport([inbound('in', 2000, 0, 0, 0)]));
    await expect(fresh).resolves.not.toBeNull();
  });

  it('keeps running and logs at debug when getStats fails', async () => {
    const debug = vi.fn();
    const logger = { debug, info: vi.fn(), warn: vi.fn(), error: vi.fn() };
    let fail = true;
    const good = scripted([0]);
    const monitor = new StatsMonitor(
      () => (fail ? Promise.reject(new Error('pc closed')) : good()),
      INTERVAL,
      3,
      logger,
    );
    await expect(monitor.sample()).resolves.toBeNull();
    expect(debug).toHaveBeenCalledWith(
      expect.stringContaining('failed'),
      expect.objectContaining({ error: 'pc closed' }),
    );
    fail = false;
    await expect(monitor.sample()).resolves.not.toBeNull();
  });

  it('resets the baseline and degraded state on stop()', async () => {
    const monitor = new StatsMonitor(scripted([0, 0, 60]), INTERVAL, 3);
    const reports: { inboundKbps: number }[] = [];
    monitor.on('report', (r) => reports.push(r));
    monitor.start();
    await vi.advanceTimersByTimeAsync(INTERVAL * 2);
    monitor.stop();
    expect(reports.map((r) => r.inboundKbps)).toEqual([0, 8]);

    // Long gap, then restart: the first sample must not be averaged over it.
    await vi.advanceTimersByTimeAsync(INTERVAL * 600);
    await monitor.sample();
    expect(reports.at(-1)?.inboundKbps).toBe(0);
  });

  it('discards a sample that completes after stop()', async () => {
    let release: (r: StatsLike) => void = () => undefined;
    const monitor = new StatsMonitor(
      () =>
        new Promise<StatsLike>((resolve) => {
          release = resolve;
        }),
      INTERVAL,
    );
    const onReport = vi.fn();
    monitor.on('report', onReport);
    const pending = monitor.sample();
    monitor.stop();
    release(toReport([inbound('in', 1000, 0, 0, 0)]));
    await expect(pending).resolves.toBeNull();
    expect(onReport).not.toHaveBeenCalled();
  });

  it('unrefs its timer so it cannot keep Node alive', () => {
    const spy = vi.spyOn(globalThis, 'setInterval');
    const monitor = new StatsMonitor(scripted([]), INTERVAL);
    monitor.start();
    const timer = spy.mock.results[0]?.value as { hasRef?: () => boolean } | undefined;
    expect(timer?.hasRef?.()).toBe(false);
    monitor.stop();
    spy.mockRestore();
  });

  it('rejects a non-positive interval', () => {
    expect(() => new StatsMonitor(scripted([]), 0)).toThrow(/intervalMs/);
    expect(() => new StatsMonitor(scripted([]), Number.NaN)).toThrow(/intervalMs/);
    expect(() => new StatsMonitor(scripted([]), INTERVAL, Number.NaN)).toThrow(
      /degradedBelowMos/,
    );
    expect(() => new StatsMonitor(scripted([]), INTERVAL, Infinity)).toThrow(
      /degradedBelowMos/,
    );
  });
});
