import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import {
  type ClientMessage,
  type Logger,
  RtcError,
  SignalingClient,
  type SignalingClientOptions,
  type SignalingState,
  type WebSocketLike,
} from '../src/index.js';

const OPEN = 1;
const CLOSED = 3;
const URL = 'wss://signal.example.org/rtc?token=do-not-log';

/** Scriptable WebSocket: the test plays the server. */
class FakeWs implements WebSocketLike {
  readyState = 0;
  sent: string[] = [];
  closeCalls: { code?: number; reason?: string }[] = [];
  sendError: Error | null = null;
  onopen: ((ev: unknown) => void) | null = null;
  onclose: ((ev: { code: number; reason: string }) => void) | null = null;
  onerror: ((ev: unknown) => void) | null = null;
  onmessage: ((ev: { data: unknown }) => void) | null = null;

  send(data: string): void {
    if (this.sendError) throw this.sendError;
    this.sent.push(data);
  }
  close(code?: number, reason?: string): void {
    this.closeCalls.push({
      ...(code === undefined ? {} : { code }),
      ...(reason === undefined ? {} : { reason }),
    });
    this.readyState = CLOSED;
  }
  // --- server side
  open(): void {
    this.readyState = OPEN;
    this.onopen?.({});
  }
  reply(msg: unknown): void {
    this.onmessage?.({ data: typeof msg === 'string' ? msg : JSON.stringify(msg) });
  }
  drop(code = 1006): void {
    this.readyState = CLOSED;
    this.onclose?.({ code, reason: '' });
  }
  sentTypes(): string[] {
    return this.sent.map((s) => (JSON.parse(s) as { type: string }).type);
  }
}

interface Rig {
  client: SignalingClient;
  sockets: FakeWs[];
  states: SignalingState[];
  errors: RtcError[];
  last: () => FakeWs;
}

function rig(options: Partial<SignalingClientOptions> = {}, logger?: Logger): Rig {
  const sockets: FakeWs[] = [];
  const client = new SignalingClient({
    url: URL,
    heartbeatIntervalMs: 1000,
    webSocketFactory: () => {
      const ws = new FakeWs();
      sockets.push(ws);
      return ws;
    },
    ...(logger ? { logger } : {}),
    ...options,
  });
  const states: SignalingState[] = [];
  const errors: RtcError[] = [];
  client.on('state', (s) => states.push(s));
  client.on('error', (e) => errors.push(e));
  const last = (): FakeWs => {
    const ws = sockets.at(-1);
    if (!ws) throw new Error('no socket created');
    return ws;
  };
  return { client, sockets, states, errors, last };
}

async function connected(options: Partial<SignalingClientOptions> = {}): Promise<Rig> {
  const r = rig(options);
  const p = r.client.connect();
  r.last().open();
  await p;
  return r;
}

/** Capture a rejection now, assert on it later (no unhandled-rejection window). */
function rejection(p: Promise<unknown>): Promise<unknown> {
  return p.then(
    () => {
      throw new Error('expected a rejection');
    },
    (e: unknown) => e,
  );
}

const join: ClientMessage = { type: 'join', room: 'r', peerId: 'alice' };

beforeEach(() => {
  vi.useFakeTimers();
  vi.spyOn(Math, 'random').mockReturnValue(0); // backoff = ceiling / 2, deterministic
});

afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
});

describe('connect', () => {
  it('opens, flushes the queue and reports state transitions', async () => {
    const r = rig();
    r.client.send(join); // queued before connect
    const p = r.client.connect();
    expect(r.client.state).toBe('connecting');
    r.last().open();
    await p;
    expect(r.client.state).toBe('open');
    expect(r.states).toEqual(['connecting', 'open']);
    expect(r.last().sentTypes()).toEqual(['join']);
    await expect(r.client.connect()).resolves.toBeUndefined();
    expect(r.sockets).toHaveLength(1);
  });

  it('rejects and goes to closed when the first connect fails, without reconnecting', async () => {
    const r = rig();
    const p = rejection(r.client.connect());
    r.last().drop(1006);
    expect(await p).toMatchObject({ code: 'ERR_IO' });
    expect(r.client.state).toBe('closed');
    expect(r.states).toEqual(['connecting', 'closed']);
    await vi.advanceTimersByTimeAsync(5 * 60_000);
    expect(r.sockets).toHaveLength(1);
    expect(vi.getTimerCount()).toBe(0);
    expect(r.errors).toEqual([]); // reported through the promise only
    await expect(r.client.connect()).rejects.toMatchObject({ code: 'ERR_CLOSED' });
  });

  it('never leaks the URL (it may carry a token) into error messages', async () => {
    const r = rig();
    const p = r.client.connect();
    r.last().drop(1006);
    const err = await p.catch((e: unknown) => e as RtcError);
    expect(String((err as RtcError).message)).not.toContain('do-not-log');
    expect((err as RtcError).message).toContain('signal.example.org');
  });

  it('rejects and goes to closed when the websocket factory throws', async () => {
    const client = new SignalingClient({
      url: URL,
      webSocketFactory: () => {
        throw new Error('no sockets for you');
      },
    });
    await expect(client.connect()).rejects.toMatchObject({ code: 'ERR_IO' });
    expect(client.state).toBe('closed');
    expect(vi.getTimerCount()).toBe(0);
  });

  it('shares one socket between concurrent connect() calls', async () => {
    const r = rig();
    const a = r.client.connect();
    const b = r.client.connect();
    expect(r.sockets).toHaveLength(1);
    r.last().open();
    await Promise.all([a, b]);
    expect(r.sockets).toHaveLength(1);
  });

  it('rejects every concurrent connect() when the first attempt fails', async () => {
    const r = rig();
    const a = rejection(r.client.connect());
    const b = rejection(r.client.connect());
    r.last().drop();
    expect(await a).toBeInstanceOf(RtcError);
    expect(await b).toBeInstanceOf(RtcError);
  });

  it('ignores late events from an abandoned socket', async () => {
    const r = await connected();
    const first = r.last();
    first.drop(1006);
    await vi.advanceTimersByTimeAsync(1000);
    const second = r.last();
    second.open();
    expect(r.client.state).toBe('open');

    first.drop(1006); // late duplicate close from the old socket
    first.reply({ type: 'peer-left', peerId: 'ghost' });
    expect(r.client.state).toBe('open');
    r.client.send({ type: 'leave' });
    expect(second.sentTypes()).toContain('leave');
  });

  it('still resolves connect() when flushing the queue throws', async () => {
    const r = rig();
    r.client.send(join);
    const p = r.client.connect();
    r.last().sendError = new Error('socket closing');
    r.last().open();
    await expect(p).resolves.toBeUndefined();
    expect(r.client.state).toBe('open');
  });
});

describe('transport security', () => {
  it.each([
    ['ws://example.org/rtc', 'ERR_UNSUPPORTED'],
    ['ws://192.168.1.10:8080', 'ERR_UNSUPPORTED'],
    ['ws://localhost.evil.example/rtc', 'ERR_UNSUPPORTED'],
    ['http://example.org/rtc', 'ERR_MALFORMED'],
    ['not a url', 'ERR_MALFORMED'],
  ])('refuses %s', (url, code) => {
    expect(() => new SignalingClient({ url })).toThrow(
      expect.objectContaining({ code }) as Error,
    );
  });

  it.each([
    'wss://example.org/rtc',
    'ws://localhost:3000',
    'ws://127.0.0.1:1/x',
    'ws://[::1]:9/x',
  ])('accepts %s', (url) => {
    expect(() => new SignalingClient({ url })).not.toThrow();
  });

  it('allows cleartext to a remote host only with allowInsecure', () => {
    expect(
      () => new SignalingClient({ url: 'ws://example.org/rtc', allowInsecure: true }),
    ).not.toThrow();
  });
});

describe('reconnect', () => {
  it('reconnects with backoff, emits reconnecting/reconnected and resets attempts', async () => {
    const r = await connected();
    const events: string[] = [];
    r.client.on('reconnecting', (attempt, delay) =>
      events.push(`reconnecting ${attempt} ${delay}`),
    );
    r.client.on('reconnected', () => events.push('reconnected'));

    r.last().drop(1006);
    expect(r.client.state).toBe('reconnecting');
    expect(events).toEqual(['reconnecting 1 250']); // equal jitter, random() = 0
    await vi.advanceTimersByTimeAsync(249);
    expect(r.sockets).toHaveLength(1);
    await vi.advanceTimersByTimeAsync(1);
    expect(r.sockets).toHaveLength(2);

    r.last().open();
    expect(r.client.state).toBe('open');
    expect(events).toEqual(['reconnecting 1 250', 'reconnected']);

    r.last().drop(1006); // attempts were reset, so the next delay is the first one again
    expect(events.at(-1)).toBe('reconnecting 1 250');
  });

  it('grows the delay while attempts keep failing and stops after maxReconnectAttempts', async () => {
    const r = await connected({ maxReconnectAttempts: 3 });
    const delays: number[] = [];
    r.client.on('reconnecting', (_a, d) => delays.push(d));
    r.last().drop(1006);
    for (let i = 0; i < 3; i++) {
      await vi.advanceTimersByTimeAsync(30_000);
      r.last().drop(1006);
    }
    expect(delays).toEqual([250, 500, 1000]);
    expect(r.sockets).toHaveLength(4); // 1 original + 3 retries
    expect(r.client.state).toBe('closed');
    expect(r.errors).toHaveLength(1);
    expect(r.errors[0]).toMatchObject({ code: 'ERR_CLOSED' });
    await vi.advanceTimersByTimeAsync(60_000);
    expect(r.sockets).toHaveLength(4);
    expect(vi.getTimerCount()).toBe(0);
  });

  it('does not reconnect when reconnect is false', async () => {
    const r = await connected({ reconnect: false });
    r.last().drop(1006);
    expect(r.client.state).toBe('closed');
    expect(r.errors).toHaveLength(1);
    await vi.advanceTimersByTimeAsync(60_000);
    expect(r.sockets).toHaveLength(1);
  });

  it.each([1008, 4000, 4001, 4099])('treats close code %i as fatal', async (code) => {
    const r = await connected();
    r.last().drop(code);
    expect(r.client.state).toBe('closed');
    expect(r.errors[0]?.message).toContain(String(code));
    await vi.advanceTimersByTimeAsync(60_000);
    expect(r.sockets).toHaveLength(1);
  });

  it.each([1000, 1001, 1006, 1011, 4100])('retries after close code %i', async (code) => {
    const r = await connected();
    r.last().drop(code);
    expect(r.client.state).toBe('reconnecting');
    await vi.advanceTimersByTimeAsync(1000);
    expect(r.sockets).toHaveLength(2);
  });

  it('close() cancels a pending reconnect timer', async () => {
    const r = await connected();
    r.last().drop(1006);
    expect(vi.getTimerCount()).toBe(1);
    r.client.close();
    expect(vi.getTimerCount()).toBe(0);
    await vi.advanceTimersByTimeAsync(60_000);
    expect(r.sockets).toHaveLength(1);
    expect(r.client.state).toBe('closed');
  });

  it('keeps retrying when a reconnect attempt fails before opening', async () => {
    const r = await connected();
    r.last().drop(1006);
    await vi.advanceTimersByTimeAsync(1000);
    r.last().drop(1006); // second socket never opened
    expect(r.client.state).toBe('reconnecting');
    await vi.advanceTimersByTimeAsync(2000);
    expect(r.sockets).toHaveLength(3);
    r.last().open();
    expect(r.client.state).toBe('open');
  });

  it('keeps retrying when the factory throws during a reconnect', async () => {
    let calls = 0;
    const sockets: FakeWs[] = [];
    const client = new SignalingClient({
      url: URL,
      webSocketFactory: () => {
        if (++calls === 2) throw new Error('transient');
        const ws = new FakeWs();
        sockets.push(ws);
        return ws;
      },
    });
    const p = client.connect();
    sockets[0]?.open();
    await p;
    sockets[0]?.drop(1006);
    await vi.advanceTimersByTimeAsync(1000);
    expect(client.state).toBe('reconnecting'); // not stuck, a retry is scheduled
    await vi.advanceTimersByTimeAsync(2000);
    sockets[1]?.open();
    expect(client.state).toBe('open');
  });

  it('connect() during the backoff wait reconnects immediately', async () => {
    const r = await connected();
    r.last().drop(1006);
    const p = r.client.connect();
    expect(r.sockets).toHaveLength(2);
    r.last().open();
    await p;
    expect(r.client.state).toBe('open');
  });
});

describe('send queue', () => {
  it('throws ERR_LIMIT when the queue is full', () => {
    const r = rig({ maxQueue: 2 });
    r.client.send(join);
    r.client.send({ type: 'leave' });
    expect(() => {
      r.client.send({ type: 'leave' });
    }).toThrow(expect.objectContaining({ code: 'ERR_LIMIT' }) as Error);
  });

  it('throws ERR_CLOSED after close()', () => {
    const r = rig();
    r.client.close();
    expect(() => {
      r.client.send(join);
    }).toThrow(expect.objectContaining({ code: 'ERR_CLOSED' }) as Error);
  });

  it('drops messages queued during an outage after reconnecting (the session is gone)', async () => {
    const r = await connected();
    r.last().drop(1006);
    r.client.send({ type: 'ping', ts: 1 }); // queued while reconnecting
    await vi.advanceTimersByTimeAsync(1000);
    r.last().open();
    expect(r.last().sent).toEqual([]);
  });

  it('replays the outage queue when replayQueueOnReconnect is set', async () => {
    const r = await connected({ replayQueueOnReconnect: true });
    r.last().drop(1006);
    r.client.send(join);
    await vi.advanceTimersByTimeAsync(1000);
    r.last().open();
    expect(r.last().sentTypes()).toEqual(['join']);
  });

  it('empties the queue on close()', async () => {
    const r = rig();
    r.client.send(join);
    r.client.close();
    expect(r.sockets).toHaveLength(0);
  });
});

describe('request', () => {
  const offer = { type: 'offer', sdp: 'v=0', subscriptions: {} } as const;
  const requestIdOf = (ws: FakeWs): string =>
    (JSON.parse(ws.sent.at(-1) ?? '{}') as { requestId: string }).requestId;

  it('resolves with the reply carrying the request id and hides it from message listeners', async () => {
    const r = await connected();
    const seen = vi.fn();
    r.client.on('message', seen);
    const p = r.client.request(offer);
    r.last().reply({
      type: 'answer',
      requestId: requestIdOf(r.last()),
      sdp: 'v=0',
      published: [],
    });
    await expect(p).resolves.toMatchObject({ type: 'answer', sdp: 'v=0' });
    expect(seen).not.toHaveBeenCalled();
    expect(vi.getTimerCount()).toBe(1); // heartbeat only
  });

  it('rejects with the server error for that request', async () => {
    const r = await connected();
    const p = r.client.request(offer);
    r.last().reply({
      type: 'error',
      code: 'ERR_LIMIT',
      message: 'too many tracks',
      requestId: requestIdOf(r.last()),
    });
    await expect(p).rejects.toMatchObject({
      code: 'ERR_LIMIT',
      message: 'too many tracks',
    });
  });

  it('times out with ERR_TIMEOUT', async () => {
    const r = await connected({ requestTimeoutMs: 5000, heartbeatIntervalMs: 0 });
    const p = rejection(r.client.request(offer));
    await vi.advanceTimersByTimeAsync(5000);
    expect(await p).toMatchObject({ code: 'ERR_TIMEOUT' });
  });

  it('rejects promptly with ERR_CLOSED on close()', async () => {
    const r = await connected();
    const p = rejection(r.client.request(offer));
    r.client.close();
    expect(await p).toMatchObject({ code: 'ERR_CLOSED' });
  });

  it('rejects promptly with ERR_IO when the connection drops, not after the timeout', async () => {
    const r = await connected({ requestTimeoutMs: 60_000 });
    const p = rejection(r.client.request(offer));
    r.last().drop(1006);
    expect(await p).toMatchObject({ code: 'ERR_IO' }); // settled by the drop, no timer advance
  });

  it('rejects immediately while reconnecting instead of queueing a doomed request', async () => {
    const r = await connected();
    r.last().drop(1006);
    await expect(r.client.request(offer)).rejects.toMatchObject({ code: 'ERR_STATE' });
  });

  it('rejects with ERR_CLOSED when the client is already closed', async () => {
    const r = rig();
    r.client.close();
    await expect(r.client.request(offer)).rejects.toMatchObject({ code: 'ERR_CLOSED' });
  });

  it('delivers unsolicited and unmatched messages to listeners', async () => {
    const r = await connected();
    const seen = vi.fn();
    r.client.on('message', seen);
    r.last().reply({ type: 'peer-left', peerId: 'bob' });
    r.last().reply({ type: 'answer', requestId: 'unknown', sdp: 'v=0', published: [] });
    expect(seen).toHaveBeenCalledTimes(2);
  });
});

describe('heartbeat', () => {
  it('sends pings on the interval and stays up while pongs arrive', async () => {
    const r = await connected();
    for (let i = 0; i < 6; i++) {
      await vi.advanceTimersByTimeAsync(1000);
      r.last().reply({ type: 'pong', ts: i });
    }
    expect(
      r
        .last()
        .sentTypes()
        .filter((t) => t === 'ping'),
    ).toHaveLength(6);
    expect(r.client.state).toBe('open');
    expect(r.sockets).toHaveLength(1);
  });

  it('treats any inbound frame as proof of life', async () => {
    const r = await connected();
    for (let i = 0; i < 6; i++) {
      await vi.advanceTimersByTimeAsync(1000);
      r.last().reply({ type: 'peer-left', peerId: 'bob' });
    }
    expect(r.sockets).toHaveLength(1);
  });

  it('drops a half-open socket after two silent intervals and reconnects', async () => {
    const r = await connected();
    const first = r.last();
    await vi.advanceTimersByTimeAsync(2000); // 2 pings sent, no pong
    expect(r.client.state).toBe('open');
    await vi.advanceTimersByTimeAsync(1000); // third tick: declared dead
    expect(r.client.state).toBe('reconnecting');
    expect(first.closeCalls).toEqual([{ code: 1000, reason: 'heartbeat timeout' }]);
    await vi.advanceTimersByTimeAsync(1000);
    expect(r.sockets).toHaveLength(2);
    r.last().open();
    expect(r.client.state).toBe('open');
    first.drop(1006); // its late close must be ignored
    expect(r.client.state).toBe('open');
  });

  it('rejects in-flight requests when the heartbeat declares the socket dead', async () => {
    const r = await connected({ requestTimeoutMs: 60_000 });
    const p = rejection(
      r.client.request({ type: 'offer', sdp: 'v=0', subscriptions: {} }),
    );
    await vi.advanceTimersByTimeAsync(3000);
    expect(await p).toMatchObject({ code: 'ERR_IO' });
  });

  it('can be disabled with heartbeatIntervalMs: 0', async () => {
    const r = await connected({ heartbeatIntervalMs: 0 });
    expect(vi.getTimerCount()).toBe(0);
    await vi.advanceTimersByTimeAsync(60_000);
    expect(r.sockets).toHaveLength(1);
    expect(r.last().sent).toEqual([]);
  });

  it('stops pinging after close()', async () => {
    const r = await connected();
    r.client.close();
    expect(vi.getTimerCount()).toBe(0);
  });
});

describe('close and input handling', () => {
  it('says goodbye, closes the socket and ignores a second close()', async () => {
    const r = await connected();
    const ws = r.last();
    r.client.close();
    r.client.close();
    expect(ws.sentTypes()).toEqual(['leave']);
    expect(ws.closeCalls).toEqual([{ code: 1000, reason: 'bye' }]);
    expect(r.states.at(-1)).toBe('closed');
    ws.drop(1006); // events after close() are ignored
    expect(r.errors).toEqual([]);
  });

  it('reports malformed server messages as errors and keeps the connection', async () => {
    const r = await connected();
    r.last().reply('not json');
    r.last().reply({ type: 'peer-left', peerId: 'a b' });
    expect(r.errors.map((e) => e.code)).toEqual(['ERR_MALFORMED', 'ERR_MALFORMED']);
    expect(r.client.state).toBe('open');
  });

  it('logs instead of throwing when an error is emitted with no listener', async () => {
    const error = vi.fn();
    const logger: Logger = { debug: vi.fn(), info: vi.fn(), warn: vi.fn(), error };
    const sockets: FakeWs[] = [];
    const client = new SignalingClient({
      url: URL,
      logger,
      webSocketFactory: () => {
        const ws = new FakeWs();
        sockets.push(ws);
        return ws;
      },
    });
    const p = client.connect();
    sockets[0]?.open();
    await p;
    sockets[0]?.reply('not json');
    expect(error).toHaveBeenCalledWith('unhandled signaling error', expect.any(Object));
  });

  it('isolates throwing message listeners', async () => {
    const error = vi.fn();
    const r = rig({}, { debug: vi.fn(), info: vi.fn(), warn: vi.fn(), error });
    const p = r.client.connect();
    r.last().open();
    await p;
    const after = vi.fn();
    r.client.on('message', () => {
      throw new Error('listener bug');
    });
    r.client.on('message', after);
    r.last().reply({ type: 'peer-left', peerId: 'bob' });
    expect(after).toHaveBeenCalled();
    expect(error).toHaveBeenCalledWith('listener threw', expect.any(Object));
  });
});
