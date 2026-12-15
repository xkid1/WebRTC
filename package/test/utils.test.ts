import { afterEach, describe, expect, it, vi } from 'vitest';

import {
  AsyncQueue,
  backoffDelay,
  compareBytes,
  concatBytes,
  constantTimeEqual,
  createLogger,
  fromBase64,
  fromHex,
  isRtcErrorCode,
  isSensitiveKey,
  randomId,
  redact,
  RtcError,
  sleep,
  TokenBucket,
  toBase64,
  toHex,
  unrefTimer,
  utf8,
  utf8ByteLength,
  withTimeout,
} from '../src/index.js';

afterEach(() => {
  vi.useRealTimers();
});

describe('bytes', () => {
  it('round-trips hex and base64 (matches Buffer)', () => {
    for (const len of [0, 1, 2, 3, 4, 31, 32, 33]) {
      const b = crypto.getRandomValues(new Uint8Array(len));
      expect(fromHex(toHex(b))).toEqual(b);
      expect(toBase64(b)).toBe(Buffer.from(b).toString('base64'));
      expect(fromBase64(toBase64(b))).toEqual(b);
    }
    expect(fromHex('DE:AD:be:ef')).toEqual(new Uint8Array([0xde, 0xad, 0xbe, 0xef]));
    expect(() => fromHex('zz')).toThrow();
    expect(() => fromBase64('!!')).toThrow();
  });

  it('compares in constant time', () => {
    expect(constantTimeEqual(new Uint8Array([1, 2]), new Uint8Array([1, 2]))).toBe(true);
    expect(constantTimeEqual(new Uint8Array([1, 2]), new Uint8Array([1, 3]))).toBe(false);
    expect(constantTimeEqual(new Uint8Array([1]), new Uint8Array([1, 2]))).toBe(false);
  });

  it('encodes utf-8 and counts its bytes like TextEncoder', () => {
    const wellFormed = ['', 'abc', 'é', '€uro', '😀 emoji'];
    for (const s of wellFormed) {
      expect(utf8ByteLength(s)).toBe(new TextEncoder().encode(s).length);
      expect(utf8.decode(utf8.encode(s))).toBe(s);
    }
    // Lone surrogates encode as U+FFFD (3 bytes) and must be counted the same way.
    for (const s of ['x\ud800y', 'x\udc00y', '\ud83d'])
      expect(utf8ByteLength(s)).toBe(new TextEncoder().encode(s).length);
    expect(() => utf8.decode(new Uint8Array([0xff, 0xfe]))).toThrow();
  });

  it('compares and concatenates bytes', () => {
    expect(compareBytes(new Uint8Array([1, 2]), new Uint8Array([1, 3]))).toBeLessThan(0);
    expect(compareBytes(new Uint8Array([2]), new Uint8Array([1, 9]))).toBeGreaterThan(0);
    expect(compareBytes(new Uint8Array([1]), new Uint8Array([1, 0]))).toBeLessThan(0);
    expect(compareBytes(new Uint8Array([1]), new Uint8Array([1]))).toBe(0);
    expect(concatBytes(new Uint8Array([1]), new Uint8Array([2, 3]))).toEqual(
      new Uint8Array([1, 2, 3]),
    );
  });

  it('generates url-safe ids', () => {
    const id = randomId();
    expect(id).toMatch(/^[A-Za-z0-9_-]{22}$/);
    expect(randomId()).not.toBe(id);
  });
});

describe('RtcError', () => {
  it('parses native error strings', () => {
    const e = RtcError.from(new Error('ERR_AUTH: DTLS fingerprint changed'));
    expect(e.code).toBe('ERR_AUTH');
    expect(e.message).toBe('DTLS fingerprint changed');
    expect(RtcError.from('boom').code).toBe('ERR_IO');
    expect(RtcError.from(new Error('ERR_BOGUS: x')).code).toBe('ERR_IO');
    expect(isRtcErrorCode('ERR_LIMIT')).toBe(true);
    expect(isRtcErrorCode('ERR_BOGUS')).toBe(false);
    expect(isRtcErrorCode(5)).toBe(false);
  });
});

describe('timing', () => {
  it('backoff uses equal jitter: bounded above and never below half the ceiling', () => {
    const opts = { initialMs: 100, maxMs: 1000 };
    vi.spyOn(Math, 'random').mockReturnValue(0);
    expect(backoffDelay(0, opts)).toBe(50);
    expect(backoffDelay(3, opts)).toBe(400);
    expect(backoffDelay(20, opts)).toBe(500);
    vi.spyOn(Math, 'random').mockReturnValue(0.999999);
    expect(backoffDelay(20, opts)).toBeLessThan(1000);
    expect(backoffDelay(0, opts)).toBeLessThan(100);
    vi.restoreAllMocks();
    for (let i = 0; i < 50; i++) {
      const d = backoffDelay(i % 8, opts);
      expect(d).toBeGreaterThanOrEqual(50);
      expect(d).toBeLessThan(1000);
    }
  });

  it('token bucket refills over time', () => {
    let now = 0;
    const b = new TokenBucket(2, 1, () => now);
    expect(b.tryTake()).toBe(true);
    expect(b.tryTake()).toBe(true);
    expect(b.tryTake()).toBe(false);
    now = 1000;
    expect(b.tryTake()).toBe(true);
  });

  it('token bucket ignores a clock that steps backwards', () => {
    let now = 10_000;
    const b = new TokenBucket(2, 1, () => now);
    expect(b.tryTake(2)).toBe(true);
    now = 0; // wall-clock step back: must neither refill nor go negative
    expect(b.tryTake()).toBe(false);
    now = 10_500; // only 500 ms past the last high-water mark
    expect(b.tryTake()).toBe(false);
    now = 11_000;
    expect(b.tryTake()).toBe(true);
  });

  it('token bucket defaults to a monotonic clock', () => {
    const b = new TokenBucket(1, 1000);
    expect(b.tryTake()).toBe(true);
    expect(b.tryTake()).toBe(false);
  });

  it('serialises async tasks and survives failures', async () => {
    const q = new AsyncQueue();
    const order: number[] = [];
    const slow = q.run(async () => {
      await new Promise<void>((resolve) => {
        setTimeout(resolve, 20);
      });
      order.push(1);
    });
    const failing = q.run(() => Promise.reject(new Error('x')));
    const fast = q.run(() => {
      order.push(2);
      return Promise.resolve();
    });
    await Promise.allSettled([slow, failing, fast]);
    expect(order).toEqual([1, 2]);
    await expect(failing).rejects.toThrow('x');
  });

  it('runs a task exactly once and passes no previous result to it', async () => {
    const q = new AsyncQueue();
    const task = vi.fn((...args: unknown[]) => Promise.resolve(args.length));
    await expect(q.run(() => Promise.reject(new Error('first')))).rejects.toThrow(
      'first',
    );
    await expect(q.run(task)).resolves.toBe(0);
    expect(task).toHaveBeenCalledTimes(1);
  });

  it('withTimeout rejects with ERR_TIMEOUT and clears its timer on success', async () => {
    vi.useFakeTimers();
    const pending = withTimeout(
      new Promise<never>(() => {
        /* never settles */
      }),
      10,
    ).catch((e: unknown) => e);
    await vi.advanceTimersByTimeAsync(10);
    expect(await pending).toMatchObject({ code: 'ERR_TIMEOUT' });
    await expect(withTimeout(Promise.resolve(1), 10)).resolves.toBe(1);
    expect(vi.getTimerCount()).toBe(0);
  });

  describe('sleep', () => {
    it('resolves after the delay', async () => {
      vi.useFakeTimers();
      const done = vi.fn();
      void sleep(100).then(done);
      await vi.advanceTimersByTimeAsync(99);
      expect(done).not.toHaveBeenCalled();
      await vi.advanceTimersByTimeAsync(1);
      expect(done).toHaveBeenCalled();
    });

    it('rejects immediately when already aborted', async () => {
      const ac = new AbortController();
      ac.abort();
      await expect(sleep(1000, ac.signal)).rejects.toMatchObject({ code: 'ERR_CLOSED' });
    });

    it('rejects and clears the timer when aborted while waiting', async () => {
      vi.useFakeTimers();
      const ac = new AbortController();
      const p = sleep(1000, ac.signal).catch((e: unknown) => e);
      ac.abort();
      expect(await p).toMatchObject({ code: 'ERR_CLOSED' });
      expect(vi.getTimerCount()).toBe(0);
    });

    it('detaches its abort listener after resolving', async () => {
      vi.useFakeTimers();
      const ac = new AbortController();
      const remove = vi.spyOn(ac.signal, 'removeEventListener');
      const p = sleep(10, ac.signal);
      await vi.advanceTimersByTimeAsync(10);
      await p;
      expect(remove).toHaveBeenCalledWith('abort', expect.any(Function));
    });
  });

  it('unrefTimer unrefs Node timers and ignores numeric handles', () => {
    const t = setTimeout(() => undefined, 1000);
    const unref = vi.spyOn(t, 'unref');
    unrefTimer(t);
    expect(unref).toHaveBeenCalled();
    clearTimeout(t);
    expect(() => {
      unrefTimer(42);
      unrefTimer(undefined);
    }).not.toThrow();
  });
});

describe('logger', () => {
  it('filters by level and redacts secrets', () => {
    const sink = vi.fn();
    const log = createLogger('info', sink, 'test');
    log.debug('hidden');
    log.info('hello', { pwd: 'x', token: 'y', room: 'r' });
    expect(sink).toHaveBeenCalledTimes(1);
    expect(sink).toHaveBeenCalledWith('info', 'test: hello', {
      pwd: '[redacted]',
      token: '[redacted]',
      room: 'r',
    });
    expect(redact({ sdp: 'v=0', iceServers: [] })).toEqual({
      sdp: '[redacted]',
      iceServers: [],
    });
  });

  it('redacts nested objects and arrays', () => {
    const out = redact({
      room: 'r',
      iceServers: [{ urls: 'turn:x', username: 'u', credential: 'secret-cred' }],
      auth: { headers: { Authorization: 'Bearer x', accept: 'json' } },
    });
    expect(out).toEqual({
      room: 'r',
      iceServers: [{ urls: 'turn:x', username: 'u', credential: '[redacted]' }],
      auth: { headers: { Authorization: '[redacted]', accept: 'json' } },
    });
  });

  it('does not mutate its input', () => {
    const input = { nested: { token: 't' } };
    redact(input);
    expect(input.nested.token).toBe('t');
  });

  it('survives cycles and bounds depth', () => {
    const a: Record<string, unknown> = { name: 'a' };
    a.self = a;
    a.list = [a];
    expect(redact(a)).toEqual({ name: 'a', self: '[circular]', list: ['[circular]'] });
    const deep = { l1: { l2: { l3: { l4: { token: 'x' } } } } };
    expect(JSON.stringify(redact(deep))).toContain('[truncated]');
    expect(JSON.stringify(redact(deep))).not.toContain('"x"');
  });

  it('keeps repeated (non-circular) references readable', () => {
    const shared = { room: 'r' };
    expect(redact({ a: shared, b: shared })).toEqual({ a: shared, b: shared });
  });

  it('passes non-plain objects through untouched', () => {
    const err = new Error('boom');
    const when = new Date(0);
    expect(redact({ err, when, n: null, u: undefined })).toEqual({
      err,
      when,
      n: null,
      u: undefined,
    });
  });

  it('matches key names by word, not substring', () => {
    const sensitive = [
      'password',
      'pwd',
      'secret',
      'token',
      'authToken',
      'access_token',
      'credential',
      'credentials',
      'key',
      'apiKey',
      'privateKey',
      'e2eePublicKey',
      'sdp',
      'localSdp',
      'authorization',
      'Authorization',
      'ICE_PASSWORD',
      'secret2',
      'cookie',
    ];
    const readable = [
      'keyframeRequests',
      'sdpMid',
      'sdpMLineIndex',
      'tokenCount',
      'monkey',
      'keyframes',
      'room',
      'peerId',
      'iceServers',
      'secretary',
      'username',
      '',
    ];
    for (const k of sensitive) expect(isSensitiveKey(k)).toBe(true);
    for (const k of readable) expect(isSensitiveKey(k)).toBe(false);
    expect(redact({ keyframeRequests: 3, sdpMid: '0' })).toEqual({
      keyframeRequests: 3,
      sdpMid: '0',
    });
  });
});
