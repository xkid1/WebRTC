import { afterEach, describe, expect, it, vi } from 'vitest';

import { type EmitterOptions, TypedEmitter } from '../src/index.js';

interface Events {
  [k: string]: unknown[];
  a: [number];
  b: [];
  error: [Error | string];
}

class E extends TypedEmitter<Events> {
  constructor(options?: EmitterOptions<Events>) {
    super(options);
  }
  fire<K extends keyof Events>(event: K, ...args: Events[K]): void {
    this.emit(event, ...args);
  }
  onUnhandled(fn: (err: unknown) => void): void {
    this.setUnhandledErrorHandler(fn);
  }
  onListenerFailure(fn: (err: unknown, event: keyof Events) => void): void {
    this.setListenerErrorHandler(fn);
  }
}

/** Capture what would be re-thrown asynchronously instead of crashing the test run. */
function captureAsyncThrows(): (() => void)[] {
  const queued: (() => void)[] = [];
  vi.spyOn(globalThis, 'queueMicrotask').mockImplementation((fn) => {
    queued.push(fn);
  });
  return queued;
}

afterEach(() => {
  vi.restoreAllMocks();
});

describe('TypedEmitter basics', () => {
  it('subscribes and unsubscribes', () => {
    const e = new E();
    const seen: number[] = [];
    const off = e.on('a', (n) => seen.push(n));
    e.fire('a', 1);
    off();
    e.fire('a', 2);
    expect(seen).toEqual([1]);
    expect(e.listenerCount('a')).toBe(0);
  });

  it('once fires a single time and off removes a specific listener', () => {
    const e = new E();
    const once = vi.fn();
    const kept = vi.fn();
    const removed = vi.fn();
    e.once('a', once);
    e.on('a', kept);
    e.on('a', removed);
    e.off('a', removed);
    e.fire('a', 1);
    e.fire('a', 2);
    expect(once).toHaveBeenCalledTimes(1);
    expect(kept).toHaveBeenCalledTimes(2);
    expect(removed).not.toHaveBeenCalled();
  });

  it('tolerates listeners that unsubscribe while the event is being emitted', () => {
    const e = new E();
    const second = vi.fn();
    const off = e.on('a', () => {
      off();
    });
    e.on('a', second);
    e.fire('a', 1);
    expect(second).toHaveBeenCalledTimes(1);
  });

  it('waitFor resolves with the emitted args, times out, and cleans up', async () => {
    vi.useFakeTimers();
    const e = new E();
    const p = e.waitFor('a', 1000);
    e.fire('a', 7);
    expect(await p).toEqual([7]);
    const late = e.waitFor('b', 10).catch((err: unknown) => err);
    await vi.advanceTimersByTimeAsync(10);
    expect(String(await late)).toMatch(/timed out/);
    expect(e.listenerCount('b')).toBe(0);
    vi.useRealTimers();
  });

  it('removeAllListeners clears everything', () => {
    const e = new E();
    e.on('a', () => undefined);
    e.on('b', () => undefined);
    e.removeAllListeners();
    expect(e.listenerCount('a') + e.listenerCount('b')).toBe(0);
  });
});

describe('TypedEmitter listener errors', () => {
  it('by default re-throws a listener error asynchronously and keeps emitting', () => {
    const queued = captureAsyncThrows();
    const e = new E();
    const boom = new Error('bad listener');
    const after = vi.fn();
    e.on('a', () => {
      throw boom;
    });
    e.on('a', after);

    expect(() => {
      e.fire('a', 1);
    }).not.toThrow();
    expect(after).toHaveBeenCalledWith(1);
    expect(queued).toHaveLength(1);
    expect(() => queued[0]?.()).toThrow(boom);
  });

  it('routes listener errors to onListenerError instead of re-throwing', () => {
    const queued = captureAsyncThrows();
    const onListenerError = vi.fn();
    const e = new E({ onListenerError });
    const boom = new Error('bad');
    e.on('a', () => {
      throw boom;
    });
    e.fire('a', 1);
    expect(onListenerError).toHaveBeenCalledWith(boom, 'a');
    expect(queued).toHaveLength(0);
  });

  it('setListenerErrorHandler (for subclasses) replaces the policy', () => {
    const queued = captureAsyncThrows();
    const e = new E();
    const handler = vi.fn();
    e.onListenerFailure(handler);
    e.on('b', () => {
      throw new Error('x');
    });
    e.fire('b');
    expect(handler).toHaveBeenCalledTimes(1);
    expect(queued).toHaveLength(0);
  });

  it('re-throws asynchronously when the error handler itself throws', () => {
    const queued = captureAsyncThrows();
    const handlerBug = new Error('handler bug');
    const e = new E({
      onListenerError: () => {
        throw handlerBug;
      },
    });
    const after = vi.fn();
    e.on('a', () => {
      throw new Error('x');
    });
    e.on('a', after);
    expect(() => {
      e.fire('a', 1);
    }).not.toThrow();
    expect(after).toHaveBeenCalled();
    expect(() => queued[0]?.()).toThrow(handlerBug);
  });
});

describe('TypedEmitter unhandled error events', () => {
  it('re-throws an Error emitted on "error" with no listener', () => {
    const queued = captureAsyncThrows();
    const e = new E();
    const boom = new Error('fatal');
    expect(() => {
      e.fire('error', boom);
    }).not.toThrow();
    expect(() => queued[0]?.()).toThrow(boom);
  });

  it('wraps non-Error payloads so a real Error is thrown', () => {
    const queued = captureAsyncThrows();
    new E().fire('error', 'just text');
    expect(() => queued[0]?.()).toThrow(/Unhandled 'error' event: just text/);
  });

  it('does nothing special for other events without listeners', () => {
    const queued = captureAsyncThrows();
    new E().fire('a', 1);
    expect(queued).toHaveLength(0);
  });

  it('delivers to an "error" listener and does not re-throw', () => {
    const queued = captureAsyncThrows();
    const e = new E();
    const seen = vi.fn();
    e.on('error', seen);
    const boom = new Error('handled');
    e.fire('error', boom);
    expect(seen).toHaveBeenCalledWith(boom);
    expect(queued).toHaveLength(0);
  });

  it('honours onUnhandledError (option and protected setter)', () => {
    const queued = captureAsyncThrows();
    const viaOption = vi.fn();
    const e = new E({ onUnhandledError: viaOption });
    const boom = new Error('x');
    e.fire('error', boom);
    expect(viaOption).toHaveBeenCalledWith(boom);

    const viaSetter = vi.fn();
    const e2 = new E();
    e2.onUnhandled(viaSetter);
    e2.fire('error', boom);
    expect(viaSetter).toHaveBeenCalledWith(boom);
    expect(queued).toHaveLength(0);
  });

  it('re-throws asynchronously when the unhandled handler throws', () => {
    const queued = captureAsyncThrows();
    const bug = new Error('handler bug');
    const e = new E({
      onUnhandledError: () => {
        throw bug;
      },
    });
    expect(() => {
      e.fire('error', new Error('x'));
    }).not.toThrow();
    expect(() => queued[0]?.()).toThrow(bug);
  });
});
