import { RtcError } from './errors.js';

export interface BackoffOptions {
  initialMs?: number;
  maxMs?: number;
  factor?: number;
}

/**
 * Exponential backoff with "equal jitter": the delay is uniform in
 * `[ceiling / 2, ceiling)`, so it spreads reconnects (no thundering herd) but is
 * never ~0, which "full jitter" allows and which defeats the backoff.
 */
export function backoffDelay(
  attempt: number,
  { initialMs = 500, maxMs = 30_000, factor = 2 }: BackoffOptions = {},
): number {
  const ceiling = Math.min(maxMs, initialMs * factor ** Math.max(0, attempt));
  return Math.floor(ceiling / 2 + (Math.random() * ceiling) / 2);
}

/**
 * Let the runtime exit while this timer is pending (Node); a no-op in browsers,
 * where timer handles are plain numbers.
 */
export function unrefTimer(handle: unknown): void {
  if (typeof handle !== 'object' || handle === null) return;
  (handle as { unref?: () => void }).unref?.();
}

export function sleep(ms: number, signal?: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(new RtcError('ERR_CLOSED', 'aborted'));
      return;
    }
    const t = setTimeout(() => {
      signal?.removeEventListener('abort', onAbort);
      resolve();
    }, ms);
    const onAbort = (): void => {
      clearTimeout(t);
      reject(new RtcError('ERR_CLOSED', 'aborted'));
    };
    signal?.addEventListener('abort', onAbort, { once: true });
  });
}

export async function withTimeout<T>(
  p: Promise<T>,
  ms: number,
  what = 'operation',
): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    return await Promise.race([
      p,
      new Promise<never>((_, reject) => {
        timer = setTimeout(() => {
          reject(new RtcError('ERR_TIMEOUT', `${what} timed out after ${ms} ms`));
        }, ms);
      }),
    ]);
  } finally {
    if (timer !== undefined) clearTimeout(timer);
  }
}

/**
 * Token bucket rate limiter (per connection, per message type…).
 * The default clock is monotonic (`performance.now()`), so wall-clock steps
 * (NTP, DST, manual changes) cannot refill or drain the bucket; an injected
 * clock that runs backwards is clamped to zero elapsed time.
 */
export class TokenBucket {
  #tokens: number;
  #last: number;

  constructor(
    private readonly capacity: number,
    private readonly refillPerSecond: number,
    private readonly now: () => number = () => performance.now(),
  ) {
    this.#tokens = capacity;
    this.#last = now();
  }

  tryTake(cost = 1): boolean {
    const t = this.now();
    const elapsedMs = Math.max(0, t - this.#last);
    this.#tokens = Math.min(
      this.capacity,
      this.#tokens + (elapsedMs / 1000) * this.refillPerSecond,
    );
    this.#last = Math.max(this.#last, t);
    if (this.#tokens < cost) return false;
    this.#tokens -= cost;
    return true;
  }
}

/** Serialises async tasks (e.g. SDP negotiations must never interleave). */
export class AsyncQueue {
  // Never rejects: a failed task must not block the tasks queued behind it.
  #tail: Promise<unknown> = Promise.resolve();

  /** Run `task` after every earlier task settled; resolves/rejects with its own result. */
  run<T>(task: () => Promise<T>): Promise<T> {
    const next = this.#tail.then(() => task());
    this.#tail = next.catch(() => undefined);
    return next;
  }
}
