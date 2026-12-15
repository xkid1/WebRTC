/**
 * Minimal typed event emitter that works in every runtime.
 *
 * Error policy (fail loudly, never break the emitting pipeline):
 * - A listener that throws never stops the remaining listeners and never
 *   propagates into the code that called `emit`. By default the exception is
 *   re-thrown asynchronously (`queueMicrotask`), so it reaches the platform's
 *   uncaught-error reporting (`window.onerror` in browsers, `uncaughtException`
 *   in Node) instead of vanishing. Supply `onListenerError` (constructor option
 *   or {@link TypedEmitter.setListenerErrorHandler}) to route it elsewhere,
 *   e.g. to a logger.
 * - Emitting an `'error'` event while nobody listens is treated like Node's
 *   `EventEmitter`: the error is "unhandled" and, by default, re-thrown
 *   asynchronously. Supply `onUnhandledError` to log it instead. Subscribe to
 *   `'error'` to handle it yourself.
 */
// eslint-disable-next-line @typescript-eslint/no-explicit-any -- tuple element types are inferred per event; `unknown[]` would reject typed listeners
export type EventMap = Record<string, any[]>;
export type Listener<A extends unknown[]> = (...args: A) => void;

export interface EmitterOptions<E extends EventMap = EventMap> {
  /** Called when a listener throws. Default: re-throw asynchronously. */
  onListenerError?: (err: unknown, event: keyof E) => void;
  /** Called when `'error'` is emitted with no listener. Default: re-throw asynchronously. */
  onUnhandledError?: (err: unknown) => void;
}

/** Re-throw outside the current call stack so `emit` callers are unaffected. */
function rethrowAsync(err: unknown): void {
  queueMicrotask(() => {
    throw err;
  });
}

function rethrowUnhandled(err: unknown): void {
  rethrowAsync(
    err instanceof Error
      ? err
      : new Error(`Unhandled 'error' event: ${String(err)}`, { cause: err }),
  );
}

export class TypedEmitter<E extends EventMap> {
  readonly #listeners = new Map<keyof E, Set<Listener<E[keyof E]>>>();
  #onListenerError: (err: unknown, event: keyof E) => void;
  #onUnhandledError: (err: unknown) => void;

  constructor(options: EmitterOptions<E> = {}) {
    this.#onListenerError = options.onListenerError ?? rethrowAsync;
    this.#onUnhandledError = options.onUnhandledError ?? rethrowUnhandled;
  }

  /** Subscribe; returns an unsubscribe function. */
  on<K extends keyof E>(event: K, fn: Listener<E[K]>): () => void {
    let set = this.#listeners.get(event);
    if (!set) {
      set = new Set();
      this.#listeners.set(event, set);
    }
    set.add(fn as Listener<E[keyof E]>);
    return () => {
      this.off(event, fn);
    };
  }

  once<K extends keyof E>(event: K, fn: Listener<E[K]>): () => void {
    const off = this.on(event, (...args: E[K]) => {
      off();
      fn(...args);
    });
    return off;
  }

  off<K extends keyof E>(event: K, fn: Listener<E[K]>): void {
    this.#listeners.get(event)?.delete(fn as Listener<E[keyof E]>);
  }

  /** Resolve with the next emission of `event` (optionally rejecting on timeout). */
  waitFor<K extends keyof E>(event: K, timeoutMs?: number): Promise<E[K]> {
    return new Promise((resolve, reject) => {
      const timer =
        timeoutMs === undefined
          ? undefined
          : setTimeout(() => {
              off();
              reject(new Error(`timed out waiting for "${String(event)}"`));
            }, timeoutMs);
      const off = this.once(event, (...args: E[K]) => {
        if (timer !== undefined) clearTimeout(timer);
        resolve(args);
      });
    });
  }

  listenerCount(event: keyof E): number {
    return this.#listeners.get(event)?.size ?? 0;
  }

  removeAllListeners(): void {
    this.#listeners.clear();
  }

  /** Replace the policy for exceptions thrown by listeners. */
  protected setListenerErrorHandler(fn: (err: unknown, event: keyof E) => void): void {
    this.#onListenerError = fn;
  }

  /** Replace the policy for `'error'` events emitted while nobody listens. */
  protected setUnhandledErrorHandler(fn: (err: unknown) => void): void {
    this.#onUnhandledError = fn;
  }

  protected emit<K extends keyof E>(event: K, ...args: E[K]): void {
    const set = this.#listeners.get(event);
    if (!set || set.size === 0) {
      if (event === 'error') this.#reportUnhandled(args[0]);
      return;
    }
    for (const fn of [...set]) this.#invoke(fn, event, args);
  }

  #reportUnhandled(err: unknown): void {
    try {
      this.#onUnhandledError(err);
    } catch (handlerErr) {
      rethrowAsync(handlerErr);
    }
  }

  #invoke<K extends keyof E>(fn: Listener<E[keyof E]>, event: K, args: E[K]): void {
    try {
      fn(...args);
    } catch (err) {
      try {
        this.#onListenerError(err, event);
      } catch (handlerErr) {
        rethrowAsync(handlerErr); // a broken handler must not break emit either
      }
    }
  }
}
