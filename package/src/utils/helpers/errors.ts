import type { RtcErrorCode } from '../../types/index.js';

/** Every {@link RtcErrorCode}; used to validate codes arriving over the wire. */
const CODES: ReadonlySet<string> = new Set<RtcErrorCode>([
  'ERR_MALFORMED',
  'ERR_AUTH',
  'ERR_REPLAY',
  'ERR_STATE',
  'ERR_UNSUPPORTED',
  'ERR_LIMIT',
  'ERR_NOT_FOUND',
  'ERR_IO',
  'ERR_PERMISSION',
  'ERR_TIMEOUT',
  'ERR_CLOSED',
  'ERR_RATE_LIMITED',
  'ERR_NATIVE_UNAVAILABLE',
]);

export function isRtcErrorCode(value: unknown): value is RtcErrorCode {
  return typeof value === 'string' && CODES.has(value);
}

/** The single error type thrown by this library. Branch on `code`, log `message`. */
export class RtcError extends Error {
  override readonly name = 'RtcError';

  constructor(
    readonly code: RtcErrorCode,
    message: string,
    options?: { cause?: unknown },
  ) {
    super(message, options);
  }

  /** Convert native (`"ERR_X: detail"`) or arbitrary errors into an `RtcError`. */
  static from(err: unknown, fallback: RtcErrorCode = 'ERR_IO'): RtcError {
    if (err instanceof RtcError) return err;
    const message = err instanceof Error ? err.message : String(err);
    const match = /^(ERR_[A-Z_]+):\s*(.*)$/s.exec(message);
    if (match?.[1] && isRtcErrorCode(match[1])) {
      return new RtcError(match[1], match[2] ?? '', { cause: err });
    }
    return new RtcError(fallback, message, { cause: err });
  }
}

export function assert(
  condition: unknown,
  code: RtcErrorCode,
  message: string,
): asserts condition {
  if (!condition) throw new RtcError(code, message);
}
