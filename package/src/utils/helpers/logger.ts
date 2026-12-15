import type { LogLevel, Logger } from '../../types/index.js';

const ORDER: Record<LogLevel, number> = {
  debug: 10,
  info: 20,
  warn: 30,
  error: 40,
  silent: 100,
};

/**
 * A key is redacted when its LAST word (camelCase / snake_case / kebab-case
 * split, case-insensitive) is one of these, e.g. `token`, `authToken`,
 * `ICE_PASSWORD`, `e2eePublicKey`, `sdp`. Matching words rather than substrings
 * keeps `keyframeRequests`, `sdpMid` and `tokenCount` readable.
 */
export const SENSITIVE_KEY_WORDS: ReadonlySet<string> = new Set([
  'pwd',
  'pass',
  'passwd',
  'password',
  'passphrase',
  'secret',
  'token',
  'credential',
  'credentials',
  'key',
  'sdp',
  'authorization',
  'cookie',
]);

const REDACTED = '[redacted]';
const MAX_DEPTH = 4;
const WORD_RE = /[A-Z]?[a-z0-9]+|[A-Z]+(?![a-z])/g;

/** True when logging the value stored under `key` could leak a secret. */
export function isSensitiveKey(key: string): boolean {
  const last = key.match(WORD_RE)?.at(-1);
  // Trailing digits are ignored so `secret2` / `key1` are still caught.
  return (
    last !== undefined && SENSITIVE_KEY_WORDS.has(last.toLowerCase().replace(/\d+$/, ''))
  );
}

function isPlainObject(v: unknown): v is Record<string, unknown> {
  if (typeof v !== 'object' || v === null) return false;
  const proto: unknown = Object.getPrototypeOf(v);
  return proto === Object.prototype || proto === null;
}

function redactValue(v: unknown, depth: number, ancestors: WeakSet<object>): unknown {
  if (!Array.isArray(v) && !isPlainObject(v)) return v;
  if (ancestors.has(v)) return '[circular]';
  if (depth >= MAX_DEPTH) return '[truncated]';
  ancestors.add(v);
  try {
    if (Array.isArray(v)) return v.map((item) => redactValue(item, depth + 1, ancestors));
    return redactObject(v, depth, ancestors);
  } finally {
    ancestors.delete(v);
  }
}

function redactObject(
  fields: Record<string, unknown>,
  depth: number,
  ancestors: WeakSet<object>,
): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(fields))
    out[k] = isSensitiveKey(k) ? REDACTED : redactValue(v, depth + 1, ancestors);
  return out;
}

/**
 * Copy `fields` with sensitive values replaced by `[redacted]`. Plain objects
 * and arrays are walked up to {@link MAX_DEPTH} levels; cycles become
 * `[circular]` and deeper values `[truncated]`. Other objects (Error, Map,
 * typed arrays...) are passed through untouched. Never throws.
 */
export function redact(fields: Record<string, unknown>): Record<string, unknown> {
  return redactObject(fields, 0, new WeakSet([fields]));
}

export type LogSink = (
  level: Exclude<LogLevel, 'silent'>,
  msg: string,
  fields: Record<string, unknown>,
) => void;

/* eslint-disable no-console */
const consoleSink: LogSink = (level, msg, fields) => {
  const line = Object.keys(fields).length > 0 ? [msg, fields] : [msg];
  console[level](`[rtcstack] ${level}:`, ...line);
};
/* eslint-enable no-console */

/** Structured, level-filtered logger with automatic redaction. */
export function createLogger(
  level: LogLevel = 'warn',
  sink: LogSink = consoleSink,
  scope?: string,
): Logger {
  const min = ORDER[level];
  const log =
    (lvl: Exclude<LogLevel, 'silent'>) =>
    (msg: string, fields: Record<string, unknown> = {}): void => {
      if (ORDER[lvl] < min) return;
      sink(lvl, scope ? `${scope}: ${msg}` : msg, redact(fields));
    };
  return {
    debug: log('debug'),
    info: log('info'),
    warn: log('warn'),
    error: log('error'),
  };
}

export const silentLogger: Logger = createLogger('silent');
