/**
 * Structural validators for untrusted signaling JSON. Every function either
 * returns a value of the checked type or throws `ERR_MALFORMED`; none of them
 * trust `typeof`/length claims made by the sender.
 */
import { RtcError } from '../../utils/helpers/errors.js';

export type Obj = Record<string, unknown>;

export const MAX_SDP = 100 * 1024;
export const MAX_ARRAY = 4096;
/** Allowed characters of peer, room and request ids. */
export const ID_RE = /^[A-Za-z0-9._@-]{1,128}$/;
const REQUEST_ID_RE = /^[A-Za-z0-9._~-]{1,64}$/;
/** Canonical base64 of 32 bytes (X25519 public key): 43 chars + one `=`, zero trailing bits. */
const KEY32_RE = /^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=$/;

export const isObj = (v: unknown): v is Obj =>
  typeof v === 'object' && v !== null && !Array.isArray(v);

export function fail(msg: string): never {
  throw new RtcError('ERR_MALFORMED', msg);
}

export function str(o: Obj, k: string, max = 1024): string {
  const v = o[k];
  if (typeof v !== 'string' || v.length > max)
    fail(`"${k}" must be a string ≤ ${max} chars`);
  return v;
}

export function optStr(o: Obj, k: string, max = 1024): string | undefined {
  return o[k] === undefined || o[k] === null ? undefined : str(o, k, max);
}

/** String matching `re` (also bounds the length through the regex). */
export function strMatching(o: Obj, k: string, re: RegExp, what: string): string {
  const v = str(o, k, 256);
  if (!re.test(v)) fail(`"${k}" must be ${what}`);
  return v;
}

export const id = (o: Obj, k: string): string =>
  strMatching(o, k, ID_RE, `an id matching ${ID_RE.source}`);

export const requestId = (o: Obj, k = 'requestId'): string =>
  strMatching(o, k, REQUEST_ID_RE, `a request id matching ${REQUEST_ID_RE.source}`);

/** Base64 X25519 public key (32 bytes). */
export function publicKey(o: Obj, k: string): string {
  return strMatching(o, k, KEY32_RE, 'base64 of 32 bytes');
}

export function optPublicKey(o: Obj, k: string): string | undefined {
  return o[k] === undefined || o[k] === null ? undefined : publicKey(o, k);
}

/** Finite number (rejects NaN/Infinity, which JSON cannot carry but fakes can). */
export function num(o: Obj, k: string): number {
  const v = o[k];
  if (typeof v !== 'number' || !Number.isFinite(v)) fail(`"${k}" must be a number`);
  return v;
}

export function int(o: Obj, k: string, min: number, max: number): number {
  const v = o[k];
  if (typeof v !== 'number' || !Number.isInteger(v) || v < min || v > max)
    fail(`"${k}" must be an integer in [${min}, ${max}]`);
  return v;
}

/** String that is one of `allowed` (compared by value, never by index). */
export function oneOf<T extends string>(o: Obj, k: string, allowed: ReadonlySet<T>): T {
  const v = o[k];
  if (typeof v !== 'string' || !(allowed as ReadonlySet<string>).has(v))
    fail(`"${k}" must be one of ${[...allowed].join(', ')}`);
  return v as T;
}

/** Array of at most `max` items, each validated by `item`. */
export function arrayOf<T>(o: Obj, k: string, max: number, item: (v: unknown) => T): T[] {
  const v = o[k];
  if (!Array.isArray(v) || v.length > max) fail(`"${k}" must be an array (≤${max})`);
  return (v as unknown[]).map(item);
}

export function asObj(v: unknown, what: string): Obj {
  return isObj(v) ? v : fail(`${what} must be an object`);
}
