/**
 * Wire format of the sender-key envelopes the key manager relays through the signaling server
 * (internal: pure encoding and validation, no keys).
 *
 * `{ v: 2, kid, iv, ct }` as JSON; `ct` is AES-256-GCM(pairwise secret) of the 16-byte sender key.
 * v2 binds the ciphertext to `(from, to, kid)` with a length-prefixed AAD; v1 joined the ids with
 * `|`, so ids containing `|` could be re-targeted. v1 envelopes are refused.
 */
import { fromBase64, utf8 } from '../../utils/helpers/bytes.js';
import { RtcError } from '../../utils/helpers/errors.js';

export const ENVELOPE_VERSION = 2;
/** Highest kid an envelope carries (kids are 32-bit on the wire). */
export const MAX_KID = 0xffff_ffff;
/** AES-128 sender keys; also meets the SFrame 16-byte minimum. */
export const SENDER_KEY_BYTES = 16;
export const ENVELOPE_IV_BYTES = 12;
const GCM_TAG_BYTES = 16;
/** Envelopes arrive from untrusted peers: bound what is parsed. */
const MAX_PAYLOAD_CHARS = 1024;
const MAX_PEER_ID_CHARS = 256;
const AAD_LABEL = utf8.encode('rtcstack-e2ee-v2');

export interface Envelope {
  v: typeof ENVELOPE_VERSION;
  kid: number;
  iv: string;
  ct: string;
}

/** A peer id is a non-empty string of at most 256 characters. */
export function assertPeerId(peerId: unknown): asserts peerId is string {
  if (
    typeof peerId !== 'string' ||
    peerId.length === 0 ||
    peerId.length > MAX_PEER_ID_CHARS
  )
    throw new RtcError('ERR_MALFORMED', 'peer id must be a non-empty string (max 256)');
}

/**
 * `label || len(from) || from || len(to) || to || kid`, lengths and kid as 4-byte big-endian,
 * ids as UTF-8. Length prefixes make the encoding injective for any ids.
 */
export function envelopeAad(
  from: string,
  to: string,
  kid: number,
): Uint8Array<ArrayBuffer> {
  const fromBytes = utf8.encode(from);
  const toBytes = utf8.encode(to);
  const out = new Uint8Array(AAD_LABEL.length + 12 + fromBytes.length + toBytes.length);
  const view = new DataView(out.buffer);
  let pos = 0;
  out.set(AAD_LABEL, pos);
  pos += AAD_LABEL.length;
  view.setUint32(pos, fromBytes.length);
  out.set(fromBytes, pos + 4);
  pos += 4 + fromBytes.length;
  view.setUint32(pos, toBytes.length);
  out.set(toBytes, pos + 4);
  pos += 4 + toBytes.length;
  view.setUint32(pos, kid);
  return out;
}

function isEnvelope(v: unknown): v is Envelope {
  if (typeof v !== 'object' || v === null) return false;
  const e = v as Record<string, unknown>;
  return (
    e.v === ENVELOPE_VERSION &&
    typeof e.kid === 'number' &&
    Number.isInteger(e.kid) &&
    e.kid >= 0 &&
    e.kid <= MAX_KID &&
    typeof e.iv === 'string' &&
    typeof e.ct === 'string'
  );
}

function decodeField(value: string, expectedBytes: number, what: string): Uint8Array {
  let bytes: Uint8Array;
  try {
    bytes = fromBase64(value);
  } catch {
    throw new RtcError('ERR_MALFORMED', `bad key envelope: ${what} is not base64`);
  }
  if (bytes.length !== expectedBytes)
    throw new RtcError(
      'ERR_MALFORMED',
      `bad key envelope: ${what} must be ${expectedBytes} bytes`,
    );
  return bytes;
}

/** Decodes the public key a peer announced (base64 of 32 raw bytes). */
export function decodePublicKey(publicKeyB64: string): Uint8Array {
  if (typeof publicKeyB64 !== 'string')
    throw new RtcError('ERR_MALFORMED', 'public key must be a base64 string');
  return decodeField(publicKeyB64, 32, 'public key');
}

/** Wraps `kid`, `iv` and `ct` as the JSON payload of an `e2ee-key` message. */
export function serializeEnvelope(env: Omit<Envelope, 'v'>): string {
  return JSON.stringify({ v: ENVELOPE_VERSION, ...env });
}

/** @throws {RtcError} `ERR_MALFORMED` for anything but a well-formed v2 envelope. */
export function parseEnvelope(payload: string): {
  kid: number;
  iv: Uint8Array;
  ct: Uint8Array;
} {
  if (typeof payload !== 'string' || payload.length > MAX_PAYLOAD_CHARS)
    throw new RtcError('ERR_MALFORMED', 'bad key envelope');
  let raw: unknown;
  try {
    raw = JSON.parse(payload);
  } catch {
    throw new RtcError('ERR_MALFORMED', 'bad key envelope');
  }
  if (!isEnvelope(raw)) throw new RtcError('ERR_MALFORMED', 'bad key envelope');
  return {
    kid: raw.kid,
    iv: decodeField(raw.iv, ENVELOPE_IV_BYTES, 'iv'),
    ct: decodeField(raw.ct, SENDER_KEY_BYTES + GCM_TAG_BYTES, 'ct'),
  };
}
