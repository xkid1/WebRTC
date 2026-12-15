/**
 * X25519 identity keys, pairwise secrets, key ratchet and safety numbers —
 * same derivations as `rust/src/libs/e2ee/keys.rs`.
 */
import {
  compareBytes,
  concatBytes,
  constantTimeEqual,
  utf8,
} from '../../utils/helpers/bytes.js';
import { RtcError } from '../../utils/helpers/errors.js';
import { asArrayBufferView, subtle } from './sframe-keys.js';

const PAIRWISE_SALT = utf8.encode('rtcstack e2ee v1 pairwise');
const RATCHET_INFO = utf8.encode('rtcstack e2ee v1 ratchet');
const SAFETY_PREFIX = utf8.encode('rtcstack safety number v1');
const X25519_KEY_BYTES = 32;
const SAFETY_GROUPS = 12;
const SAFETY_GROUP_BITS = 20;
/** u-coordinate of the X25519 base point (RFC 7748 §4.1). */
const X25519_BASE_POINT = Uint8Array.from({ length: X25519_KEY_BYTES }, (_, i) =>
  i === 0 ? 9 : 0,
);
/** DER prefix of a PKCS#8 X25519 private key (RFC 8410). */
const PKCS8_X25519 = new Uint8Array([
  0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x04, 0x22,
  0x04, 0x20,
]);

export interface IdentityKeyPair {
  privateKey: CryptoKey;
  /** Raw 32-byte public key. */
  publicKey: Uint8Array;
}

/** Generate a non-extractable X25519 identity. */
export async function generateIdentity(): Promise<IdentityKeyPair> {
  const kp = await subtle().generateKey({ name: 'X25519' }, false, ['deriveBits']);
  return {
    privateKey: kp.privateKey,
    publicKey: new Uint8Array(await subtle().exportKey('raw', kp.publicKey)),
  };
}

/**
 * Deterministic identity from a 32-byte seed (tests / key backup). The private key is imported
 * non-extractable: the public key is `X25519(seed, 9)`, computed by WebCrypto itself against the
 * base point, so the private key never has to be exportable.
 */
export async function identityFromSeed(seed: Uint8Array): Promise<IdentityKeyPair> {
  if (seed.length !== X25519_KEY_BYTES)
    throw new RtcError('ERR_MALFORMED', 'seed must be 32 bytes');
  const s = subtle();
  const pkcs8 = new Uint8Array(PKCS8_X25519.length + X25519_KEY_BYTES);
  pkcs8.set(PKCS8_X25519);
  pkcs8.set(seed, PKCS8_X25519.length);
  try {
    const privateKey = await s.importKey('pkcs8', pkcs8, { name: 'X25519' }, false, [
      'deriveBits',
    ]);
    const base = await s.importKey(
      'raw',
      X25519_BASE_POINT,
      { name: 'X25519' },
      false,
      [],
    );
    const publicKey = new Uint8Array(
      await s.deriveBits({ name: 'X25519', public: base }, privateKey, 256),
    );
    return { privateKey, publicKey };
  } finally {
    pkcs8.fill(0);
  }
}

async function hkdf(
  ikm: Uint8Array,
  salt: Uint8Array,
  info: Uint8Array,
  bytes: number,
): Promise<Uint8Array> {
  const s = subtle();
  const key = await s.importKey('raw', asArrayBufferView(ikm), 'HKDF', false, [
    'deriveBits',
  ]);
  return new Uint8Array(
    await s.deriveBits(
      {
        name: 'HKDF',
        hash: 'SHA-256',
        salt: asArrayBufferView(salt),
        info: asArrayBufferView(info),
      },
      key,
      bytes * 8,
    ),
  );
}

/** Symmetric 32-byte secret for two identities (rejects low-order points). */
export async function derivePairwiseSecret(
  me: IdentityKeyPair,
  theirPublic: Uint8Array,
): Promise<Uint8Array> {
  if (theirPublic.length !== X25519_KEY_BYTES)
    throw new RtcError('ERR_MALFORMED', 'public key must be 32 bytes');
  const s = subtle();
  const peer = await s.importKey(
    'raw',
    asArrayBufferView(theirPublic),
    { name: 'X25519' },
    false,
    [],
  );
  let shared: Uint8Array;
  try {
    shared = new Uint8Array(
      await s.deriveBits({ name: 'X25519', public: peer }, me.privateKey, 256),
    );
  } catch {
    throw new RtcError('ERR_AUTH', 'X25519 agreement failed (low-order key?)');
  }
  try {
    if (constantTimeEqual(shared, new Uint8Array(X25519_KEY_BYTES)))
      throw new RtcError('ERR_AUTH', 'low-order X25519 public key');
    const [lo, hi] =
      compareBytes(me.publicKey, theirPublic) <= 0
        ? [me.publicKey, theirPublic]
        : [theirPublic, me.publicKey];
    return await hkdf(shared, PAIRWISE_SALT, concatBytes(lo, hi), 32);
  } finally {
    shared.fill(0);
  }
}

/** One-way ratchet of a base key. */
export function ratchet(baseKey: Uint8Array): Promise<Uint8Array> {
  return hkdf(baseKey, new Uint8Array(0), RATCHET_INFO, 16);
}

/** 12 groups of 5 digits; compare out-of-band to detect a MITM signaling server. */
export async function safetyNumber(a: Uint8Array, b: Uint8Array): Promise<string> {
  const [lo, hi] = compareBytes(a, b) <= 0 ? [a, b] : [b, a];
  const digest = new Uint8Array(
    await subtle().digest(
      'SHA-256',
      asArrayBufferView(concatBytes(SAFETY_PREFIX, lo, hi)),
    ),
  );
  const groups: string[] = [];
  for (let g = 0; g < SAFETY_GROUPS; g++)
    groups.push(String(digitGroup(digest, g) % 100_000).padStart(5, '0'));
  return groups.join(' ');
}

/** Bits `[g * 20, g * 20 + 20)` of the digest, big-endian (a group starts on a nibble). */
function digitGroup(digest: Uint8Array, group: number): number {
  const bit = group * SAFETY_GROUP_BITS;
  const at = bit >> 3;
  const window =
    ((digest[at] ?? 0) << 16) | ((digest[at + 1] ?? 0) << 8) | (digest[at + 2] ?? 0);
  return (window >> (4 - (bit & 7))) & 0xf_ffff;
}
