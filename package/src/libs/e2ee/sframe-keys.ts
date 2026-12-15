/**
 * SFrame key schedule, key fingerprints and the WebCrypto helpers shared by the e2ee modules
 * (internal: not re-exported from the package; `sframe.ts` is the public surface).
 */
import { concatBytes, utf8 } from '../../utils/helpers/bytes.js';
import { RtcError } from '../../utils/helpers/errors.js';

/** AES_128_GCM_SHA256_128 (RFC 9605 §4.5): the default, interoperable with the Rust core. */
export const CIPHER_SUITE = 0x0004;
/**
 * AES_256_GCM_SHA512_128 (RFC 9605 §4.5). Opt-in: the Rust core only implements
 * {@link CIPHER_SUITE}, so both ends of a call must be this library.
 */
export const CIPHER_SUITE_AES256 = 0x0005;

/** Cipher suites this implementation can run. */
export type SframeCipherSuite = typeof CIPHER_SUITE | typeof CIPHER_SUITE_AES256;

/** Nonce length (`Nn`) of every supported suite. */
export const NN = 12;

interface SuiteParams {
  /** AES key length (`Nk`) in bytes. */
  keyBytes: number;
  /** HKDF hash (`Nh` follows from it). */
  hash: 'SHA-256' | 'SHA-512';
  /** Shortest accepted base key: the AES key size, so a short key cannot cap the strength. */
  minBaseKeyBytes: number;
}

const SUITES: Readonly<Record<SframeCipherSuite, SuiteParams>> = {
  [CIPHER_SUITE]: { keyBytes: 16, hash: 'SHA-256', minBaseKeyBytes: 16 },
  [CIPHER_SUITE_AES256]: { keyBytes: 32, hash: 'SHA-512', minBaseKeyBytes: 32 },
};

const FINGERPRINT_LABEL = utf8.encode('rtcstack sframe key fingerprint v1');

/** @throws {RtcError} `ERR_UNSUPPORTED` for a suite id this implementation does not run. */
export function suiteParams(suite: number): SuiteParams {
  const params = (SUITES as Partial<Record<number, SuiteParams>>)[suite];
  if (!params)
    throw new RtcError('ERR_UNSUPPORTED', `SFrame cipher suite 0x${suite.toString(16)}`);
  return params;
}

/** The realm's `SubtleCrypto`; the one accessor every e2ee module uses. */
export const subtle = (): SubtleCrypto => {
  // Absent in insecure (http:) browser contexts despite what the DOM types say.
  // eslint-disable-next-line @typescript-eslint/no-unnecessary-condition
  const s = globalThis.crypto?.subtle as SubtleCrypto | undefined;
  if (!s)
    throw new RtcError(
      'ERR_UNSUPPORTED',
      'WebCrypto SubtleCrypto is unavailable (secure context required)',
    );
  return s;
};

/**
 * `b` as a WebCrypto `BufferSource` without copying when it is backed by a plain
 * `ArrayBuffer`; a `SharedArrayBuffer`-backed (or cross-realm) view is copied because
 * WebCrypto rejects it. WebCrypto snapshots its inputs, so the result is only ever read.
 *
 * Never use this where the result is wiped afterwards: it may alias the caller's bytes.
 */
export function asArrayBufferView(b: Uint8Array): Uint8Array<ArrayBuffer> {
  return b.buffer instanceof ArrayBuffer ? (b as Uint8Array<ArrayBuffer>) : copyBytes(b);
}

/** A fresh `ArrayBuffer`-backed copy that the caller owns (and may wipe). */
export function copyBytes(b: Uint8Array): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(new ArrayBuffer(b.length));
  out.set(b);
  return out;
}

export function u64be(v: bigint): Uint8Array<ArrayBuffer> {
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigUint64(0, v);
  return b;
}

export interface KeyMaterial {
  key: CryptoKey;
  salt: Uint8Array<ArrayBuffer>;
  /**
   * `SHA-256(label || kid as 8-byte big-endian || derived key || salt)`, byte-for-byte the Rust
   * core's fingerprint: identifies a `(kid, baseKey)` without keeping the key.
   */
  fingerprint: Uint8Array;
}

async function fingerprintOf(
  kid: bigint,
  keyBytes: Uint8Array,
  salt: Uint8Array,
): Promise<Uint8Array> {
  const input = concatBytes(FINGERPRINT_LABEL, u64be(kid), keyBytes, salt);
  try {
    return new Uint8Array(await subtle().digest('SHA-256', asArrayBufferView(input)));
  } finally {
    input.fill(0);
  }
}

async function importBaseKey(baseKey: Uint8Array): Promise<CryptoKey> {
  const raw = copyBytes(baseKey);
  try {
    return await subtle().importKey('raw', raw, 'HKDF', false, ['deriveBits']);
  } finally {
    raw.fill(0);
  }
}

/**
 * RFC 9605 §4.4.2 key schedule plus the key fingerprint. Raw key copies are wiped.
 * The suite only changes the HKDF hash and the AES key length; its id is part of the HKDF info.
 */
export async function deriveKeyMaterial(
  baseKey: Uint8Array,
  kid: bigint,
  suite: SframeCipherSuite = CIPHER_SUITE,
): Promise<KeyMaterial> {
  const { keyBytes: nk, hash } = suiteParams(suite);
  const s = subtle();
  const ikm = await importBaseKey(baseKey);
  const suffix = concatBytes(u64be(kid), new Uint8Array([suite >> 8, suite & 0xff]));
  const hkdf = (label: string): HkdfParams => ({
    name: 'HKDF',
    hash,
    salt: new Uint8Array(0),
    info: asArrayBufferView(concatBytes(utf8.encode(label), suffix)),
  });
  const keyBytes = new Uint8Array(
    await s.deriveBits(hkdf('SFrame 1.0 Secret key '), ikm, nk * 8),
  );
  try {
    const salt = new Uint8Array(
      await s.deriveBits(hkdf('SFrame 1.0 Secret salt '), ikm, NN * 8),
    );
    const key = await s.importKey('raw', keyBytes, { name: 'AES-GCM' }, false, [
      'encrypt',
      'decrypt',
    ]);
    return { key, salt, fingerprint: await fingerprintOf(kid, keyBytes, salt) };
  } finally {
    keyBytes.fill(0);
  }
}
