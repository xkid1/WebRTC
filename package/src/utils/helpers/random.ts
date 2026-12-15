import { toBase64 } from './bytes.js';

/** CSPRNG bytes from WebCrypto (browsers, workers, Node ≥ 20). */
export function randomBytes(n: number): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(n);
  // getRandomValues is capped at 65536 bytes per call.
  for (let off = 0; off < n; off += 65536)
    globalThis.crypto.getRandomValues(out.subarray(off, Math.min(n, off + 65536)));
  return out;
}

/** URL-safe random identifier (default 128 bits). */
export function randomId(bytes = 16): string {
  return toBase64(randomBytes(bytes))
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/, '');
}
