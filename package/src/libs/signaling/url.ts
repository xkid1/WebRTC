/**
 * Transport policy for the signaling URL. The URL (and the join token sent
 * over it) must not travel in cleartext, so only `wss:` is accepted, plus
 * `ws:` to loopback hosts for local development.
 */
import { RtcError } from '../../utils/helpers/errors.js';

const LOOPBACK_HOSTS: ReadonlySet<string> = new Set([
  'localhost',
  '127.0.0.1',
  '[::1]',
  '::1',
]);

/** Close codes after which retrying cannot help: 1008 (policy) and 4000-4099 (app rejections). */
export function isFatalCloseCode(code: number): boolean {
  return code === 1008 || (code >= 4000 && code < 4100);
}

/**
 * Validate `rawUrl` and return its host (never the full URL: the query string
 * may carry credentials and must stay out of error messages and logs).
 *
 * @throws RtcError `ERR_MALFORMED` for an unparsable or non-WebSocket URL,
 *   `ERR_UNSUPPORTED` for cleartext `ws:` to a non-loopback host unless
 *   `allowInsecure` is set.
 */
export function assertSignalingUrl(rawUrl: string, allowInsecure: boolean): string {
  let url: URL;
  try {
    url = new URL(rawUrl);
  } catch {
    throw new RtcError('ERR_MALFORMED', 'signaling url is not a valid URL');
  }
  if (url.protocol === 'wss:') return url.host;
  if (url.protocol !== 'ws:')
    throw new RtcError(
      'ERR_MALFORMED',
      'signaling url must use wss: (or ws: on loopback)',
    );
  if (!allowInsecure && !LOOPBACK_HOSTS.has(url.hostname))
    throw new RtcError(
      'ERR_UNSUPPORTED',
      'refusing cleartext ws: signaling to a non-loopback host; use wss: or set allowInsecure',
    );
  return url.host;
}
