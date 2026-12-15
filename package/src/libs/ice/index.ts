/**
 * ICE helpers: candidate parsing (RFC 8839 grammar), RFC 8445 priorities,
 * ICE server validation, address privacy classification and TURN REST credentials.
 */
import type { IceServerConfig } from '../../types/index.js';
import { RtcError } from '../../utils/helpers/errors.js';

export type CandidateType = 'host' | 'srflx' | 'prflx' | 'relay';

export interface ParsedCandidate {
  foundation: string;
  component: number;
  protocol: 'udp' | 'tcp';
  priority: number;
  address: string;
  port: number;
  type: CandidateType;
  relatedAddress?: string;
  relatedPort?: number;
  tcpType?: 'active' | 'passive' | 'so';
}

const TYPE_PREF: Record<CandidateType, number> = {
  host: 126,
  prflx: 110,
  srflx: 100,
  relay: 0,
};

export function computePriority(
  type: CandidateType,
  localPreference = 65535,
  component = 1,
): number {
  return TYPE_PREF[type] * 2 ** 24 + localPreference * 2 ** 8 + (256 - component);
}

// ---------------------------------------------------------------- candidate parsing

/** Generous upper bound for one candidate line; real ones are < 300 bytes. */
const MAX_CANDIDATE_LENGTH = 2048;
/** `typ` keyword and its value follow the six positional fields; extensions start after. */
const REQUIRED_TOKEN_COUNT = 8;
const MAX_PORT = 65_535;
/** RFC 8839: component-id is 1..256. */
const MAX_COMPONENT = 256;
/** RFC 8839: priority is 1..(2^31 - 1); 0 is tolerated for lenient interop. */
const MAX_PRIORITY = 2 ** 31 - 1;
/** RFC 8839: foundation is 1*32 ice-char. */
const FOUNDATION_PATTERN = /^[A-Za-z0-9+/]{1,32}$/;
const DECIMAL_PATTERN = /^\d{1,10}$/;
/** Positions of the whitespace-separated tokens in a candidate line. */
const TOKEN = {
  foundation: 0,
  component: 1,
  transport: 2,
  priority: 3,
  address: 4,
  port: 5,
  typ: 6,
  type: 7,
} as const;

/** Parse a bounded decimal integer; rejects `''`, `'0x10'`, `'1e3'`, signs and NaN. */
function parseBoundedInt(text: string, field: string, min: number, max: number): number {
  const value = DECIMAL_PATTERN.test(text) ? Number(text) : Number.NaN;
  if (!Number.isInteger(value) || value < min || value > max)
    throw new RtcError('ERR_MALFORMED', `candidate: invalid ${field}`);
  return value;
}

function tokenizeCandidate(line: string): string[] {
  if (typeof (line as unknown) !== 'string')
    throw new RtcError('ERR_MALFORMED', 'candidate: not a string');
  if (line.length > MAX_CANDIDATE_LENGTH)
    throw new RtcError('ERR_MALFORMED', 'candidate: line too long');
  const tokens = line
    .trim()
    .replace(/^a=/, '')
    .replace(/^candidate:/, '')
    .split(/\s+/);
  if (tokens.length < REQUIRED_TOKEN_COUNT || tokens[TOKEN.typ] !== 'typ')
    throw new RtcError('ERR_MALFORMED', 'candidate: too few fields');
  return tokens;
}

// Error messages below never echo the untrusted token itself.
function parseTransport(text: string): 'udp' | 'tcp' {
  const protocol = text.toLowerCase();
  if (protocol !== 'udp' && protocol !== 'tcp')
    throw new RtcError('ERR_MALFORMED', 'candidate: unsupported transport');
  return protocol;
}

function parseCandidateType(text: string): CandidateType {
  // Object.hasOwn, not `in`: `in` also matches prototype keys such as "constructor".
  if (!Object.hasOwn(TYPE_PREF, text))
    throw new RtcError('ERR_MALFORMED', 'candidate: unsupported type');
  return text as CandidateType;
}

/** IPv4/IPv6 literal or hostname (mDNS included); brackets and zone ids are not candidate grammar. */
function parseHost(text: string, field: string): string {
  if (/[[\]%]/.test(text) || classifyAddress(text) === 'invalid')
    throw new RtcError('ERR_MALFORMED', `candidate: invalid ${field}`);
  return text;
}

function parseRequiredFields(tokens: readonly string[]): ParsedCandidate {
  const field = (index: number): string => tokens[index] ?? '';
  const foundation = field(TOKEN.foundation);
  if (!FOUNDATION_PATTERN.test(foundation))
    throw new RtcError('ERR_MALFORMED', 'candidate: invalid foundation');
  return {
    foundation,
    component: parseBoundedInt(field(TOKEN.component), 'component', 1, MAX_COMPONENT),
    protocol: parseTransport(field(TOKEN.transport)),
    priority: parseBoundedInt(field(TOKEN.priority), 'priority', 0, MAX_PRIORITY),
    address: parseHost(field(TOKEN.address), 'address'),
    port: parseBoundedInt(field(TOKEN.port), 'port', 0, MAX_PORT),
    type: parseCandidateType(field(TOKEN.type)),
  };
}

function isTcpType(value: string): value is 'active' | 'passive' | 'so' {
  return value === 'active' || value === 'passive' || value === 'so';
}

type CandidateExtensions = Pick<
  ParsedCandidate,
  'relatedAddress' | 'relatedPort' | 'tcpType'
>;

/** Read `raddr` / `rport` / `tcptype`; unknown extension attributes are ignored (RFC 8839). */
function parseExtensions(extensions: readonly string[]): CandidateExtensions {
  const out: CandidateExtensions = {};
  for (let i = 0; i + 1 < extensions.length; i += 2) {
    const key = extensions[i];
    const value = extensions[i + 1] ?? '';
    if (key === 'raddr') out.relatedAddress = parseHost(value, 'raddr');
    else if (key === 'rport')
      out.relatedPort = parseBoundedInt(value, 'rport', 0, MAX_PORT);
    else if (key === 'tcptype' && isTcpType(value)) out.tcpType = value;
  }
  return out;
}

/**
 * Parse an SDP candidate line (`a=candidate:` / `candidate:` prefix optional).
 * @throws RtcError `ERR_MALFORMED` on non-string input or any grammar or range violation.
 */
export function parseCandidate(line: string): ParsedCandidate {
  const tokens = tokenizeCandidate(line);
  return {
    ...parseRequiredFields(tokens),
    ...parseExtensions(tokens.slice(REQUIRED_TOKEN_COUNT)),
  };
}

// ---------------------------------------------------------------- address classification

/** Result of {@link classifyAddress}. */
export type AddressClass = 'private' | 'public' | 'invalid';

interface Ipv4Range {
  start: number;
  end: number;
}

/** One canonical IPv4 octet: no leading zeros (so no octal/hex ambiguity), bounded below. */
const CANONICAL_OCTET = /^(0|[1-9]\d{0,2})$/;
/** RFC 1123 labels; only the first label must start with an alphanumeric (as the candidate grammar needs). */
const FIRST_LABEL_PATTERN = /^[a-z0-9][a-z0-9-]{0,62}$/;
const LABEL_PATTERN = /^[a-z0-9-]{1,63}$/;
/** A purely numeric or `0x` last label means "IPv4 in some other notation", never a hostname. */
const NUMERIC_LABEL = /^(\d+|0x[0-9a-f]*)$/i;
const ZONE_PATTERN = /^[a-z0-9._~-]+$/;
const HEX_GROUP_PATTERN = /^[0-9a-f]{1,4}$/;
const MAX_HOST_LENGTH = 253;
const IPV6_GROUP_COUNT = 8;
const IPV4_MAPPED_PREFIX = 0xffff;
const NAT64_PREFIX = [0x64, 0xff9b] as const;
const SIX_TO_FOUR_PREFIX = 0x2002;

function ipv4Range(network: string, prefix: number): Ipv4Range {
  const start = parseIpv4(network);
  // invariant: only called with the literals in the table below.
  if (start === null) throw new Error(`invalid built-in IPv4 range ${network}`);
  return { start, end: start + 2 ** (32 - prefix) - 1 };
}

/** Non-public IPv4 space, precomputed as numeric ranges at module load. */
const NON_PUBLIC_IPV4: readonly Ipv4Range[] = (
  [
    ['0.0.0.0', 8], // "this network" (RFC 1122), includes the unspecified address
    ['10.0.0.0', 8], // RFC 1918
    ['100.64.0.0', 10], // CGNAT (RFC 6598)
    ['127.0.0.0', 8], // loopback
    ['169.254.0.0', 16], // link-local
    ['172.16.0.0', 12], // RFC 1918
    ['192.0.0.0', 24], // IETF protocol assignments (RFC 6890)
    ['192.168.0.0', 16], // RFC 1918
    ['198.18.0.0', 15], // benchmarking (RFC 2544)
    ['224.0.0.0', 4], // multicast
    ['240.0.0.0', 4], // reserved, includes 255.255.255.255 broadcast
  ] as const
).map(([network, prefix]) => ipv4Range(network, prefix));

interface Ipv6Prefix {
  mask: number;
  value: number;
}

/** Non-public IPv6 prefixes, matched against the first 16-bit group. */
const NON_PUBLIC_IPV6: readonly Ipv6Prefix[] = [
  { mask: 0xfe00, value: 0xfc00 }, // fc00::/7 unique local (RFC 4193)
  { mask: 0xffc0, value: 0xfe80 }, // fe80::/10 link-local
  { mask: 0xffc0, value: 0xfec0 }, // fec0::/10 deprecated site-local
  { mask: 0xff00, value: 0xff00 }, // ff00::/8 multicast
];

/** Canonical dotted-quad IPv4 to an unsigned 32-bit integer; `null` for anything else. */
function parseIpv4(text: string): number | null {
  const octets = text.split('.');
  if (octets.length !== 4) return null;
  let value = 0;
  for (const octetText of octets) {
    if (!CANONICAL_OCTET.test(octetText) || Number(octetText) > 255) return null;
    value = value * 256 + Number(octetText);
  }
  return value;
}

function isNonPublicIpv4(ip: number): boolean {
  return NON_PUBLIC_IPV4.some((range) => ip >= range.start && ip <= range.end);
}

/** Parse one `::`-free section into 16-bit groups; an IPv4 tail counts as two groups. */
function parseIpv6Groups(section: string, allowIpv4Tail: boolean): number[] | null {
  if (section === '') return [];
  const parts = section.split(':');
  const groups: number[] = [];
  for (const [index, part] of parts.entries()) {
    if (part.includes('.')) {
      const v4 = allowIpv4Tail && index === parts.length - 1 ? parseIpv4(part) : null;
      if (v4 === null) return null;
      groups.push(Math.floor(v4 / 65_536), v4 % 65_536);
    } else if (HEX_GROUP_PATTERN.test(part)) {
      groups.push(Number.parseInt(part, 16));
    } else {
      return null;
    }
  }
  return groups;
}

/** Remove an optional `[...]` wrapper and `%zone`; `null` when the zone is malformed. */
function stripIpv6Decoration(text: string): string | null {
  const inner = text.startsWith('[') && text.endsWith(']') ? text.slice(1, -1) : text;
  const [address = '', zone, ...extra] = inner.split('%');
  const zoneOk = zone === undefined || ZONE_PATTERN.test(zone);
  return zoneOk && extra.length === 0 ? address : null;
}

/** Parse an IPv6 literal into eight 16-bit groups; `null` when malformed. */
function parseIpv6(text: string): number[] | null {
  const bare = stripIpv6Decoration(text);
  if (bare === null) return null;
  const halves = bare.split('::');
  if (halves.length > 2) return null;
  const [head = '', tail] = halves;
  if (tail === undefined) {
    const groups = parseIpv6Groups(head, true);
    return groups?.length === IPV6_GROUP_COUNT ? groups : null;
  }
  const front = parseIpv6Groups(head, false);
  const back = parseIpv6Groups(tail, true);
  if (!front || !back || front.length + back.length >= IPV6_GROUP_COUNT) return null;
  const gap = new Array<number>(IPV6_GROUP_COUNT - front.length - back.length).fill(0);
  return [...front, ...gap, ...back];
}

const isZero = (groups: readonly number[]): boolean => groups.every((g) => g === 0);
const lowIpv4 = (groups: readonly number[]): number =>
  (groups[6] ?? 0) * 65_536 + (groups[7] ?? 0);

type EmbeddedIpv4Rule = (groups: readonly number[]) => number | null;

/** IPv6 forms that carry an IPv4 address; the embedded address is checked against the IPv4 table. */
const EMBEDDED_IPV4_RULES: readonly EmbeddedIpv4Rule[] = [
  // ::/96 IPv4-compatible (deprecated); also covers `::` and `::1`
  (g) => (isZero(g.slice(0, 6)) ? lowIpv4(g) : null),
  // ::ffff:0:0/96 IPv4-mapped
  (g) => (isZero(g.slice(0, 5)) && g[5] === IPV4_MAPPED_PREFIX ? lowIpv4(g) : null),
  // ::ffff:0:0:0/96 SIIT IPv4-translated (RFC 2765)
  (g) =>
    isZero(g.slice(0, 4)) && g[4] === IPV4_MAPPED_PREFIX && g[5] === 0
      ? lowIpv4(g)
      : null,
  // 64:ff9b::/96 NAT64 (RFC 6052)
  (g) =>
    g[0] === NAT64_PREFIX[0] && g[1] === NAT64_PREFIX[1] && isZero(g.slice(2, 6))
      ? lowIpv4(g)
      : null,
  // 2002::/16 6to4 (RFC 3056): the IPv4 address sits in bits 16..47
  (g) => (g[0] === SIX_TO_FOUR_PREFIX ? (g[1] ?? 0) * 65_536 + (g[2] ?? 0) : null),
];

function embeddedIpv4(groups: readonly number[]): number | null {
  for (const rule of EMBEDDED_IPV4_RULES) {
    const ip = rule(groups);
    if (ip !== null) return ip;
  }
  return null;
}

function isNonPublicIpv6(groups: readonly number[]): boolean {
  const embedded = embeddedIpv4(groups);
  if (embedded !== null && isNonPublicIpv4(embedded)) return true;
  const first = groups[0] ?? 0;
  return NON_PUBLIC_IPV6.some(({ mask, value }) => (first & mask) === value);
}

function classifyIpv6(text: string): AddressClass {
  const groups = parseIpv6(text);
  if (groups === null) return 'invalid';
  return isNonPublicIpv6(groups) ? 'private' : 'public';
}

/** Hostnames: only mDNS (`*.local`, RFC 6762) and `localhost` are known to be LAN-scoped. */
function isPrivateHostname(name: string): boolean {
  return name === 'localhost' || name.endsWith('.localhost') || name.endsWith('.local');
}

/** Hostname syntax without a regex over the whole string (no backtracking risk). */
function isValidHostname(name: string): boolean {
  const [first = '', ...rest] = name.split('.');
  return FIRST_LABEL_PATTERN.test(first) && rest.every((l) => LABEL_PATTERN.test(l));
}

function classifyHostname(text: string): AddressClass {
  const name = text.endsWith('.') ? text.slice(0, -1) : text;
  if (!isValidHostname(name)) return 'invalid';
  if (NUMERIC_LABEL.test(name.slice(name.lastIndexOf('.') + 1))) return 'invalid';
  return isPrivateHostname(name) ? 'private' : 'public';
}

/**
 * Classify an address string taken from a candidate or config. Looks at the text only:
 * it does no DNS resolution and is not a complete SSRF denylist (coturn's
 * `denied-peer-ip` rules are still required on the relay).
 *
 * - `'private'`: loopback, unspecified, link-local, RFC 1918 / 6598 / 4193 / 2544,
 *   multicast and reserved IPv4 and IPv6 space, IPv6 forms embedding such an IPv4
 *   (compatible, mapped, SIIT, NAT64, 6to4), `*.local` (mDNS) and `localhost` names.
 * - `'public'`: a valid literal outside those ranges, or a hostname that is not known
 *   to be LAN-scoped (names are not resolved, so this means "not known private").
 * - `'invalid'`: anything that is not a canonical IPv4 dotted quad (no leading zeros,
 *   octets <= 255), a well-formed IPv6 literal (optional `[ ]` and `%zone`) or an
 *   RFC 1123 hostname. This includes integer, short (`10.1`), hex (`0x0a.0.0.1`),
 *   zero-padded (`010.0.0.1`), trailing-dot IPv4 and `host:port` forms, which parsers
 *   disagree on and attackers use to bypass filters.
 */
export function classifyAddress(address: string): AddressClass {
  if (typeof (address as unknown) !== 'string') return 'invalid';
  const a = address.toLowerCase();
  if (a.length === 0 || a.length > MAX_HOST_LENGTH) return 'invalid';
  if (a.includes(':') || a.startsWith('[')) return classifyIpv6(a);
  const ip = parseIpv4(a);
  if (ip === null) return classifyHostname(a);
  return isNonPublicIpv4(ip) ? 'private' : 'public';
}

/**
 * Fail-closed privacy predicate: true unless {@link classifyAddress} says `'public'`,
 * so invalid or non-canonical literals count as private (not safe to expose or relay to).
 * Hostnames such as `fdroid.org` are `'public'` (not known private); see
 * `classifyAddress` for the full policy and its limits.
 */
export function isPrivateAddress(address: string): boolean {
  return classifyAddress(address) !== 'public';
}

// ---------------------------------------------------------------- ICE servers

/**
 * Validate ICE server URLs (RFC 7064/7065). TURN entries must carry
 * credentials; `turns:` (TLS) is preferred in restrictive networks.
 */
export function validateIceServers(
  servers: readonly IceServerConfig[],
): IceServerConfig[] {
  for (const s of servers) {
    const urls = Array.isArray(s.urls) ? s.urls : [s.urls];
    if (urls.length === 0)
      throw new RtcError('ERR_MALFORMED', 'iceServers entry without urls');
    for (const u of urls) {
      if (!/^(stun|stuns|turn|turns):[^\s]+$/i.test(u))
        throw new RtcError('ERR_MALFORMED', `invalid ICE server URL "${u}"`);
      if (/^turns?:/i.test(u) && (!s.username || !s.credential))
        throw new RtcError(
          'ERR_MALFORMED',
          `TURN server "${u}" requires username and credential`,
        );
    }
  }
  return servers.map((s) => ({ ...s }));
}

// ---------------------------------------------------------------- TURN REST credentials

/** Hard upper bound for credential lifetime; prefer <= 24 h (see `turnRestCredentials`). */
export const MAX_TURN_TTL_SECONDS = 7 * 24 * 60 * 60;
const MIN_TURN_SECRET_BYTES = 32;
const MAX_TURN_USERNAME_BYTES = 512;
/** No `:` (it separates expiry from user), no controls, whitespace or bidi characters. */
const TURN_USER_ID_PATTERN = /^[A-Za-z0-9._@-]{1,128}$/;

function assertTurnSecret(sharedSecret: string, enc: TextEncoder): void {
  // Messages never include the secret.
  if (typeof (sharedSecret as unknown) !== 'string')
    throw new RtcError('ERR_MALFORMED', 'TURN shared secret must be a string');
  if (enc.encode(sharedSecret).length < MIN_TURN_SECRET_BYTES)
    throw new RtcError(
      'ERR_MALFORMED',
      `TURN shared secret must be at least ${MIN_TURN_SECRET_BYTES} bytes`,
    );
}

function assertTurnUserId(userId: string): void {
  if (typeof (userId as unknown) !== 'string' || !TURN_USER_ID_PATTERN.test(userId))
    throw new RtcError(
      'ERR_MALFORMED',
      'TURN userId must match [A-Za-z0-9._@-] and be 1..128 characters',
    );
}

function assertTurnTtl(ttlSeconds: number): void {
  const isValid =
    Number.isSafeInteger(ttlSeconds) &&
    ttlSeconds >= 1 &&
    ttlSeconds <= MAX_TURN_TTL_SECONDS;
  if (!isValid)
    throw new RtcError(
      'ERR_MALFORMED',
      `TURN ttlSeconds must be an integer in 1..${MAX_TURN_TTL_SECONDS}`,
    );
}

function toBase64(bytes: Uint8Array): string {
  let binary = '';
  for (const b of bytes) binary += String.fromCharCode(b);
  return btoa(binary);
}

/**
 * Short-lived TURN REST credentials (draft-uberti-behave-turn-rest), computed server-side.
 *
 * SERVER ONLY: `sharedSecret` must never reach a browser or any client bundle. Call this
 * from an authenticated, rate-limited backend endpoint and hand clients only the result.
 *
 * Secret: at least 32 bytes of CSPRNG output, e.g. `openssl rand -base64 32`, loaded
 * from the environment or a secret manager and identical to coturn's
 * `static-auth-secret`. Rotate it periodically.
 *
 * HMAC-SHA1 is deliberate and must not be "upgraded": coturn's `use-auth-secret`
 * mode (TURN REST API) verifies `base64(HMAC-SHA1(secret, username))`, so any other
 * hash makes every credential fail. Here HMAC-SHA1 is used as a MAC over a short
 * expiring username, not for collision resistance, and the secret stays server-side.
 * The secret is never logged or included in error messages.
 *
 * @param userId 1..128 characters from `[A-Za-z0-9._@-]` (no `:`).
 * @param ttlSeconds integer lifetime in 1..{@link MAX_TURN_TTL_SECONDS}; prefer 24 h
 *   (86400) or less. Default 3600.
 * @throws RtcError `ERR_MALFORMED` for a short secret, invalid `userId` or bad TTL;
 *   `ERR_UNSUPPORTED` when WebCrypto is unavailable.
 */
export async function turnRestCredentials(
  sharedSecret: string,
  userId: string,
  ttlSeconds = 3600,
): Promise<{ username: string; credential: string }> {
  const enc = new TextEncoder();
  assertTurnSecret(sharedSecret, enc);
  assertTurnUserId(userId);
  assertTurnTtl(ttlSeconds);
  const subtle = (globalThis as { crypto?: Crypto }).crypto?.subtle;
  if (!subtle)
    throw new RtcError('ERR_UNSUPPORTED', 'WebCrypto (crypto.subtle) is unavailable');
  const username = `${Math.floor(Date.now() / 1000) + ttlSeconds}:${userId}`;
  // Defence in depth: coturn limits usernames; unreachable with the userId pattern above.
  if (enc.encode(username).length > MAX_TURN_USERNAME_BYTES)
    throw new RtcError('ERR_MALFORMED', 'TURN username is too long');
  const key = await subtle.importKey(
    'raw',
    enc.encode(sharedSecret),
    { name: 'HMAC', hash: 'SHA-1' },
    false,
    ['sign'],
  );
  const mac = new Uint8Array(await subtle.sign('HMAC', key, enc.encode(username)));
  return { username, credential: toBase64(mac) };
}
