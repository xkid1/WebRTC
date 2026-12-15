import { afterEach, describe, expect, it, vi } from 'vitest';

import {
  classifyAddress,
  computePriority,
  isPrivateAddress,
  MAX_TURN_TTL_SECONDS,
  parseCandidate,
  turnRestCredentials,
  validateIceServers,
} from '../src/libs/ice/index.js';

const BASE = 'candidate:842163049 1 udp 1677729535 198.51.100.7 61021 typ';

describe('parseCandidate', () => {
  it('parses a srflx candidate with related address', () => {
    expect(
      parseCandidate(`${BASE} srflx raddr 10.0.0.2 rport 61021 generation 0`),
    ).toEqual({
      foundation: '842163049',
      component: 1,
      protocol: 'udp',
      priority: 1_677_729_535,
      address: '198.51.100.7',
      port: 61_021,
      type: 'srflx',
      relatedAddress: '10.0.0.2',
      relatedPort: 61_021,
    });
  });

  it.each(['host', 'srflx', 'prflx', 'relay'] as const)('accepts type %s', (type) => {
    expect(parseCandidate(`${BASE} ${type}`).type).toBe(type);
  });

  it('parses relay and prflx candidates with related fields', () => {
    expect(parseCandidate(`${BASE} relay raddr 203.0.113.9 rport 4000`)).toMatchObject({
      type: 'relay',
      relatedAddress: '203.0.113.9',
      relatedPort: 4000,
    });
    expect(parseCandidate(`${BASE} prflx raddr 192.168.1.5 rport 9`)).toMatchObject({
      type: 'prflx',
      relatedPort: 9,
    });
  });

  it('accepts the a= prefix, mixed-case transport and tcptype', () => {
    const c = parseCandidate('a=candidate:1 1 TCP 1 1.2.3.4 9 typ host tcptype passive');
    expect(c).toMatchObject({ protocol: 'tcp', tcpType: 'passive' });
  });

  it.each([
    ['mDNS name', '3b2b3a56-1d6e-4c0e-8c1e-5f7e6c9d0a11.local'],
    ['IPv6 literal', '2001:db8::1'],
    ['hostname', 'turn.example.org'],
  ])('accepts a %s as address', (_name, address) => {
    const line = `candidate:1 1 udp 2113937151 ${address} 54321 typ host`;
    expect(parseCandidate(line).address).toBe(address);
  });

  it('ignores unknown extensions and invalid tcptype values', () => {
    const c = parseCandidate(`${BASE} host network-id 3 tcptype bogus`);
    expect(c.tcpType).toBeUndefined();
    expect('relatedPort' in c).toBe(false);
  });

  it.each(['constructor', 'toString', '__proto__', 'hasOwnProperty', 'HOST'])(
    'rejects candidate type %j without echoing it',
    (type) => {
      const err = catchSync(() =>
        parseCandidate(`candidate:1 1 udp 1 1.2.3.4 9 typ ${type}`),
      );
      expect(err).toMatchObject({ code: 'ERR_MALFORMED' });
      expect((err as Error).message).not.toContain(type);
    },
  );

  it('does not echo an unsupported transport', () => {
    const err = catchSync(() =>
      parseCandidate('candidate:1 1 EVIL-TOKEN 1 1.2.3.4 9 typ host'),
    );
    expect((err as Error).message).not.toContain('EVIL');
  });

  it.each([null, undefined, 42, {}, ['candidate:1 1 udp 1 1.2.3.4 9 typ host']])(
    'rejects non-string input %j with ERR_MALFORMED',
    (input) => {
      const err = catchSync(() => parseCandidate(input as never));
      expect(err).toMatchObject({ code: 'ERR_MALFORMED' });
    },
  );

  it.each([
    ['transport', 'candidate:1 1 sctp 1 1.2.3.4 9 typ host'],
    ['invalid foundation chars', 'candidate:a!b 1 udp 1 1.2.3.4 9 typ host'],
    ['NaN component', 'candidate:1 x udp 1 1.2.3.4 9 typ host'],
    ['zero component', 'candidate:1 0 udp 1 1.2.3.4 9 typ host'],
    ['component too large', 'candidate:1 257 udp 1 1.2.3.4 9 typ host'],
    ['NaN priority', 'candidate:1 1 udp NaN 1.2.3.4 9 typ host'],
    ['negative priority', 'candidate:1 1 udp -5 1.2.3.4 9 typ host'],
    ['hex priority', 'candidate:1 1 udp 0x10 1.2.3.4 9 typ host'],
    ['exponent priority', 'candidate:1 1 udp 1e3 1.2.3.4 9 typ host'],
    ['priority too large', 'candidate:1 1 udp 2147483648 1.2.3.4 9 typ host'],
    ['NaN port', 'candidate:1 1 udp 1 1.2.3.4 abc typ host'],
    ['port too large', 'candidate:1 1 udp 1 1.2.3.4 99999 typ host'],
    ['negative port', 'candidate:1 1 udp 1 1.2.3.4 -1 typ host'],
    ['fractional port', 'candidate:1 1 udp 1 1.2.3.4 1.5 typ host'],
    ['NaN rport', `${BASE} srflx raddr 10.0.0.2 rport zz`],
    ['rport too large', `${BASE} srflx raddr 10.0.0.2 rport 70000`],
    ['non-canonical address', 'candidate:1 1 udp 1 010.0.0.1 9 typ host'],
    ['short address', 'candidate:1 1 udp 1 1.2.3 9 typ host'],
    ['bracketed address', 'candidate:1 1 udp 1 [::1] 9 typ host'],
    ['address with illegal chars', 'candidate:1 1 udp 1 bad_host! 9 typ host'],
    ['invalid raddr', `${BASE} srflx raddr 0x0a.0.0.1 rport 9`],
    ['raddr injection', `${BASE} srflx raddr a/../b rport 9`],
    ['missing typ keyword', 'candidate:1 1 udp 1 1.2.3.4 9 xxx host'],
    ['too few fields', 'candidate:1 1 udp 1 1.2.3.4'],
    ['empty line', ''],
    ['oversized line', `${BASE} host ${'x'.repeat(3000)}`],
  ])('rejects malformed input: %s', (_name, line) => {
    expect(() => parseCandidate(line)).toThrow(/candidate/);
  });
});

function catchSync(fn: () => unknown): unknown {
  try {
    fn();
  } catch (err) {
    return err;
  }
  return undefined;
}

describe('computePriority', () => {
  it('computes RFC 8445 priorities', () => {
    expect(computePriority('host')).toBe(2_130_706_431);
    expect(computePriority('relay')).toBeLessThan(computePriority('srflx'));
  });
});

const PRIVATE_ADDRESSES = [
  // IPv4 table edges
  '0.0.0.0',
  '0.1.2.3',
  '0.255.255.255',
  '10.1.2.3',
  '10.255.255.255',
  '100.64.0.1',
  '100.127.255.255',
  '127.0.0.1',
  '169.254.1.1',
  '172.16.0.1',
  '172.20.0.1',
  '172.31.255.255',
  '192.0.0.1',
  '192.0.0.255',
  '192.168.1.1',
  '198.18.0.1',
  '198.19.255.255',
  '224.0.0.1',
  '239.255.255.255',
  '240.0.0.1',
  '255.255.255.255',
  // IPv6 prefixes
  '::',
  '::1',
  '::2',
  'fc00::1',
  'fd00::1',
  'fdff:ffff::1',
  'fe80::1',
  'febf::1',
  'fe80::1%eth0',
  'fec0::1',
  'feff::1',
  'ff00::',
  'ff02::1',
  '[::1]',
  'FD00::1',
  'FE80::1',
  // embedded IPv4: compatible, mapped, SIIT, NAT64, 6to4
  '::10.0.0.1',
  '::a00:1',
  '::ffff:10.0.0.1',
  '::ffff:7f00:1',
  '::ffff:192.168.0.9',
  '::FFFF:10.0.0.1',
  '0:0:0:0:0:ffff:a00:1',
  '::ffff:0:10.0.0.1',
  '::ffff:0:a00:1',
  '64:ff9b::10.0.0.1',
  '64:ff9b::a00:1',
  '64:ff9b::7f00:1',
  '2002:a00:1::',
  '2002:c0a8:101::1',
  '2002:7f00:1::',
  // names
  'abc.local',
  'ABC.LOCAL',
  'host.local.',
  '3b2b3a56-1d6e-4c0e-8c1e-5f7e6c9d0a11.local',
  'localhost',
  'app.localhost',
];

const PUBLIC_ADDRESSES = [
  '8.8.8.8',
  '1.0.0.0',
  '172.15.255.255',
  '172.32.0.1',
  '100.63.255.255',
  '100.128.0.1',
  '191.255.255.255',
  '192.0.1.1',
  '198.17.255.255',
  '198.20.0.0',
  '223.255.255.255',
  '2001:db8::1',
  '2001:DB8::1',
  '2606:4700::1111',
  'fe00::1',
  '1:2:3:4:5:6:7::',
  '::8.8.8.8',
  '::808:808',
  '::ffff:8.8.8.8',
  '::ffff:0:808:808',
  '64:ff9b::8.8.8.8',
  '2002:808:808::1',
  // hostnames that merely start like an IPv6 prefix or contain "local"
  'fdroid.org',
  'fcdn.example',
  'fe80.example.com',
  'fd00',
  'local',
  'notlocal',
  'example.com',
  'example.com.',
  'xn--nxasmq6b.example',
];

const INVALID_ADDRESSES = [
  '',
  ' 10.0.0.1',
  '10.0.0.1 ',
  '256.1.1.1',
  '1.2.3',
  '1.2.3.4.5',
  '10.1',
  '127.1',
  '167772161', // integer form of 10.0.0.1
  '0x0a.0.0.1',
  '0x7f000001',
  '010.0.0.1',
  '0177.0.0.1',
  '00.0.0.0',
  '10.0.0.1.', // trailing dot
  '10.0.0.1:80',
  '[::1]:80',
  '1.2.3.4/8',
  '::ffff:256.0.0.1',
  '::ffff:010.0.0.1',
  ':::',
  '1::2::3',
  '1:2:3:4:5:6:7:8:9', // 9 groups
  '1:2:3:4:5:6:7:8::',
  '1:2:3:4:5:6:7',
  'g::1',
  '12345::1',
  '::1%',
  'fe80::1%bad zone',
  '.local',
  'a..b',
  '-x.example',
  'bad_name.example',
  'ünï.example',
  `${'a'.repeat(64)}.example`,
  'x'.repeat(254),
];

describe('classifyAddress / isPrivateAddress', () => {
  it.each(PRIVATE_ADDRESSES)('%s is private', (address) => {
    expect(classifyAddress(address)).toBe('private');
    expect(isPrivateAddress(address)).toBe(true);
  });

  it.each(PUBLIC_ADDRESSES)('%s is public', (address) => {
    expect(classifyAddress(address)).toBe('public');
    expect(isPrivateAddress(address)).toBe(false);
  });

  it.each(INVALID_ADDRESSES)('%j is invalid and fails closed', (address) => {
    expect(classifyAddress(address)).toBe('invalid');
    expect(isPrivateAddress(address)).toBe(true);
  });

  it.each([null, undefined, 42, {}])('treats non-string %j as invalid', (input) => {
    expect(classifyAddress(input as never)).toBe('invalid');
    expect(isPrivateAddress(input as never)).toBe(true);
  });
});

describe('validateIceServers', () => {
  it('accepts STUN and rejects bad URLs or TURN without credentials', () => {
    expect(validateIceServers([{ urls: 'stun:stun.example.org:3478' }])).toHaveLength(1);
    expect(() => validateIceServers([{ urls: 'turn:turn.example.org' }])).toThrow(
      /credential/,
    );
    expect(() => validateIceServers([{ urls: 'http://x' }])).toThrow();
  });
});

describe('turnRestCredentials', () => {
  const SECRET = 'test-secret-0123456789-abcdefghijkl'; // 35 bytes
  const LEAK_MARKER = 'LEAK-MARKER-xxxxxxxxxxxxxxxxxxxxxxxxxxxx'; // >= 32 bytes

  afterEach(() => {
    vi.useRealTimers();
  });

  it('creates an expiring username and a base64 HMAC-SHA1 credential', async () => {
    vi.useFakeTimers({ now: 1_700_000_000_000, toFake: ['Date'] });
    const { username, credential } = await turnRestCredentials(SECRET, 'alice', 60);
    expect(username).toBe('1700000060:alice');
    // Known answer: coturn `use-auth-secret` verifies base64(HMAC-SHA1(secret, username)).
    expect(credential).toBe('2XlSXUcZzv2KwtiVhyJiZNdD1A8=');
    expect((await turnRestCredentials(`${SECRET}x`, 'alice', 60)).credential).not.toBe(
      credential,
    );
  });

  it('exports the TTL ceiling and accepts it', async () => {
    expect(MAX_TURN_TTL_SECONDS).toBe(604_800);
    await expect(
      turnRestCredentials(SECRET, 'alice', MAX_TURN_TTL_SECONDS),
    ).resolves.toBeDefined();
  });

  it('accepts a 32-byte multi-byte secret and boundary user ids', async () => {
    await expect(turnRestCredentials('é'.repeat(16), 'alice')).resolves.toBeDefined();
    await expect(turnRestCredentials(SECRET, 'a'.repeat(128))).resolves.toBeDefined();
    await expect(
      turnRestCredentials(SECRET, 'bob.smith@example-corp1'),
    ).resolves.toBeDefined();
  });

  it.each([
    ['31-byte secret', 'k'.repeat(31), 'alice', 60],
    ['short multi-byte secret', 'é'.repeat(15), 'alice', 60],
    ['empty secret', '', 'alice', 60],
    ['empty user', LEAK_MARKER, '', 60],
    ['whitespace in user', LEAK_MARKER, 'al ice', 60],
    ['colon in user', LEAK_MARKER, 'al:ice', 60],
    ['control char in user', LEAK_MARKER, 'al\u0000ice', 60],
    ['bidi override in user', LEAK_MARKER, 'al\u202eice', 60],
    ['non-ASCII user', LEAK_MARKER, 'älice', 60],
    ['oversized user', LEAK_MARKER, 'a'.repeat(129), 60],
    ['zero ttl', LEAK_MARKER, 'alice', 0],
    ['negative ttl', LEAK_MARKER, 'alice', -1],
    ['fractional ttl', LEAK_MARKER, 'alice', 1.5],
    ['NaN ttl', LEAK_MARKER, 'alice', Number.NaN],
    ['infinite ttl', LEAK_MARKER, 'alice', Number.POSITIVE_INFINITY],
    ['ttl above a week', LEAK_MARKER, 'alice', MAX_TURN_TTL_SECONDS + 1],
  ])('rejects %s without leaking the secret', async (_name, secret, user, ttl) => {
    const err = await turnRestCredentials(secret, user, ttl).catch((e: unknown) => e);
    expect(err).toMatchObject({ code: 'ERR_MALFORMED' });
    const message = String((err as Error).message);
    expect(message).not.toContain('LEAK-MARKER');
    expect(message).not.toContain(secret.length > 0 ? secret : '\u0000');
  });
});

describe('package barrel', () => {
  it('exports the ICE and stats API without name clashes', async () => {
    const barrel = await import('../src/index.js');
    for (const name of [
      'classifyAddress',
      'computePriority',
      'isPrivateAddress',
      'MAX_TURN_TTL_SECONDS',
      'parseCandidate',
      'turnRestCredentials',
      'validateIceServers',
      'qualityScore',
      'RECOVERY_MARGIN_MOS',
      'StatsMonitor',
      'summarizeStats',
    ])
      expect(barrel).toHaveProperty(name);
    expect(barrel.classifyAddress).toBe(classifyAddress);
    expect(barrel.parseCandidate).toBe(parseCandidate);
  });
});
