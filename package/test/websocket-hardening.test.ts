import { once } from 'node:events';

import { afterEach, describe, expect, it } from 'vitest';

import {
  addressKey,
  WsServer,
  type WsServerOptions,
} from '../src/apps/node/websocket.js';
import { fakeRequest, FakeSocket } from './websocket-fixtures.js';

const sockets: FakeSocket[] = [];
afterEach(() => {
  for (const socket of sockets.splice(0)) socket.destroy();
});

/** Run one upgrade through `server` and return the HTTP status line it answered with. */
async function upgrade(
  server: WsServer,
  remoteAddress: string | null,
  headers: Record<string, string> = {},
): Promise<string> {
  const socket = new FakeSocket();
  sockets.push(socket);
  const request = fakeRequest('/', headers, remoteAddress);
  server.handleUpgrade(request, socket, Buffer.alloc(0));
  if (!socket.destroyed && socket.written.length === 0) await once(socket, 'close');
  return Buffer.concat(socket.written).toString().split('\r\n')[0] ?? '';
}

describe('addressKey', () => {
  it.each([
    ['203.0.113.7', '203.0.113.7'],
    ['::ffff:203.0.113.7', '203.0.113.7'],
    ['::FFFF:203.0.113.7', '203.0.113.7'],
    ['::ffff:cb00:7107', '203.0.113.7'],
    ['2001:db8:1:2:3:4:5:6', '2001:db8:1:2::/64'],
    ['2001:DB8:1:2:ffff::1', '2001:db8:1:2::/64'],
    ['2001:db8::1', '2001:db8:0:0::/64'],
    ['fe80::1%eth0', 'fe80:0:0:0::/64'],
    ['::1', '0:0:0:0::/64'],
    ['64:ff9b::192.0.2.1', '64:ff9b:0:0::/64'],
  ])('maps %s to %s', (input, expected) => {
    expect(addressKey(input)).toBe(expected);
  });

  it('gives hosts in the same /64 the same key and other /64s a different one', () => {
    expect(addressKey('2001:db8:0:1::1')).toBe(addressKey('2001:db8:0:1:ffff:ffff::2'));
    expect(addressKey('2001:db8:0:1::1')).not.toBe(addressKey('2001:db8:0:2::1'));
  });
});

describe('maxConnectionsPerIp keying', () => {
  it('counts IPv4 and its IPv4-mapped IPv6 form as one client', async () => {
    const server = new WsServer({ path: '/', maxConnectionsPerIp: 1 });
    expect(await upgrade(server, '203.0.113.7')).toContain('101');
    expect(await upgrade(server, '::ffff:203.0.113.7')).toContain('429');
    expect(await upgrade(server, '203.0.113.8')).toContain('101');
  });

  it('counts every address inside one IPv6 /64 as one client', async () => {
    const server = new WsServer({ path: '/', maxConnectionsPerIp: 1 });
    expect(await upgrade(server, '2001:db8:0:1::1')).toContain('101');
    expect(await upgrade(server, '2001:db8:0:1:dead:beef::2')).toContain('429');
    expect(await upgrade(server, '2001:db8:0:2::1')).toContain('101');
  });

  it('rejects an upgrade whose peer address is unknown instead of pooling it', async () => {
    const server = new WsServer({ path: '/', maxConnectionsPerIp: 1 });
    expect(await upgrade(server, null)).toContain('400');
    expect(await upgrade(server, null)).toContain('400');
    expect(server.size).toBe(0);
  });
});

describe('numeric option validation', () => {
  const names = ['maxMessageBytes', 'maxConnections', 'maxConnectionsPerIp'] as const;
  const bad = [Number.NaN, 0, -1, 1.5, Number.POSITIVE_INFINITY, Number.MAX_VALUE];

  for (const name of names) {
    it.each(bad)(`rejects ${name} = %s`, (value) => {
      expect(() => new WsServer({ [name]: value })).toThrow(RangeError);
    });

    it(`accepts ${name} = 1 and treats undefined as the default`, () => {
      expect(() => new WsServer({ [name]: 1 })).not.toThrow();
      expect(() => new WsServer({ [name]: undefined })).not.toThrow();
    });
  }
});

describe('allowedOrigins failures never crash the process', () => {
  const throwing: WsServerOptions['allowedOrigins'] = (origin) =>
    new URL(origin!).hostname === 'example.com';

  it('answers 403 and raises no uncaught exception when nobody listens for errors', async () => {
    const uncaught: unknown[] = [];
    const record = (err: unknown): void => {
      uncaught.push(err);
    };
    process.on('uncaughtException', record);
    try {
      const server = new WsServer({ path: '/', allowedOrigins: throwing });
      expect(server.listenerCount('error')).toBe(0);
      expect(await upgrade(server, '203.0.113.7')).toContain('403'); // no Origin header
      expect(await upgrade(server, '203.0.113.7', { origin: 'null' })).toContain('403');
      // The emitter would rethrow from a microtask; give it every chance to fire.
      await new Promise<void>((resolve) => {
        setImmediate(resolve);
      });
      expect(uncaught).toEqual([]);
    } finally {
      process.off('uncaughtException', record);
    }
  });

  it('hands the error to onUnhandledError when nobody listens', async () => {
    const seen: unknown[] = [];
    const server = new WsServer({
      path: '/',
      allowedOrigins: throwing,
      onUnhandledError: (err) => seen.push(err),
    });
    expect(await upgrade(server, '203.0.113.7')).toContain('403');
    expect(seen).toHaveLength(1);
    expect(seen[0]).toBeInstanceOf(TypeError);
  });

  it('delivers the error to an error listener instead of onUnhandledError', async () => {
    const seen: unknown[] = [];
    const server = new WsServer({
      path: '/',
      allowedOrigins: throwing,
      onUnhandledError: (err) => seen.push(err),
    });
    const errors: unknown[] = [];
    server.on('error', (err) => errors.push(err));
    expect(await upgrade(server, '203.0.113.7')).toContain('403');
    expect(errors).toHaveLength(1);
    expect(seen).toEqual([]);
  });

  it('still admits a matching origin and rejects a non-matching one', async () => {
    const server = new WsServer({ path: '/', allowedOrigins: ['https://app.example'] });
    expect(
      await upgrade(server, '203.0.113.7', { origin: 'https://app.example' }),
    ).toContain('101');
    expect(
      await upgrade(server, '203.0.113.8', { origin: 'https://evil.example' }),
    ).toContain('403');
  });
});
