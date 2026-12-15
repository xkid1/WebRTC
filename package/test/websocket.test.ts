import { once } from 'node:events';
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { connect } from 'node:net';

import { afterEach, describe, expect, it } from 'vitest';

import {
  parseFrame,
  prepareText,
  type WsConnection,
  WsServer,
} from '../src/apps/node/websocket.js';
import {
  clientFrame,
  closeFrame,
  fakeRequest,
  FakeSocket,
  RawClient,
  textFrame,
  upgradeRequest,
} from './websocket-fixtures.js';

function masked(opcode: number, payload: Buffer, fin = true): Buffer {
  const mask = Buffer.from([1, 2, 3, 4]);
  const len = payload.length;
  const head =
    len < 126
      ? Buffer.from([(fin ? 0x80 : 0) | opcode, 0x80 | len])
      : Buffer.from([(fin ? 0x80 : 0) | opcode, 0x80 | 126, len >> 8, len & 255]);
  const body = Buffer.from(payload.map((b, i) => b ^ mask[i & 3]!));
  return Buffer.concat([head, mask, body]);
}

describe('frame parser', () => {
  it('parses masked frames incrementally', () => {
    const f = masked(1, Buffer.from('hello'));
    expect(parseFrame(f.subarray(0, 3), 1024)).toBe('incomplete');
    const p = parseFrame(f, 1024);
    expect(p).toMatchObject({ fin: true, opcode: 1, consumed: f.length });
    expect((p as { payload: Buffer }).payload.toString()).toBe('hello');
  });

  it('rejects protocol violations', () => {
    expect(parseFrame(Buffer.from([0x81, 0x05, 104, 101, 108, 108, 111]), 1024)).toBe(
      1002,
    ); // unmasked
    expect(parseFrame(Buffer.from([0xc1, 0x80, 0, 0, 0, 0]), 1024)).toBe(1002); // RSV1 set
    expect(parseFrame(masked(9, Buffer.alloc(10), false), 1024)).toBe(1002); // fragmented control frame
    expect(parseFrame(masked(1, Buffer.alloc(200)), 100)).toBe(1009); // too big
  });

  it('unmasks small and large payloads identically to a byte-wise reference', () => {
    for (const size of [0, 1, 3, 4, 5, 127, 128, 129, 1000, 4099]) {
      const payload = Buffer.from(
        Array.from({ length: size }, (_, i) => (i * 7 + 3) & 255),
      );
      const parsed = parseFrame(clientFrame(1, payload), 10_000) as { payload: Buffer };
      expect(parsed.payload.equals(payload)).toBe(true);
    }
  });

  it('reads a 64-bit length without BigInt and rejects lengths past the limit', () => {
    const big = Buffer.alloc(2 + 8 + 4);
    big.writeUInt8(0x81, 0);
    big.writeUInt8(0x80 | 127, 1);
    big.writeUInt32BE(1, 2); // high word set: 2^32 + n bytes
    expect(parseFrame(big, 1024 * 1024)).toBe(1009);
  });
});

describe('WsServer', () => {
  let http: Server | undefined;
  let ws: WsServer | undefined;
  const clients: RawClient[] = [];

  afterEach(async () => {
    for (const client of clients.splice(0)) client.destroy();
    ws?.close();
    ws = undefined;
    const server = http;
    http = undefined;
    if (!server) return;
    server.closeAllConnections();
    await new Promise<void>((resolve) => {
      server.close(() => {
        resolve();
      });
    });
  });

  async function start(
    opts: ConstructorParameters<typeof WsServer>[0] = {},
  ): Promise<{ ws: WsServer; url: string; port: number; http: Server }> {
    const server = new WsServer({ path: '/ws', ...opts });
    const httpServer = createServer();
    server.attach(httpServer);
    httpServer.listen(0, '127.0.0.1');
    await once(httpServer, 'listening');
    ws = server;
    http = httpServer;
    const port = (httpServer.address() as AddressInfo).port;
    return { ws: server, url: `ws://127.0.0.1:${port}/ws`, port, http: httpServer };
  }

  async function open(
    port: number,
    request: string | Buffer = upgradeRequest(),
    options: { allowHalfOpen?: boolean } = {},
  ): Promise<RawClient> {
    const client = await RawClient.open(port, request, options);
    clients.push(client);
    return client;
  }

  it('echoes text with a real WebSocket client, including fragmented and large messages', async () => {
    const { ws: server, url } = await start();
    server.on('connection', (c) =>
      c.on('message', (m) => {
        c.send(`echo:${m}`);
      }),
    );
    const client = new WebSocket(url);
    await new Promise((resolve) => {
      client.onopen = resolve;
    });
    const got: string[] = [];
    const bothReceived = new Promise<void>((resolve) => {
      client.onmessage = (e) => {
        got.push(String(e.data));
        if (got.length === 2) resolve();
      };
    });
    const big = 'x'.repeat(70_000);
    client.send('hi');
    client.send(big);
    await bothReceived;
    expect(got).toEqual(['echo:hi', `echo:${big}`]);
    client.close();
  });

  it('closes on oversized messages and binary frames', async () => {
    const { url } = await start({ maxMessageBytes: 10 });
    const client = new WebSocket(url);
    await new Promise((resolve) => {
      client.onopen = resolve;
    });
    const closed = new Promise<number>((resolve) => {
      client.onclose = (e) => {
        resolve(e.code);
      };
    });
    client.send('this is way more than ten bytes');
    expect(await closed).toBe(1009);

    const c2 = new WebSocket(url);
    await new Promise((resolve) => {
      c2.onopen = resolve;
    });
    const closed2 = new Promise<number>((resolve) => {
      c2.onclose = (e) => {
        resolve(e.code);
      };
    });
    c2.send(new Uint8Array([1, 2, 3]));
    expect(await closed2).toBe(1003);
  });

  it('enforces origin allow-lists and rejects bad handshakes', async () => {
    const { port } = await start({ allowedOrigins: ['https://app.example'] });
    const raw = (headers: string): Promise<string> =>
      new Promise((resolve) => {
        const s = connect(port, '127.0.0.1', () => {
          s.write(`GET /ws HTTP/1.1\r\nHost: x\r\n${headers}\r\n`);
        });
        s.once('data', (d) => {
          resolve(d.toString().split('\r\n')[0]!);
          s.destroy();
        });
      });
    const good =
      'Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n';
    expect(await raw(`${good}Origin: https://evil.example\r\n`)).toContain('403');
    expect(await raw(`${good}Origin: https://app.example\r\n`)).toContain('101');
    expect(
      await raw(
        'Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 8\r\n',
      ),
    ).toContain('400');
  });

  describe('handshake validation', () => {
    it('answers an unsupported version with 426 and the supported version', async () => {
      const { port } = await start();
      const client = await open(
        port,
        upgradeRequest({ headers: { 'Sec-WebSocket-Version': '8' } }),
      );
      expect(client.statusLine).toContain('426');
      expect(client.responseHeaders.get('sec-websocket-version')).toBe('13');
    });

    it('requires the upgrade token in the Connection header', async () => {
      // Node only emits 'upgrade' when the token is present, so exercise handleUpgrade directly.
      const server = new WsServer({ path: '/ws' });
      const missing = new FakeSocket();
      server.handleUpgrade(
        fakeRequest('/ws', { connection: 'keep-alive' }),
        missing,
        Buffer.alloc(0),
      );
      await once(missing, 'close');
      expect(Buffer.concat(missing.written).toString()).toContain(' 400 ');

      const { port } = await start();
      const listed = await open(
        port,
        upgradeRequest({ headers: { Connection: 'keep-alive, Upgrade' } }),
      );
      expect(listed.statusLine).toContain('101');
    });

    it('rejects a malformed key, a missing key and the wrong method', async () => {
      const { port } = await start();
      const badKey = await open(
        port,
        upgradeRequest({ headers: { 'Sec-WebSocket-Key': 'short' } }),
      );
      expect(badKey.statusLine).toContain('400');
      const post = await open(port, upgradeRequest().replace('GET', 'POST'));
      expect(post.statusLine).toContain('400');
    });

    it('answers 404 for another path and ignores the query string on the right one', async () => {
      const { port } = await start();
      const other = await open(port, upgradeRequest({ path: '/other' }));
      expect(other.statusLine).toContain('404');
      const withQuery = await open(port, upgradeRequest({ path: '/ws?token=abc' }));
      expect(withQuery.statusLine).toContain('101');
    });

    it.each(['//', '//evil.example/ws', 'ws'])(
      'answers 400 for the request target %s instead of crashing',
      async (target) => {
        const { port } = await start();
        const client = await open(port, upgradeRequest({ path: target }));
        expect(client.statusLine).toContain('400');
        const healthy = await open(port);
        expect(healthy.statusLine).toContain('101');
      },
    );
  });

  describe('rejected upgrades', () => {
    it('installs a socket error listener first so a peer reset cannot crash the process', async () => {
      const server = new WsServer({ path: '/ws' });
      const socket = new FakeSocket();
      server.handleUpgrade(fakeRequest('/nope'), socket, Buffer.alloc(0));
      expect(socket.listenerCount('error')).toBeGreaterThan(0);
      // An EventEmitter throws on 'error' with no listener: that was the ECONNRESET crash.
      expect(() => socket.emit('error', new Error('read ECONNRESET'))).not.toThrow();
      await once(socket, 'close');
      expect(Buffer.concat(socket.written).toString()).toMatch(/^HTTP\/1\.1 404 /);
    });

    it('ends and destroys the socket of every rejection kind', async () => {
      const cases: [string, ConstructorParameters<typeof WsServer>[0], string][] = [
        ['/nope', {}, '404'],
        ['/ws', { allowedOrigins: [] }, '403'],
        ['/ws', { allowedOrigins: () => false }, '403'],
      ];
      for (const [path, options, status] of cases) {
        const server = new WsServer({ path: '/ws', ...options });
        const socket = new FakeSocket();
        server.handleUpgrade(fakeRequest(path), socket, Buffer.alloc(0));
        await once(socket, 'close');
        expect(socket.destroyed).toBe(true);
        expect(Buffer.concat(socket.written).toString()).toContain(` ${status} `);
      }
    });

    it('fails closed and reports when an origin predicate throws', async () => {
      const server = new WsServer({
        allowedOrigins: () => {
          throw new Error('boom');
        },
      });
      const errors = server.waitFor('error');
      const socket = new FakeSocket();
      server.handleUpgrade(fakeRequest('/'), socket, Buffer.alloc(0));
      const [error] = await errors;
      expect((error as Error).message).toBe('boom');
      await once(socket, 'close');
      expect(Buffer.concat(socket.written).toString()).toContain(' 403 ');
    });

    it('survives peers that reset the connection right after a rejected upgrade', async () => {
      const { port } = await start({ allowedOrigins: ['https://ok.example'] });
      const resets = Array.from({ length: 25 }, async () => {
        const socket = connect(port, '127.0.0.1');
        socket.on('error', () => undefined);
        await once(socket, 'connect');
        socket.write(`${upgradeRequest({ path: '/nope' })}${'x'.repeat(100_000)}`);
        socket.resetAndDestroy();
        await once(socket, 'close');
      });
      await Promise.all(resets);
      const healthy = await open(
        port,
        upgradeRequest({ headers: { Origin: 'https://ok.example' } }),
      );
      expect(healthy.statusLine).toContain('101');
    });

    it('closes rejected sockets even when the peer keeps its half open', async () => {
      const { port } = await start();
      const client = await open(port, upgradeRequest({ path: '/nope' }), {
        allowHalfOpen: true,
      });
      expect(client.statusLine).toContain('404');
      // The server destroys its end after the response; the half-open peer sees FIN.
      await once(client.socket, 'end');
      expect(client.socket.readableEnded).toBe(true);
    });
  });

  describe('real-socket frames', () => {
    it('reassembles hand-built fragments, answers an interleaved ping and keeps order', async () => {
      const { port, ws: server } = await start();
      server.on('connection', (c) =>
        c.on('message', (m) => {
          c.send(`echo:${m}`);
        }),
      );
      const client = await open(port);
      client.send(clientFrame(0x1, Buffer.from('par'), { fin: false, lengthForm: '64' }));
      client.send(clientFrame(0x9, Buffer.from('hb')));
      client.send(clientFrame(0x0, Buffer.from('ts'), { lengthForm: '16' }));
      const pong = await client.nextFrame();
      expect(pong.opcode).toBe(0xa);
      expect(pong.payload.toString()).toBe('hb');
      const echo = await client.nextFrame();
      expect(echo.payload.toString()).toBe('echo:parts');
    });

    it('closes with 1002 on an unmasked frame', async () => {
      const { port } = await start();
      const client = await open(port);
      client.send(clientFrame(0x1, Buffer.from('hi'), { masked: false }));
      expect(await client.nextClose()).toMatchObject({ code: 1002 });
      await client.closed();
    });

    it('closes with 1007 on invalid UTF-8 and with 1002 on an invalid close code', async () => {
      const { port } = await start();
      const utf8 = await open(port);
      utf8.send(clientFrame(0x1, Buffer.from([0xff, 0xfe])));
      expect(await utf8.nextClose()).toMatchObject({ code: 1007 });
      const badClose = await open(port);
      badClose.send(closeFrame(1005));
      expect(await badClose.nextClose()).toMatchObject({ code: 1002 });
    });

    it('closes a connection that floods empty continuation frames', async () => {
      const { port } = await start();
      const client = await open(port);
      client.send(clientFrame(0x1, Buffer.alloc(0), { fin: false }));
      const flood = Buffer.concat(
        Array.from({ length: 5000 }, () =>
          clientFrame(0x0, Buffer.alloc(0), { fin: false }),
        ),
      );
      client.send(flood);
      expect(await client.nextClose()).toMatchObject({ code: 1008 });
    });

    it('delivers a message pipelined in the same write as the handshake', async () => {
      const { port, ws: server } = await start();
      const received = new Promise<string>((resolve) => {
        server.on('connection', (c) =>
          c.on('message', (m) => {
            resolve(m);
          }),
        );
      });
      const request = Buffer.concat([
        Buffer.from(upgradeRequest()),
        textFrame('first message'),
      ]);
      await open(port, request);
      expect(await received).toBe('first message');
    });

    it('broadcasts one prepared frame to several clients', async () => {
      const { port, ws: server } = await start();
      const connections: WsConnection[] = [];
      const joined = new Promise<void>((resolve) => {
        server.on('connection', (c) => {
          connections.push(c);
          if (connections.length === 2) resolve();
        });
      });
      const a = await open(port);
      const b = await open(port);
      await joined;
      const prepared = prepareText('hello all');
      for (const c of connections) c.sendPrepared(prepared);
      expect((await a.nextFrame()).payload.toString()).toBe('hello all');
      expect((await b.nextFrame()).payload.toString()).toBe('hello all');
    });
  });

  describe('connection limits', () => {
    it('answers 503 beyond maxConnections and frees the slot when a client leaves', async () => {
      const { port, ws: server } = await start({ maxConnections: 1 });
      const firstConn = server.waitFor('connection');
      const first = await open(port);
      expect(first.statusLine).toContain('101');
      const [conn] = await firstConn;
      const second = await open(port);
      expect(second.statusLine).toContain('503');
      const left = conn.waitFor('close');
      first.destroy();
      await left;
      const third = await open(port);
      expect(third.statusLine).toContain('101');
    });

    it('answers 429 beyond maxConnectionsPerIp and counts closed connections back', async () => {
      const { port, ws: server } = await start({ maxConnectionsPerIp: 2 });
      const firstConn = server.waitFor('connection');
      const a = await open(port);
      const [connA] = await firstConn;
      const b = await open(port);
      expect(a.statusLine).toContain('101');
      expect(b.statusLine).toContain('101');
      const rejected = await open(port);
      expect(rejected.statusLine).toContain('429');
      const left = connA.waitFor('close');
      a.destroy();
      await left;
      const again = await open(port);
      expect(again.statusLine).toContain('101');
    });
  });

  describe('peer disconnects', () => {
    it('emits close when the peer drops the TCP connection without a close frame', async () => {
      const { port, ws: server } = await start();
      const joined = server.waitFor('connection');
      const client = await open(port);
      const [conn] = await joined;
      const closed = conn.waitFor('close');
      client.socket.end();
      const [code] = await closed;
      expect(code).toBe(1001);
      expect(server.size).toBe(0);
    });
  });

  describe('shutdown', () => {
    it('close() sends 1001 to open clients and detaches from the HTTP server', async () => {
      const { port, ws: server, http: httpServer } = await start();
      const client = await open(port);
      expect(httpServer.listenerCount('upgrade')).toBe(1);
      server.close();
      expect(await client.nextClose()).toMatchObject({
        code: 1001,
        reason: 'server shutdown',
      });
      expect(httpServer.listenerCount('upgrade')).toBe(0);
    });
  });
});
