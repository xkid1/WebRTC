/** Connection-level tests: hand-built frames fed to a WsConnection over an in-memory socket. */
import { describe, expect, it } from 'vitest';

import { prepareText, WsConnection } from '../src/apps/node/websocket.js';
import {
  clientFrame,
  closeFrame,
  FakeSocket,
  parseClose,
  textFrame,
} from './websocket-fixtures.js';

const PING = 0x9;
const PONG = 0xa;
const CLOSE = 0x8;
const TEXT = 0x1;
const CONTINUATION = 0x0;

function setup(maxMessageBytes = 1024): {
  socket: FakeSocket;
  conn: WsConnection;
  messages: string[];
  closes: [number, string][];
} {
  const socket = new FakeSocket();
  const conn = new WsConnection(socket, '127.0.0.1', maxMessageBytes);
  const messages: string[] = [];
  const closes: [number, string][] = [];
  conn.on('message', (m) => messages.push(m));
  conn.on('close', (code, reason) => closes.push([code, reason]));
  return { socket, conn, messages, closes };
}

describe('WsConnection fragmentation', () => {
  it('reassembles fragments that use 7-bit, 16-bit and 64-bit lengths', () => {
    const { socket, messages } = setup();
    socket.feed(clientFrame(TEXT, Buffer.from('Hel'), { fin: false, lengthForm: '64' }));
    socket.feed(
      clientFrame(CONTINUATION, Buffer.from('lo, '), { fin: false, lengthForm: '16' }),
    );
    socket.feed(clientFrame(CONTINUATION, Buffer.from('wörld')));
    expect(messages).toEqual(['Hello, wörld']);
  });

  it('reassembles a 70 KiB frame sent with the 64-bit length form', () => {
    const { socket, messages } = setup(100_000);
    const big = 'é'.repeat(35_000);
    socket.feed(textFrame(big));
    expect(messages).toEqual([big]);
  });

  it('accepts a multi-byte character split across fragments', () => {
    const { socket, messages } = setup();
    const euro = Buffer.from('€');
    socket.feed(clientFrame(TEXT, euro.subarray(0, 1), { fin: false }));
    socket.feed(clientFrame(CONTINUATION, euro.subarray(1)));
    expect(messages).toEqual(['€']);
  });

  it('answers a ping that arrives between fragments and still delivers the message', () => {
    const { socket, messages } = setup();
    socket.feed(clientFrame(TEXT, Buffer.from('ab'), { fin: false }));
    socket.feed(clientFrame(PING, Buffer.from('xyz')));
    socket.feed(clientFrame(CONTINUATION, Buffer.from('cd')));
    expect(messages).toEqual(['abcd']);
    const [pong] = socket.frames();
    expect(pong?.opcode).toBe(PONG);
    expect(pong?.payload.toString()).toBe('xyz');
  });

  it('keeps a leading byte-order mark in the message', () => {
    const { socket, messages } = setup();
    socket.feed(textFrame('\uFEFFhi'));
    expect(messages).toEqual(['\uFEFFhi']);
  });

  it('accepts a message of exactly 64 fragments and closes with 1008 on the 65th', () => {
    const ok = setup();
    for (let i = 0; i < 63; i++) {
      ok.socket.feed(
        clientFrame(i === 0 ? TEXT : CONTINUATION, Buffer.alloc(0), { fin: false }),
      );
    }
    ok.socket.feed(clientFrame(CONTINUATION, Buffer.from('end')));
    expect(ok.messages).toEqual(['end']);

    const flood = setup();
    for (let i = 0; i < 64; i++) {
      flood.socket.feed(
        clientFrame(i === 0 ? TEXT : CONTINUATION, Buffer.alloc(0), { fin: false }),
      );
    }
    expect(flood.closes).toEqual([]);
    flood.socket.feed(clientFrame(CONTINUATION, Buffer.alloc(0), { fin: false }));
    expect(flood.closes).toEqual([[1008, 'too many fragments']]);
    expect(flood.messages).toEqual([]);
  });

  it('closes with 1009 when the fragments together exceed the message limit', () => {
    const { socket, closes } = setup(10);
    socket.feed(clientFrame(TEXT, Buffer.alloc(6, 0x61), { fin: false }));
    socket.feed(clientFrame(CONTINUATION, Buffer.alloc(6, 0x61)));
    expect(closes.map(([code]) => code)).toEqual([1009]);
  });
});

describe('WsConnection protocol violations', () => {
  const cases: [string, Buffer][] = [
    ['an unmasked frame', clientFrame(TEXT, Buffer.from('x'), { masked: false })],
    ['RSV bits set', clientFrame(TEXT, Buffer.from('x'), { rsv: 0x40 })],
    ['a reserved data opcode', clientFrame(0x3, Buffer.from('x'))],
    ['a reserved control opcode', clientFrame(0xb)],
    ['a fragmented control frame', clientFrame(PING, Buffer.alloc(1), { fin: false })],
    ['an oversized control frame', clientFrame(PING, Buffer.alloc(126))],
    ['a continuation with no message in progress', clientFrame(CONTINUATION)],
  ];
  it.each(cases)('closes with 1002 on %s', (_name, bytes) => {
    const { socket, closes } = setup();
    socket.feed(bytes);
    expect(closes.map(([code]) => code)).toEqual([1002]);
    expect(socket.frames().map((f) => f.opcode)).toEqual([CLOSE]);
  });

  it('closes with 1002 when a new text message starts mid-message', () => {
    const { socket, closes } = setup();
    socket.feed(clientFrame(TEXT, Buffer.from('a'), { fin: false }));
    socket.feed(clientFrame(TEXT, Buffer.from('b')));
    expect(closes.map(([code]) => code)).toEqual([1002]);
  });

  it('closes with 1003 on binary frames', () => {
    const { socket, closes } = setup();
    socket.feed(clientFrame(0x2, Buffer.from([1, 2, 3])));
    expect(closes.map(([code]) => code)).toEqual([1003]);
  });

  it.each([
    ['a lone byte', Buffer.from([0xff])],
    ['an invalid continuation byte', Buffer.from([0xc3, 0x28])],
    ['an overlong encoding', Buffer.from([0xc0, 0xaf])],
    ['a UTF-16 surrogate', Buffer.from([0xed, 0xa0, 0x80])],
  ])('closes with 1007 on invalid UTF-8 (%s)', (_name, payload) => {
    const { socket, closes, messages } = setup();
    socket.feed(clientFrame(TEXT, payload));
    expect(closes.map(([code]) => code)).toEqual([1007]);
    expect(messages).toEqual([]);
  });

  it('closes with 1009 from the header alone, before the payload arrives', () => {
    const { socket, closes } = setup(1024);
    const header = Buffer.from([0x81, 0xff, 0, 0, 1, 0, 0, 0, 0, 0, 1, 2, 3, 4]); // 2^40 bytes
    socket.feed(header);
    expect(closes.map(([code]) => code)).toEqual([1009]);
  });

  it('ignores everything after the connection closed', () => {
    const { socket, messages, closes } = setup();
    socket.feed(clientFrame(0x3));
    socket.feed(textFrame('late'));
    expect(messages).toEqual([]);
    expect(closes).toHaveLength(1);
  });
});

describe('WsConnection close frames', () => {
  it.each([0, 999, 1004, 1005, 1006, 1015, 1016, 2999, 5000, 65_535])(
    'closes with 1002 for the invalid close code %i',
    (code) => {
      const { socket, closes } = setup();
      socket.feed(closeFrame(code));
      expect(closes.map(([c]) => c)).toEqual([1002]);
    },
  );

  it('closes with 1002 for a one-byte close payload', () => {
    const { socket, closes } = setup();
    socket.feed(clientFrame(CLOSE, Buffer.from([0x03])));
    expect(closes.map(([c]) => c)).toEqual([1002]);
  });

  it('closes with 1007 when the close reason is not UTF-8', () => {
    const { socket, closes } = setup();
    socket.feed(clientFrame(CLOSE, Buffer.from([0x03, 0xe8, 0xff, 0xfe])));
    expect(closes.map(([c]) => c)).toEqual([1007]);
  });

  it.each([1000, 1001, 1002, 1003, 1007, 1011, 1013, 3000, 4000, 4999])(
    'echoes the valid close code %i',
    (code) => {
      const { socket, closes } = setup();
      socket.feed(closeFrame(code, 'bye'));
      expect(closes).toEqual([[code, 'bye']]);
      const [frame] = socket.frames();
      expect(frame && parseClose(frame)).toEqual({ code, reason: 'bye' });
    },
  );

  it('answers an empty close frame with 1000', () => {
    const { socket, closes } = setup();
    socket.feed(closeFrame());
    expect(closes.map(([c]) => c)).toEqual([1000]);
  });

  it.each([
    ['3-byte characters', '€'.repeat(60), 41],
    ['4-byte characters', '😀'.repeat(40), 30],
    ['ASCII', 'a'.repeat(200), 123],
  ])('cuts a long close reason on a character boundary (%s)', (_name, reason, chars) => {
    const { socket, conn } = setup();
    conn.close(1000, reason);
    const [frame] = socket.frames();
    expect(frame?.payload.length).toBeLessThanOrEqual(125);
    // parseClose decodes with fatal: true, so a split character would throw here.
    const sent = frame ? parseClose(frame).reason : '';
    expect([...sent]).toHaveLength(chars);
    expect(reason.startsWith(sent)).toBe(true);
  });

  it('sends 1011 instead of a close code that is forbidden on the wire', () => {
    const { socket, conn } = setup();
    conn.close(1005);
    const [frame] = socket.frames();
    expect(frame && parseClose(frame).code).toBe(1011);
  });
});

describe('WsConnection limits', () => {
  it('closes with 1008 once the frame budget is spent, even on empty control frames', () => {
    const { socket, closes } = setup();
    socket.feed(Buffer.concat(Array.from({ length: 2000 }, () => clientFrame(PONG))));
    expect(closes.map(([code]) => code)).toEqual([1008]);
  });

  it('does not throttle ordinary bursts', () => {
    const { socket, closes, messages } = setup();
    socket.feed(Buffer.concat(Array.from({ length: 500 }, (_, i) => textFrame(`m${i}`))));
    expect(closes).toEqual([]);
    expect(messages).toHaveLength(500);
  });

  it('stops replying to pings when the socket buffer is over the limit', () => {
    const { socket, closes } = setup();
    socket.forceWritableLength(5 * 1024 * 1024);
    socket.feed(clientFrame(PING, Buffer.from('p')));
    expect(closes.map(([code]) => code)).toEqual([1013]);
    expect(socket.frames().map((f) => f.opcode)).toEqual([CLOSE]);
  });

  it('refuses to send to a slow consumer', () => {
    const { socket, conn, closes } = setup();
    socket.forceWritableLength(5 * 1024 * 1024);
    conn.send('hello');
    expect(closes.map(([code]) => code)).toEqual([1013]);
    expect(socket.frames().map((f) => f.opcode)).toEqual([CLOSE]);
  });
});

describe('WsConnection chunked delivery', () => {
  const stream = Buffer.concat([
    textFrame('first'),
    clientFrame(TEXT, Buffer.from('par'), { fin: false }),
    clientFrame(PING, Buffer.from('p')),
    clientFrame(CONTINUATION, Buffer.from('ts'), { lengthForm: '64' }),
    textFrame('x'.repeat(300)),
  ]);
  const expected = ['first', 'parts', 'x'.repeat(300)];

  it('parses the same messages when the stream is split at any single position', () => {
    for (let split = 1; split < stream.length; split++) {
      const { socket, messages, closes } = setup();
      socket.feed(stream.subarray(0, split));
      socket.feed(stream.subarray(split));
      expect(closes).toEqual([]);
      expect(messages).toEqual(expected);
    }
  });

  it('parses the stream delivered one byte at a time', () => {
    const { socket, messages, closes } = setup();
    for (const byte of stream) socket.feed(Buffer.from([byte]));
    expect(closes).toEqual([]);
    expect(messages).toEqual(expected);
    expect(socket.frames().map((f) => f.opcode)).toEqual([PONG]);
  });

  it('assembles a 64 KiB frame dripped one byte at a time (linear, not quadratic)', () => {
    const { socket, messages } = setup(100_000);
    const text = 'z'.repeat(65_536);
    for (const byte of textFrame(text)) socket.feed(Buffer.from([byte]));
    expect(messages).toEqual([text]);
  });
});

describe('frame encoding', () => {
  it('uses the 7-bit, 16-bit and 64-bit length forms', () => {
    const { socket, conn } = setup();
    conn.send('a'.repeat(125));
    conn.send('b'.repeat(126));
    conn.send('c'.repeat(65_535));
    conn.send('d'.repeat(65_536));
    const [short, medium, edge, large] = socket.frames();
    expect(socket.written.map((w) => w.length)).toEqual([127, 130, 65_539, 65_546]);
    expect(short?.payload.toString()).toBe('a'.repeat(125));
    expect(medium?.payload.toString()).toBe('b'.repeat(126));
    expect(edge?.payload.toString()).toBe('c'.repeat(65_535));
    expect(large?.payload.toString()).toBe('d'.repeat(65_536));
    expect(socket.written[3]?.subarray(0, 10)).toEqual(
      Buffer.from([0x81, 127, 0, 0, 0, 0, 0, 1, 0, 0]),
    );
  });

  it('encodes multi-byte text with the right byte length', () => {
    const { socket, conn } = setup();
    conn.send('€😀');
    const [frame] = socket.frames();
    expect(frame?.payload.toString()).toBe('€😀');
    expect(frame?.payload.length).toBe(7);
  });

  it('sends one prepared frame to many connections', () => {
    const prepared = prepareText('broadcast');
    const a = setup();
    const b = setup();
    a.conn.sendPrepared(prepared);
    b.conn.sendPrepared(prepared);
    expect(a.socket.written).toEqual([prepared]);
    expect(b.socket.frames()[0]?.payload.toString()).toBe('broadcast');
  });
});
