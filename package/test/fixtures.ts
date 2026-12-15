/** Chrome-style offer: published opus + VP8 tracks, one recvonly video slot. */
export function chromeOffer(
  ufrag = 'ABCD',
  fingerprint = '00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF',
): string {
  const common = (mid: string, dir: string): string =>
    [
      'c=IN IP4 0.0.0.0',
      `a=ice-ufrag:${ufrag}`,
      'a=ice-pwd:abcdefghijklmnopqrstuvwx',
      `a=fingerprint:sha-256 ${fingerprint}`,
      'a=setup:actpass',
      `a=mid:${mid}`,
      `a=${dir}`,
      'a=rtcp-mux',
    ].join('\r\n');
  return (
    [
      'v=0',
      'o=- 4611731400430051336 2 IN IP4 127.0.0.1',
      's=-',
      't=0 0',
      'a=group:BUNDLE 0 1 2',
      'm=audio 9 UDP/TLS/RTP/SAVPF 111',
      common('0', 'sendonly'),
      'a=msid:stream1 audio1',
      'a=rtpmap:111 opus/48000/2',
      'a=fmtp:111 minptime=10;useinbandfec=1',
      'a=ssrc:1111 cname:abc',
      'm=video 9 UDP/TLS/RTP/SAVPF 96',
      common('1', 'sendonly'),
      'a=msid:stream1 video1',
      'a=rtpmap:96 VP8/90000',
      'a=rtcp-fb:96 nack pli',
      'a=ssrc:2222 cname:abc',
      'm=video 9 UDP/TLS/RTP/SAVPF 96',
      common('2', 'recvonly'),
      'a=rtpmap:96 VP8/90000',
    ].join('\r\n') + '\r\n'
  );
}

/** Offer with one recvonly audio m-line (a pure subscriber). */
export function subscriberOffer(ufrag = 'SUBS'): string {
  return chromeOffer(ufrag)
    .split('m=audio')[0]!
    .replace('a=group:BUNDLE 0 1 2', 'a=group:BUNDLE 0')
    .concat(
      [
        'm=audio 9 UDP/TLS/RTP/SAVPF 109',
        'c=IN IP4 0.0.0.0',
        `a=ice-ufrag:${ufrag}`,
        'a=ice-pwd:abcdefghijklmnopqrstuvwx',
        'a=fingerprint:sha-256 00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF',
        'a=setup:actpass',
        'a=mid:0',
        'a=recvonly',
        'a=rtcp-mux',
        'a=rtpmap:109 opus/48000/2',
        '',
      ].join('\r\n'),
    );
}

export async function until(pred: () => boolean, timeoutMs = 3000): Promise<void> {
  const start = Date.now();
  while (!pred()) {
    if (Date.now() - start > timeoutMs) throw new Error('condition not met in time');
    await new Promise<void>((resolve) => {
      setTimeout(resolve, 10);
    });
  }
}
