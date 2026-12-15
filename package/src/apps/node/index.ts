/**
 * Node.js entry: media server (Rust core via N-API), signaling server and
 * native SFrame, plus everything platform-neutral.
 */
import { loadNative } from './native.js';

export * from '../../index.js';
export { RtcServer, type RtcServerEvents } from './server.js';
export {
  SignalingServer,
  SignalingCloseCode,
  type AuthContext,
  type SignalingServerEvents,
  type SignalingServerOptions,
} from './signaling-server.js';
export { WsServer, WsConnection, CloseCode, type WsServerOptions } from './websocket.js';
export {
  loadNative,
  isNativeAvailable,
  platformSuffixes,
  type NativeBinding,
} from './native.js';

/** Parse SDP with the Rust core (returns the JSON model). */
export function parseSdp(sdp: string): unknown {
  return JSON.parse(loadNative().parseSdp(sdp));
}

/** Native SFrame (same wire format as the WebCrypto implementation, synchronous and faster). */
export function createNativeSframe(): {
  Sender: NativeSframeSenderCtor;
  Receiver: NativeSframeReceiverCtor;
} {
  const n = loadNative();
  return { Sender: n.NativeSframeSender, Receiver: n.NativeSframeReceiver };
}

type NativeSframeSenderCtor = ReturnType<typeof loadNative>['NativeSframeSender'];
type NativeSframeReceiverCtor = ReturnType<typeof loadNative>['NativeSframeReceiver'];
