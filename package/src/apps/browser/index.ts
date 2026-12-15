/**
 * Browser entry: media acquisition, P2P (perfect negotiation), mesh rooms,
 * SFU client, SFrame frame encryption and the optional WebAssembly core,
 * plus everything platform-neutral.
 */
export * from '../../index.js';
export * from './media.js';
export {
  BrowserPeer,
  isPolite,
  type BrowserPeerEvents,
  type BrowserPeerOptions,
} from './peer.js';
export { MeshRoom, type MeshRoomEvents, type MeshRoomOptions } from './mesh.js';
export {
  SfuClient,
  type RemoteTrack,
  type SfuClientEvents,
  type SfuClientOptions,
} from './sfu-client.js';
export {
  FrameCryptor,
  supportsEncodedStreams,
  supportsScriptTransform,
} from './e2ee-transform.js';
export {
  FrameCryptoState,
  type KeyAck,
  type KeyMessage,
  type KeyRequest,
} from './frame-crypto.js';
export {
  loadWasmCore,
  type WasmCore,
  type WasmSframeReceiver,
  type WasmSframeSender,
} from './wasm.js';
