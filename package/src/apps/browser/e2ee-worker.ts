/**
 * Worker entry for `RTCRtpScriptTransform` (Firefox, Safari, recent Chromium).
 *
 *   const worker = new Worker(new URL('@xkid1/webrtc/browser/e2ee-worker', import.meta.url), { type: 'module' });
 *   const client = await SfuClient.join({ ..., e2ee: { enabled: true, worker } });
 *
 * Frame failures are posted to the main thread as `FrameCryptoEvent` messages.
 */
import {
  type FrameCryptoEvent,
  FrameCryptoState,
  type KeyAck,
  parseTransformOptions,
  processKeyRequest,
} from './frame-crypto.js';

/** Worker-scope event (not in TypeScript's DOM lib). */
interface RTCTransformEvent extends Event {
  readonly transformer: {
    readonly readable: ReadableStream<RTCEncodedAudioFrame | RTCEncodedVideoFrame>;
    readonly writable: WritableStream<RTCEncodedAudioFrame | RTCEncodedVideoFrame>;
    readonly options: unknown;
  };
}

const scope = globalThis as unknown as {
  onmessage: ((e: MessageEvent<unknown>) => void) | null;
  onrtctransform: ((e: RTCTransformEvent) => void) | null;
  postMessage(message: KeyAck | FrameCryptoEvent): void;
};

const state = new FrameCryptoState({
  onEvent: (event) => {
    scope.postMessage(event);
  },
});
let keys = Promise.resolve();

/** Applies key messages in order; answers requests that carry a `requestId` (see `FrameCryptor`). */
scope.onmessage = (e) => {
  keys = keys
    .then(() => processKeyRequest(state, e.data))
    .then((ack) => {
      if (ack) scope.postMessage(ack);
    })
    .catch(() => undefined); // processKeyRequest never rejects; only a failed postMessage lands here
};

scope.onrtctransform = (e) => {
  const t = e.transformer;
  let opts;
  try {
    opts = parseTransformOptions(t.options);
  } catch (err) {
    // Fail closed: without a valid role the frames cannot be handled, and must not pass through.
    state.reportPipelineError('encrypt', err);
    void t.readable.cancel(err);
    void t.writable.abort(err);
    return;
  }
  void t.readable
    .pipeThrough(state.transformer(opts.role, opts.peerId, opts.codec ?? ''))
    .pipeTo(t.writable)
    .catch((err: unknown) => {
      state.reportPipelineError(opts.role, err);
    });
};
