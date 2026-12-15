/**
 * Media acquisition: camera/microphone/screen with sane defaults, device
 * enumeration and error mapping to `RtcError` codes.
 */
import { RtcError } from '../../utils/helpers/errors.js';

export type VideoPreset = 'low' | 'sd' | 'hd' | 'fhd';

export const VIDEO_PRESETS: Record<VideoPreset, MediaTrackConstraints> = {
  low: {
    width: { ideal: 320 },
    height: { ideal: 180 },
    frameRate: { ideal: 15, max: 15 },
  },
  sd: {
    width: { ideal: 640 },
    height: { ideal: 360 },
    frameRate: { ideal: 30, max: 30 },
  },
  hd: {
    width: { ideal: 1280 },
    height: { ideal: 720 },
    frameRate: { ideal: 30, max: 30 },
  },
  fhd: {
    width: { ideal: 1920 },
    height: { ideal: 1080 },
    frameRate: { ideal: 30, max: 30 },
  },
};

/** Voice-call processing on by default. */
export const DEFAULT_AUDIO: MediaTrackConstraints = {
  echoCancellation: true,
  noiseSuppression: true,
  autoGainControl: true,
  channelCount: { ideal: 1 },
};

export interface AcquireOptions {
  audio?: boolean | MediaTrackConstraints;
  video?: boolean | VideoPreset | MediaTrackConstraints;
  audioDeviceId?: string;
  videoDeviceId?: string;
}

function mediaDevices(): MediaDevices {
  const md = (globalThis.navigator as Navigator | undefined)?.mediaDevices;
  if (!md)
    throw new RtcError(
      'ERR_UNSUPPORTED',
      'navigator.mediaDevices unavailable (HTTPS or localhost required)',
    );
  return md;
}

export function mapMediaError(e: unknown): RtcError {
  const name = e instanceof Error ? e.name : '';
  const msg = e instanceof Error ? e.message : String(e);
  switch (name) {
    case 'NotAllowedError':
    case 'SecurityError':
      return new RtcError('ERR_PERMISSION', `media permission denied: ${msg}`, {
        cause: e,
      });
    case 'NotFoundError':
    case 'OverconstrainedError':
      return new RtcError('ERR_NOT_FOUND', `no matching media device: ${msg}`, {
        cause: e,
      });
    case 'NotReadableError':
    case 'AbortError':
      return new RtcError('ERR_IO', `device busy or failed: ${msg}`, { cause: e });
    default:
      return RtcError.from(e);
  }
}

export function buildConstraints(opts: AcquireOptions): MediaStreamConstraints {
  const audio: MediaStreamConstraints['audio'] =
    opts.audio === false
      ? false
      : {
          ...DEFAULT_AUDIO,
          ...(typeof opts.audio === 'object' ? opts.audio : {}),
          ...(opts.audioDeviceId ? { deviceId: { exact: opts.audioDeviceId } } : {}),
        };
  let video: MediaStreamConstraints['video'] = false;
  if (opts.video !== undefined && opts.video !== false) {
    const base =
      typeof opts.video === 'string'
        ? VIDEO_PRESETS[opts.video]
        : typeof opts.video === 'object'
          ? opts.video
          : VIDEO_PRESETS.hd;
    video = {
      ...base,
      ...(opts.videoDeviceId ? { deviceId: { exact: opts.videoDeviceId } } : {}),
    };
  }
  return { audio, video };
}

/** Camera and/or microphone. Defaults: audio on, video off. */
export async function acquireMedia(opts: AcquireOptions = {}): Promise<MediaStream> {
  try {
    return await mediaDevices().getUserMedia(buildConstraints(opts));
  } catch (e) {
    throw mapMediaError(e);
  }
}

/** Screen / window / tab capture. */
export async function acquireScreen(
  opts: { audio?: boolean; frameRate?: number } = {},
): Promise<MediaStream> {
  try {
    const stream = await mediaDevices().getDisplayMedia({
      video: { frameRate: { ideal: opts.frameRate ?? 15 } },
      audio: opts.audio ?? false,
    });
    for (const t of stream.getVideoTracks()) t.contentHint = 'detail';
    return stream;
  } catch (e) {
    throw mapMediaError(e);
  }
}

export interface DeviceList {
  audioInputs: MediaDeviceInfo[];
  videoInputs: MediaDeviceInfo[];
  audioOutputs: MediaDeviceInfo[];
}

/** Labels are only populated after a permission grant. */
export async function listDevices(): Promise<DeviceList> {
  const all = await mediaDevices().enumerateDevices();
  return {
    audioInputs: all.filter((d) => d.kind === 'audioinput'),
    videoInputs: all.filter((d) => d.kind === 'videoinput'),
    audioOutputs: all.filter((d) => d.kind === 'audiooutput'),
  };
}

export function onDeviceChange(cb: () => void): () => void {
  const md = mediaDevices();
  md.addEventListener('devicechange', cb);
  return () => {
    md.removeEventListener('devicechange', cb);
  };
}

export function stopStream(stream: MediaStream | null | undefined): void {
  for (const t of stream?.getTracks() ?? []) t.stop();
}
