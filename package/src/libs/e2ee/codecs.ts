import { RtcError } from '../../utils/helpers/errors.js';

/**
 * How many leading bytes of an encoded frame stay readable.
 *
 * Browsers packetize some codecs by parsing the frame payload, so those
 * bytes must not be encrypted (they are still authenticated as AAD):
 * - Opus: TOC byte.
 * - VP8: payload header (10 bytes on key frames, 3 on delta frames).
 * - VP9: packetized from metadata, nothing needs to be clear.
 * H.264 and AV1 packetizers parse NAL units / OBUs throughout the frame and
 * are not compatible with whole-frame encryption; negotiate VP8/VP9 with E2EE.
 */
export function clearPrefixBytes(mimeType: string, isKeyFrame: boolean): number {
  const codec = mimeType.toLowerCase().replace(/^(audio|video)\//, '');
  switch (codec) {
    case 'opus':
    case 'red':
      return 1;
    case 'vp8':
      return isKeyFrame ? 10 : 3;
    case 'vp9':
      return 0;
    case 'pcmu':
    case 'pcma':
    case 'g722':
      return 0;
    default:
      throw new RtcError(
        'ERR_UNSUPPORTED',
        `codec ${mimeType} is not supported with frame encryption; use Opus/VP8/VP9`,
      );
  }
}

export const E2EE_COMPATIBLE_VIDEO_CODECS = ['VP8', 'VP9'] as const;
