/**
 * Platform-independent NCM decoding core.
 * Shared between the browser module and the Node CLI script.
 */

export const CORE_KEY_HEX = '687A4852416D736F356B496E62617857';
export const META_KEY_HEX = '2331346C6A6B5F215C5D2630553C2728';

const NCM_HEADER = [0x43, 0x54, 0x45, 0x4e, 0x46, 0x44, 0x41, 0x4d]; // "CTENFDAM"

export type AesEcbDecryptFn = (data: Uint8Array, keyHex: string) => Uint8Array;

export interface NcmSections {
  keyData: Uint8Array;
  metaData: Uint8Array;
  imageData: Uint8Array;
  audioData: Uint8Array;
  crc32: number;
}

export interface NcmResult {
  audioData: Uint8Array;
  format: string;
  meta: Record<string, unknown>;
}

export function validateHeader(bytes: Uint8Array): void {
  for (let i = 0; i < 8; i++) {
    if (bytes[i] !== NCM_HEADER[i]) throw new Error('Invalid NCM header');
  }
}

export function xorBytes(data: Uint8Array, value: number): void {
  for (let i = 0; i < data.length; i++) data[i] ^= value;
}

export function buildKeyBox(keyDecrypted: Uint8Array): Uint8Array {
  const keyBox = new Uint8Array(256);
  for (let i = 0; i < 256; i++) keyBox[i] = i;
  let c = 0;
  let lastByte = 0;
  let keyOffset = 0;
  for (let i = 0; i < 256; i++) {
    const swap = keyBox[i];
    c = (swap + lastByte + keyDecrypted[keyOffset]) & 0xff;
    keyOffset += 1;
    if (keyOffset >= keyDecrypted.length) keyOffset = 0;
    keyBox[i] = keyBox[c];
    keyBox[c] = swap;
    lastByte = c;
  }
  return keyBox;
}

export function decryptAudio(audioIn: Uint8Array, keyBox: Uint8Array): Uint8Array {
  const audioOut = new Uint8Array(audioIn.length);
  for (let i = 0; i < audioIn.length; i++) {
    const j = (i + 1) & 0xff;
    const idx = (keyBox[j] + keyBox[(keyBox[j] + j) & 0xff]) & 0xff;
    audioOut[i] = audioIn[i] ^ keyBox[idx];
  }
  return audioOut;
}

export function mimeFromFormat(format: string): string {
  switch (format.toLowerCase()) {
    case 'mp3':
      return 'audio/mpeg';
    case 'flac':
      return 'audio/flac';
    case 'm4a':
      return 'audio/mp4';
    case 'aac':
      return 'audio/aac';
    case 'wav':
      return 'audio/wav';
    case 'ogg':
      return 'audio/ogg';
    default:
      return 'application/octet-stream';
  }
}

export function parseSections(bytes: Uint8Array): NcmSections {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  let offset = 0;

  validateHeader(bytes);
  offset += 10; // 8-byte header + 2-byte skip

  const keyLength = view.getUint32(offset, true);
  offset += 4;
  const keyData = bytes.slice(offset, offset + keyLength);
  offset += keyLength;
  xorBytes(keyData, 0x64);

  const metaLength = view.getUint32(offset, true);
  offset += 4;
  const metaData = bytes.slice(offset, offset + metaLength);
  offset += metaLength;
  xorBytes(metaData, 0x63);

  const crc32 = view.getUint32(offset, true);
  offset += 4;
  offset += 5;
  const imageSize = view.getUint32(offset, true);
  offset += 4;
  const imageData = bytes.slice(offset, offset + imageSize);
  offset += imageSize;

  const audioData = bytes.subarray(offset);

  return { keyData, metaData, imageData, audioData, crc32 };
}

const textDecoder = new TextDecoder('utf-8');

export function decodeMetaBase64(metaData: Uint8Array): Uint8Array {
  const b64 = textDecoder.decode(metaData.subarray(22));
  return Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
}

export function parseMetaJson(metaPlain: Uint8Array): Record<string, unknown> {
  return JSON.parse(textDecoder.decode(metaPlain).slice(6)) as Record<string, unknown>;
}

/**
 * Full NCM decode pipeline. Caller supplies the platform-specific AES-128-ECB decryptor.
 */
export function decodeNcm(bytes: Uint8Array, aesDecrypt: AesEcbDecryptFn): NcmResult {
  const sections = parseSections(bytes);

  const keyDecrypted = aesDecrypt(sections.keyData, CORE_KEY_HEX).subarray(17);
  const keyBox = buildKeyBox(keyDecrypted);

  const metaEncrypted = decodeMetaBase64(sections.metaData);
  const metaPlain = aesDecrypt(metaEncrypted, META_KEY_HEX);
  const meta = parseMetaJson(metaPlain);

  const audioData = decryptAudio(sections.audioData, keyBox);
  const format = ((meta.format as string) || 'mp3').toLowerCase();

  return { audioData, format, meta };
}
