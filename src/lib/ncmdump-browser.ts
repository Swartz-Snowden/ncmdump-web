import * as CryptoJS from 'crypto-js';
import { decodeNcm, mimeFromFormat } from './ncm-core.ts';
import type { AesEcbDecryptFn } from './ncm-core.ts';

export interface DumpResult {
  blob: Blob;
  filename: string;
  format: string;
  meta: Record<string, unknown>;
}

function u8ToWordArray(u8: Uint8Array): CryptoJS.lib.WordArray {
  const words: number[] = [];
  let i = 0;
  const len = u8.length;
  while (i < len) {
    words.push(((u8[i++] ?? 0) << 24) | ((u8[i++] ?? 0) << 16) | ((u8[i++] ?? 0) << 8) | (u8[i++] ?? 0));
  }
  return CryptoJS.lib.WordArray.create(words, len);
}

function wordArrayToU8(wa: CryptoJS.lib.WordArray): Uint8Array {
  const { words, sigBytes } = wa;
  const out = new Uint8Array(sigBytes);
  for (let i = 0; i < sigBytes; i++) {
    out[i] = (words[i >>> 2] >>> (24 - (i % 4) * 8)) & 0xff;
  }
  return out;
}

const aesDecrypt: AesEcbDecryptFn = (data, keyHex) => {
  const key = CryptoJS.enc.Hex.parse(keyHex);
  const ciphertext = u8ToWordArray(data);
  const decrypted = CryptoJS.AES.decrypt(
    { ciphertext } as unknown as CryptoJS.lib.CipherParams,
    key,
    { mode: CryptoJS.mode.ECB, padding: CryptoJS.pad.Pkcs7 },
  );
  return wordArrayToU8(decrypted);
};

/**
 * Decode a .ncm file buffer in the browser.
 */
export function dumpNcm(input: ArrayBuffer | Uint8Array, opts?: { sourceFileName?: string }): DumpResult {
  const bytes = input instanceof Uint8Array ? input : new Uint8Array(input);
  const { audioData, format, meta } = decodeNcm(bytes, aesDecrypt);

  const base = (opts?.sourceFileName || 'output.ncm').replace(/\.ncm$/i, '');
  const filename = `${base}.${format}`;
  const blob = new Blob([audioData], { type: mimeFromFormat(format) });

  return { blob, filename, format, meta };
}

/**
 * Convenience helper: decode directly from a File object.
 */
export async function dumpNcmFile(file: File): Promise<DumpResult> {
  const buf = await file.arrayBuffer();
  return dumpNcm(buf, { sourceFileName: file.name });
}
