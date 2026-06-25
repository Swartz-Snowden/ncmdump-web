import { describe, it, expect } from 'vitest';
import * as CryptoJS from 'crypto-js';
import {
  u8ToWordArray,
  wordArrayToU8,
  aes128EcbDecrypt,
  mimeFromFormat,
  dumpNcm,
} from '../ncmdump-browser';

// --- u8ToWordArray ---

describe('u8ToWordArray', () => {
  it('converts an empty Uint8Array', () => {
    const wa = u8ToWordArray(new Uint8Array(0));
    expect(wa.sigBytes).toBe(0);
    expect(wa.words).toEqual([]);
  });

  it('converts a 4-byte Uint8Array to a single word', () => {
    const input = new Uint8Array([0x01, 0x02, 0x03, 0x04]);
    const wa = u8ToWordArray(input);
    expect(wa.sigBytes).toBe(4);
    expect(wa.words[0]).toBe(0x01020304);
  });

  it('converts bytes not aligned to 4-byte boundary', () => {
    const input = new Uint8Array([0xab, 0xcd, 0xef]);
    const wa = u8ToWordArray(input);
    expect(wa.sigBytes).toBe(3);
    // padded with 0: 0xABCDEF00
    expect((wa.words[0]! >>> 0).toString(16)).toBe('abcdef00');
  });

  it('handles multi-word input (8 bytes)', () => {
    const input = new Uint8Array([0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88]);
    const wa = u8ToWordArray(input);
    expect(wa.sigBytes).toBe(8);
    expect(wa.words[0]).toBe(0x11223344);
    expect(wa.words[1]).toBe(0x55667788);
  });

  it('handles a single byte', () => {
    const input = new Uint8Array([0xff]);
    const wa = u8ToWordArray(input);
    expect(wa.sigBytes).toBe(1);
    expect((wa.words[0]! >>> 0).toString(16)).toBe('ff000000');
  });
});

// --- wordArrayToU8 ---

describe('wordArrayToU8', () => {
  it('converts an empty WordArray', () => {
    const wa = CryptoJS.lib.WordArray.create([], 0);
    const result = wordArrayToU8(wa);
    expect(result).toEqual(new Uint8Array(0));
  });

  it('converts a single-word WordArray', () => {
    const wa = CryptoJS.lib.WordArray.create([0x01020304], 4);
    const result = wordArrayToU8(wa);
    expect(result).toEqual(new Uint8Array([0x01, 0x02, 0x03, 0x04]));
  });

  it('respects sigBytes less than full word length', () => {
    const wa = CryptoJS.lib.WordArray.create([0xaabbccdd], 2);
    const result = wordArrayToU8(wa);
    expect(result).toEqual(new Uint8Array([0xaa, 0xbb]));
  });

  it('handles multiple words', () => {
    const wa = CryptoJS.lib.WordArray.create([0x11223344, 0x55667788], 8);
    const result = wordArrayToU8(wa);
    expect(result).toEqual(new Uint8Array([0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88]));
  });
});

// --- roundtrip u8 -> WordArray -> u8 ---

describe('u8ToWordArray / wordArrayToU8 roundtrip', () => {
  it('roundtrips aligned data', () => {
    const input = new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8]);
    const wa = u8ToWordArray(input);
    const output = wordArrayToU8(wa);
    expect(output).toEqual(input);
  });

  it('roundtrips non-aligned data', () => {
    const input = new Uint8Array([10, 20, 30, 40, 50]);
    const wa = u8ToWordArray(input);
    const output = wordArrayToU8(wa);
    expect(output).toEqual(input);
  });

  it('roundtrips a large buffer', () => {
    const input = new Uint8Array(256);
    for (let i = 0; i < 256; i++) input[i] = i;
    const wa = u8ToWordArray(input);
    const output = wordArrayToU8(wa);
    expect(output).toEqual(input);
  });
});

// --- aes128EcbDecrypt ---

describe('aes128EcbDecrypt', () => {
  it('decrypts AES-128-ECB with PKCS7 padding', () => {
    const keyHex = '00112233445566778899aabbccddeeff';
    const key = CryptoJS.enc.Hex.parse(keyHex);
    const plaintext = CryptoJS.enc.Utf8.parse('hello world12345'); // 16 bytes

    const encrypted = CryptoJS.AES.encrypt(plaintext, key, {
      mode: CryptoJS.mode.ECB,
      padding: CryptoJS.pad.Pkcs7,
    });
    const ciphertextBytes = wordArrayToU8(encrypted.ciphertext);

    const decrypted = aes128EcbDecrypt(ciphertextBytes, keyHex);
    const decryptedText = new TextDecoder().decode(decrypted);
    expect(decryptedText).toBe('hello world12345');
  });

  it('decrypts data shorter than block size', () => {
    const keyHex = 'aabbccddeeff00112233445566778899';
    const key = CryptoJS.enc.Hex.parse(keyHex);
    const plaintext = CryptoJS.enc.Utf8.parse('short');

    const encrypted = CryptoJS.AES.encrypt(plaintext, key, {
      mode: CryptoJS.mode.ECB,
      padding: CryptoJS.pad.Pkcs7,
    });
    const ciphertextBytes = wordArrayToU8(encrypted.ciphertext);

    const decrypted = aes128EcbDecrypt(ciphertextBytes, keyHex);
    const decryptedText = new TextDecoder().decode(decrypted);
    expect(decryptedText).toBe('short');
  });

  it('decrypts multi-block data', () => {
    const keyHex = '0123456789abcdef0123456789abcdef';
    const key = CryptoJS.enc.Hex.parse(keyHex);
    const message = 'This is a longer message spanning multiple AES blocks!';
    const plaintext = CryptoJS.enc.Utf8.parse(message);

    const encrypted = CryptoJS.AES.encrypt(plaintext, key, {
      mode: CryptoJS.mode.ECB,
      padding: CryptoJS.pad.Pkcs7,
    });
    const ciphertextBytes = wordArrayToU8(encrypted.ciphertext);

    const decrypted = aes128EcbDecrypt(ciphertextBytes, keyHex);
    const decryptedText = new TextDecoder().decode(decrypted);
    expect(decryptedText).toBe(message);
  });
});

// --- mimeFromFormat ---

describe('mimeFromFormat', () => {
  it('returns audio/mpeg for mp3', () => {
    expect(mimeFromFormat('mp3')).toBe('audio/mpeg');
  });

  it('returns audio/flac for flac', () => {
    expect(mimeFromFormat('flac')).toBe('audio/flac');
  });

  it('returns audio/mp4 for m4a', () => {
    expect(mimeFromFormat('m4a')).toBe('audio/mp4');
  });

  it('returns audio/aac for aac', () => {
    expect(mimeFromFormat('aac')).toBe('audio/aac');
  });

  it('returns audio/wav for wav', () => {
    expect(mimeFromFormat('wav')).toBe('audio/wav');
  });

  it('returns audio/ogg for ogg', () => {
    expect(mimeFromFormat('ogg')).toBe('audio/ogg');
  });

  it('returns application/octet-stream for unknown format', () => {
    expect(mimeFromFormat('xyz')).toBe('application/octet-stream');
  });

  it('is case-insensitive', () => {
    expect(mimeFromFormat('MP3')).toBe('audio/mpeg');
    expect(mimeFromFormat('FLAC')).toBe('audio/flac');
    expect(mimeFromFormat('M4A')).toBe('audio/mp4');
  });
});

// --- dumpNcm integration test ---

describe('dumpNcm', () => {
  /**
   * Builds a synthetic .ncm file buffer for testing.
   * The file has the correct header, encrypted key data, encrypted metadata,
   * and XOR-encrypted audio content.
   */
  function buildSyntheticNcm(opts: { format?: string; audioContent?: Uint8Array } = {}): Uint8Array {
    const format = opts.format || 'mp3';
    const audioContent = opts.audioContent || new Uint8Array([0xde, 0xad, 0xbe, 0xef]);

    const CORE_KEY_HEX = '687A4852416D736F356B496E62617857';
    const META_KEY_HEX = '2331346C6A6B5F215C5D2630553C2728';

    // 1. Build key data
    // The decrypted key (after AES-ECB decrypt of xored key data) starts with
    // "neteasecloudmusic" (17 bytes prefix that gets stripped), followed by actual key bytes.
    const actualKey = new Uint8Array(16);
    for (let i = 0; i < 16; i++) actualKey[i] = (i * 7 + 3) & 0xff;
    const keyPrefix = new TextEncoder().encode('neteasecloudmusic');
    const fullKeyPlain = new Uint8Array(keyPrefix.length + actualKey.length);
    fullKeyPlain.set(keyPrefix);
    fullKeyPlain.set(actualKey, keyPrefix.length);

    // Encrypt with CORE_KEY using AES-128-ECB + PKCS7
    const coreKey = CryptoJS.enc.Hex.parse(CORE_KEY_HEX);
    const keyPlainWA = u8ToWordArray(fullKeyPlain);
    const keyEncrypted = CryptoJS.AES.encrypt(keyPlainWA, coreKey, {
      mode: CryptoJS.mode.ECB,
      padding: CryptoJS.pad.Pkcs7,
    });
    const keyEncBytes = wordArrayToU8(keyEncrypted.ciphertext);

    // XOR with 0x64
    const keyDataXored = new Uint8Array(keyEncBytes.length);
    for (let i = 0; i < keyEncBytes.length; i++) keyDataXored[i] = keyEncBytes[i] ^ 0x64;

    // 2. Build keyBox from actualKey (same algorithm as dumpNcm)
    const keyDecrypted = actualKey;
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

    // 3. Build metadata
    const metaObj = { format, musicName: 'Test Song', artist: [['TestArtist', 0]] };
    const metaJsonStr = 'music:' + JSON.stringify(metaObj);
    const metaPlainBytes = new TextEncoder().encode(metaJsonStr);
    const metaKey = CryptoJS.enc.Hex.parse(META_KEY_HEX);
    const metaPlainWA = u8ToWordArray(metaPlainBytes);
    const metaEncrypted = CryptoJS.AES.encrypt(metaPlainWA, metaKey, {
      mode: CryptoJS.mode.ECB,
      padding: CryptoJS.pad.Pkcs7,
    });
    const metaEncBytes = wordArrayToU8(metaEncrypted.ciphertext);
    const metaB64 = btoa(String.fromCharCode(...metaEncBytes));
    const metaB64Prefix = '163 key(Don\'t modify):';
    const metaB64Full = new TextEncoder().encode(metaB64Prefix + metaB64);

    // XOR with 0x63
    const metaDataXored = new Uint8Array(metaB64Full.length);
    for (let i = 0; i < metaB64Full.length; i++) metaDataXored[i] = metaB64Full[i] ^ 0x63;

    // 4. Encrypt audio content using keyBox (reverse of decode)
    const encryptedAudio = new Uint8Array(audioContent.length);
    for (let i = 0; i < audioContent.length; i++) {
      const j = (i + 1) & 0xff;
      const idx = (keyBox[j] + keyBox[(keyBox[j] + j) & 0xff]) & 0xff;
      encryptedAudio[i] = audioContent[i] ^ keyBox[idx];
    }

    // 5. Assemble the NCM file
    const header = new Uint8Array([0x43, 0x54, 0x45, 0x4e, 0x46, 0x44, 0x41, 0x4d]); // CTENFDAM
    const skip2 = new Uint8Array(2);
    const imageSize = 0;
    const imageData = new Uint8Array(0);

    // Calculate total size
    const totalSize =
      8 + // header
      2 + // skip
      4 + keyDataXored.length + // key section
      4 + metaDataXored.length + // meta section
      4 + // crc32
      5 + // unknown
      4 + imageData.length + // image section
      encryptedAudio.length; // audio

    const buffer = new Uint8Array(totalSize);
    const view = new DataView(buffer.buffer);
    let offset = 0;

    // Header
    buffer.set(header, offset);
    offset += 8;

    // Skip 2 bytes
    buffer.set(skip2, offset);
    offset += 2;

    // Key length + data
    view.setUint32(offset, keyDataXored.length, true);
    offset += 4;
    buffer.set(keyDataXored, offset);
    offset += keyDataXored.length;

    // Meta length + data
    view.setUint32(offset, metaDataXored.length, true);
    offset += 4;
    buffer.set(metaDataXored, offset);
    offset += metaDataXored.length;

    // CRC32 (dummy)
    view.setUint32(offset, 0, true);
    offset += 4;

    // Unknown 5 bytes
    offset += 5;

    // Image size + data
    view.setUint32(offset, imageSize, true);
    offset += 4;
    buffer.set(imageData, offset);
    offset += imageData.length;

    // Encrypted audio
    buffer.set(encryptedAudio, offset);

    return buffer;
  }

  it('throws on invalid header', () => {
    const badData = new Uint8Array(100);
    expect(() => dumpNcm(badData)).toThrow('Invalid NCM header');
  });

  it('throws when header is too short', () => {
    const shortData = new Uint8Array([0x43, 0x54, 0x45, 0x4e]);
    expect(() => dumpNcm(shortData)).toThrow('Invalid NCM header');
  });

  it('decodes a synthetic .ncm file to mp3 format', () => {
    const audioContent = new Uint8Array([0x01, 0x02, 0x03, 0x04, 0x05]);
    const ncmBuffer = buildSyntheticNcm({ format: 'mp3', audioContent });

    const result = dumpNcm(ncmBuffer, { sourceFileName: 'test_song.ncm' });

    expect(result.format).toBe('mp3');
    expect(result.filename).toBe('test_song.mp3');
    expect(result.meta.musicName).toBe('Test Song');
    expect(result.meta.artist).toEqual([['TestArtist', 0]]);
    expect(result.blob.type).toBe('audio/mpeg');

    // Verify the audio content roundtrips correctly
    return result.blob.arrayBuffer().then((buf) => {
      const decoded = new Uint8Array(buf);
      expect(decoded).toEqual(audioContent);
    });
  });

  it('decodes a synthetic .ncm file to flac format', () => {
    const audioContent = new Uint8Array(32);
    for (let i = 0; i < 32; i++) audioContent[i] = i * 8;
    const ncmBuffer = buildSyntheticNcm({ format: 'flac', audioContent });

    const result = dumpNcm(ncmBuffer, { sourceFileName: 'music.ncm' });

    expect(result.format).toBe('flac');
    expect(result.filename).toBe('music.flac');
    expect(result.blob.type).toBe('audio/flac');

    return result.blob.arrayBuffer().then((buf) => {
      const decoded = new Uint8Array(buf);
      expect(decoded).toEqual(audioContent);
    });
  });

  it('uses default filename when sourceFileName is not provided', () => {
    const ncmBuffer = buildSyntheticNcm({ format: 'mp3' });
    const result = dumpNcm(ncmBuffer);

    expect(result.filename).toBe('output.mp3');
  });

  it('accepts an ArrayBuffer input', () => {
    const audioContent = new Uint8Array([0xaa, 0xbb, 0xcc]);
    const ncmBuffer = buildSyntheticNcm({ format: 'mp3', audioContent });

    // Pass as ArrayBuffer (not Uint8Array)
    const result = dumpNcm(ncmBuffer.buffer);

    expect(result.format).toBe('mp3');
    return result.blob.arrayBuffer().then((buf) => {
      const decoded = new Uint8Array(buf);
      expect(decoded).toEqual(audioContent);
    });
  });

  it('decodes larger audio content correctly', () => {
    const audioContent = new Uint8Array(1024);
    for (let i = 0; i < 1024; i++) audioContent[i] = (i * 13 + 7) & 0xff;
    const ncmBuffer = buildSyntheticNcm({ format: 'flac', audioContent });

    const result = dumpNcm(ncmBuffer, { sourceFileName: 'big.ncm' });

    expect(result.format).toBe('flac');
    expect(result.filename).toBe('big.flac');

    return result.blob.arrayBuffer().then((buf) => {
      const decoded = new Uint8Array(buf);
      expect(decoded).toEqual(audioContent);
    });
  });
});
