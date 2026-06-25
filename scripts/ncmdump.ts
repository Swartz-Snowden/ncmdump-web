import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { pathToFileURL } from 'node:url';
import { decodeNcm } from '../src/lib/ncm-core.ts';
import type { AesEcbDecryptFn } from '../src/lib/ncm-core.ts';

const aesDecrypt: AesEcbDecryptFn = (data, keyHex) => {
  const key = Buffer.from(keyHex, 'hex');
  const decipher = crypto.createDecipheriv('aes-128-ecb', key, null);
  return new Uint8Array(Buffer.concat([decipher.update(data), decipher.final()]));
};

export function dump(filePath: string): string {
  const data = fs.readFileSync(filePath);
  const bytes = new Uint8Array(data.buffer, data.byteOffset, data.byteLength);

  const { audioData, format } = decodeNcm(bytes, aesDecrypt);

  const outFileName = path.basename(filePath).replace(/\.ncm$/i, '') + '.' + format;
  const outPath = path.join(path.dirname(filePath), outFileName);

  fs.writeFileSync(outPath, audioData);
  return outPath;
}

function expandPaths(arg: string): string[] {
  if (!/[*?]/.test(arg)) return [arg];
  const baseDir = path.dirname(arg);
  const pattern = path.basename(arg);
  const esc = pattern
    .replace(/[.+^${}()|[\]\\]/g, '\\$&')
    .replace(/\*/g, '.*')
    .replace(/\?/g, '.');
  const re = new RegExp(`^${esc}$`);
  let entries: string[] = [];
  try {
    entries = fs.readdirSync(baseDir);
  } catch {
    return [];
  }
  return entries
    .filter((e) => re.test(e) && fs.statSync(path.join(baseDir, e)).isFile())
    .map((e) => path.join(baseDir, e));
}

// CLI
if (import.meta.url === pathToFileURL(process.argv[1]).href) {
  const args = process.argv.slice(2);
  if (args.length === 0) {
    console.log('Usage: npx tsx scripts/ncmdump.ts <filepath|pattern> [more ...]');
    process.exit(1);
  }
  const targets = args.flatMap((a) => expandPaths(a));
  if (targets.length === 0) {
    console.error('No files matched.');
    process.exit(2);
  }
  for (const file of targets) {
    try {
      const out = dump(file);
      console.log(`Decoded: ${file} -> ${out}`);
    } catch (err) {
      console.error(`Failed: ${file}\n${err instanceof Error ? err.stack : String(err)}`);
    }
  }
}
