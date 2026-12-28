import { createCipheriv, createDecipheriv, createHash, randomBytes } from 'node:crypto';
import { chmodSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';

const PREFIX = 'v1:';
const IV_LENGTH = 12;
const TAG_LENGTH = 16;

export function randomToken() {
  return randomBytes(32).toString('base64url');
}

export function sha256(text) {
  return createHash('sha256').update(text).digest('hex');
}

function loadKey(dataDir) {
  mkdirSync(dataDir, { recursive: true, mode: 0o700 });
  const file = path.join(dataDir, 'secret.key');
  try {
    writeFileSync(file, randomBytes(32), { flag: 'wx', mode: 0o600 });
  } catch (error) {
    if (error.code !== 'EEXIST') throw error;
  }
  try {
    chmodSync(file, 0o600);
  } catch (error) {
    console.warn(`Could not restrict secret.key: ${error.message}`);
  }
  const key = readFileSync(file);
  if (key.length !== 32) throw new Error(`${file} is damaged: it must hold 32 bytes. Restore it from a backup.`);
  return key;
}

export function loadCrypto(dataDir) {
  const key = loadKey(dataDir);
  return {
    encrypt(text) {
      const iv = randomBytes(IV_LENGTH);
      const cipher = createCipheriv('aes-256-gcm', key, iv, { authTagLength: TAG_LENGTH });
      const body = Buffer.concat([cipher.update(text, 'utf8'), cipher.final()]);
      return PREFIX + Buffer.concat([iv, cipher.getAuthTag(), body]).toString('base64url');
    },
    decrypt(value) {
      if (typeof value !== 'string' || !value.startsWith(PREFIX)) throw new Error('Unknown secret format');
      const data = Buffer.from(value.slice(PREFIX.length), 'base64url');
      if (data.length < IV_LENGTH + TAG_LENGTH) throw new Error('Secret is too short');
      const decipher = createDecipheriv('aes-256-gcm', key, data.subarray(0, IV_LENGTH), {
        authTagLength: TAG_LENGTH,
      });
      decipher.setAuthTag(data.subarray(IV_LENGTH, IV_LENGTH + TAG_LENGTH));
      const body = data.subarray(IV_LENGTH + TAG_LENGTH);
      return Buffer.concat([decipher.update(body), decipher.final()]).toString('utf8');
    },
  };
}
