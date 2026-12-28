// The age file format (age-encryption.org/v1) with one password recipient (scrypt), so that a locked
// backup also opens with the normal `age` tool. Files that are opened are untrusted input.
import { createCipheriv, createDecipheriv, createHmac, hkdfSync, randomBytes, scrypt, timingSafeEqual } from 'node:crypto';
import { promisify } from 'node:util';

const scryptAsync = promisify(scrypt);
const INTRO = 'age-encryption.org/v1';
const SALT_LABEL = 'age-encryption.org/v1/scrypt';
const CIPHER = 'chacha20-poly1305';
const CHUNK = 64 * 1024;
const TAG = 16;
const NONCE = 16;
const MAX_HEADER = 4096;
const AT_ONCE = 2; // each scrypt of our own files needs 128 MB

export const WORK = 17;
export const MAX_WORK = 20;
/** The header of a file made here. */
export const HEADER_LENGTH = 150;

export const NOT_LOCKED = 'This file is not a locked backup.';
export const DAMAGED_LOCKED = 'The locked file is damaged or not complete.';
export const UNKNOWN_PASSWORD = 'The password of this backup is not known, so it cannot be opened.';

export class AgeError extends Error {}
/** None of the passwords opens the file. */
export class LockedError extends AgeError {
  constructor() {
    super(UNKNOWN_PASSWORD);
  }
}

export const cipherSize = (plain, headerLength = HEADER_LENGTH) =>
  headerLength + NONCE + plain + TAG * Math.max(1, Math.ceil(plain / CHUNK));

export function plainSize(cipher, headerLength = HEADER_LENGTH) {
  const sealed = cipher - headerLength - NONCE;
  const plain = sealed - TAG * Math.ceil(sealed / (CHUNK + TAG));
  if (!(plain >= 0) || cipherSize(plain, headerLength) !== cipher) throw new AgeError(DAMAGED_LOCKED);
  return plain;
}

let running = 0;
const waiting = [];

async function derive(password, salt, logN) {
  while (running >= AT_ONCE) await new Promise((resolve) => waiting.push(resolve));
  running += 1;
  try {
    const N = 2 ** logN;
    return await scryptAsync(password, Buffer.concat([Buffer.from(SALT_LABEL), salt]), 32, {
      N,
      r: 8,
      p: 1,
      maxmem: 128 * 8 * (N + 4) + 1024 * 1024,
    });
  } finally {
    running -= 1;
    waiting.shift()?.();
  }
}

const hkdf = (key, salt, info) => Buffer.from(hkdfSync('sha256', key, salt, info, 32));
const headerMac = (fileKey, text) => createHmac('sha256', hkdf(fileKey, Buffer.alloc(0), 'header')).update(text).digest();
const base64 = (bytes) => bytes.toString('base64').replace(/=+$/, '');

function seal(key, nonce, plain) {
  const cipher = createCipheriv(CIPHER, key, nonce, { authTagLength: TAG });
  return Buffer.concat([cipher.update(plain), cipher.final(), cipher.getAuthTag()]);
}

/** The plain bytes, or null when they were not sealed with this key. */
function unseal(key, nonce, sealed) {
  const decipher = createDecipheriv(CIPHER, key, nonce, { authTagLength: TAG });
  decipher.setAuthTag(sealed.subarray(sealed.length - TAG));
  const plain = decipher.update(sealed.subarray(0, sealed.length - TAG));
  try {
    decipher.final();
  } catch {
    return null;
  }
  return plain;
}

const chunkNonce = (counter, last) => {
  const nonce = Buffer.alloc(12);
  nonce.writeUIntBE(counter, 5, 6);
  nonce[11] = last ? 1 : 0;
  return nonce;
};

/** Bytes that arrive in any pieces, taken out in chosen ones. */
function gather() {
  let pieces = [];
  let held = 0;
  return {
    get length() {
      return held;
    },
    push(chunk) {
      if (!chunk.length) return;
      pieces.push(chunk);
      held += chunk.length;
    },
    take(wanted) {
      const size = Math.min(wanted, held);
      if (!size) return Buffer.alloc(0);
      if (pieces[0].length < size) pieces = [Buffer.concat(pieces)];
      const out = pieces[0].subarray(0, size);
      if (pieces[0].length === size) pieces.shift();
      else pieces[0] = pieces[0].subarray(size);
      held -= size;
      return out;
    },
  };
}

/** The locked form of a source of bytes. Its last chunk is made only when the source has ended. */
export async function* encrypt(source, password, { logN = WORK } = {}) {
  const salt = randomBytes(16);
  const fileKey = randomBytes(16);
  const wrapped = seal(await derive(password, salt, logN), Buffer.alloc(12), fileKey);
  const head = `${INTRO}\n-> scrypt ${base64(salt)} ${logN}\n${base64(wrapped)}\n---`;
  const nonce = randomBytes(NONCE);
  const key = hkdf(fileKey, nonce, 'payload');
  yield Buffer.concat([Buffer.from(`${head} ${base64(headerMac(fileKey, head))}\n`), nonce]);
  const input = gather();
  let counter = 0;
  for await (const chunk of source) {
    input.push(chunk);
    // Strictly more than a chunk: only the end of the source says which one is the last.
    while (input.length > CHUNK) yield seal(key, chunkNonce(counter++, false), input.take(CHUNK));
  }
  yield seal(key, chunkNonce(counter, true), input.take(CHUNK));
}

/** A base64 text of exactly this many bytes, written the only way it can be. */
function exactly(text, length) {
  const bytes = Buffer.from(text, 'base64');
  if (bytes.length !== length || base64(bytes) !== text) throw new AgeError(DAMAGED_LOCKED);
  return bytes;
}

function parseHeader(text) {
  const lines = text.split('\n');
  // One scrypt recipient and nothing else: 4 lines and the end of the last one.
  if (lines.length !== 5 || lines[0] !== INTRO) throw new AgeError(DAMAGED_LOCKED);
  const stanza = /^-> scrypt ([A-Za-z0-9+/]+) ([1-9]\d?)$/.exec(lines[1]);
  const end = /^--- ([A-Za-z0-9+/]+)$/.exec(lines[3]);
  if (!stanza || !end) throw new AgeError(DAMAGED_LOCKED);
  const logN = Number(stanza[2]);
  if (logN > MAX_WORK) throw new AgeError('This file asks for too much memory to open, so it is refused.');
  return {
    salt: exactly(stanza[1], 16),
    logN,
    wrapped: exactly(lines[2], 32),
    mac: exactly(end[1], 32),
    signed: `${lines.slice(0, 3).join('\n')}\n---`,
  };
}

async function fileKeyOf(header, password) {
  const fileKey = unseal(await derive(password, header.salt, header.logN), Buffer.alloc(12), header.wrapped);
  if (!fileKey) return null;
  if (!timingSafeEqual(headerMac(fileKey, header.signed), header.mac)) throw new AgeError(DAMAGED_LOCKED);
  return fileKey;
}

/** Gives out verified chunks only, and fails when the last one is missing or bytes follow it. */
async function* payload(fileKey, buffer, input) {
  let done = false;
  const fill = async (size) => {
    while (!done && buffer.length < size) {
      const next = await input.next();
      if (next.done) done = true;
      else buffer.push(next.value);
    }
  };
  try {
    await fill(NONCE);
    if (buffer.length < NONCE) throw new AgeError(DAMAGED_LOCKED);
    const key = hkdf(fileKey, buffer.take(NONCE), 'payload');
    for (let counter = 0; ; counter += 1) {
      await fill(CHUNK + TAG + 1);
      const last = buffer.length <= CHUNK + TAG;
      const sealed = buffer.take(CHUNK + TAG);
      if (sealed.length < TAG || (counter > 0 && sealed.length === TAG)) throw new AgeError(DAMAGED_LOCKED);
      const plain = unseal(key, chunkNonce(counter, last), sealed);
      if (!plain) throw new AgeError(DAMAGED_LOCKED);
      if (plain.length) yield plain;
      if (last) return;
    }
  } finally {
    await input.return?.();
  }
}

/**
 * Reads the header and tries the passwords on it, in their order. Returns
 * {password, headerLength, body}, where body gives the plain bytes. Throws LockedError when none fits.
 */
export async function openAge(source, passwords) {
  const input = source[Symbol.asyncIterator]();
  try {
    let start = Buffer.alloc(0);
    let length = 0;
    while (!length) {
      const next = await input.next();
      if (!next.done) start = Buffer.concat([start, next.value]);
      const intro = Buffer.from(`${INTRO}\n`);
      const seen = Math.min(start.length, intro.length);
      if (!start.subarray(0, seen).equals(intro.subarray(0, seen))) throw new AgeError(NOT_LOCKED);
      const at = start.indexOf('\n--- ');
      const end = at < 0 ? -1 : start.indexOf('\n', at + 1);
      if (end >= 0 && end < MAX_HEADER) length = end + 1;
      else if (next.done || start.length >= MAX_HEADER) throw new AgeError(DAMAGED_LOCKED);
    }
    const header = parseHeader(start.toString('latin1', 0, length));
    for (const password of passwords) {
      const fileKey = await fileKeyOf(header, password);
      if (!fileKey) continue;
      const rest = gather();
      rest.push(start.subarray(length));
      return { password, headerLength: length, body: payload(fileKey, rest, input) };
    }
    throw new LockedError();
  } catch (error) {
    await input.return?.();
    throw error;
  }
}

/** For stream.pipeline. */
export const encryptStream = (password, options) => (source) => encrypt(source, password, options);
export const decryptStream = (password) =>
  async function* (source) {
    yield* (await openAge(source, [password])).body;
  };
