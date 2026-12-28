import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { Readable, Writable } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import { describe, test } from 'node:test';
import {
  AgeError,
  HEADER_LENGTH,
  LockedError,
  cipherSize,
  decryptStream,
  encrypt,
  encryptStream,
  openAge,
  plainSize,
} from '../src/age.js';
import { dockerMissing } from './fixtures/sshd/container.js';

const PASSWORD = 'correct horse battery staple';
const CHUNK = 64 * 1024;
// A small work factor keeps the tests fast. The format is the same.
const FAST = { logN: 10 };

/** The bytes in pieces of odd sizes. */
function* pieces(bytes, sizes = [1, 7, 4096, 65_551, 3]) {
  for (let at = 0, i = 0; at < bytes.length; i += 1) {
    const size = sizes[i % sizes.length];
    yield bytes.subarray(at, at + size);
    at += size;
  }
}

async function collect(source, into = []) {
  for await (const chunk of source) into.push(chunk);
  return Buffer.concat(into);
}

const lock = (plain, options = FAST, sizes) => collect(encrypt(Readable.from(pieces(plain, sizes)), PASSWORD, options));
const unlock = async (locked, passwords = [PASSWORD], sizes, into) =>
  collect((await openAge(Readable.from(pieces(locked, sizes)), passwords)).body, into);

test('every size comes back, in any pieces, and the sizes can be computed', async () => {
  for (const size of [0, 1, CHUNK - 1, CHUNK, CHUNK + 1, 2 * CHUNK, 3 * 1024 * 1024 + 123]) {
    const plain = randomBytes(size);
    const locked = await lock(plain, FAST, size > CHUNK ? [100_000, 5, 1_000_000] : undefined);
    assert.equal(locked.length, cipherSize(size), `size of ${size}`);
    assert.equal(plainSize(locked.length, HEADER_LENGTH), size);
    assert.ok((await unlock(locked, ['not this one', PASSWORD])).equals(plain), `bytes of ${size}`);
  }
  const header = (await lock(Buffer.alloc(0), {})).subarray(0, HEADER_LENGTH).toString('latin1');
  assert.match(header, /^age-encryption\.org\/v1\n-> scrypt [\w+/]{22} 17\n[\w+/]{43}\n--- [\w+/]{43}\n$/);
});

test('stream.pipeline works both ways', async () => {
  const plain = randomBytes(200_000);
  const out = [];
  await pipeline(Readable.from([plain]), encryptStream(PASSWORD, FAST), decryptStream(PASSWORD), new Writable({
    write(chunk, encoding, done) {
      out.push(chunk);
      done();
    },
  }));
  assert.ok(Buffer.concat(out).equals(plain));
});

test('a changed, cut or longer file and a wrong password are refused', async () => {
  const plain = randomBytes(2 * CHUNK + 500);
  const locked = await lock(plain);
  const changed = (at) => {
    const copy = Buffer.from(locked);
    copy[at] ^= 1;
    return copy;
  };
  const text = locked.toString('latin1');
  const header = (from, to) => Buffer.from(text.replace(from, to), 'latin1');

  await assert.rejects(unlock(locked, ['wrong password here']), LockedError);
  await assert.rejects(unlock(locked, []), LockedError);
  // The end of the MAC line, and the work factor.
  const mac = locked.indexOf('\n--- ') + 5;
  const other = Buffer.from(locked);
  other[mac] = other[mac] === 65 ? 66 : 65;
  await assert.rejects(unlock(other), AgeError);
  await assert.rejects(unlock(header(' 10\n', ' 11\n')), LockedError);
  await assert.rejects(unlock(header('age-', 'AGE-')), /not a locked backup/);
  await assert.rejects(unlock(Buffer.from('plain text')), /not a locked backup/);
  await assert.rejects(unlock(header('\n-> scrypt', '\n-> X25519 abc\n\n-> scrypt')), /damaged/);
  await assert.rejects(unlock(Buffer.concat([locked.subarray(0, 100), Buffer.alloc(8000, 'A')])), /damaged/);

  // Only what was verified comes out.
  const out = [];
  await assert.rejects(unlock(changed(HEADER_LENGTH + 16 + CHUNK + 16 + 10), [PASSWORD], undefined, out), /damaged/);
  assert.ok(Buffer.concat(out).equals(plain.subarray(0, CHUNK)));

  const sealed = HEADER_LENGTH + 16 + CHUNK + 16;
  for (const length of [HEADER_LENGTH - 10, HEADER_LENGTH + 5, HEADER_LENGTH + 16, sealed, sealed + CHUNK + 16, locked.length - 1]) {
    await assert.rejects(unlock(locked.subarray(0, length)), AgeError, `cut at ${length}`);
  }
  await assert.rejects(unlock(Buffer.concat([locked, Buffer.from('more')])), /damaged/);
  const full = await lock(randomBytes(CHUNK));
  await assert.rejects(unlock(Buffer.concat([full, Buffer.from('more bytes than a tag')])), /damaged/);
});

test('a work factor above 20 is refused before it is computed', async () => {
  const locked = (await lock(Buffer.from('x'))).toString('latin1');
  for (const logN of ['21', '40', '99']) {
    await assert.rejects(unlock(Buffer.from(locked.replace(' 10\n', ` ${logN}\n`), 'latin1')), /too much memory/);
  }
});

// Made once by the real `age -p` program (work factor 18).
const VECTOR =
  'YWdlLWVuY3J5cHRpb24ub3JnL3YxCi0+IHNjcnlwdCB5RzRQamNPZFFNWWJqeDU1V2pHY1dBIDE4CnB0b0hZNmUrcFdOZWJIdGVidTZaaS9rSDNvV3dDRTVGTXFPYWp5TnFxQ0kKLS0tIHY1eTF1a21jRThybXA3TXhRbjBUUXRyZGU2WFhvQ3p0ait3Y2VBazB6Um8K0eZKA5K6h63GWCbysRN7911SmHex+WiCSR7yyi8cz5oM3JHsPa+dLBpcJPufRmp7Gu8VFct90PGVYet17eiQPIf1jD4=';

test('a file of the real age program opens', async () => {
  const plain = await unlock(Buffer.from(VECTOR, 'base64'));
  assert.equal(plain.toString(), 'A file that the age program locked.\n');
});

describe('with the real age program', { skip: dockerMissing }, () => {
  test('each opens the files of the other', async (t) => {
    const dir = mkdtempSync(path.join(tmpdir(), 'sm-age-'));
    t.after(() => rmSync(dir, { recursive: true, force: true }));
    const docker = (args) => {
      const run = spawnSync('docker', args, { timeout: 300_000, encoding: 'utf8' });
      assert.equal(run.status, 0, run.stdout + run.stderr);
    };
    docker(['build', '-q', '-t', 'smtest-age', path.join(import.meta.dirname, 'fixtures', 'age')]);
    // age asks for the password on a terminal.
    const age = (args, confirm = '') =>
      docker([
        'run', '--rm', '--name', `smtest-age-${randomBytes(6).toString('hex')}`, '-v', `${dir}:/w`,
        '--user', `${process.getuid()}:${process.getgid()}`, '-e', `PW=${PASSWORD}`, 'smtest-age', 'expect', '-c',
        `set timeout 60; spawn age ${args}; expect "passphrase"; send "$env(PW)\\r"; ${confirm} expect eof; catch wait r; exit [lindex $r 3]`,
      ]);
    const plain = randomBytes(3 * CHUNK + 77);

    writeFileSync(path.join(dir, 'ours.age'), await lock(plain, {}));
    age('-d -o /w/opened /w/ours.age');
    assert.ok(readFileSync(path.join(dir, 'opened')).equals(plain));

    writeFileSync(path.join(dir, 'plain'), plain);
    age('-p -o /w/theirs.age /w/plain', 'expect "Confirm"; send "$env(PW)\\r";');
    assert.ok((await unlock(readFileSync(path.join(dir, 'theirs.age')))).equals(plain));
  });
});
