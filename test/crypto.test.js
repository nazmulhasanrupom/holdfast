import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { after, test } from 'node:test';
import { loadCrypto, randomToken, sha256 } from '../src/crypto.js';

const dir = mkdtempSync(path.join(tmpdir(), 'sm-crypto-'));
after(() => rmSync(dir, { recursive: true, force: true }));

test('secret.key is created once with mode 0600', () => {
  loadCrypto(dir);
  const file = path.join(dir, 'secret.key');
  const first = readFileSync(file);
  assert.equal(first.length, 32);
  assert.equal(statSync(file).mode & 0o777, 0o600);
  loadCrypto(dir);
  assert.deepEqual(readFileSync(file), first);
});

test('encrypt and decrypt round trip with a fresh IV each time', () => {
  const { encrypt, decrypt } = loadCrypto(dir);
  for (const text of ['', 'hunter2', 'pässword\n-----KEY-----']) {
    const sealed = encrypt(text);
    assert.match(sealed, /^v1:/);
    assert.equal(decrypt(sealed), text);
  }
  assert.notEqual(encrypt('same'), encrypt('same'));
});

test('decrypt rejects tampering and bad input', () => {
  const { encrypt, decrypt } = loadCrypto(dir);
  const data = Buffer.from(encrypt('secret').slice(3), 'base64url');
  for (const index of [0, 12, data.length - 1]) {
    const copy = Buffer.from(data);
    copy[index] ^= 1;
    assert.throws(() => decrypt(`v1:${copy.toString('base64url')}`));
  }
  assert.throws(() => decrypt('v1:abc'));
  assert.throws(() => decrypt('secret'));
});

test('random tokens and sha256', () => {
  assert.equal(Buffer.from(randomToken(), 'base64url').length, 32);
  assert.notEqual(randomToken(), randomToken());
  assert.equal(sha256('abc'), 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
});
