import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { after, before, describe, test } from 'node:test';
import { Readable } from 'node:stream';
import { gunzipSync } from 'node:zlib';
import { HEADER_LENGTH, openAge, plainSize } from '../src/age.js';
import { startApp } from './fixtures/app.js';
import { startFakeGoogle } from './fixtures/fake-google.js';
import { dockerMissing, startSshd } from './fixtures/sshd/container.js';

const ADMIN = 'correct horse battery';
const FIRST = 'first-backup-secret-1';
const SECOND = 'second-backup-secret-2';
const UNKNOWN = 'The password of this backup is not known';

const flashOf = (response) => {
  const cookie = response.headers.getSetCookie().find((c) => c.startsWith('flash='));
  return cookie ? JSON.parse(Buffer.from(cookie.slice(6).split(';')[0], 'base64url').toString()).text : null;
};
const setPassword = (web, password, more = {}) =>
  web.post('/settings', {
    action: 'backup_password',
    admin: ADMIN,
    backup_password: password,
    backup_confirm: password,
    written: 'on',
    ...more,
  });
const row = (web, id) => web.db.prepare('SELECT * FROM backups WHERE id = ?').get(id);
const last = (web, serverId) => web.db.prepare('SELECT * FROM restores WHERE server_id = ? ORDER BY id DESC').get(serverId);
const found = (web) => web.app.locals.imports.list().rows;
const settle = (web) => web.app.locals.imports.wait();

async function backUp(web, serverId) {
  web.db
    .prepare(
      `INSERT INTO backup_settings (server_id, selection) VALUES (?, ?)
       ON CONFLICT(server_id) DO UPDATE SET selection = excluded.selection`,
    )
    .run(serverId, JSON.stringify({ folders: ['/srv/data'], volumes: [], databases: [] }));
  const { id, error } = web.backups.startBackup(serverId);
  assert.equal(error, undefined);
  await web.backups.wait(serverId);
  const done = row(web, id);
  assert.deepEqual([done.state, done.error], ['done', null]);
  return done;
}

async function restore(web, from, backupId, form, to = from) {
  const response = await web.post(`/servers/${from}/backups/${backupId}/restore`, form);
  assert.equal(response.status, 303, `restore of ${backupId}`);
  await web.restores.wait(to);
  return last(web, to);
}

const download = async (web, serverId, id, query = '') => {
  const response = await web.get(`/servers/${serverId}/backups/${id}/download${query}`);
  assert.equal(response.status, 200);
  return { headers: response.headers, body: Buffer.from(await response.arrayBuffer()) };
};

async function upload(web, name, bytes) {
  const { id } = await (await web.post('/import/upload', { name, size: bytes.length })).json();
  await web.send(`/import/upload/${id}?offset=0`, {
    method: 'POST',
    headers: { 'content-type': 'application/octet-stream' },
    body: bytes,
  });
  await settle(web);
  return found(web).find((item) => item.key === id);
}

test('the settings of the backup password', async (t) => {
  const web = await startApp();
  t.after(() => web.stop());
  const current = () => web.app.locals.passwords.current();
  const refused = async (response, message) => {
    assert.equal(response.status, 400);
    const page = await response.text();
    assert.match(page, message);
    assert.ok(!page.includes(FIRST), 'the password is not put back into the page');
  };
  await refused(await setPassword(web, FIRST, { admin: 'wrong admin password' }), /current password is wrong/);
  await refused(await setPassword(web, 'elevenchars'), /at least 12 characters/);
  await refused(await setPassword(web, 'x'.repeat(201)), /at most 200 characters/);
  await refused(await setPassword(web, FIRST, { backup_confirm: SECOND }), /do not match/);
  await refused(await setPassword(web, FIRST, { written: '' }), /Write the password down/);
  assert.equal(current(), null);

  assert.equal((await setPassword(web, FIRST)).status, 303);
  assert.equal(current(), FIRST);
  assert.equal((await setPassword(web, SECOND)).status, 303);
  assert.equal(current(), SECOND);
  const off = (admin) => web.post('/settings', { action: 'backup_password_off', admin });
  await refused(await off('nope'), /current password is wrong/);
  assert.equal(current(), SECOND);
  assert.equal((await off(ADMIN)).status, 303);
  assert.equal(current(), null);
  assert.deepEqual(web.app.locals.passwords.all(), [SECOND, FIRST]);
  const stored = web.db.prepare('SELECT secret FROM backup_passwords').all().map((r) => r.secret).join(' ');
  assert.ok(!stored.includes(FIRST) && !stored.includes(SECOND));
  const page = await (await web.get('/settings')).text();
  assert.ok(!page.includes(FIRST) && !page.includes(SECOND));
});

describe('locked backups', { skip: dockerMissing }, () => {
  let sshd, fake, web, disk, drive, plainBackup, onDisk, inDrive;
  const logged = [];
  const originals = {};
  const data = () => sshd.inside('cat /srv/data/f');
  const change = () => sshd.inside('echo changed > /srv/data/f');
  const inPlace = (name, safety) => ({ mode: 'inplace', confirm: name, folder: '/srv/data', ...(safety && { safety: 'on' }) });
  const addBoth = (on) => [
    on.addServer({ name: 'Zebra Disk', port: sshd.port, password: 'smtest-root-pw' }),
    on.addServer({ name: 'Zebra Web', port: sshd.port, password: 'smtest-root-pw' }),
  ];
  const stored = (backup) => [...fake.files.values()].find((file) => file.id === backup.drive_file_id);

  before(async () => {
    for (const method of ['log', 'warn', 'error', 'info']) {
      originals[method] = console[method];
      console[method] = (...args) => {
        logged.push(args.join(' '));
        originals[method](...args);
      };
    }
    [sshd, fake] = await Promise.all([startSshd(), startFakeGoogle()]);
    await sshd.inside('mkdir -p /srv/data; echo zebra-marker > /srv/data/f; echo abcd > /etc/machine-id');
    web = await startApp({ google: true, fake });
    [disk, drive] = addBoth(web);
    await web.connectDrive(drive);
    plainBackup = await backUp(web, disk);
    await setPassword(web, FIRST);
  });

  after(() => {
    web?.stop();
    fake?.stop();
    sshd?.remove();
    Object.assign(console, originals);
  });

  test('the stored files are locked, on disk and in Google Drive', async () => {
    onDisk = await backUp(web, disk);
    inDrive = await backUp(web, drive);
    for (const [backup, bytes] of [
      [onDisk, readFileSync(web.backups.filePath(disk, onDisk.id))],
      [inDrive, stored(inDrive).content],
    ]) {
      assert.equal(backup.locked, 1);
      assert.match(backup.file_name, /^zebra-(disk|web)_[\d_-]+\.tar\.gz\.age$/);
      assert.equal(backup.size, bytes.length);
      assert.equal(backup.plain_size, plainSize(bytes.length, HEADER_LENGTH));
      assert.match(bytes.toString('latin1', 0, 40), /^age-encryption\.org\/v1\n-> scrypt /);
      for (const secret of ['zebra', 'Zebra', 'server-manager', FIRST]) assert.ok(!bytes.includes(secret), secret);
      assert.ok(!bytes.includes(Buffer.from([0x1f, 0x8b, 8])), 'no gzip inside');
      assert.equal(JSON.parse(backup.manifest).server.name.startsWith('Zebra'), true);
    }
    assert.equal(stored(inDrive).mimeType, 'application/octet-stream');
    assert.equal(stored(inDrive).name, inDrive.file_name);
  });

  test('download gives the plain file, and the locked one on request', async () => {
    for (const [server, backup] of [[disk, onDisk], [drive, inDrive]]) {
      const plain = await download(web, server, backup.id);
      assert.equal(plain.headers.get('content-length'), String(backup.plain_size));
      assert.equal(plain.body.length, backup.plain_size);
      assert.match(plain.headers.get('content-disposition'), /\.tar\.gz"$/);
      assert.ok(gunzipSync(plain.body).includes('zebra-marker'));
      const locked = await download(web, server, backup.id, '?locked=1');
      assert.equal(locked.body.length, backup.size);
      assert.match(locked.headers.get('content-disposition'), /\.tar\.gz\.age"$/);
      const opened = await openAge(Readable.from([locked.body]), [FIRST]);
      assert.ok(Buffer.concat(await Array.fromAsync(opened.body)).equals(plain.body));
    }
    const page = await (await web.get(`/servers/${disk}/backups`)).text();
    assert.match(page, /<span class="note">Locked<\/span>/);
    assert.equal(page.match(/Download locked file/g).length, 1, 'the unlocked one has no such link');
  });

  test('restore with a safety backup and undo work as without a password', async () => {
    await change();
    let done = await restore(web, disk, onDisk.id, inPlace('Zebra Disk', true));
    assert.deepEqual([done.state, done.error, done.problems], ['done', null, null]);
    assert.equal(await data(), 'zebra-marker\n');
    const saved = row(web, done.safety_backup_id);
    assert.equal(saved.locked, 1);
    done = await restore(web, disk, saved.id, { mode: 'smart', to: disk, confirm: 'Zebra Disk' });
    assert.deepEqual([done.state, done.error], ['done', null]);
    assert.equal(await data(), 'changed\n');
  });

  test('after a change of the password the older backups still open', async () => {
    await setPassword(web, SECOND);
    await change();
    const done = await restore(web, drive, inDrive.id, inPlace('Zebra Web'));
    assert.deepEqual([done.state, done.error], ['done', null]);
    assert.equal(await data(), 'zebra-marker\n');
    // From one server to another, and a backup from before the password.
    for (const backup of [onDisk, plainBackup]) {
      await change();
      const to = await restore(web, disk, backup.id, { mode: 'smart', to: drive, confirm: 'Zebra Web' }, drive);
      assert.deepEqual([to.state, to.error], ['done', null]);
      assert.equal(await data(), 'zebra-marker\n');
    }
  });

  test('a damaged file or an unknown password changes nothing', async () => {
    await change();
    const file = web.backups.filePath(disk, onDisk.id);
    const good = readFileSync(file);
    const bad = Buffer.from(good);
    bad[bad.length - 5] ^= 1;
    writeFileSync(file, bad);
    let done = await restore(web, disk, onDisk.id, inPlace('Zebra Disk'));
    assert.equal(done.state, 'failed');
    assert.match(done.error, /damaged or not complete\. Nothing was changed on the server\./);
    writeFileSync(file, good);

    const kept = web.db.prepare('SELECT * FROM backup_passwords').all();
    web.db.exec('DELETE FROM backup_passwords');
    done = await restore(web, disk, onDisk.id, inPlace('Zebra Disk'));
    assert.ok(done.error.startsWith(UNKNOWN), done.error);
    assert.equal((await web.get(`/servers/${disk}/backups/${onDisk.id}/download`)).status, 303);
    for (const r of kept) {
      web.db.prepare('INSERT INTO backup_passwords (id, secret, current, created_at) VALUES (?, ?, ?, ?)').run(r.id, r.secret, r.current, r.created_at);
    }
    assert.equal(await data(), 'changed\n');
  });

  test('a new install opens the backups in Google Drive with the passwords', async (t) => {
    await sshd.inside('echo zebra-marker > /srv/data/f');
    const newest = [await backUp(web, drive), await backUp(web, drive)];
    const next = await startApp({ google: true, fake });
    t.after(() => next.stop());
    const [, zebra] = addBoth(next);
    fake.ranges.length = 0;
    await next.connectDrive(zebra);
    const page = async () => (await next.get(`/servers/${zebra}/backups`)).text();
    let html = await page();
    assert.match(html, /Type the backup password to open them/);
    assert.match(html, /<dd>Zebra Web<\/dd>[\s\S]*<dd>3<\/dd>/);
    assert.ok(!html.includes('Restore to this server'));
    assert.equal(fake.ranges.length, 0, 'nothing is read without a password');

    const unlock = (password) => next.post(`/servers/${zebra}/backups/older/unlock`, { password });
    assert.match(flashOf(await unlock('not the password')), /does not open the backup/);
    assert.match(flashOf(await unlock(SECOND)), /password is right/);
    await settle(next);
    assert.equal(fake.ranges.filter((range) => range === 'bytes=0-262143').length, 2, 'the newest two are read');
    html = await page();
    assert.ok(!html.includes('Type the backup password') && !html.includes(SECOND));
    assert.equal(html.match(/Restore to this server/g).length, 1);
    assert.match(html, /<dd>127\.0\.0\.1<\/dd>/);

    // Restore the newest to the server.
    await change();
    const key = /name="key" value="(\w+)"/.exec(html)[1];
    const added = await next.post(`/servers/${zebra}/backups/older/restore`, { key });
    const id = Number(/backups\/(\d+)\/restore/.exec(added.headers.get('location'))[1]);
    const imported = row(next, id);
    assert.deepEqual(
      [imported.locked, imported.plain_size, imported.file_name],
      [1, newest[1].plain_size, newest[1].file_name],
    );
    const done = await restore(next, zebra, id, { mode: 'smart', to: zebra, confirm: 'Zebra Web' });
    assert.deepEqual([done.state, done.error], ['done', null]);
    assert.equal(await data(), 'zebra-marker\n');

    // The oldest has the first password, which this app does not know yet.
    await next.post('/import/show', { server: zebra });
    const oldest = () => found(next).find((item) => item.fileName === inDrive.file_name && item.from === 'drive');
    assert.deepEqual([oldest().manifest, oldest().state, oldest().match.serverId], [null, 'ready', zebra]);
    const add = () => {
      const { key: pick } = oldest();
      return next.post('/import/add', { pick, [`server-${pick}`]: String(zebra) });
    };
    const latest = () => next.db.prepare('SELECT * FROM backups ORDER BY id DESC').get();
    await add();
    await settle(next);
    assert.equal(latest().state, 'failed');
    assert.ok(latest().error.startsWith(UNKNOWN), latest().error);

    // Uploaded, it asks for its password; the right one is kept.
    const locked = await upload(next, inDrive.file_name, stored(inDrive).content);
    assert.deepEqual([locked.state, locked.match.serverId], ['locked', zebra]);
    const importPage = await (await next.get('/import')).text();
    assert.match(importPage, /Password of this backup/);
    const wrong = await next.post('/import/unlock', { key: locked.key, password: 'wrong again' });
    assert.match(await wrong.text(), /does not open the backup/);
    assert.equal((await next.post('/import/unlock', { key: locked.key, password: FIRST })).status, 303);
    await settle(next);
    const ready = found(next).find((item) => item.key === locked.key);
    assert.deepEqual([ready.state, ready.locked, ready.manifest.server.name], ['ready', true, 'Zebra Web']);
    await add();
    await settle(next);
    const read = latest();
    assert.deepEqual([read.state, read.locked, read.plain_size], ['done', 1, inDrive.plain_size]);
    assert.ok(read.manifest.includes('Zebra Web'));
    const plain = await download(next, zebra, read.id);
    assert.equal(createHash('md5').update(plain.body).digest('hex'), createHash('md5').update((await download(web, drive, inDrive.id)).body).digest('hex'));
  });

  test('wrong passwords are limited', async (t) => {
    const next = await startApp();
    t.after(() => next.stop());
    const locked = await upload(next, onDisk.file_name, readFileSync(web.backups.filePath(disk, onDisk.id)));
    const unlock = async (password) => (await next.post('/import/unlock', { key: locked.key, password })).text();
    for (let i = 0; i < 10; i += 1) assert.match(await unlock(`wrong ${i}`), /does not open/);
    assert.match(await unlock(FIRST), /Too many wrong passwords\. Wait 15 minutes/);
    assert.equal(next.app.locals.passwords.all().length, 0);
  });

  test('old locked backups are deleted, and the password is written nowhere', async () => {
    assert.equal((await web.post(`/servers/${drive}/backups/keep`, { enabled: 'on', keep: '1' })).status, 303);
    const kept = await backUp(web, drive);
    const left = web.db.prepare(`SELECT id FROM backups WHERE server_id = ? AND "trigger" = 'manual'`).all(drive);
    assert.deepEqual(left.map((r) => r.id), [kept.id]);
    assert.ok(!stored(inDrive) && stored(kept));

    const texts = [...logged];
    for (const url of ['/settings', '/import', `/servers/${disk}/backups`, `/servers/${drive}/backups`, `/servers/${disk}/backups/${onDisk.id}/restore`]) {
      texts.push(await (await web.get(url)).text());
    }
    for (const r of web.db.prepare('SELECT * FROM backups').all()) texts.push(JSON.stringify(r));
    for (const r of web.db.prepare('SELECT * FROM restores').all()) texts.push(JSON.stringify(r));
    for (const password of [FIRST, SECOND]) assert.ok(!texts.join('\n').includes(password));
  });
});
