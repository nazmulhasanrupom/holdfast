import assert from 'node:assert/strict';
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from 'node:fs';
import http from 'node:http';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { after, before, describe, test } from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { migrations, openDb } from '../src/db.js';
import { discover } from '../src/discovery.js';
import { BAD_LINK, NOT_VISIBLE, NO_DRIVE, matchServer, parseDriveLink } from '../src/imports.js';
import { startApp } from './fixtures/app.js';
import { startFakeGoogle } from './fixtures/fake-google.js';
import { dockerMissing, startSshd } from './fixtures/sshd/container.js';
import { described, tarGz } from './fixtures/tar.js';

const NAME = 'web_2026-03-04_05-06-07.tar.gz';
const FOLDER = 'application/vnd.google-apps.folder';

const rows = (web) => web.db.prepare('SELECT * FROM backups ORDER BY id').all();
const found = (web) => web.app.locals.imports.list().rows;
const settle = (web) => web.app.locals.imports.wait();
const incoming = (web) => {
  const dir = path.join(web.dataDir, 'server-manager-backups', 'incoming');
  return existsSync(dir) ? readdirSync(dir) : [];
};

const putPiece = (web, id, offset, body, headers = {}) =>
  web.send(`/import/upload/${id}?offset=${offset}`, {
    method: 'POST',
    headers: { 'content-type': 'application/octet-stream', ...headers },
    body,
  });

async function startUpload(web, name, size) {
  const response = await web.post('/import/upload', { name, size });
  return { status: response.status, ...(await response.json()) };
}

/** Uploads a whole file and returns its list item once it has been read. */
async function upload(web, name, bytes) {
  const { id } = await startUpload(web, name, bytes.length);
  assert.deepEqual(await (await putPiece(web, id, 0, bytes)).json(), { received: bytes.length, done: true });
  await settle(web);
  return found(web).find((row) => row.key === id);
}

/** The import form: picks is [[key, serverId]]. */
const add = (web, picks) =>
  web.post('/import/add', picks.flatMap(([key, server]) => [['pick', key], [`server-${key}`, String(server)]]));

async function search(web, link = '') {
  const response = await web.post('/import/search', { link });
  assert.equal(response.status, 303, (await response.text()).match(/role="alert">[^<]*/)?.[0]);
  await settle(web);
  return found(web).filter((row) => row.from === 'drive');
}

test('the forms of a Drive link', () => {
  const id = '1AbC_def-GHIjklmnop';
  for (const link of [
    id,
    ` https://drive.google.com/drive/folders/${id}?usp=sharing `,
    `https://drive.google.com/drive/u/2/folders/${id}`,
    `https://drive.google.com/open?id=${id}`,
    `https://drive.google.com/file/d/${id}/view?usp=drive_link`,
    `https://drive.google.com/file/d/${id}`,
  ]) {
    assert.equal(parseDriveLink(link), id, link);
  }
  for (const link of [
    '',
    'short',
    'a'.repeat(201),
    `http://drive.google.com/drive/folders/${id}`,
    `https://drive.google.com.evil.example/drive/folders/${id}`,
    `https://evil.example/drive/folders/${id}`,
    `https://drive.google.com@evil.example/drive/folders/${id}`,
    'https://drive.google.com/drive/folders/../../x',
    `https://drive.google.com/drive/folders/${id}' or name != '`,
    `https://drive.google.com/drive/my-drive`,
    `file:///drive/folders/${id}`,
  ]) {
    assert.equal(parseDriveLink(link), null, link);
  }
});

test('which server a backup belongs to', () => {
  const [a, b] = ['a', 'b'].map((c) => c.repeat(64));
  const servers = [
    { id: 1, name: 'Web One', host: 'one.example', machineId: a },
    { id: 2, name: 'db', host: '10.0.0.2', machineId: null },
  ];
  const match = (source) => {
    const { serverId, kind } = matchServer(source, servers);
    return [serverId, kind];
  };
  assert.deepEqual(match({ name: 'web one', host: 'x', machineId: a }), [1, 'same']);
  assert.deepEqual(match({ name: 'x', host: 'ONE.example', machineId: a }), [1, 'same']);
  assert.deepEqual(match({ name: 'x', host: 'x', machineId: a }), [1, 'probably']);
  assert.deepEqual(match({ name: 'db', host: 'x', machineId: b }), [2, 'probably']);
  assert.deepEqual(match({ name: 'x', host: '10.0.0.2' }), [2, 'probably']);
  assert.deepEqual(match({ name: 'x', host: 'x', machineId: b }), [null, 'unknown']);
  assert.deepEqual(match({ name: null, host: null, machineId: null }), [null, 'unknown']);
  // A name from a file name lost its capitals and spaces.
  assert.deepEqual(match({ name: 'web-one', fromName: true }), [1, 'probably']);
  assert.equal(matchServer({ name: 'db' }, servers).reason, 'Probably db: the same name.');
});

test('the migration keeps the old rows, their ids and the restores', () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'sm-migrate-'));
  const old = new DatabaseSync(path.join(dir, 'app.db'));
  old.exec('PRAGMA foreign_keys = ON');
  for (const sql of migrations.slice(0, 5)) old.exec(sql);
  old.exec('PRAGMA user_version = 5');
  old.exec(`INSERT INTO servers (name, host, port, username, auth_type, secret_enc, created_at)
    VALUES ('web', 'h', 22, 'root', 'password', 'x', 0)`);
  const backup = old.prepare(
    `INSERT INTO backups (server_id, "trigger", state, target, file_name, contents, created_at)
     VALUES (1, ?, 'done', 'disk', ?, '{}', 5)`,
  );
  backup.run('manual', 'one');
  backup.run('schedule', 'two');
  backup.run('manual', 'gone');
  old.exec('DELETE FROM backups WHERE id = 3');
  old.exec(`INSERT INTO restores (server_id, backup_id, backup_name, mode, items, state, created_at)
    VALUES (1, 2, 'two', 'folder', '{}', 'done', 0)`);
  old.close();

  const db = openDb(dir);
  assert.deepEqual(
    db.prepare('SELECT id, "trigger", file_name, contents, manifest FROM backups ORDER BY id').all().map((r) => ({ ...r })),
    [
      { id: 1, trigger: 'manual', file_name: 'one', contents: '{}', manifest: null },
      { id: 2, trigger: 'schedule', file_name: 'two', contents: '{}', manifest: null },
    ],
  );
  assert.equal(db.prepare('SELECT backup_id FROM restores').get().backup_id, 2);
  const { lastInsertRowid } = db
    .prepare(`INSERT INTO backups (server_id, "trigger", state, target, file_name, created_at) VALUES (1, 'import', 'done', 'disk', 'x', 0)`)
    .run();
  assert.equal(Number(lastInsertRowid), 4, 'the id of a deleted backup is not used again');
  // The references still work.
  db.exec('DELETE FROM backups WHERE id = 2');
  assert.equal(db.prepare('SELECT backup_id FROM restores').get().backup_id, null);
  assert.equal(db.prepare('PRAGMA foreign_keys').get().foreign_keys, 1);
  db.exec('DELETE FROM servers');
  assert.equal(db.prepare('SELECT COUNT(*) AS n FROM backups').get().n, 0);
  db.close();
  rmSync(dir, { recursive: true, force: true });
});

describe('uploaded backups', () => {
  let web, one, two;
  before(async () => {
    web = await startApp();
    one = web.addServer({ name: 'web' });
    two = web.addServer({ name: 'other' });
  });
  after(() => web.stop());

  test('pieces: repeated, missing, broken off, from elsewhere and without a login', async () => {
    const bytes = described({ files: [{ name: './srv/data/f', data: randomBytes(200_000) }] });
    const origin = 'https://evil.example';
    const refusedStart = await web.send('/import/upload', {
      method: 'POST',
      headers: { origin },
      body: new URLSearchParams({ name: NAME, size: bytes.length }),
    });
    assert.equal(refusedStart.status, 403);

    const { id, piece } = await startUpload(web, NAME, bytes.length);
    assert.equal(piece, 8 * 1024 * 1024);
    assert.equal((await putPiece(web, id, 0, bytes, { origin })).status, 403);
    const stranger = await putPiece(web, id, 0, bytes, { cookie: '' });
    assert.deepEqual([stranger.status, stranger.headers.get('location')], [303, '/login']);

    assert.deepEqual(await (await putPiece(web, id, 0, bytes.subarray(0, 1000))).json(), { received: 1000, done: false });
    for (const offset of [0, 2000]) {
      const response = await putPiece(web, id, offset, bytes.subarray(offset, offset + 1000));
      assert.deepEqual([response.status, (await response.json()).received], [409, 1000]);
    }

    // The connection ends in the middle of a piece: what arrived counts.
    const sent = bytes.subarray(1000, 60_000);
    const cookie = web.cookie();
    await new Promise((resolve, reject) => {
      const request = http.request(`${web.base}/import/upload/${id}?offset=1000`, {
        method: 'POST',
        headers: { cookie, origin: web.base, 'content-type': 'application/octet-stream', 'content-length': bytes.length - 1000 },
      });
      request.on('error', () => {});
      request.on('close', resolve);
      request.write(sent, (error) => (error ? reject(error) : setTimeout(() => request.destroy(), 100)));
    });
    let held;
    for (let i = 0; i < 100; i += 1) {
      held = (await (await web.send(`/import/upload/${id}`)).json()).received;
      const probe = await putPiece(web, id, held, Buffer.alloc(0));
      if (probe.status === 200) break;
      await delay(20);
    }
    assert.ok(held >= 1000 && held <= 60_000, String(held));
    const last = await (await putPiece(web, id, held, bytes.subarray(held))).json();
    assert.deepEqual(last, { received: bytes.length, done: true });
    await settle(web);
    const item = found(web).find((row) => row.key === id);
    assert.equal(item.state, 'ready');
    const file = path.join(web.dataDir, 'server-manager-backups', 'incoming', `${id}.part`);
    assert.equal(statSync(file).mode & 0o777, 0o600);
    assert.ok(readFileSync(file).equals(bytes));
    await web.post('/import/remove', { remove: id });
    assert.deepEqual(incoming(web), []);
  });

  test('a wrong size, no size, no room and too many at once', async () => {
    const { id } = await startUpload(web, NAME, 100);
    const response = await putPiece(web, id, 0, randomBytes(200));
    assert.equal(response.status, 400);
    assert.match((await response.json()).error, /larger than announced/);
    assert.equal((await web.send(`/import/upload/${id}`)).status, 404);
    assert.deepEqual(incoming(web), []);
    for (const size of ['0', '-1', 'x', '1e9', '']) assert.equal((await startUpload(web, NAME, size)).status, 400, size);
    assert.equal((await startUpload(web, NAME, 2 ** 40)).status, 507);
    assert.equal((await putPiece(web, 'f'.repeat(32), 0, 'x')).status, 404);

    const open = [];
    for (const size of [10, 20, 30]) open.push((await startUpload(web, NAME, size)).id);
    assert.equal((await startUpload(web, NAME, 40)).status, 429);
    // The same file again takes the place of its first try.
    const again = await startUpload(web, NAME, 30);
    assert.equal(again.status, 200);
    assert.equal(incoming(web).length, 3);
    for (const key of [open[0], open[1], again.id]) await web.post('/import/remove', { remove: key });
    assert.deepEqual(incoming(web), []);
  });

  test('a damaged or foreign file is refused and deleted', async () => {
    const good = described();
    for (const [bytes, message] of [
      [good.subarray(0, good.length - 40), /damaged or not complete/],
      [randomBytes(3000), /not a Holdfast backup/],
    ]) {
      const item = await upload(web, NAME, bytes);
      assert.equal(item.state, 'error');
      assert.match(item.error, message);
      assert.deepEqual(incoming(web), []);
      assert.match(await (await web.get('/import')).text(), message);
      const response = await add(web, [[item.key, one]]);
      assert.equal(response.status, 400);
      await web.post('/import/remove', { remove: item.key });
    }
    assert.deepEqual(rows(web), []);
  });

  test('import for the right server, once, with everything escaped', async () => {
    const backupId = randomUUID();
    const bytes = described({ head: { backupId, server: { name: '<b>old</b>', host: 'old.example', port: 2222, username: 'ops' } } });
    const item = await upload(web, '<img src=x>.tar.gz', bytes);
    assert.equal(item.match.kind, 'unknown');
    const page = await (await web.get('/import')).text();
    assert.ok(!page.includes('<b>old') && !page.includes('<img src=x'));
    assert.match(page, /&lt;img src=x&gt;/);
    const link = /href="(\/servers\/new\?[^"]+)"/.exec(page)[1].replaceAll('&amp;', '&');
    const prefilled = await (await web.get(link)).text();
    assert.match(prefilled, /value="old.example"/);
    assert.match(prefilled, /value="2222"/);
    assert.match(prefilled, /value="ops"/);
    assert.match(prefilled, /name="back" value="import"/);
    assert.ok(!prefilled.includes('<b>old'));
    const bad = await (await web.get('/servers/new?host=a%20b&port=99999&username=a%20b&back=//evil.example')).text();
    assert.ok(!bad.includes('a b') && !bad.includes('99999') && !bad.includes('evil'));

    assert.equal((await add(web, [[item.key, '999']])).status, 400);
    assert.equal((await web.post('/import/add', {})).status, 400);
    const response = await add(web, [[item.key, one]]);
    const [row] = rows(web);
    assert.equal(response.headers.get('location'), `/servers/${one}/backups/${row.id}/restore`);
    assert.deepEqual(
      [row.server_id, row.trigger, row.state, row.target, row.size, row.file_name],
      [one, 'import', 'done', 'disk', bytes.length, 'web_2026-03-04_05-06-07.tar.gz'],
    );
    assert.equal(new Date(row.created_at).toISOString(), '2026-03-04T05:06:07.000Z');
    assert.deepEqual(JSON.parse(row.contents).folders, [{ name: '/srv/data', path: '/srv/data' }]);
    assert.equal(JSON.parse(row.manifest).backupId, backupId);
    assert.ok(readFileSync(web.backups.filePath(one, row.id)).equals(bytes));
    assert.deepEqual(incoming(web), []);
    assert.deepEqual(found(web), []);
    assert.equal((await web.get(response.headers.get('location'))).status, 200);
    assert.match(await (await web.get(`/servers/${one}/backups`)).text(), /Imported/);

    const second = await upload(web, NAME, bytes);
    assert.equal(second.already, true);
    const refused = await add(web, [[second.key, one]]);
    assert.equal(refused.status, 400);
    assert.match(await refused.text(), /already in the list of web/);
    assert.equal(rows(web).length, 1);

    // For another server it is allowed, and several files lead to its list.
    const older = await upload(web, NAME, tarGz(['./srv/old/', './srv/old/f']));
    assert.equal(older.match.serverId, one, 'the name in the file name');
    const both = await add(web, [[second.key, two], [older.key, two]]);
    assert.equal(both.headers.get('location'), `/servers/${two}/backups`);
    assert.deepEqual(rows(web).map((r) => r.server_id), [one, two, two]);
    assert.deepEqual(JSON.parse(rows(web)[2].contents).folders, [{ name: '/srv/old', path: '/srv/old' }]);
    assert.equal(rows(web)[2].manifest, null);
  });

  test('uploads that were not imported are gone after a restart', async () => {
    const first = await startApp();
    await startUpload(first, NAME, 100);
    await upload(first, NAME, described());
    assert.equal(incoming(first).length, 2);
    first.stop({ keepData: true });
    const second = await startApp({ dataDir: first.dataDir });
    assert.deepEqual(incoming(second), []);
    second.stop();
  });
});

describe('backups found in Google Drive', () => {
  let web, fake, one, spare;
  const TOP = 'smtest-top-folder-1';
  const nameOf = (day) => `web_2026-04-${String(day).padStart(2, '0')}_01-02-03.tar.gz`;
  const backup = (day, parent, more = {}) =>
    fake.addFile({
      name: nameOf(day),
      parent,
      content: described({ head: { backupId: randomUUID(), createdAt: `2026-04-${String(day).padStart(2, '0')}T01:02:03Z`, server: { name: 'web', host: '127.0.0.1' } } }),
      ...more,
    });
  const folder = (id, name, parent, owner) => fake.addFile({ id, name, parent, owner, mimeType: FOLDER, content: null });

  before(async () => {
    fake = await startFakeGoogle();
    web = await startApp({ fake });
    one = web.addServer({ name: 'web' });
    spare = web.addServer({ name: 'spare' });
  });
  after(() => {
    web.stop();
    fake.stop();
  });

  test('without a connected Drive it says so', async () => {
    const response = await web.post('/import/search', { link: '' });
    assert.equal(response.status, 400);
    const page = await response.text();
    assert.ok(page.includes(NO_DRIVE.replace("'", '&#39;')));
    assert.match(page, /href="\/servers"/);
  });

  test('a folder link: subfolders, pages, and only what is a backup', async () => {
    await web.connectDrive(one);
    folder(TOP, 'client <b>', undefined);
    let parent = TOP;
    backup(1, TOP);
    for (const level of [1, 2, 3, 4]) {
      parent = folder(`smtest-level-${level}`, `level ${level}`, parent);
      backup(level + 1, parent);
    }
    fake.addFile({ name: 'holiday.tar.gz', parent: TOP, content: randomBytes(100) });
    fake.addFile({ name: 'notes.txt', parent: TOP, content: Buffer.from('x') });
    fake.addFile({ name: nameOf(9), parent: TOP, content: tarGz(['./srv/plain/']) });
    fake.pageSize = 2;
    fake.queries.length = 0;
    const items = await search(web, `https://drive.google.com/drive/u/0/folders/${TOP}`);
    fake.pageSize = 1000;
    assert.deepEqual(items.map((i) => i.fileName), [9, 4, 3, 2, 1].map(nameOf));
    assert.deepEqual(items.map((i) => i.folder), ['client <b>', 'level 3', 'level 2', 'level 1', 'client <b>']);
    assert.equal(items[0].manifest, null);
    assert.equal(items[1].manifest.server.name, 'web');
    assert.ok(fake.ranges.includes('bytes=0-262143'));
    assert.ok(fake.queries.filter((q) => q.startsWith(`'${TOP}'`)).length > 1, 'more than one page');
    const page = await (await web.get('/import')).text();
    assert.ok(!page.includes('client <b>'));
    assert.match(page, /Probably web: the same name\.|Same server|Probably web: the same address\./);
  });

  test('a folder that cannot be seen, a bad link, and an empty folder', async () => {
    folder('smtest-hidden-folder', 'secret', undefined, 'acc-9');
    assert.deepEqual(await search(web, 'smtest-hidden-folder'), []);
    assert.ok((await (await web.get('/import')).text()).includes(NOT_VISIBLE));
    const response = await web.post('/import/search', { link: 'https://evil.example/drive/folders/smtest-hidden-folder' });
    assert.equal(response.status, 400);
    assert.ok((await response.text()).includes(BAD_LINK));
    folder('smtest-empty-folder', 'empty', undefined);
    assert.deepEqual(await search(web, 'smtest-empty-folder'), []);
    assert.match(await (await web.get('/import')).text(), /No backups were found there\./);
  });

  test('a second account, and all backups without a link', async () => {
    fake.account = { permissionId: 'acc-2', emailAddress: 'second@example.com' };
    await web.connectDrive(spare);
    folder('smtest-second-folder', 'theirs', undefined, 'acc-2');
    backup(20, 'smtest-second-folder', { owner: 'acc-2' });
    const linked = await search(web, 'https://drive.google.com/open?id=smtest-second-folder');
    assert.deepEqual(linked.map((i) => [i.fileName, i.accountId]), [[nameOf(20), 'acc-2']]);
    const all = await search(web);
    assert.deepEqual(all.map((i) => i.fileName), [20, 9, 5, 4, 3, 2, 1].map(nameOf));
    await web.post('/servers/' + spare + '/google/disconnect');
  });

  test('import from Drive: with and without a description, a broken one, and twice', async () => {
    const broken = fake.addFile({ name: nameOf(10), parent: TOP, content: tarGz(['./srv/x/']).subarray(0, 20) });
    const items = await search(web, TOP);
    const pick = (day) => items.find((i) => i.fileName === nameOf(day));
    const response = await add(web, [[pick(1).key, spare]]);
    const first = rows(web).at(-1);
    assert.equal(response.headers.get('location'), `/servers/${spare}/backups/${first.id}/restore`);
    assert.deepEqual([first.trigger, first.state, first.target, first.account_id], ['import', 'done', 'drive', 'acc-1']);
    assert.equal(first.size, fake.files.get(first.drive_file_id).content.length);

    const plain = await add(web, [[pick(9).key, one]]);
    assert.equal(plain.headers.get('location'), `/servers/${one}/backups`);
    await settle(web);
    const second = rows(web).at(-1);
    assert.deepEqual([second.state, JSON.parse(second.contents).folders.map((f) => f.path)], ['done', ['/srv/plain']]);

    await add(web, [[pick(10).key, one]]);
    await settle(web);
    const third = rows(web).at(-1);
    assert.equal(third.drive_file_id, broken);
    assert.equal(third.state, 'failed');
    assert.match(third.error, /damaged|not a Holdfast backup/);
    assert.equal((await web.get(`/servers/${one}/backups/${third.id}/restore`)).status, 404);

    const twice = await add(web, [[pick(1).key, spare]]);
    assert.equal(twice.status, 400);
    assert.match(await twice.text(), /already in the list/);
    assert.match(await (await web.get('/import')).text(), /Already in the list/);

    // This server has no connection of its own: the one with the same account is used.
    const download = await web.get(`/servers/${spare}/backups/${first.id}/download`);
    assert.equal(download.status, 200);
    assert.ok(Buffer.from(await download.arrayBuffer()).equals(fake.files.get(first.drive_file_id).content));

    web.db.prepare("UPDATE drive_connections SET state = 'expired' WHERE server_id = ?").run(one);
    const later = await web.get(`/servers/${spare}/backups/${first.id}/download`);
    assert.equal(later.status, 303);
    const flash = later.headers.getSetCookie().find((c) => c.startsWith('flash=')).split(';')[0].slice(6);
    assert.match(Buffer.from(flash, 'base64url').toString(), /Connect client@example\.com on a server's Backups page/);
  });
});

test('after a reinstall the folder in Drive is used again', async () => {
  const fake = await startFakeGoogle();
  const connectNew = async () => {
    const web = await startApp({ fake });
    const id = web.addServer({ name: "it's a \\ box" });
    await web.connectDrive(id);
    const { folder_id: folderId } = web.db.prepare('SELECT folder_id FROM drive_connections').get();
    web.stop();
    return folderId;
  };
  const first = await connectNew();
  assert.equal(await connectNew(), first);
  assert.equal(fake.files.size, 1);
  fake.files.get(first).trashed = true;
  assert.notEqual(await connectNew(), first);
  fake.stop();
});

describe('a new install restores what an old one saved, over a real sshd', { skip: dockerMissing }, () => {
  let sshd, fake, web, downloaded, driveId;
  const machine = 'smtestmachine0123';
  const machineId = createHash('sha256').update(`server-manager:${machine}`).digest('hex');
  const snapshot = (at = '/srv/data') =>
    sshd.inside(`cd ${at} && find . -exec stat -c '%a %U:%G %F %n' {} + | LC_ALL=C sort && cat f 'sub/a b'`);
  const login = (name) => ({ name, host: '127.0.0.1', port: String(sshd.port), username: 'root', auth_type: 'password', password: 'smtest-root-pw' });

  async function backUp(id) {
    const { id: backupId } = web.backups.startBackup(id);
    await web.backups.wait(id);
    const row = web.db.prepare('SELECT * FROM backups WHERE id = ?').get(backupId);
    assert.deepEqual([row.state, row.error, row.problems], ['done', null, null]);
    return row;
  }

  async function restore(id, backupId, more) {
    const url = `/servers/${id}/backups/${backupId}/restore`;
    const response = await web.post(url, [['folder', '/srv/data'], ...Object.entries(more)]);
    assert.equal(response.status, 303, (await response.text()).match(/role="alert">[^<]*/)?.[0]);
    await web.restores.wait(id);
    const row = web.db.prepare('SELECT * FROM restores ORDER BY id DESC').get();
    assert.deepEqual([row.state, row.error, row.problems], ['done', null, null]);
  }

  before(async () => {
    sshd = await startSshd();
    fake = await startFakeGoogle();
    await sshd.inside(`echo ${machine} > /etc/machine-id && mkdir -p /srv/data/sub && printf one > /srv/data/f &&
      printf two > '/srv/data/sub/a b' && chown -R plain:plain /srv/data/sub && chmod 750 /srv/data/sub`);
    web = await startApp({ fake });
    const id = web.addServer({ name: 'old box', password: 'smtest-root-pw', port: sshd.port });
    await discover(web.app.locals, id);
    web.db.prepare('INSERT INTO backup_settings (server_id, selection) VALUES (?, ?)').run(
      id,
      JSON.stringify({ folders: ['/srv/data'], volumes: [], databases: [] }),
    );
    const onDisk = await backUp(id);
    const manifest = JSON.parse(onDisk.manifest);
    assert.equal(manifest.server.machineId, machineId);
    assert.equal(JSON.parse(web.db.prepare('SELECT info FROM servers').get().info).machineId, machineId);
    assert.equal(manifest.server.name, 'old box');
    assert.ok(manifest.users.some((u) => u.name === 'plain'));
    const download = await web.get(`/servers/${id}/backups/${onDisk.id}/download`);
    downloaded = { name: onDisk.file_name, bytes: Buffer.from(await download.arrayBuffer()) };
    await web.connectDrive(id);
    driveId = (await backUp(id)).drive_file_id;
    web.stop();
    web = await startApp({ fake });
  });

  after(() => {
    web?.stop();
    fake?.stop();
    sshd?.remove();
  });

  test('from an uploaded file, after adding the server from the import page', async () => {
    const original = await snapshot();
    const item = await upload(web, downloaded.name, downloaded.bytes);
    assert.equal(item.match.kind, 'unknown');
    const added = await web.post('/servers/new', { ...login('old box'), back: 'import' });
    assert.equal(added.headers.get('location'), '/import');
    const id = web.db.prepare('SELECT id FROM servers').get().id;
    await discover(web.app.locals, id);
    const [again] = found(web);
    assert.deepEqual([again.key, again.match.serverId, again.match.kind], [item.key, id, 'same']);
    const response = await add(web, [[item.key, id]]);
    const [row] = rows(web);
    assert.equal(response.headers.get('location'), `/servers/${id}/backups/${row.id}/restore`);
    const page = await (await web.get(response.headers.get('location'))).text();
    assert.equal(page.match(/type="checkbox" name="(folder|volume|database)"/g).length, 1);
    await sshd.inside("printf changed > /srv/data/f && rm '/srv/data/sub/a b' && chown root:root /srv/data/sub");
    await restore(id, row.id, { mode: 'inplace', confirm: 'old box' });
    assert.equal(await snapshot(), original);
    assert.equal((await sshd.inside('ls -d /server-manager 2>/dev/null || true')).trim(), '');
  });

  test('from Google Drive, into a new folder and back to its place', async () => {
    const original = await snapshot();
    const id = web.db.prepare('SELECT id FROM servers').get().id;
    await web.connectDrive(id);
    const [item, ...more] = await search(web);
    assert.deepEqual([item.driveFileId, item.match.kind, item.folder, more.length], [driveId, 'same', 'old box', 0]);
    await add(web, [[item.key, id]]);
    const row = rows(web).at(-1);
    assert.equal(row.target, 'drive');
    await restore(id, row.id, { mode: 'folder', target: '/srv/copy' });
    assert.equal(await snapshot('/srv/copy/srv/data'), original);
    assert.equal((await sshd.inside('ls /srv/copy')).trim(), 'srv');
    await sshd.inside('rm -r /srv/data');
    await restore(id, row.id, { mode: 'inplace', confirm: 'old box' });
    assert.equal(await snapshot(), original);
  });
});
