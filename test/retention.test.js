import assert from 'node:assert/strict';
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { after, before, describe, test } from 'node:test';
import { migrations, openDb } from '../src/db.js';
import { pickExpired, pickSafety, pickUnits, retentionOf } from '../src/retention.js';
import { startApp } from './fixtures/app.js';

/** Rows from short words, oldest first: "d p f" with an optional trigger, "d:import". */
const rows = (words) =>
  words.split(' ').map((word, i) => {
    const [state, trigger = 'manual'] = word.split(':');
    return { id: i + 1, trigger, state: { d: 'done', p: 'partial', f: 'failed', q: 'queued', r: 'running' }[state] };
  });
const picked = (words, keep) => pickExpired(rows(words), keep).sort((a, b) => a - b);

test('which backups are deleted', () => {
  assert.deepEqual(picked('d d d d', 2), [1, 2]);
  assert.deepEqual(picked('d d:schedule d', 1), [1, 2]);
  assert.deepEqual(picked('d d', 2), []);
  // A partial one goes only when it is older than the oldest kept done one.
  assert.deepEqual(picked('p d p d p d', 2), [1, 2, 3]);
  assert.deepEqual(picked('p p d', 2), []);
  assert.deepEqual(picked('d p p p', 1), []);
  assert.deepEqual(picked('p p', 1), []);
  // Never imported or safety backups, and they do not count.
  assert.deepEqual(picked('d:import d:safety d p:safety d:import d', 1), [3]);
  assert.deepEqual(picked('f q r d d', 1), [4]);
  // Only the last 50 failed rows stay in the list.
  assert.deepEqual(picked(`${'f '.repeat(52)}d f:import`, 1), [1, 2]);
  // The newest good backup stays, whatever the number says.
  for (const keep of [0, -3, Number.NaN]) assert.ok(!picked('d d d', keep).includes(3));
});

test('which safety backups are deleted', () => {
  const list = rows('d:safety d d:safety f:safety d:safety d:safety d:safety');
  assert.deepEqual(pickSafety(list), [3, 1]);
  assert.deepEqual(pickSafety(list, new Set([1, null])), [3]);
  assert.deepEqual(pickSafety(rows('d:safety d:safety d:safety d d')), []);
});

test('the backups and restores made before the safety backup are kept', () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'sm-safety-'));
  const old = new DatabaseSync(path.join(dir, 'app.db'));
  const version = migrations.findIndex((sql) => sql.includes("'safety'"));
  for (const sql of migrations.slice(0, version)) old.exec(sql);
  old.exec(`PRAGMA user_version = ${version};
    INSERT INTO servers (name, host, port, username, auth_type, secret_enc, created_at) VALUES ('a', 'h', 22, 'u', 'key', 'x', 0);
    INSERT INTO backups (id, server_id, "trigger", state, target, file_name, manifest, created_at)
      VALUES (4, 1, 'import', 'done', 'disk', 'a.tar.gz', '{}', 0), (9, 1, 'manual', 'done', 'disk', 'b.tar.gz', NULL, 0);
    DELETE FROM backups WHERE id = 9;
    INSERT INTO restores (id, server_id, backup_id, backup_name, mode, items, state, notes, created_at)
      VALUES (7, 1, 4, 'a', 'smart', '{}', 'done', 'n', 0)`);
  old.close();
  const db = openDb(dir);
  const insert = db.prepare(
    `INSERT INTO backups (server_id, "trigger", state, target, file_name, created_at)
     VALUES (1, ?, 'done', 'disk', 'c.tar.gz', 0)`,
  );
  const id = Number(insert.run('safety').lastInsertRowid);
  assert.equal(id, 10, 'an id is not used twice');
  assert.throws(() => insert.run('other'), /CHECK/);
  db.prepare('UPDATE restores SET safety_backup_id = ?').run(id);
  const restore = () => ({ ...db.prepare('SELECT id, backup_id, safety_backup_id, notes FROM restores').get() });
  assert.deepEqual(restore(), { id: 7, backup_id: 4, safety_backup_id: 10, notes: 'n' });
  assert.equal(db.prepare('SELECT manifest FROM backups WHERE id = 4').get().manifest, '{}');
  db.exec('DELETE FROM backups');
  assert.deepEqual(restore(), { id: 7, backup_id: null, safety_backup_id: null, notes: 'n' });
  db.close();
  rmSync(dir, { recursive: true, force: true });
});

test('a server that has backups already keeps them all', () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'sm-keep-'));
  const old = new DatabaseSync(path.join(dir, 'app.db'));
  const version = migrations.findIndex((sql) => sql.includes('CREATE TABLE retention'));
  for (const sql of migrations.slice(0, version)) old.exec(sql);
  old.exec(`PRAGMA user_version = ${version};
    INSERT INTO servers (name, host, port, username, auth_type, secret_enc, created_at)
      VALUES ('with', 'h', 22, 'u', 'key', 'x', 0), ('without', 'h', 22, 'u', 'key', 'x', 0);
    INSERT INTO backups (server_id, "trigger", state, target, file_name, created_at)
      VALUES (1, 'manual', 'done', 'disk', 'a.tar.gz', 0)`);
  old.close();
  const db = openDb(dir);
  assert.deepEqual(retentionOf(db, 1), { enabled: false, keep: 7 });
  assert.deepEqual(retentionOf(db, 2), { enabled: true, keep: 7 });
  db.close();
  rmSync(dir, { recursive: true, force: true });
});

describe('deleting old backups', () => {
  let web;

  before(async () => {
    web = await startApp({ google: true });
  });

  after(() => web?.stop());

  const retention = () => web.app.locals.retention;
  const ids = (serverId) =>
    web.db.prepare('SELECT id FROM backups WHERE server_id = ? ORDER BY id').all(serverId).map((row) => row.id);

  function add(serverId, { trigger = 'manual', state = 'done', driveFileId = null } = {}) {
    const { lastInsertRowid } = web.db
      .prepare(
        `INSERT INTO backups (server_id, "trigger", state, target, file_name, drive_file_id, account_id, created_at)
         VALUES (?, ?, ?, ?, 'a.tar.gz', ?, ?, 0)`,
      )
      .run(serverId, trigger, state, driveFileId ? 'drive' : 'disk', driveFileId, driveFileId ? 'acc-1' : null);
    const id = Number(lastInsertRowid);
    if (!driveFileId) {
      const file = web.backups.filePath(serverId, id);
      mkdirSync(path.dirname(file), { recursive: true });
      writeFileSync(file, 'x');
    }
    return id;
  }

  const keep = (serverId, value, enabled = 'on') =>
    web.post(`/servers/${serverId}/backups/keep`, { keep: value, ...(enabled && { enabled }) });

  test('the card saves the choice and deletes nothing at once', async () => {
    const id = web.addServer({ name: 'card' });
    assert.deepEqual(retentionOf(web.db, id), { enabled: true, keep: 7 });
    const page = await (await web.get(`/servers/${id}/backups`)).text();
    assert.match(page, /name="enabled" checked>Delete old backups/);
    assert.match(page, /name="keep" type="number" min="1" max="365" value="7"/);
    assert.match(page, /Imported backups are never deleted/);
    const made = [add(id), add(id)];
    for (const bad of ['0', '366', '1.5', '']) assert.equal((await keep(id, bad)).status, 400, bad);
    assert.equal((await keep(id, '1')).status, 303);
    assert.deepEqual(retentionOf(web.db, id), { enabled: true, keep: 1 });
    assert.deepEqual(ids(id), made);
    assert.equal((await keep(id, '', null)).status, 303);
    assert.deepEqual(retentionOf(web.db, id), { enabled: false, keep: 1 });
    await retention().afterBackup(id);
    assert.deepEqual(ids(id), made);
  });

  test('files on the disk go with their rows', async () => {
    const id = web.addServer({ name: 'disk' });
    const imported = add(id, { trigger: 'import' });
    const made = [add(id), add(id), add(id)];
    web.db
      .prepare(
        `INSERT INTO restores (server_id, backup_id, backup_name, mode, items, state, created_at)
         VALUES (?, ?, 'a', 'folder', '{}', 'done', 0)`,
      )
      .run(id, made[0]);
    await keep(id, '2');
    await retention().afterBackup(id);
    assert.deepEqual(ids(id), [imported, made[1], made[2]]);
    assert.ok(!existsSync(web.backups.filePath(id, made[0])));
    for (const kept of [imported, made[2]]) assert.ok(existsSync(web.backups.filePath(id, kept)));
    assert.equal(web.db.prepare('SELECT backup_id FROM restores WHERE server_id = ?').get(id).backup_id, null);
  });

  test('Google Drive files, and one that cannot be deleted yet', async () => {
    const id = web.addServer({ name: 'drive' });
    await web.connectDrive(id);
    const file = (name) => web.fake.addFile({ id: name, name: 'a.tar.gz' });
    const first = add(id, { driveFileId: file('one') });
    const gone = add(id, { driveFileId: 'never-there' });
    const shared = add(id, { driveFileId: file('shared') });
    const other = web.addServer({ name: 'importer' });
    add(other, { trigger: 'import', driveFileId: 'shared' });
    const last = add(id, { driveFileId: file('two') });
    await keep(id, '1');

    web.fake.faults.push({ match: 'DELETE /drive/v3/files/one', status: 403, reason: 'forbidden', times: 9 });
    const warned = [];
    const { warn } = console;
    console.warn = (line) => warned.push(line);
    try {
      await retention().afterBackup(id);
    } finally {
      console.warn = warn;
    }
    assert.deepEqual(ids(id), [first, last]);
    assert.equal(warned.length, 1);
    assert.doesNotMatch(warned[0], /access-|refresh-/);
    assert.ok(web.fake.files.has('shared'), 'the imported entry keeps the file');
    assert.ok(!ids(id).includes(gone) && !ids(id).includes(shared));

    web.fake.faults.length = 0;
    await retention().afterBackup(id);
    assert.deepEqual(ids(id), [last]);
    assert.ok(!web.fake.files.has('one') && web.fake.files.has('two'));
  });

  test('old safety backups go, but not one that a restore is using', async () => {
    const id = web.addServer({ name: 'safe' });
    const made = Array.from({ length: 5 }, () => add(id, { trigger: 'safety' }));
    web.db
      .prepare(
        `INSERT INTO restores (server_id, backup_id, backup_name, mode, items, state, created_at)
         VALUES (?, ?, 'a', 'smart', '{}', 'running', 0)`,
      )
      .run(id, made[0]);
    await retention().afterSafety(id);
    assert.deepEqual(ids(id), [made[0], ...made.slice(2)]);
    assert.ok(!existsSync(web.backups.filePath(id, made[1])));
    web.db.exec("DELETE FROM restores WHERE state = 'running'");
    await retention().afterSafety(id);
    assert.deepEqual(ids(id), made.slice(2));
  });

  test('a unit goes whole, and the first backup never before its parts', async () => {
    const id = web.addServer({ name: 'parts' });
    await web.connectDrive(id);
    const file = (name) => web.fake.addFile({ id: name, name: 'a.tar.gz' });
    const root = add(id, { state: 'partial', driveFileId: file('root') });
    const part = add(id, { driveFileId: file('part') });
    web.db.prepare('UPDATE backups SET selection = ?, contents = ? WHERE id = ?').run(ASKED, FOLDER, root);
    web.db.prepare('UPDATE backups SET part = 1, parent_id = ?, contents = ? WHERE id = ?').run(root, DATABASE, part);
    const last = add(id, { driveFileId: file('last') });
    await keep(id, '1');

    web.fake.faults.push({ match: 'DELETE /drive/v3/files/part', status: 403, reason: 'forbidden', times: 9 });
    const { warn } = console;
    console.warn = () => {};
    try {
      await retention().afterBackup(id);
    } finally {
      console.warn = warn;
    }
    assert.deepEqual(ids(id), [root, part, last]);
    assert.ok(web.fake.files.has('root'));
    assert.ok(!retention().deleting(root));

    web.fake.faults.length = 0;
    await retention().afterBackup(id);
    assert.deepEqual(ids(id), [last]);
    assert.ok(!web.fake.files.has('root') && !web.fake.files.has('part'));
  });

  test('nothing is deleted while a restore uses the server or its backups', async () => {
    const id = web.addServer({ name: 'busy' });
    const target = web.addServer({ name: 'target' });
    const made = [add(id), add(id)];
    await keep(id, '1');
    const restore = web.db.prepare(
      `INSERT INTO restores (server_id, backup_id, backup_name, mode, items, state, created_at)
       VALUES (?, ?, 'a', 'smart', '{}', 'running', 0)`,
    );
    for (const [server, backup] of [[id, null], [target, made[1]]]) {
      restore.run(server, backup);
      await retention().afterBackup(id);
      assert.deepEqual(ids(id), made);
      web.db.exec("DELETE FROM restores WHERE state = 'running'");
    }
    await retention().afterBackup(id);
    assert.deepEqual(ids(id), [made[1]]);
  });
});

const ASKED = JSON.stringify({ folders: ['/srv'], volumes: [], databases: ['mysql:host'] });
const FOLDER = JSON.stringify({ folders: [{ name: '/srv', path: '/srv' }], volumes: [], databases: [] });
const DATABASE = JSON.stringify({ folders: [], volumes: [], databases: ['mysql:host'] });

/**
 * Rows with parts, oldest first: "d" done, "p" partly done, "f" failed. "R" is a first backup
 * without its database, "+2" a done part of row 2, "f+2" a failed, "r+2" a running and "p+2" a
 * partly done one, "+x" an orphan part.
 */
const units = (words) =>
  words.split(' ').map((word, i) => {
    const part = /^([frp])?\+(\d+|x)$/.exec(word);
    const state = { d: 'done', p: 'partial', f: 'failed', R: 'partial', r: 'running' }[part ? (part[1] ?? 'd') : word];
    const root = word === 'R';
    return {
      id: i + 1,
      trigger: 'manual',
      state,
      part: part ? 1 : 0,
      parent_id: part && part[2] !== 'x' ? Number(part[2]) : null,
      selection: root ? ASKED : null,
      contents: root ? FOLDER : part && (state === 'done' || state === 'partial') ? DATABASE : null,
      problems: root ? 'Database dump failed (MySQL on the server): no' : null,
    };
  });
const gone = (words, keep, used) => pickExpired(units(words), keep, used).sort((a, b) => a - b);

test('a first backup and its parts are one unit', () => {
  // A whole unit counts as one done backup, and goes with all its parts.
  assert.deepEqual(gone('d R +2', 1), [1]);
  assert.deepEqual(gone('R +1 d', 1), [1, 2]);
  assert.deepEqual(gone('R f+1 +1 d', 1), [1, 2, 3]);
  assert.deepEqual(gone('R +1 d', 2), []);
  assert.deepEqual(pickUnits(units('R +1 +1 d'), 1), [[3, 2, 1]]);
  // A part is no backup of its own: it never pushes a full one out.
  assert.deepEqual(gone('d d R +3', 2), [1]);
  assert.deepEqual(gone('d +x', 1), []);
  assert.deepEqual(gone('d +x +x +x', 2), []);
  assert.deepEqual(gone('d R f+2 f+2', 1), []);
  assert.deepEqual(gone('d R p+2', 1), [1]);
  // The newest whole one stays, whatever the number says.
  for (const keep of [0, -3, Number.NaN]) assert.ok(!gone('d R +2', keep).includes(2));
});

test('a unit that is not whole goes like a partly done backup, and whole', () => {
  assert.deepEqual(gone('R f+1 d', 1), [1, 2]);
  assert.deepEqual(gone('R p+1 d', 2), []);
  // Its part is newer than the oldest kept one: all of it stays.
  assert.deepEqual(gone('R d +1', 1), [1, 3]);
  const other = units('R d +1');
  other[0].problems += '\nSome files could not be read.';
  assert.deepEqual(pickExpired(other, 1), []);
  // An orphan part goes only when enough whole ones are newer.
  assert.deepEqual(gone('+x d', 1), [1]);
  assert.deepEqual(gone('d +x', 1), []);
});

test('a unit with a running job or one in use is never picked', () => {
  assert.deepEqual(gone('R r+1 d d', 1), [3]);
  assert.deepEqual(gone('R +1 d', 1, new Set([2])), []);
  assert.deepEqual(gone('R +1 d', 1, new Set([1])), []);
  // Failed parts are only lines in the list, trimmed with the others; a busy unit is left alone.
  assert.deepEqual(gone(`R ${'f+1 '.repeat(52)}d`, 5), [2, 3]);
});
