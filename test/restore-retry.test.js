import assert from 'node:assert/strict';
import { execFile, execFileSync, spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { createWriteStream, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { Readable } from 'node:stream';
import { DatabaseSync } from 'node:sqlite';
import { after, before, describe, test } from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { promisify } from 'node:util';
import { readReport } from '../src/backup.js';
import { backupScript, newBackupMarker } from '../src/backup-script.js';
import { migrations, openDb } from '../src/db.js';
import { PREPARE, applyScript, receiveScript, verifyScript } from '../src/restore-script.js';
import { BUSY, DONE_LATER, GONE, NOTHING_LEFT, neverPutBack, retryPlan } from '../src/restore-retry.js';
import { startApp } from './fixtures/app.js';
import { dockerMissing, startSshd } from './fixtures/sshd/container.js';

const exec = promisify(execFile);
const scratch = mkdtempSync(path.join(tmpdir(), 'sm-retry-'));
after(() => rmSync(scratch, { recursive: true, force: true }));

const json = JSON.stringify;
const nothing = { folders: [], volumes: [], databases: [] };
const chosen = {
  folders: [{ name: '/srv/a', path: '/srv/a' }, { name: '/srv/b', path: '/srv/b' }],
  volumes: [{ name: 'vol', path: null }],
  databases: ['mysql:host'],
};
const some = (more) => ({ ...nothing, ...more });
const restore = (more) => ({
  id: 1,
  server_id: 5,
  mode: 'inplace',
  target_folder: null,
  items: json(chosen),
  state: 'partial',
  finished: json(nothing),
  retry_of: null,
  ...more,
});
const backup = { id: 3, server_id: 4, state: 'done' };
const plan = (row, others = [], more = {}) => retryPlan(row, [row, ...others], { backup, ...more });

test('what is left of a restore', () => {
  const row = restore({ finished: json(some({ folders: ['/srv/a'], databases: ['mysql:host'] })) });
  const left = plan(row);
  assert.deepEqual(left.items, some({ folders: ['/srv/b'], volumes: ['vol'] }));
  assert.deepEqual([left.root, left.from, left.to, left.backup, left.mode, left.unknown], [1, 4, 5, 3, 'inplace', false]);
  // Failed before anything was changed: all of it.
  assert.equal(plan(restore({ state: 'failed' })).items.folders.length, 2);
  // What an earlier retry got back counts too.
  const retried = restore({ id: 2, retry_of: 1, state: 'failed', finished: json(some({ volumes: ['vol'] })) });
  assert.deepEqual(plan(row, [retried]).items, some({ folders: ['/srv/b'] }));
  assert.deepEqual(retryPlan(retried, [row, retried], { backup }).items, some({ folders: ['/srv/b'] }));
});

test('when there is no retry', () => {
  const failed = restore({ state: 'failed' });
  for (const state of ['done', 'running', 'queued']) assert.ok(plan(restore({ state })).error, state);
  assert.equal(plan(failed, [], { busy: true }).error, BUSY);
  assert.equal(plan(failed, [restore({ id: 9, state: 'running' })]).error, BUSY);
  assert.equal(plan(failed, [], { backup: null }).error, GONE);
  assert.equal(plan(failed, [], { backup: { ...backup, state: 'failed' } }).error, GONE);
  const all = json({ folders: ['/srv/a', '/srv/b'], volumes: ['vol'], databases: ['mysql:host'] });
  assert.deepEqual(plan(restore({ finished: all })), { error: NOTHING_LEFT, show: true });
  const rest = restore({ id: 2, retry_of: 1, state: 'done', finished: all });
  assert.deepEqual(plan(failed, [rest]), { error: DONE_LATER, done: true });
  // A retry that was done, but with less ticked, does not end it.
  const part = restore({ id: 2, retry_of: 1, state: 'done', finished: json(some({ volumes: ['vol'] })) });
  assert.equal(plan(failed, [part]).items.folders.length, 2);
});

test('an old row, and what a smart restore never puts back', () => {
  const old = plan(restore({ finished: null }));
  assert.equal(old.unknown, true);
  assert.equal(old.items.databases.length + old.items.folders.length + old.items.volumes.length, 4);

  const manifest = { containers: [{ name: 'db', image: 'postgres:16', volumes: ['pg'], running: true }] };
  const offered = { folders: [], volumes: [{ name: 'pg' }, { name: 'up' }], databases: ['postgres:docker:db'] };
  const never = neverPutBack(offered, manifest, false);
  assert.deepEqual(never, some({ volumes: ['pg'] }));
  // The covered volume is not left over after its database came back.
  const smart = restore({
    mode: 'smart',
    items: json({ ...offered, never }),
    finished: json(some({ volumes: ['up'], databases: ['postgres:docker:db'] })),
  });
  assert.equal(plan(smart).error, NOTHING_LEFT);
  assert.equal(plan({ ...smart, items: json(offered) }, [], { never }).error, NOTHING_LEFT);
  // On shared hosting only what is part of a site.
  const site = { sites: [{ name: 'example', folder: '/home/u/www/example/public_html' }] };
  const hosted = { folders: [{ name: '/etc/x', path: '/etc/x' }], volumes: [], databases: ['mysql:site:example'] };
  assert.deepEqual(neverPutBack(hosted, site, true), some({ folders: ['/etc/x'] }));
});

test('a move: the folder and the database are the items', () => {
  const move = { site: 'example', from: '/a', to: '/b', database: null };
  const row = restore({
    items: json({ folders: [{ name: '/a', path: '/a' }], volumes: [], databases: ['mysql:site:example'], move }),
    target_folder: '/b',
    finished: json(some({ databases: ['mysql:site:example'] })),
  });
  const left = plan(row);
  assert.deepEqual([left.mode, left.target, left.move, left.items], ['move', '/b', move, some({ folders: ['/a'] })]);
});

test('a report line says which item is whole', async () => {
  const lines = ['@M done f 0', '@M done d 12', '@M done x 1', 'done v 0', '@M done v 1 extra', '@M problem done f 3'];
  const said = [];
  const stream = Readable.from([Buffer.from(`${lines.join('\n')}\n`)]);
  const problems = [];
  readReport(stream, '@M', problems, { done: (kind, index) => said.push(`${kind}${index}`) });
  await new Promise((resolve) => stream.on('end', resolve));
  assert.deepEqual([said, problems], [['f0', 'd12'], ['done f 3']]);
});

test('a database of version 17 keeps its restores', () => {
  const dir = mkdtempSync(path.join(scratch, 'old-'));
  const old = new DatabaseSync(path.join(dir, 'app.db'));
  for (const sql of migrations.slice(0, 17)) old.exec(sql);
  old.exec(`PRAGMA user_version = 17;
    INSERT INTO servers (name, host, port, username, auth_type, secret_enc, created_at) VALUES ('a', 'h', 22, 'u', 'key', 'x', 0);
    INSERT INTO restores (id, server_id, backup_name, mode, items, state, created_at) VALUES (7, 1, 'f', 'folder', '{}', 'failed', 0)`);
  old.close();
  const db = openDb(dir);
  const rows = db.prepare('SELECT id, state, finished, retry_of FROM restores').all();
  assert.deepEqual(rows.map((r) => ({ ...r })), [{ id: 7, state: 'failed', finished: null, retry_of: null }]);
  db.close();
});

describe('the retry page', () => {
  let web, first, second, third;
  const folders = [{ name: '/srv/alpha', path: '/srv/alpha' }, { name: '/srv/beta', path: '/srv/beta' }];
  const site = { name: 'example', folder: '/home/u/www/example/public_html' };
  const contents = { folders: [...folders, { name: site.folder, path: site.folder }], volumes: [], databases: ['mysql:host', 'mysql:site:example'] };
  const manifest = { server: {}, containers: [], sites: [site] };
  let kept;

  before(async () => {
    web = await startApp();
    // Nothing answers on port 1: a restore that is started fails before it changes anything.
    first = web.addServer({ name: 'first box', port: 1 });
    second = web.addServer({ name: 'second box', port: 1 });
    third = web.addServer({ name: 'third box', port: 1 });
    kept = addBackup(first);
  });
  after(() => web?.stop());

  function addBackup(serverId) {
    return Number(
      web.db
        .prepare(
          `INSERT INTO backups (server_id, "trigger", state, target, file_name, size, created_at, contents, manifest)
           VALUES (?, 'manual', 'done', 'disk', 'a.tar.gz', 1, 0, ?, ?)`,
        )
        .run(serverId, json(contents), json(manifest)).lastInsertRowid,
    );
  }

  const addRestore = ({ server = first, backupId = kept, mode = 'inplace', target = null, items, finished = nothing, state = 'partial' } = {}) =>
    Number(
      web.db
        .prepare(
          `INSERT INTO restores (server_id, backup_id, backup_name, mode, target_folder, items, state, created_at, finished)
           VALUES (?, ?, 'a.tar.gz', ?, ?, ?, ?, 0, ?)`,
        )
        .run(
          server,
          backupId,
          mode,
          target,
          json(items ?? { folders, volumes: [], databases: ['mysql:host'] }),
          state,
          finished && json(finished),
        ).lastInsertRowid,
    );

  const url = (backupId = kept, server = first) => `/servers/${server}/backups/${backupId}/restore`;
  const page = async (retry, at = url()) => {
    const response = await web.get(`${at}?retry=${retry}`);
    assert.equal(response.status, 200);
    return response.text();
  };
  const ticked = (html, name) =>
    [...html.matchAll(new RegExp(`type="checkbox" name="${name}" value="([^"]*)"( checked)?`, 'g'))]
      .filter((m) => m[2])
      .map((m) => m[1]);
  const count = () => web.db.prepare('SELECT COUNT(*) AS n FROM restores').get().n;
  const settle = () => Promise.all([first, second].map((id) => web.restores.wait(id)));
  const listPage = async (server = first) => (await web.get(`/servers/${server}/backups`)).text();

  test('only what is left is ticked, and the list has the button', async () => {
    const id = addRestore({ finished: some({ folders: ['/srv/alpha'], databases: ['mysql:host'] }) });
    assert.ok((await listPage()).includes(`href="${url()}?retry=${id}">Retry</a>`));
    const before = count();
    const html = await page(id);
    assert.deepEqual([ticked(html, 'folder'), ticked(html, 'database'), count()], [['/srv/beta'], [], before]);
    // Only the items of that restore are there to tick.
    assert.ok(!html.includes(`value="${site.folder}"`));
    assert.match(html, /Came back already: \/srv\/alpha, MySQL on the server\./);
    assert.match(html, /Will be restored now: \/srv\/beta\./);
    assert.match(html, /The whole backup file is sent to the server again/);
    assert.match(html, new RegExp(`name="retry" value="${id}"`));
    assert.match(html, /name="safety" checked/);
    assert.ok(!html.includes('value="folder"') && !html.includes('Put everything back') && !html.includes('Move the site'));
  });

  test('a new folder gets another name', async () => {
    const name = `/var/restore-${new Date().toISOString().slice(0, 16).replace('T', '-').replace(':', '')}`;
    const id = addRestore({ mode: 'folder', target: name });
    const html = await page(id);
    assert.ok(/name="target" value="([^"]*)"/.exec(html)[1] !== name);
    assert.match(html, /a new folder is filled in/);
  });

  test('a row from before: all ticked, and it says so', async () => {
    const id = addRestore({ finished: null, state: 'failed' });
    const html = await page(id);
    assert.deepEqual([ticked(html, 'folder'), ticked(html, 'database')], [['/srv/alpha', '/srv/beta'], ['mysql:host']]);
    assert.match(html, /It is not known what came back/);
    assert.match(html, /A ticked database is imported again/);
  });

  test('a changed item, a wrong name, a foreign id and another way are refused', async () => {
    const id = addRestore({ finished: some({ folders: ['/srv/alpha'] }) });
    const elsewhere = addRestore({ server: second, backupId: addBackup(second) });
    const form = (more, folder = '/srv/beta') => ({ retry: id, mode: 'inplace', confirm: 'first box', folder, ...more });
    // The same backup, restored to another server: the form must name that one.
    const moved = addRestore({ server: second, mode: 'smart' });
    const before = count();
    for (const [body, message] of [
      [form({ confirm: '' }), /type the server name exactly/],
      [form({ confirm: 'First box' }), /type the server name exactly/],
      [form({}, site.folder), /not a retry of that restore/],
      [form({}, '/etc'), /not in this backup/],
      [form({ mode: 'folder', target: '/srv/new' }), /not a retry of that restore/],
    ]) {
      const response = await web.post(url(), body);
      assert.equal(response.status, 400);
      assert.match(await response.text(), message);
    }
    for (const retry of [elsewhere, 999999, 'x']) {
      assert.equal((await web.get(`${url()}?retry=${retry}`)).status, 404);
      assert.equal((await web.post(url(), form({ retry }))).status, 404);
    }
    assert.equal((await web.post(url(), { retry: moved, mode: 'smart', to: first, confirm: 'first box' })).status, 404);
    assert.equal(count(), before);

    // A good one is taken and keeps the first restore.
    assert.equal((await web.post(url(), form({}))).status, 303);
    await settle();
    const row = web.db.prepare('SELECT * FROM restores ORDER BY id DESC').get();
    assert.deepEqual([row.retry_of, row.state, JSON.parse(row.items).folders.map((f) => f.name)], [id, 'failed', ['/srv/beta']]);
    assert.deepEqual(JSON.parse(row.finished), nothing);
  });

  test('smart: the plan and the form hold only what is left', async () => {
    const items = contents;
    const id = addRestore({
      server: second,
      mode: 'smart',
      items,
      finished: some({ folders: ['/srv/alpha', site.folder], databases: ['mysql:host'] }),
    });
    const html = await page(id);
    const steps = /<ol>([\s\S]*?)<\/ol>/.exec(html)[1];
    assert.ok(steps.includes('/srv/beta') && steps.includes('example') && !steps.includes('/srv/alpha'), steps);
    assert.ok(!steps.includes('MySQL on the server'), steps);
    assert.ok(!html.includes('Choose the items yourself'));
    const hidden = [...html.matchAll(/type="hidden" name="(folder|database)" value="([^"]*)"/g)].map((m) => m[2]);
    assert.deepEqual(hidden, ['/srv/beta', 'mysql:site:example']);

    const send = (more) => web.post(url(), [...Object.entries({ retry: id, mode: 'smart', to: second, confirm: 'second box' }), ...more]);
    assert.equal((await send([['database', 'mysql:host']])).status, 400);
    assert.equal((await send([])).status, 400);
    assert.equal((await web.post(url(), { retry: id, mode: 'smart', to: second, folder: '/srv/beta' })).status, 400);
    assert.equal((await send([['folder', '/srv/beta'], ['database', 'mysql:site:example']])).status, 303);
    await settle();
    // Without a retry, smart still takes all of it.
    assert.equal((await web.post(url(), { mode: 'smart', to: third, confirm: 'third box', folder: '/srv/beta' })).status, 303);
    await web.restores.wait(third);
    const all = JSON.parse(web.db.prepare('SELECT items FROM restores WHERE server_id = ?').get(third).items);
    assert.deepEqual([all.folders.length, all.databases.length], [3, 2]);
    const rows = web.db.prepare('SELECT * FROM restores WHERE retry_of = ?').all(id);
    assert.equal(rows.length, 1);
    assert.deepEqual(JSON.parse(rows[0].items), {
      folders: [folders[1]],
      volumes: [],
      databases: ['mysql:site:example'],
    });
  });

  test('a move is filled in, without the password', async () => {
    const move = { site: 'example', from: site.folder, to: '/home/u/www/copy', database: 'copydb', host: 'db.local', username: 'copyuser' };
    const id = addRestore({
      server: second,
      target: move.to,
      items: { folders: [{ name: site.folder, path: site.folder }], volumes: [], databases: ['mysql:site:example'], move },
      finished: some({ databases: ['mysql:site:example'] }),
    });
    const html = await page(id);
    for (const value of [move.to, 'copydb', 'db.local', 'copyuser']) assert.ok(html.includes(`value="${value}"`), value);
    assert.match(html, /value="typed" checked/);
    assert.match(html, /Type the password of the database login again/);
    assert.match(html, /name="password" type="password" autocomplete="new-password">/);
    assert.ok(!html.includes('Put everything back') && !html.includes('Choose the items yourself'));

    const form = (more) => ({
      retry: id,
      mode: 'move',
      to: second,
      source: 'example',
      site: '',
      folder: move.to,
      login: 'typed',
      database: 'copydb',
      host: 'db.local',
      username: 'copyuser',
      password: 'smtest-pw',
      confirm: 'second box',
      ...more,
    });
    for (const [body, message] of [
      [form({ confirm: '' }), /Type the server name exactly/],
      [form({ folder: '/home/u/www/other' }), /not a retry of that restore/],
    ]) {
      const response = await web.post(url(), body);
      assert.equal(response.status, 400);
      assert.match(await response.text(), message);
    }
    assert.equal((await web.post(url(), form({}))).status, 303);
    await settle();
    const row = web.db.prepare('SELECT * FROM restores WHERE retry_of = ?').get(id);
    const items = JSON.parse(row.items);
    // The database came back already: only the files go again. The password is nowhere.
    assert.deepEqual([items.folders.length, items.databases, items.move.host], [1, [], 'db.local']);
    assert.ok(!row.items.includes('smtest-pw'));
  });

  test('nothing left, and a deleted backup', async () => {
    const gone = addBackup(third);
    const whole = addRestore({ server: third, backupId: gone, finished: some({ folders: ['/srv/alpha', '/srv/beta'], databases: ['mysql:host'] }) });
    const failed = addRestore({ server: third, backupId: gone, state: 'failed' });
    let list = await listPage(third);
    assert.match(list, /All files and data came back, so there is nothing to retry/);
    assert.ok(!list.includes(`retry=${whole}`) && list.includes(`retry=${failed}`));
    const response = await web.get(`${url(gone, third)}?retry=${whole}`);
    assert.equal(response.status, 303);
    assert.equal(response.headers.get('location'), `/servers/${third}/backups`);

    web.db.prepare('DELETE FROM backups WHERE id = ?').run(gone);
    list = await listPage(third);
    assert.match(list, /The backup of this restore is gone/);
    assert.ok(!list.includes(`retry=${failed}`));
    assert.equal((await web.get(`${url(gone, third)}?retry=${failed}`)).status, 404);
    assert.equal(web.restores.retryOf(failed).error, GONE);
    assert.equal(web.restores.startRestore(third, kept, { mode: 'inplace', retry: failed }).error, 'This backup cannot be restored.');
  });
});

/** Runs `sh -c script` through a command, with data on stdin. */
function sh(command, script, input) {
  return new Promise((resolve, reject) => {
    const child = spawn(command[0], [...command.slice(1), 'sh', '-c', script], { timeout: 200_000 });
    const out = [];
    const log = [];
    child.stdout.on('data', (chunk) => out.push(chunk));
    child.stderr.on('data', (chunk) => log.push(chunk));
    child.on('error', reject);
    child.stdin.on('error', () => {});
    child.on('close', (code) => resolve({ code, out: Buffer.concat(out), log: Buffer.concat(log).toString() }));
    child.stdin.end(input);
  });
}

describe('which folders of one tar call are whole', { skip: dockerMissing }, () => {
  let sshd, command, busybox;
  const box = `smtest-${randomBytes(6).toString('hex')}`;
  const all = ['/srv/a', '/srv/a: b', '/srv/a: b c', '/srv/ü ☃', '/srv/back\\slash', '/srv/q\'u"ote', '/srv/b', '/srv/b b'];
  const quoted = (name) => `'${name.replaceAll("'", `'\\''`)}'`;

  before(async () => {
    sshd = await startSshd();
    command = ['docker', 'exec', '-i', sshd.name];
    await exec('docker', ['run', '-d', '--name', box, 'alpine:3', 'sleep', '600'], { timeout: 540_000 });
    busybox = ['docker', 'exec', '-i', box];
  });
  after(async () => {
    sshd?.remove();
    await exec('docker', ['rm', '-f', '-v', box]);
  });

  /** Backs up the folders, makes a file of the bad ones impossible to write, and restores. */
  async function run(on, bad, env = '', names = all) {
    await sh(on, `rm -rf /srv && mkdir -p ${names.map(quoted).join(' ')} && for d in ${names.map(quoted).join(' ')}; do echo x >"$d/f"; done`);
    const marker = newBackupMarker();
    const { out: archive } = await sh(on, backupScript({ folders: names }, marker));
    await sh(on, bad.map((name) => `rm ${quoted(`${name}/f`)} && mkdir -p ${quoted(`${name}/f/x`)}`).join(' && ') || 'true');
    const order = { mode: 'inplace', folders: names.map((name) => ({ name, path: name })) };
    const dir = (await sh(on, PREPARE)).out.toString().split('\n')[0];
    assert.equal((await sh(on, receiveScript(dir, archive.length), archive)).code, 0);
    const applied = await sh(on, `${env}${verifyScript(dir, archive.length, order, marker)}`);
    assert.ok(applied.log.includes(`${marker} complete`), applied.log);
    const done = await sh(on, `${env}${applyScript(dir, order, marker)}`);
    const whole = done.log.split('\n').filter((l) => l.startsWith(`${marker} done f `)).map((l) => names[Number(l.split(' ')[3])]);
    return { whole, log: done.log };
  }

  for (const locale of ['C', 'C.UTF-8']) {
    test(`GNU tar, names that it quotes, locale ${locale}`, async () => {
      const env = `export LC_ALL=${locale}\n`;
      assert.deepEqual((await run(command, [], env)).whole, all);
      for (const bad of [['/srv/a'], ['/srv/a: b'], ['/srv/ü ☃', '/srv/back\\slash'], ['/srv/q\'u"ote', '/srv/b']]) {
        const { whole, log } = await run(command, bad, env);
        assert.deepEqual(whole, all.filter((name) => !bad.includes(name)), `${bad}: ${log}`);
      }
    });
  }

  test('a tar that was cut off finishes nothing', async () => {
    // A tar that says the disk is full, and one that is killed.
    for (const fake of ['echo "tar: srv/a/f: Cannot write: No space left on device" >&2; exit 2', 'exit 137']) {
      const env = `tar() { case $1 in -xzf) command tar "$@"; ( ${fake} ) ;; *) command tar "$@" ;; esac; }\n`;
      const { whole, log } = await run(command, [], env);
      assert.deepEqual(whole, [], log);
    }
  });

  test('BusyBox tar: all whole, or none of the call', async () => {
    // BusyBox does not find a name with a backslash, which is a problem of the whole call too.
    const plain = all.filter((name) => !name.includes('\\'));
    const every = await run(busybox, [], '', plain);
    assert.deepEqual(every.whole, plain, every.log);
    const one = await run(busybox, ['/srv/b'], '', plain);
    assert.deepEqual(one.whole, [], one.log);
    assert.match(one.log, / problem /);
  });
});

describe('retry over a real sshd', { skip: dockerMissing }, () => {
  let sshd, web, id, kept;
  const good = '/srv/data';
  const bad = '/srv/data: old';
  const folders = [good, bad];
  const databases = ['mysql:host'];

  const sql = (text) => sshd.inside(`echo "${text}" | /usr/bin/mariadb -N`);
  const seed = () =>
    sshd.inside(`rm -rf /srv/data* && mkdir -p '${good}' '${bad}' && echo good >'${good}/f' && echo bad >'${bad}/f'`);
  /** A file of the backup cannot be written over a folder that holds something. */
  const block = () => sshd.inside(`rm '${bad}/f' && mkdir -p '${bad}/f/x' && echo changed >'${good}/f'`);
  const rows = () => web.db.prepare('SELECT * FROM restores ORDER BY id').all();
  const finished = (row) => JSON.parse(row.finished);
  const url = () => `/servers/${id}/backups/${kept}/restore`;
  const form = (more, chosenFolders = folders, dbs = databases) => [
    ...chosenFolders.map((f) => ['folder', f]),
    ...dbs.map((d) => ['database', d]),
    ...Object.entries({ mode: 'inplace', confirm: 'box', ...more }),
  ];

  async function send(body) {
    const response = await web.post(url(), body);
    assert.equal(response.status, 303, (await response.text()).match(/role="alert">[^<]*/)?.[0]);
    await web.restores.wait(id);
    return rows().at(-1);
  }

  async function noTemporaryFolder() {
    let left;
    for (let i = 0; i < 300; i += 1) {
      left = (await sshd.inside('ls -A /var/tmp')).trim();
      if (!left) return;
      await delay(100);
    }
    assert.fail(`left on the server: ${left}`);
  }

  before(async () => {
    sshd = await startSshd([], {
      tag: 'smtest-db-sshd',
      run: `apt-get update && apt-get install -y --no-install-recommends mariadb-server postgresql \\
        && rm -rf /var/lib/apt/lists/* && useradd -r psaadm && useradd -r diradmin`,
    });
    await sshd.inside('service mariadb start >/dev/null');
    await sql("CREATE DATABASE shop; CREATE TABLE shop.notes (body text); INSERT INTO shop.notes VALUES ('saved')");
    // The client can be slowed down, to lose the connection during a restore.
    await sshd.inside(`printf '#!/bin/sh\\n[ ! -e /root/smtest-slow ] || sleep 4\\nexec /usr/bin/mariadb "$@"\\n' >/usr/local/bin/mariadb && chmod 755 /usr/local/bin/mariadb`);
    await seed();
    web = await startApp();
    id = web.addServer({ name: 'box', password: 'smtest-root-pw', port: sshd.port });
    web.db
      .prepare('INSERT INTO backup_settings (server_id, selection) VALUES (?, ?)')
      .run(id, json({ folders, volumes: [], databases }));
    ({ id: kept } = web.backups.startBackup(id));
    await web.backups.wait(id);
    const row = web.db.prepare('SELECT * FROM backups WHERE id = ?').get(kept);
    assert.deepEqual([row.state, row.problems], ['done', null]);
  });

  after(() => {
    web?.stop();
    sshd?.remove();
  });

  test('one bad folder: the retry takes only that one, and the first row is done', async () => {
    await seed();
    await block();
    await sql("DELETE FROM shop.notes; INSERT INTO shop.notes VALUES ('newer')");
    const first = await send(form({}));
    assert.equal(first.state, 'partial', first.error);
    assert.deepEqual(finished(first), { folders: [good], volumes: [], databases });
    assert.equal(await sql('SELECT body FROM shop.notes'), 'saved\n');

    await sql("INSERT INTO shop.notes VALUES ('after')");
    await sshd.inside(`rm -rf '${bad}/f' && echo keep >'${good}/f'`);
    const html = await (await web.get(`${url()}?retry=${first.id}`)).text();
    assert.ok(html.includes(`value="${bad}" checked`), html);
    assert.ok(!html.includes(`value="${good}" checked`) && !html.includes('value="mysql:host" checked'));
    const second = await send(form({ retry: first.id, safety: 'on' }, [bad], []));
    assert.deepEqual([second.state, second.problems, second.retry_of], ['done', null, first.id]);
    assert.ok(second.safety_backup_id);
    assert.deepEqual(finished(second), { folders: [bad], volumes: [], databases: [] });
    // Only the bad one was touched.
    assert.equal(await sshd.inside(`cat '${bad}/f' '${good}/f'`), 'bad\nkeep\n');
    assert.equal(await sql('SELECT COUNT(*) FROM shop.notes'), '2\n');
    const list = await (await web.get(`/servers/${id}/backups`)).text();
    assert.match(list, /Done after retry/);
    assert.ok(!list.includes('?retry='));
    assert.equal((await web.get(`${url()}?retry=${first.id}`)).status, 303);
    await noTemporaryFolder();
  });

  test('a smart retry runs only what is left', async () => {
    await seed();
    await block();
    const first = await send({ mode: 'smart', to: id, confirm: 'box' });
    assert.equal(first.state, 'partial', first.error);
    assert.deepEqual(finished(first), { folders: [good], volumes: [], databases });
    await sshd.inside(`rm -rf '${bad}/f' && echo keep >'${good}/f'`);
    await sql("INSERT INTO shop.notes VALUES ('after')");
    const second = await send([...Object.entries({ retry: first.id, mode: 'smart', to: id, confirm: 'box' }), ['folder', bad]]);
    assert.deepEqual([second.state, second.problems], ['done', null]);
    assert.equal(await sshd.inside(`cat '${bad}/f' '${good}/f'`), 'bad\nkeep\n');
    assert.equal(await sql('SELECT COUNT(*) FROM shop.notes'), '2\n');
  });

  test('into a new folder', async () => {
    const first = await send(form({ mode: 'folder', target: '/srv/new' }));
    assert.equal(first.state, 'done', first.error);
    assert.deepEqual(finished(first), { folders, volumes: [], databases });
  });

  test('lost while sending: all of it is left', async () => {
    await seed();
    const content = readFileSync(web.backups.filePath(id, kept));
    const pipe = path.join(scratch, 'pipe');
    execFileSync('mkfifo', [pipe]);
    const original = web.backups.filePath;
    web.backups.filePath = () => pipe;
    assert.equal((await web.post(url(), form({}))).status, 303);
    const writer = createWriteStream(pipe);
    writer.on('error', () => {});
    const half = content.length >> 1;
    writer.write(content.subarray(0, half));
    while (!(web.restores.progress(id)?.bytes > 0)) await delay(10);
    web.backups.filePath = original;
    await sshd.inside("pkill -9 -f '^sshd[-a-z]*: [a-z]' || true");
    await delay(300);
    writer.end(content.subarray(half));
    await web.restores.wait(id);
    const row = rows().at(-1);
    assert.match(row.error, /Nothing was changed on the server\./);
    assert.deepEqual(finished(row), nothing);
    const left = web.restores.retryOf(row.id);
    assert.deepEqual(left.items, { folders, volumes: [], databases });
    await noTemporaryFolder();
  });

  test('lost while restoring: what was reported until then is kept', async () => {
    await seed();
    await sshd.inside('touch /root/smtest-slow');
    assert.equal((await web.post(url(), form({}))).status, 303);
    const running = () => rows().at(-1);
    for (let i = 0; i < 600 && !(running().finished && finished(running()).folders.length === 2); i += 1) await delay(50);
    assert.equal(running().state, 'running');
    await sshd.inside("pkill -9 -f '^sshd[-a-z]*: [a-z]' || true");
    await web.restores.wait(id);
    const row = running();
    assert.equal(row.state, 'failed');
    assert.match(row.error, /connection was lost while restoring/);
    assert.deepEqual(finished(row), { folders, volumes: [], databases: [] });
    assert.deepEqual(web.restores.retryOf(row.id).items, some({ databases }));
    await noTemporaryFolder();
    await sshd.inside('rm /root/smtest-slow');
  });
});
