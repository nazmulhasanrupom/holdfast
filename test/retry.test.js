// Retry of failed and partly done backups, and how a first backup and its parts are shown.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import net from 'node:net';
import { Readable } from 'node:stream';
import { after, before, describe, test } from 'node:test';
import { MYSQL_NEEDS, backupScript } from '../src/backup-script.js';
import { candidatesOf, savedSettings } from '../src/backup.js';
import { inspectArchive } from '../src/inspect.js';
import { WHOLE, openProblems, retryPlan, unitState } from '../src/retry.js';
import { startApp } from './fixtures/app.js';
import { dockerMissing, startSshd } from './fixtures/sshd/container.js';

const SELECTION = { folders: ['/srv/site'], volumes: ['data'], databases: ['mysql:host'] };
const PROBLEM = `Database dump failed (MySQL on the server): ${MYSQL_NEEDS}`;
const folder = { name: '/srv/site', path: '/srv/site' };
const volume = { name: 'data', path: '/var/lib/docker/volumes/data/_data' };
const ALL_BUT_DB = { folders: [folder], volumes: [volume], databases: [] };
const DB_ONLY = { folders: [], volumes: [], databases: ['mysql:host'] };

let next = 0;
const row = (more = {}) => ({
  id: (next += 1),
  trigger: 'manual',
  state: 'partial',
  part: 0,
  parent_id: null,
  selection: JSON.stringify(SELECTION),
  contents: JSON.stringify(ALL_BUT_DB),
  problems: PROBLEM,
  ...more,
});
const partOf = (root, more = {}) =>
  row({
    part: 1,
    parent_id: root.id,
    state: 'done',
    selection: JSON.stringify(DB_ONLY),
    contents: JSON.stringify(DB_ONLY),
    problems: null,
    ...more,
  });
const failedPart = (root) => partOf(root, { state: 'failed', contents: null, problems: PROBLEM });

test('what Retry does', () => {
  const root = row();
  const plan = retryPlan(root, [root], SELECTION);
  assert.deepEqual([plan.kind, plan.root, plan.selection], ['part', root, DB_ONLY]);
  // Everything again: a failed one, or a partly done one with nothing missing as a whole.
  for (const whole of [
    row({ state: 'failed', contents: null }),
    row({ contents: JSON.stringify({ ...ALL_BUT_DB, databases: ['mysql:host'] }), problems: 'Some files could not be read.' }),
    row({ contents: null }),
  ]) {
    const made = retryPlan(whole, [whole], null);
    assert.deepEqual([made.kind, made.selection], ['whole', SELECTION]);
  }
  // An older one: what is saved now.
  const old = row({ selection: null });
  assert.deepEqual(retryPlan(old, [old], SELECTION).selection, DB_ONLY);
  assert.match(retryPlan(old, [old], null).error, /Tick at least/);
});

test('a retry of a retry goes to the first backup and counts all finished parts', () => {
  const selection = JSON.stringify({ ...SELECTION, databases: ['mysql:host', 'postgres:host'] });
  const root = row({ selection });
  const one = partOf(root, { state: 'partial', problems: 'Database dump failed (PostgreSQL on the server): no' });
  const lost = failedPart(root);
  for (const clicked of [root, one, lost]) {
    const plan = retryPlan(clicked, [root, one, lost], null);
    assert.deepEqual([plan.kind, plan.root.id, plan.selection.databases], ['part', root.id, ['postgres:host']]);
  }
  const two = partOf(root, { contents: JSON.stringify({ folders: [], volumes: [], databases: ['postgres:host'] }) });
  const unit = unitState(root, [one, lost, two]);
  assert.deepEqual([unit.complete, unit.data.map((r) => r.id)], [true, [one.id, two.id]]);
  assert.match(retryPlan(root, [root, one, lost, two], null).error, /there already/);
  assert.match(retryPlan(lost, [root, one, lost, two], null).error, /there already/);
});

test('what Retry refuses', () => {
  const rows = [row({ trigger: 'import' }), row({ trigger: 'safety' }), row({ state: 'queued' }), row({ state: 'running' }), row({ state: 'done' })];
  for (const one of rows) assert.ok(retryPlan(one, rows, SELECTION).error, `${one.trigger} ${one.state}`);
  const root = row();
  const running = partOf(root, { state: 'running', contents: null });
  assert.match(retryPlan(root, [root, running], null).error, /already running/);
  const orphan = partOf(root, { parent_id: null, state: 'failed' });
  assert.match(retryPlan(orphan, [orphan], SELECTION).error, /deleted backup/);
});

test('other problems than a missing item stay, and the unit is not whole', () => {
  const unread = 'Not everything could be read: tar: ./x: Permission denied';
  const root = row({ problems: `${PROBLEM}\n${unread}` });
  const part = partOf(root);
  assert.equal(unitState(root, [part]).complete, false);
  assert.deepEqual(openProblems([root], [root, part]), [unread]);
  assert.equal(retryPlan(root, [root, part], null).kind, 'whole');
  // A folder or a volume that a part holds is no problem any more. One that none holds stays.
  const lines = 'Not found or not readable: /srv/site\nDocker volume not found, or Docker cannot be used: data';
  const empty = row({ contents: JSON.stringify(DB_ONLY), problems: lines });
  assert.equal(openProblems([empty]).length, 2);
  assert.deepEqual(openProblems([empty], [empty, partOf(empty, { contents: JSON.stringify(ALL_BUT_DB) })]), []);
  // The saved selection of an older backup changed: the database is not in it, so nothing is whole.
  const changed = row({ selection: null });
  const other = { ...SELECTION, databases: [], folders: ['/srv/site', '/srv/new'] };
  const added = partOf(changed, { contents: JSON.stringify({ folders: [{ name: '/srv/new', path: '/srv/new' }] }) });
  assert.equal(unitState(changed, [added], other).complete, false);
});

const META = 'postgres:docker:supabase-meta-x';
const REST = 'postgres:docker:supabase-rest-x';
const HELPERS = new Set(['supabase-meta-x', 'supabase-rest-x']);
const DUMPS = HELPERS.values()
  .map((name) => `Database dump failed (PostgreSQL in container ${name}): sh: 6: exec: pg_dumpall: not found`)
  .toArray()
  .join('\n');

test('a backup that is partly done only because of helper containers is whole', () => {
  const asked = { folders: ['/srv/site'], volumes: ['data'], databases: ['postgres:docker:supabase-db-x', META, REST] };
  const contents = JSON.stringify({ ...ALL_BUT_DB, databases: ['postgres:docker:supabase-db-x'] });
  const root = { id: 1, trigger: 'manual', state: 'partial', part: 0, selection: JSON.stringify(asked), contents, problems: DUMPS };
  const state = unitState(root, [], undefined, HELPERS);
  assert.deepEqual([state.complete, state.idle], [true, ['supabase-meta-x', 'supabase-rest-x']]);
  assert.deepEqual(openProblems([root], [root], HELPERS), []);
  assert.deepEqual(retryPlan(root, [root], null, HELPERS), { error: WHOLE });
  // Something else missing: only that is fetched.
  const short = { ...root, contents: JSON.stringify({ ...ALL_BUT_DB }) };
  assert.deepEqual(retryPlan(short, [short], null, HELPERS).selection.databases, ['postgres:docker:supabase-db-x']);
  // A failed one is made again without them.
  const failed = { ...root, state: 'failed', contents: null };
  assert.deepEqual(retryPlan(failed, [failed], null, HELPERS).selection.databases, ['postgres:docker:supabase-db-x']);
  // A container that is not known stays.
  assert.equal(unitState(root, []).complete, false);
});

test('a part names the first backup in its description', async () => {
  const id = '6f1c2b1e-9a3d-4c57-8c1b-2f0a9d5e7b11';
  for (const [partOfId, expected] of [[id, id], ['<script>', undefined], [undefined, undefined]]) {
    const script = backupScript({ folders: ['/etc/hostname'] }, '@@M', {
      manifest: { format: 1, app: 'server-manager', partOf: partOfId },
    });
    const archive = execFileSync('sh', ['-c', script], { maxBuffer: 1e8, stdio: ['ignore', 'pipe', 'ignore'] });
    const { manifest } = await inspectArchive(Readable.from([archive]), { head: true });
    assert.equal(manifest.partOf, expected);
  }
});

describe('the Retry button', () => {
  let web;

  before(async () => (web = await startApp({ google: true })));
  after(() => web?.stop());

  const get = (id) => web.db.prepare('SELECT * FROM backups WHERE id = ?').get(id);
  const count = (serverId) => web.db.prepare('SELECT count(*) AS n FROM backups WHERE server_id = ?').get(serverId).n;

  // Port 1: a job that starts fails at once, after the test has looked at it.
  function server(name, selection = SELECTION) {
    const id = web.addServer({ name, port: 1 });
    web.db.prepare('INSERT INTO backup_settings (server_id, selection) VALUES (?, ?)').run(id, JSON.stringify(selection));
    return id;
  }

  function add(serverId, more = {}) {
    const values = {
      server_id: serverId,
      trigger: 'manual',
      state: 'partial',
      target: 'disk',
      file_name: 'a.tar.gz',
      size: 1,
      contents: JSON.stringify(ALL_BUT_DB),
      problems: PROBLEM,
      created_at: Date.UTC(2026, 0, 1),
      ...more,
    };
    const keys = Object.keys(values);
    const { lastInsertRowid } = web.db
      .prepare(`INSERT INTO backups (${keys.map((k) => `"${k}"`)}) VALUES (${keys.map(() => '?')})`)
      .run(...Object.values(values));
    return Number(lastInsertRowid);
  }
  const addPart = (serverId, parent, more = {}) =>
    add(serverId, {
      state: 'done',
      part: 1,
      parent_id: parent,
      contents: JSON.stringify(DB_ONLY),
      problems: null,
      created_at: Date.UTC(2026, 0, 2),
      ...more,
    });

  const page = async (serverId) => (await web.get(`/servers/${serverId}/backups`)).text();
  const retry = (serverId, backupId) => web.post(`/servers/${serverId}/backups/${backupId}/retry`);
  const settle = (serverId) => web.backups.wait(serverId);

  test('says what it fetches, and a double click makes one job', async () => {
    // A server that accepts and says nothing, so that the job is still running at the second click.
    const sockets = [];
    const silent = net.createServer((socket) => sockets.push(socket));
    await new Promise((resolve) => silent.listen(0, '127.0.0.1', resolve));
    const id = server('old row');
    const root = add(id);
    const before = await page(id);
    await web.app.locals.preflight.wait(id);
    assert.match(before, /Retry missing part<\/button>/);
    assert.match(before, /Fetches: MySQL or MariaDB on the server</);
    web.db.prepare('UPDATE servers SET port = ? WHERE id = ?').run(silent.address().port, id);
    const answers = await Promise.all([retry(id, root), retry(id, root)]);
    assert.deepEqual(answers.map((a) => a.status), [303, 303]);
    assert.equal(count(id), 2);
    const part = get(root + 1);
    assert.deepEqual([part.part, part.parent_id, part.trigger, JSON.parse(part.selection)], [1, root, 'manual', DB_ONLY]);
    // The older backup keeps what it was asked for.
    assert.deepEqual(JSON.parse(get(root).selection), SELECTION);
    web.db.prepare('UPDATE servers SET port = 1 WHERE id = ?').run(id);
    silent.close();
    for (const socket of sockets) socket.destroy();
    await settle(id);
    assert.equal(get(part.id).state, 'failed');
    // The first one stays as it was, and can be tried again.
    assert.deepEqual([get(root).state, get(root).problems], ['partial', PROBLEM]);
    assert.match(await page(id), /Retry missing part<\/button>/);
    assert.equal(web.db.prepare('SELECT count(*) AS n FROM outbox').get().n, 0, 'a manual retry sends no mail');
    await retry(id, part.id);
    assert.equal(get(part.id + 1).parent_id, root);
    await settle(id);
  });

  test('a failed backup is made again as a whole', async () => {
    const id = server('failed');
    const failed = add(id, { state: 'failed', contents: null, problems: null, error: 'lost', size: null });
    assert.match(await page(id), /Retry whole backup<\/button>/);
    await web.app.locals.preflight.wait(id);
    await retry(id, failed);
    const made = get(failed + 1);
    assert.deepEqual([made.part, made.parent_id, JSON.parse(made.selection)], [0, null, SELECTION]);
    await settle(id);
  });

  test('a running job of the server, another server and odd ids', async () => {
    const id = server('busy');
    const other = server('other');
    const root = add(id);
    const { id: scheduled } = web.backups.startBackup(id, 'schedule');
    assert.match(web.backups.retryBackup(id, root).error, /already running/);
    assert.equal(count(id), 2);
    assert.equal(get(root).selection, null);
    await settle(id);
    assert.ok(scheduled);
    assert.equal((await retry(other, root)).status, 404);
    assert.equal((await retry(id, 999999)).status, 404);
    assert.equal((await retry(id, 'x')).status, 404);
    for (const trigger of ['import', 'safety']) assert.ok(web.backups.retryBackup(id, add(id, { trigger })).error);
    assert.equal(count(other), 0);
  });

  test('a first backup with all parts is done, and the restore pages name each other', async () => {
    const id = server('whole');
    const root = add(id, { selection: JSON.stringify(SELECTION) });
    const part = addPart(id, root);
    const list = await page(id);
    await web.app.locals.preflight.wait(id);
    assert.match(list, /Done in 2 parts/);
    assert.match(list, new RegExp(`href="/servers/${id}/backups/${part}/restore">Part 2, <time datetime="[^"]+">2026-01-02 00:00 UTC</time>`));
    assert.match(list, /Part of the backup of <time datetime="[^"]+">2026-01-01 00:00 UTC<\/time>/);
    assert.doesNotMatch(list, /Database dump failed|Retry /);
    assert.equal(get(root).state, 'partial');
    const first = await (await web.get(`/servers/${id}/backups/${root}/restore`)).text();
    assert.match(first, /another part\. To get everything back, restore both/);
    assert.match(first, /Backup of 2026-01-02 00:00 UTC<\/a> holds MySQL or MariaDB on the server/);
    const second = await (await web.get(`/servers/${id}/backups/${part}/restore`)).text();
    assert.match(second, /part of the backup of 2026-01-01 00:00 UTC/);
    assert.match(second, /holds \/srv\/site, volume data/);
    await web.restores.wait(id);

    // The first one is gone: the part says so and is no backup of its own.
    web.db.prepare('DELETE FROM backups WHERE id = ?').run(root);
    assert.deepEqual([get(part).parent_id, get(part).part], [null, 1]);
    assert.match(await page(id), /Part of a deleted backup\./);
    assert.match(await (await web.get(`/servers/${id}/backups/${part}/restore`)).text(), /part of a deleted backup/);
    assert.ok(web.backups.retryBackup(id, part).error);
  });

  test('other problems stay visible, and an imported part is named', async () => {
    const id = server('other problems');
    const root = add(id, { selection: JSON.stringify(SELECTION), problems: `${PROBLEM}\nSome files could not be read.` });
    addPart(id, root);
    add(id, {
      trigger: 'import',
      state: 'done',
      problems: null,
      manifest: JSON.stringify({ format: 1, partOf: '6f1c2b1e-9a3d-4c57-8c1b-2f0a9d5e7b11' }),
    });
    const list = await page(id);
    await web.app.locals.preflight.wait(id);
    assert.doesNotMatch(list, /Done in|Database dump failed/);
    assert.match(list, /Some files could not be read\./);
    assert.match(list, /Retry whole backup<\/button>/);
    assert.match(list, /Part of another backup\./);
  });

  test('helper containers ticked before heal by themselves', async () => {
    const asked = { folders: ['/srv/site'], volumes: ['data'], databases: [META, REST] };
    const id = server('supabase', asked);
    const info = {
      containers: [...HELPERS].map((name) => ({ name, image: name.includes('meta') ? 'supabase/postgres-meta:v1' : 'postgrest/postgrest' })),
      candidates: { folders: [], volumes: [], databases: [...HELPERS].map((container) => ({ kind: 'postgres', where: 'docker', container })) },
    };
    web.db.prepare('UPDATE servers SET info = ? WHERE id = ?').run(JSON.stringify(info), id);
    const backup = add(id, { selection: JSON.stringify(asked), contents: JSON.stringify(ALL_BUT_DB), problems: DUMPS });
    assert.deepEqual(savedSettings(web.db, id).selection.databases, []);
    assert.deepEqual(candidatesOf(web.db.prepare('SELECT * FROM servers WHERE id = ?').get(id)).databases, []);
    const list = await page(id);
    assert.match(list, /status-ok">Done</);
    assert.match(list, /These containers hold no database, so nothing is missing: supabase-meta-x, supabase-rest-x\./);
    assert.doesNotMatch(list, /pg_dumpall|Retry whole backup|Retry missing part|value="postgres:docker/);
    await retry(id, backup);
    assert.equal(count(id), 1);
  });

  test('a finished part starts the clean-up only when the unit is whole', () => {
    const id = server('counts');
    const two = { ...SELECTION, databases: ['mysql:host', 'postgres:host'] };
    const root = add(id, { selection: JSON.stringify(two) });
    const one = addPart(id, root);
    const retention = web.app.locals.retention;
    assert.equal(retention.counts(one), false);
    const last = addPart(id, root, { contents: JSON.stringify({ databases: ['postgres:host'] }) });
    assert.equal(retention.counts(last), true);
    assert.equal(retention.counts(root), true);
  });
});

describe('a database that needed a login, then Retry', { skip: dockerMissing }, () => {
  const PASSWORD = 'smtest-db-pw';
  let sshd, web, id;

  before(async () => {
    sshd = await startSshd([], {
      tag: 'smtest-retry-sshd',
      run: 'apt-get update && apt-get install -y --no-install-recommends mariadb-server && rm -rf /var/lib/apt/lists/*',
    });
    await sshd.inside('service mariadb start >/dev/null');
    await sshd.inside(`mkdir -p /srv/site && echo page >/srv/site/index
      echo "CREATE DATABASE shop; CREATE TABLE shop.notes (body text); INSERT INTO shop.notes VALUES ('smtest-row');
        ALTER USER root@localhost IDENTIFIED BY '${PASSWORD}'; FLUSH PRIVILEGES;" | mariadb`);
    web = await startApp();
    id = web.addServer({ name: 'real', password: 'smtest-root-pw', port: sshd.port });
  });

  after(() => {
    web?.stop();
    sshd?.remove();
  });

  const get = (backupId) => web.db.prepare('SELECT * FROM backups WHERE id = ?').get(backupId);
  const sql = (text) => sshd.inside(`MYSQL_PWD='${PASSWORD}' mariadb -uroot -N -e "${text}"`);

  test('the retry gets only the database, and the part restores', async () => {
    web.db
      .prepare('INSERT INTO backup_settings (server_id, selection) VALUES (?, ?)')
      .run(id, JSON.stringify({ folders: ['/srv/site'], volumes: [], databases: ['mysql:host'] }));
    const { id: root } = web.backups.startBackup(id);
    await web.backups.wait(id);
    assert.deepEqual([get(root).state, get(root).problems], ['partial', PROBLEM], get(root).error);
    // As a backup that was made before the app recorded what was asked.
    web.db.prepare('UPDATE backups SET selection = NULL WHERE id = ?').run(root);

    const failed = web.backups.retryBackup(id, root);
    await web.backups.wait(id);
    assert.deepEqual([get(failed.id).state, get(failed.id).problems.split('\n')[0]], ['failed', PROBLEM]);
    assert.equal(get(root).state, 'partial');

    web.app.locals.logins.save(id, 'mysql:host', { username: 'root', password: PASSWORD });
    const made = web.backups.retryBackup(id, root);
    assert.equal(made.kind, 'part');
    await web.backups.wait(id);
    const part = get(made.id);
    assert.deepEqual([part.state, part.problems, part.parent_id], ['done', null, root], part.error);
    assert.deepEqual(JSON.parse(part.contents), DB_ONLY);
    assert.equal(JSON.parse(part.manifest).partOf, JSON.parse(get(root).manifest).backupId);
    const list = await (await web.get(`/servers/${id}/backups`)).text();
    await web.app.locals.preflight.wait(id);
    assert.match(list, /Done in 2 parts/);

    await sql("UPDATE shop.notes SET body = 'changed'");
    const { id: restore, error } = web.restores.startRestore(id, part.id, {
      items: { databases: ['mysql:host'] },
      mode: 'inplace',
    });
    assert.equal(error, undefined);
    await web.restores.wait(id);
    const restored = web.db.prepare('SELECT * FROM restores WHERE id = ?').get(restore);
    assert.deepEqual([restored.state, restored.problems, restored.error], ['done', null, null]);
    assert.equal((await sql('SELECT body FROM shop.notes')).trim(), 'smtest-row');
  });
});
