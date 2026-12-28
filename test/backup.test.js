import assert from 'node:assert/strict';
import { execFile, execFileSync, spawnSync } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  readlinkSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { after, before, describe, test } from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { promisify } from 'node:util';
import { backupScript, newBackupMarker } from '../src/backup-script.js';
import { BUSY, checkSelection, cleanFolder, fileName } from '../src/backup.js';
import { shellQuote } from '../src/ssh.js';
import { startApp } from './fixtures/app.js';
import { dockerMissing, startSshd } from './fixtures/sshd/container.js';

const exec = promisify(execFile);
const scratch = mkdtempSync(path.join(tmpdir(), 'sm-unpack-'));
after(() => rmSync(scratch, { recursive: true, force: true }));

/** Unpacks an archive into a new folder and returns it with the member list. */
function unpack(buffer) {
  const dir = mkdtempSync(path.join(scratch, 'x-'));
  const archive = `${dir}.tar.gz`;
  writeFileSync(archive, buffer);
  const members = execFileSync('tar', ['--quoting-style=literal', '-tzf', archive], {
    encoding: 'utf8',
    maxBuffer: 8e6,
  })
    .split('\n')
    .filter(Boolean)
    .map((name) => name.replace(/^\.\//, ''));
  execFileSync('tar', ['-xzf', archive, '-C', dir]);
  const read = (name) => readFileSync(path.join(dir, name), 'utf8');
  return { dir, members, read, has: (name) => existsSync(path.join(dir, name)) };
}

test('selection and file name rules', () => {
  assert.equal(cleanFolder('/srv//a b/').path, '/srv/a b');
  assert.equal(cleanFolder('/srv/-x/..y').path, '/srv/-x/..y');
  for (const bad of ['', 'srv', './x', '/', '//', '/a/../b', '/a/.', '/a\nb', '/a\0', `/${'a'.repeat(1000)}`]) {
    assert.ok(cleanFolder(bad).error, JSON.stringify(bad));
  }
  const found = { folders: [], volumes: [{ name: 'v1' }], databases: [{ id: 'mysql:host' }] };
  const ok = checkSelection({ folders: ['/a', '/a/'], volumes: ['v1'], databases: ['mysql:host'] }, found);
  assert.deepEqual(ok.selection, { folders: ['/a'], volumes: ['v1'], databases: ['mysql:host'] });
  assert.ok(checkSelection({ volumes: ['v2'] }, found).error);
  assert.ok(checkSelection({ databases: ['postgres:docker:x'] }, found).error);
  assert.ok(checkSelection({ volumes: ['v2'] }, found, { volumes: ['v2'], databases: [] }).selection);
  assert.ok(checkSelection({ folders: Array.from({ length: 101 }, (_, i) => `/a${i}`) }, found).error);
  assert.ok(checkSelection({ folders: Array.from({ length: 30 }, (_, i) => `/${i}${"'".repeat(900)}`) }, found).error);
  assert.equal(fileName('Wëb Server #1!', new Date('2026-03-04T05:06:07Z')), 'web-server-1_2026-03-04_05-06-07.tar.gz');
  assert.match(fileName('東京'), /^server_/);
});

test('a restart fails the unfinished rows and removes only half-written files', async () => {
  const first = await startApp();
  const id = first.addServer({ name: 'web' });
  const insert = first.db.prepare(
    `INSERT INTO backups (server_id, "trigger", state, target, file_name, created_at)
     VALUES (?, 'manual', ?, 'disk', 'a.tar.gz', 0)`,
  );
  for (const state of ['queued', 'running', 'done']) insert.run(id, state);
  const dir = path.join(first.dataDir, 'server-manager-backups', String(id));
  mkdirSync(dir, { recursive: true });
  for (const file of ['2.part', '3.tar.gz']) writeFileSync(path.join(dir, file), 'x');
  writeFileSync(path.join(first.dataDir, 'keep.part'), 'x');
  first.stop({ keepData: true });

  const second = await startApp({ dataDir: first.dataDir });
  const rows = second.db.prepare('SELECT state, error FROM backups ORDER BY id').all();
  assert.deepEqual(rows.map((r) => r.state), ['failed', 'failed', 'done']);
  assert.match(rows[0].error, /restarted/);
  assert.deepEqual(readdirSync(dir), ['3.tar.gz']);
  assert.ok(existsSync(path.join(second.dataDir, 'keep.part')));
  second.stop();
});

describe('backups over a real sshd', { skip: dockerMissing }, () => {
  let sshd, web;
  const ids = {};
  const big = '/srv/big';
  let bigHash;

  before(async () => {
    sshd = await startSshd();
    web = await startApp({ google: true });
    const add = (name, username, password) => web.addServer({ name, username, password, port: sshd.port });
    ids.root = add('root box', 'root', 'smtest-root-pw');
    ids.sudo = add('sudo box', 'sudopw', 'smtest-sudo-pw');
    ids.plain = add('plain box', 'plain', 'smtest-plain-pw');
    ids.drive = add('drive box', 'root', 'smtest-root-pw');
    await sshd.inside(String.raw`
      set -e
      mkdir -p '/srv/data set/empty dir' '/srv/data set/-dash dir' '/srv/data set/server-manager-backups' \
        /srv/other /srv/mixed /srv/big /root/private
      cd '/srv/data set'
      printf one > 'with space.txt'; printf two > "it's"; printf three > 'q"uote'; printf four > ./-dash
      printf five > 'ünï ☃'; printf six > '-dash dir/inner'; printf 'back' > 'a\nb'
      printf no > server-manager-backups/old
      ln -s 'with space.txt' link
      printf other > /srv/other/o; ln -s /srv/other /srv/linked
      printf yes > /srv/mixed/open; printf no > /srv/mixed/closed; chmod 600 /srv/mixed/closed
      printf hidden > /root/private/h; chmod 700 /root
      head -c 40M /dev/urandom > /srv/big/blob`);
    bigHash = (await sshd.inside(`sha256sum ${big}/blob`)).split(' ')[0];
    await web.connectDrive(ids.drive);
  });

  after(() => {
    web?.stop();
    sshd?.remove();
  });

  const select = (id, folders) =>
    web.db
      .prepare(
        `INSERT INTO backup_settings (server_id, selection) VALUES (?, ?)
         ON CONFLICT(server_id) DO UPDATE SET selection = excluded.selection`,
      )
      .run(id, JSON.stringify({ folders, volumes: [], databases: [] }));
  const row = (backupId) => web.db.prepare('SELECT * FROM backups WHERE id = ?').get(backupId);

  async function backUp(serverId, folders) {
    select(serverId, folders);
    const { id, error } = web.backups.startBackup(serverId);
    assert.equal(error, undefined);
    await web.backups.wait(serverId);
    return row(id);
  }

  async function download(serverId, backup) {
    const response = await web.get(`/servers/${serverId}/backups/${backup.id}/download`);
    assert.equal(response.status, 200);
    assert.equal(response.headers.get('content-type'), 'application/gzip');
    assert.equal(response.headers.get('content-disposition'), `attachment; filename="${backup.file_name}"`);
    const body = Buffer.from(await response.arrayBuffer());
    assert.equal(body.length, backup.size);
    assert.equal(Number(response.headers.get('content-length')), backup.size);
    return body;
  }

  /** The remote temporary folder must go, also when the app stopped listening. */
  async function noTemporaryFolder() {
    let left;
    for (let i = 0; i < 100; i += 1) {
      left = (await sshd.inside('ls -A /var/tmp')).trim();
      if (!left) return;
      await delay(100);
    }
    assert.fail(`left on the server: ${left}`);
  }

  const diskFiles = (serverId) => {
    const dir = path.join(web.dataDir, 'server-manager-backups', String(serverId));
    return existsSync(dir) ? readdirSync(dir) : [];
  };

  test('to disk and back through the web route, with awkward names', async () => {
    const backup = await backUp(ids.root, ['/srv/data set', '/srv/data set/-dash dir', '/srv/linked']);
    assert.equal(backup.error, null);
    assert.equal(backup.problems, null);
    assert.equal(backup.state, 'done');
    assert.equal(backup.target, 'disk');
    const file = web.backups.filePath(ids.root, backup.id);
    assert.equal(statSync(file).mode & 0o777, 0o600);
    assert.equal(statSync(path.dirname(file)).mode & 0o777, 0o700);

    const archive = unpack(await download(ids.root, backup));
    const data = 'srv/data set';
    for (const [name, content] of [
      ['with space.txt', 'one'], ["it's", 'two'], ['q"uote', 'three'], ['-dash', 'four'], ['ünï ☃', 'five'],
      ['-dash dir/inner', 'six'], ['a\\nb', 'back'],
    ]) assert.equal(archive.read(`${data}/${name}`), content, name);
    assert.equal(readlinkSync(path.join(archive.dir, data, 'link')), 'with space.txt');
    assert.deepEqual(readdirSync(path.join(archive.dir, data, 'empty dir')), []);
    assert.equal(archive.read('srv/other/o'), 'other');
    assert.equal(readlinkSync(path.join(archive.dir, 'srv/linked')), '/srv/other');
    assert.ok(!archive.has(`${data}/server-manager-backups`), 'its own backups stay out');
    assert.equal(new Set(archive.members).size, archive.members.length, 'the nested folder is not stored twice');
    await noTemporaryFolder();

    const page = await (await web.get(`/servers/${ids.root}/backups`)).text();
    assert.match(page, /Done/);
    assert.match(page, /Until you connect Google Drive/);
    assert.ok(page.includes(`/backups/${backup.id}/download`));
    assert.equal((await web.get(`/servers/${ids.sudo}/backups/${backup.id}/download`)).status, 404);
  });

  test('sudo with a password reads what only root can', async () => {
    const backup = await backUp(ids.sudo, ['/root/private']);
    assert.equal(backup.problems, null);
    assert.equal(backup.state, 'done');
    assert.equal(unpack(await download(ids.sudo, backup)).read('root/private/h'), 'hidden');
    await noTemporaryFolder();
  });

  test('a missing folder and an unreadable file make the backup partial', async () => {
    const missing = await backUp(ids.root, ['/srv/other', '/srv/nothing here']);
    assert.equal(missing.state, 'partial');
    assert.match(missing.problems, /Not found or not readable: \/srv\/nothing here/);
    assert.equal(unpack(await download(ids.root, missing)).read('srv/other/o'), 'other');

    const plain = await backUp(ids.plain, ['/srv/mixed', '/root']);
    assert.equal(plain.state, 'partial', plain.error);
    assert.match(plain.problems, /closed: Cannot open: Permission denied/);
    assert.match(plain.problems, /Not readable: \/root/);
    const archive = unpack(await download(ids.plain, plain));
    assert.equal(archive.read('srv/mixed/open'), 'yes');
    assert.ok(!archive.has('srv/mixed/closed'));

    const nothing = await backUp(ids.plain, ['/root']);
    assert.equal(nothing.state, 'failed');
    assert.equal(nothing.error, 'Nothing could be backed up.');
    assert.deepEqual(diskFiles(ids.plain), [`${plain.id}.tar.gz`]);
    await noTemporaryFolder();
  });

  test('to Google Drive in several chunks, with a server error in the middle', async () => {
    web.fake.faults.push({ match: 'PUT /session', status: 503, keep: 3 * 1024 * 1024 });
    const backup = await backUp(ids.drive, [big]);
    assert.equal(backup.error, null);
    assert.equal(backup.state, 'done');
    assert.equal(backup.target, 'drive');
    const file = web.fake.files.get(backup.drive_file_id);
    assert.equal(file.name, backup.file_name);
    assert.equal(file.content.length, backup.size);
    assert.ok(web.fake.log.filter((r) => r.startsWith('PUT /session')).length > 5);
    const body = await download(ids.drive, backup);
    assert.ok(body.equals(file.content));
    const blob = readFileSync(path.join(unpack(body).dir, 'srv/big/blob'));
    assert.equal(createHash('sha256').update(blob).digest('hex'), bigHash);
    assert.deepEqual(diskFiles(ids.drive), []);
    await noTemporaryFolder();

    web.fake.files.delete(backup.drive_file_id);
    const gone = await web.get(`/servers/${ids.drive}/backups/${backup.id}/download`);
    assert.equal(gone.status, 303);
    assert.match(gone.headers.getSetCookie().join(), /flash=/);
  });

  /** Waits until bytes arrive, then ends the SSH sessions on the server. */
  async function cutInTheMiddle(serverId) {
    select(serverId, [big]);
    const { id } = web.backups.startBackup(serverId);
    while (!(web.backups.progress(serverId) > 0) && web.backups.running(serverId)) await delay(5);
    await sshd.inside("pkill -9 -f '^sshd[-a-z]*: [a-z]' || true");
    await web.backups.wait(serverId);
    return row(id);
  }

  test('a lost connection leaves no file on disk and none in Drive', async () => {
    const before = diskFiles(ids.root);
    const disk = await cutInTheMiddle(ids.root);
    assert.equal(disk.state, 'failed');
    assert.match(disk.error, /lost|did not finish/);
    assert.deepEqual(diskFiles(ids.root), before);
    await noTemporaryFolder();

    const files = web.fake.files.size;
    const drive = await cutInTheMiddle(ids.drive);
    assert.equal(drive.state, 'failed');
    assert.equal(drive.drive_file_id, null);
    assert.equal(web.fake.files.size, files);
    assert.equal(web.fake.sessions.size, 0, 'the upload was cancelled');
    await noTemporaryFolder();
  });

  test('expired Google access fails, with no fallback to disk', async () => {
    web.db.prepare("UPDATE drive_connections SET state = 'expired', error = 'Access ended.' WHERE server_id = ?").run(ids.drive);
    select(ids.drive, ['/srv/other']);
    const { id, error } = web.backups.startBackup(ids.drive);
    assert.equal(error, 'Access ended.');
    const backup = row(id);
    assert.deepEqual([backup.state, backup.target, backup.error], ['failed', 'drive', 'Access ended.']);
    assert.deepEqual(diskFiles(ids.drive), []);
  });

  test('one backup per server, and deleting a server removes only its own folder', async () => {
    const others = diskFiles(ids.sudo);
    assert.ok(diskFiles(ids.root).length && others.length);
    select(ids.root, [big]);
    const started = await web.post(`/servers/${ids.root}/backups/selection`, { action: 'run', more: big });
    assert.equal(started.status, 303);
    assert.equal(web.backups.startBackup(ids.root).error, BUSY);
    while (!(web.backups.progress(ids.root) > 0)) await delay(5);
    const state = await (await web.get(`/servers/${ids.root}/backups/state`)).json();
    assert.match(state.state, /^\d+:running$/);
    assert.match(state.text, /so far$/);

    assert.equal((await web.post(`/servers/${ids.root}/delete`)).status, 303);
    assert.ok(!existsSync(path.join(web.dataDir, 'server-manager-backups', String(ids.root))));
    assert.deepEqual(diskFiles(ids.sudo), others);
    assert.equal(web.db.prepare('SELECT COUNT(*) AS n FROM backups WHERE server_id = ?').get(ids.root).n, 0);
    await noTemporaryFolder();
  });
});

/** Runs a command with the archive on stdout. */
const capture = async (args) => exec(args[0], args.slice(1), { encoding: 'buffer', maxBuffer: 64e6, timeout: 120_000 });

describe('the script with BusyBox tar', { skip: dockerMissing }, () => {
  const name = `smtest-${randomBytes(6).toString('hex')}`;
  after(() => spawnSync('docker', ['rm', '-f', name]));

  test('archives awkward names and reports what a plain user cannot read', async () => {
    const marker = newBackupMarker();
    const script = backupScript(
      { folders: ['/srv/a b', '/srv/a b/sub', '/srv/a b/-d', '/srv/missing', '/var/tmp', '/proc/1'] },
      marker,
    );
    const setup = `
      mkdir -p '/srv/a b/sub/empty' '/srv/a b/-d' '/srv/a b/server-manager-backups'
      cd '/srv/a b' && printf 1 > "it's" && printf 2 > ./-x && printf 3 > 'ü ☃' && printf 4 > -d/f && ln -s "it's" link
      printf no > server-manager-backups/old; printf s > secret; chmod 600 secret; printf k > /var/tmp/kept
      adduser -D u1`;
    const { stdout, stderr } = await capture([
      'docker', 'run', '--rm', '--name', name, 'alpine:3', 'sh', '-c',
      `${setup}\nsu u1 -s /bin/sh -c ${shellQuote(script)}\necho "rc=$?" >&2; ls -A /var/tmp >&2`,
    ]);
    const log = stderr.toString();
    assert.match(log, new RegExp(`${marker} complete\nrc=0\nkept\n$`), log);
    assert.match(log, /problem Not found or not readable: \/srv\/missing/);
    assert.match(log, /problem Skipped a system folder: \/proc\/1/);
    assert.match(log, /problem Not everything could be read: .*secret.*Permission denied/);
    const archive = unpack(stdout);
    for (const [file, content] of [["it's", '1'], ['-x', '2'], ['ü ☃', '3'], ['-d/f', '4']]) {
      assert.equal(archive.read(`srv/a b/${file}`), content, file);
    }
    assert.equal(readlinkSync(path.join(archive.dir, 'srv/a b/link')), "it's");
    assert.ok(archive.has('srv/a b/sub/empty') && archive.has('var/tmp/kept'));
    assert.ok(!archive.has('srv/a b/server-manager-backups') && !archive.has('srv/a b/secret'));
    assert.ok(!archive.members.some((m) => m.includes('server-manager.')), 'its own temporary folder stays out');
    assert.equal(new Set(archive.members).size, archive.members.length);
  });
});

describe('database dumps', { skip: dockerMissing }, () => {
  const tag = randomBytes(4).toString('hex');
  const pg = `smtest-pg-${tag}`;
  const maria = `smtest-maria-${tag}`;
  const limited = `smtest-mariauser-${tag}`;
  const names = [pg, maria, limited];
  const remove = () => spawnSync('docker', ['rm', '-f', '-v', ...names], { timeout: 60_000 });
  const inside = (name, script) => exec('docker', ['exec', name, 'sh', '-c', script]);

  async function until(name, script) {
    for (let i = 0; i < 300; i += 1) {
      try {
        return await inside(name, script);
      } catch {
        await delay(300);
      }
    }
    throw new Error(`${name} did not become ready`);
  }

  before(async () => {
    process.on('exit', remove);
    const run = (name, image, env) =>
      exec('docker', ['run', '-d', '--name', name, ...env.flatMap((e) => ['-e', e]), image], { timeout: 540_000 });
    await run(pg, 'postgres:16-alpine', ['POSTGRES_PASSWORD=smtest-pg-pw', 'POSTGRES_USER=owner']);
    // The root password comes from a file, here the container's host name.
    await run(maria, 'mariadb:11', ['MARIADB_ROOT_PASSWORD_FILE=/etc/hostname']);
    await run(limited, 'mariadb:11', [
      'MARIADB_RANDOM_ROOT_PASSWORD=1', 'MARIADB_DATABASE=shop', 'MARIADB_USER=app', 'MARIADB_PASSWORD=p w$x\'y',
    ]);
    const table = (value) => `CREATE TABLE notes (body TEXT); INSERT INTO notes VALUES ('${value}');`;
    await until(pg, 'pg_isready -h 127.0.0.1 -U owner');
    await inside(pg, `psql -U owner -d owner -c ${shellQuote(table('smtest-pg-row'))}`);
    const root = 'mariadb -h127.0.0.1 -uroot -p"$(cat /etc/hostname)"';
    await until(maria, `${root} -e 'select 1'`);
    await inside(maria, `${root} -e ${shellQuote(`CREATE DATABASE shop; USE shop; ${table('smtest-maria-row')}`)}`);
    const user = 'mariadb -h127.0.0.1 -uapp -p"$MARIADB_PASSWORD" shop';
    await until(limited, `${user} -e 'select 1'`);
    await inside(limited, `${user} -e ${shellQuote(table('smtest-user-row'))}`);
  });

  after(() => {
    remove();
    process.removeListener('exit', remove);
  });

  async function dump(databases, command = ['sh', '-c']) {
    const marker = newBackupMarker();
    const { stdout, stderr } = await capture([...command, backupScript({ databases }, marker)]);
    return { log: stderr.toString(), marker, archive: unpack(stdout) };
  }

  test('the docker way, with the passwords taken inside the containers', async () => {
    const { log, marker, archive } = await dump([
      `postgres:docker:${pg}`,
      `mysql:docker:${maria}`,
      `mysql:docker:${limited}`,
      'mysql:docker:smtest-absent',
    ]);
    assert.ok(log.includes(`${marker} complete`), log);
    assert.match(log, /problem Database dump failed \(MySQL in container smtest-absent\)/);
    assert.equal(log.split(`${marker} problem`).length, 2, log);
    assert.match(archive.read(`databases/postgres-docker-${pg}.sql`), /smtest-pg-row/);
    assert.match(archive.read(`databases/mysql-docker-${maria}.sql`), /smtest-maria-row/);
    assert.match(archive.read(`databases/mysql-docker-${limited}.sql`), /smtest-user-row/);
    assert.ok(!archive.has('databases/mysql-docker-smtest-absent.sql'));
    // Only the dumps that are in the archive are recorded, by their place in the selection.
    assert.deepEqual([...log.matchAll(/ item (d \d)/g)].map((m) => m[1]), ['d 0', 'd 1', 'd 2']);
  });

  test('PostgreSQL on the server itself, as root with BusyBox', async () => {
    const { log, marker, archive } = await dump(['postgres:host'], ['docker', 'exec', '-e', 'PGUSER=owner', pg, 'sh', '-c']);
    assert.ok(log.includes(`${marker} complete`), log);
    assert.match(archive.read('databases/postgres-host.sql'), /smtest-pg-row/);
  });
});
