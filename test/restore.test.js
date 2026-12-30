import assert from 'node:assert/strict';
import { execFile, execFileSync, spawn, spawnSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import {
  createWriteStream,
  existsSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { PassThrough } from 'node:stream';
import { after, before, describe, test } from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { promisify } from 'node:util';
import { backupScript, newBackupMarker } from '../src/backup-script.js';
import { RESTORING, SKIPPED_RESTORE, readReport } from '../src/backup.js';
import { BACKUP_RUNNING, cleanTarget } from '../src/restore.js';
import { PREPARE, applyScript, receiveScript, verifyScript } from '../src/restore-script.js';
import { shellQuote } from '../src/ssh.js';
import { startApp } from './fixtures/app.js';
import { dockerMissing, startSshd } from './fixtures/sshd/container.js';

const exec = promisify(execFile);
const scratch = mkdtempSync(path.join(tmpdir(), 'sm-restore-'));
after(() => rmSync(scratch, { recursive: true, force: true }));

test('the target of a restore into a new folder', () => {
  assert.equal(cleanTarget(' /var/restore-1/ ').path, '/var/restore-1');
  assert.equal(cleanTarget('/srv/back').path, '/srv/back');
  for (const bad of ['', 'x', '/', '//', '/etc', '/etc/x', '/usr/bin/x', '/var', '/home', '/proc/1', '/a/../etc']) {
    assert.ok(cleanTarget(bad).error, bad);
  }
});

test('a restart fails the unfinished restores', async () => {
  const first = await startApp();
  const id = first.addServer({ name: 'web' });
  const insert = first.db.prepare(
    `INSERT INTO restores (server_id, backup_name, mode, items, state, created_at)
     VALUES (?, 'a.tar.gz', 'folder', '{}', ?, 0)`,
  );
  for (const state of ['queued', 'running', 'done']) insert.run(id, state);
  first.stop({ keepData: true });
  const second = await startApp({ dataDir: first.dataDir });
  const rows = second.db.prepare('SELECT state, error FROM restores ORDER BY id').all();
  assert.deepEqual(rows.map((r) => r.state), ['failed', 'failed', 'done']);
  assert.equal(rows[0].error, 'The app restarted during this restore. Check the server.');
  second.stop();
});

describe('restores over a real sshd', { skip: dockerMissing }, () => {
  let sshd, web;
  const ids = {};
  const backups = {};
  const names = { root: 'root box', sudo: 'sudo box', drive: 'drive box' };
  const folders = ['/srv/data', '/srv/linked', '/-odd dir'];
  const odd = ['with space.txt', "it's", 'q"uote', '-dash', 'ünï ☃', '*star?', '[br]', 'back\\slash'];

  const snapshot = () =>
    sshd.inside(String.raw`cd / && find srv/data srv/other '-odd dir' -printf '%y %m %U:%G %p %l\n' 2>/dev/null | LC_ALL=C sort
      find srv/data/ srv/other '-odd dir' -type f -print0 2>/dev/null | LC_ALL=C sort -z | xargs -0 sha256sum --`);

  const seed = () =>
    sshd.inside(String.raw`
      set -e
      rm -rf /srv/data /srv/other /srv/linked '/-odd dir' /srv/moved
      mkdir -p '/srv/data/sub' '/srv/data/empty dir' /srv/other '/-odd dir'
      cd /srv/data
      for f in ${odd.map((n) => `'${n.replace(/'/g, `'\\''`)}'`).join(' ')}; do printf 'content of %s' "$f" > "./$f"; done
      printf inner > sub/inner
      chown nopass:plain 'with space.txt'; chmod 640 'with space.txt'
      chown -R plain:plain sub; chmod 2750 sub; chmod 700 -- ./-dash
      ln -s 'with space.txt' link
      printf other > /srv/other/o; ln -s /srv/other /srv/linked
      printf odd > '/-odd dir/f'`);

  /** Changes, deletes and adds, so that a restore has work to do. */
  const damage = () =>
    sshd.inside(String.raw`
      set -e
      cd /srv/data
      printf changed > 'with space.txt'; chmod 600 'with space.txt'; chown root:root 'with space.txt'
      rm -- "it's" ./-dash 'ünï ☃' '*star?' '[br]' 'back\slash' link
      ln -s nowhere link
      printf extra > extra
      printf changed > /srv/other/o; rm /srv/linked '/-odd dir/f'
      mv sub /srv/moved; ln -s /srv/moved sub; printf changed > /srv/moved/inner`);

  before(async () => {
    sshd = await startSshd();
    web = await startApp({ google: true });
    const add = (key, username, password) =>
      (ids[key] = web.addServer({ name: names[key], username, password, port: sshd.port }));
    add('root', 'root', 'smtest-root-pw');
    add('sudo', 'sudopw', 'smtest-sudo-pw');
    add('drive', 'root', 'smtest-root-pw');
    await seed();
    await web.connectDrive(ids.drive);
    for (const key of Object.keys(ids)) backups[key] = await backUp(ids[key], folders);
  });

  after(() => {
    web?.stop();
    sshd?.remove();
  });

  async function backUp(serverId, chosen) {
    web.db
      .prepare(
        `INSERT INTO backup_settings (server_id, selection) VALUES (?, ?)
         ON CONFLICT(server_id) DO UPDATE SET selection = excluded.selection`,
      )
      .run(serverId, JSON.stringify({ folders: chosen, volumes: [], databases: [] }));
    const { id } = web.backups.startBackup(serverId);
    await web.backups.wait(serverId);
    const row = web.db.prepare('SELECT * FROM backups WHERE id = ?').get(id);
    assert.deepEqual([row.state, row.error, row.problems], ['done', null, null]);
    return row;
  }

  const url = (key, backup = backups[key]) => `/servers/${ids[key]}/backups/${backup.id}/restore`;
  const last = (key) => web.db.prepare('SELECT * FROM restores WHERE server_id = ? ORDER BY id DESC').get(ids[key]);
  const form = (key, more, chosen = folders) => [
    ...chosen.map((f) => ['folder', f]),
    ...Object.entries({ mode: 'inplace', confirm: names[key], ...more }),
  ];

  async function restore(key, more = {}, backup = backups[key]) {
    const response = await web.post(url(key, backup), form(key, more));
    assert.equal(response.status, 303, (await response.text()).match(/role="alert">[^<]*/)?.[0]);
    await web.restores.wait(ids[key]);
    return last(key);
  }

  async function noTemporaryFolder() {
    let left;
    for (let i = 0; i < 100; i += 1) {
      left = (await sshd.inside('ls -A /var/tmp')).trim();
      if (!left) return;
      await delay(100);
    }
    assert.fail(`left on the server: ${left}`);
  }

  test('what the backup holds is recorded, and nothing is ticked on the page', async () => {
    const contents = JSON.parse(backups.root.contents);
    assert.deepEqual(contents.folders, [
      { name: '/srv/data', path: '/srv/data' },
      { name: '/srv/linked', path: '/srv/other' },
      { name: '/-odd dir', path: '/-odd dir' },
    ]);
    const page = await (await web.get(url('root'))).text();
    assert.equal(page.match(/type="checkbox" name="(folder|volume|database)"/g).length, 3);
    assert.ok(!/type="checkbox" name="(folder|volume|database)"[^>]* checked/.test(page));
    assert.equal(page.match(/name="safety" checked>Make a safety backup first/g).length, 2);
    assert.match(page, /value="folder" checked/);
    assert.match(page, /value="\/var\/restore-\d{4}-\d\d-\d\d-\d{4}"/);
    assert.ok((await (await web.get(`/servers/${ids.root}/backups`)).text()).includes(url('root')));
    assert.equal((await web.get(`/servers/${ids.root}/backups/999999/restore`)).status, 404);
    assert.equal((await web.get(`/servers/999999/backups/${backups.root.id}/restore`)).status, 404);
    assert.equal((await web.get(url('sudo', backups.root))).status, 404);
    assert.equal((await web.post(url('sudo', backups.root), form('sudo', {}))).status, 404);
  });

  test('a wrong server name, nothing ticked and unknown items are refused', async () => {
    const count = () => web.db.prepare('SELECT COUNT(*) AS n FROM restores').get().n;
    const before = count();
    for (const [body, message] of [
      [form('root', { confirm: 'Root box' }), /type the server name exactly/],
      [form('root', {}, []), /Tick at least one thing/],
      [form('root', {}, ['/etc']), /not in this backup/],
      [form('root', { mode: 'folder', target: '/etc/x' }), /not a system folder/],
      [form('root', { mode: 'other' }), /Choose where/],
    ]) {
      const response = await web.post(url('root'), body);
      assert.equal(response.status, 400);
      assert.match(await response.text(), message);
    }
    assert.equal(count(), before);
  });

  for (const key of ['root', 'sudo']) {
    test(`folders go back to their place as ${key === 'root' ? 'root' : 'sudo with a password'}`, async () => {
      await seed();
      const original = await snapshot();
      await damage();
      const row = await restore(key);
      assert.deepEqual([row.state, row.error, row.problems], ['done', null, null]);
      // The link to a folder stayed a link, and the files behind it are back.
      assert.equal((await sshd.inside('readlink /srv/data/sub; cat /srv/moved/inner /srv/data/extra')).trim(), '/srv/moved\ninnerextra');
      await sshd.inside('rm /srv/data/sub /srv/data/extra && mv /srv/moved /srv/data/sub');
      assert.equal(await snapshot(), original);
      await noTemporaryFolder();
    });
  }

  test('into a new folder, and not into one that holds something', async () => {
    await seed();
    await damage();
    const changed = await snapshot();
    const row = await restore('sudo', { mode: 'folder', target: '/srv/restored/new one', confirm: '' });
    assert.deepEqual([row.state, row.error, row.problems], ['done', null, null]);
    const made = await sshd.inside(`cd '/srv/restored/new one' && stat -c %a . && cat 'srv/data/with space.txt' srv/other/o './-odd dir/f' &&
      readlink srv/linked && stat -c '%a %U' 'srv/data/with space.txt'`);
    assert.equal(made, '700\ncontent of with space.txtotherodd/srv/other\n640 nopass\n');
    assert.equal(await snapshot(), changed);

    const again = await restore('sudo', { mode: 'folder', target: '/srv/restored/new one' });
    assert.equal(again.state, 'failed');
    assert.equal(again.error, 'This folder is not empty: /srv/restored/new one. Choose another one.');
    await sshd.inside('mkdir /srv/restored/empty');
    assert.equal((await restore('sudo', { mode: 'folder', target: '/srv/restored/empty' })).state, 'done');
    await noTemporaryFolder();
  });

  test('a damaged archive changes nothing', async () => {
    const file = web.backups.filePath(ids.root, backups.root.id);
    const good = readFileSync(file);
    const bad = Buffer.from(good);
    bad.fill(0x55, bad.length >> 1, (bad.length >> 1) + 64);
    writeFileSync(file, bad);
    const before = await snapshot();
    const row = await restore('root');
    writeFileSync(file, good);
    assert.equal(row.state, 'failed');
    assert.equal(row.error, 'The backup file is damaged. Nothing was changed on the server.');
    assert.equal(await snapshot(), before);
    await noTemporaryFolder();
  });

  test('from Google Drive', async () => {
    await seed();
    const original = await snapshot();
    await sshd.inside('rm -rf /srv/data /-odd* ; rm /srv/linked');
    const row = await restore('drive');
    assert.deepEqual([row.state, row.error, row.problems], ['done', null, null]);
    assert.equal(await snapshot(), original);
    await noTemporaryFolder();
  });

  test('an older backup offers the saved selection and reports what it lacks', async () => {
    await seed();
    web.db.prepare('UPDATE backups SET contents = NULL WHERE id = ?').run(backups.root.id);
    web.db
      .prepare('UPDATE backup_settings SET selection = ? WHERE server_id = ?')
      .run(JSON.stringify({ folders: ['/srv/data', '/srv/added later'], volumes: [], databases: [] }), ids.root);
    assert.match(await (await web.get(url('root'))).text(), /did not record what it holds/);
    const response = await web.post(url('root'), form('root', {}, ['/srv/data', '/srv/added later']));
    assert.equal(response.status, 303);
    await web.restores.wait(ids.root);
    assert.deepEqual([last('root').state, last('root').problems], ['partial', 'Not in this backup: /srv/added later']);
    web.db.prepare('UPDATE backups SET contents = ? WHERE id = ?').run(backups.root.contents, backups.root.id);
  });

  /** Makes the app read the backup from a pipe that the test fills by hand. */
  async function heldRestore(key, more) {
    const content = readFileSync(web.backups.filePath(ids[key], backups[key].id));
    const pipe = path.join(scratch, `pipe-${randomBytes(4).toString('hex')}`);
    execFileSync('mkfifo', [pipe]);
    const original = web.backups.filePath;
    web.backups.filePath = () => pipe;
    const response = await web.post(url(key), form(key, more));
    assert.equal(response.status, 303);
    const writer = createWriteStream(pipe);
    writer.on('error', () => {});
    const half = content.length >> 1;
    writer.write(content.subarray(0, half));
    while (!(web.restores.progress(ids[key])?.bytes > 0)) await delay(10);
    web.backups.filePath = original;
    return { finish: () => writer.end(content.subarray(half)) };
  }

  test('a connection lost while sending changes nothing', async () => {
    await seed();
    await damage();
    const before = await snapshot();
    const held = await heldRestore('root');
    await sshd.inside("pkill -9 -f '^sshd[-a-z]*: [a-z]' || true");
    await delay(300);
    held.finish();
    await web.restores.wait(ids.root);
    const row = last('root');
    assert.equal(row.state, 'failed');
    assert.match(row.error, /Nothing was changed on the server\./);
    assert.equal(await snapshot(), before);
    await noTemporaryFolder();
  });

  test('one job per server: backup and restore lock each other', async () => {
    const held = await heldRestore('root', { mode: 'folder', target: '/srv/locked' });
    assert.equal(web.backups.startBackup(ids.root).error, RESTORING);
    const scheduled = web.backups.startBackup(ids.root, 'schedule');
    assert.equal(web.db.prepare('SELECT error FROM backups WHERE id = ?').get(scheduled.id).error, SKIPPED_RESTORE);
    const second = await web.post(url('root'), form('root', {}));
    assert.equal(second.status, 409);
    const state = await (await web.get(`/servers/${ids.root}/backups/state`)).json();
    assert.match(state.state, /^r\d+:running$/);
    assert.match(state.text, /sent$/);
    assert.match(await (await web.get(`/servers/${ids.root}/backups`)).text(), /Restore in progress/);
    held.finish();
    await web.restores.wait(ids.root);
    assert.equal(last('root').state, 'done');

    assert.equal(web.backups.startBackup(ids.root).error, undefined);
    const refused = web.restores.startRestore(ids.root, backups.root.id, {
      items: { folders: folders.slice(0, 1) },
      mode: 'inplace',
    });
    assert.equal(refused.error, BACKUP_RUNNING);
    await web.backups.wait(ids.root);
    await noTemporaryFolder();
  });

  test('deleting the server stops a restore that is still sending', async () => {
    const held = await heldRestore('root', { mode: 'folder', target: '/srv/never' });
    const deleted = web.post(`/servers/${ids.root}/delete`);
    await delay(300);
    held.finish();
    assert.equal((await deleted).status, 303);
    assert.equal(web.restores.running(ids.root), false);
    await noTemporaryFolder();
    assert.equal((await sshd.inside('ls /srv/never 2>/dev/null || true')).trim(), '');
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

/** The same steps as the app takes, on this machine or in a container. */
async function restoreWith(command, archive, order) {
  const marker = newBackupMarker();
  const prepared = await sh(command, PREPARE);
  const dir = prepared.out.toString().split('\n')[0];
  assert.match(dir, /^\/var\/tmp\/server-manager\./, prepared.log);
  assert.equal((await sh(command, receiveScript(dir, archive.length), archive)).code, 0);
  const verified = await sh(command, verifyScript(dir, archive.length, order, marker));
  assert.ok(verified.log.includes(`${marker} complete`), verified.log);
  const applied = await sh(command, applyScript(dir, order, marker));
  assert.ok(applied.log.includes(`${marker} complete`), applied.log);
  const gone = await sh(command, `ls -d '${dir}'`);
  assert.notEqual(gone.code, 0, 'the temporary folder is removed');
  const problems = applied.log
    .split('\n')
    .filter((line) => line.startsWith(`${marker} problem `))
    .map((line) => line.slice(marker.length + 9));
  // The items that came back whole, as f0, v1 or d0.
  const whole = [...applied.log.matchAll(new RegExp(`^${marker} done ([fvd]) (\\d+)$`, 'gm'))].map((m) => m[1] + m[2]);
  return { problems, whole, log: applied.log };
}

async function archiveOf(command, selection) {
  const marker = newBackupMarker();
  const { out, log } = await sh(command, backupScript(selection, marker));
  assert.ok(log.includes(`${marker} complete`), log);
  assert.ok(!log.includes(`${marker} problem`), log);
  return out;
}

const run = (name, image, args = [], command = []) =>
  exec('docker', ['run', '-d', '--name', name, ...args, image, ...command], { timeout: 540_000 });

describe('restore with BusyBox tar', { skip: dockerMissing }, () => {
  const name = `smtest-${randomBytes(6).toString('hex')}`;
  const inside = async (script) => (await exec('docker', ['exec', name, 'sh', '-c', script])).stdout;
  before(() => run(name, 'alpine:3', [], ['sleep', '600']));
  after(() => spawnSync('docker', ['rm', '-f', '-v', name]));

  test('in place and into a new folder', async () => {
    const command = ['docker', 'exec', '-i', name];
    await inside(`adduser -D u1 && mkdir -p '/srv/a b/sub' '/srv/a b/-d' /srv/other && cd '/srv/a b' &&
      printf 1 > "it's" && printf 2 > ./-x && printf 3 > 'ü ☃' && printf 4 > '*[x]?' && printf 5 > sub/f && printf 6 > -d/f &&
      chown u1:u1 "it's" && chmod 640 "it's" && ln -s "it's" link && printf o > /srv/other/o && ln -s /srv/other /srv/linked`);
    const snapshot = () =>
      inside(`cd /srv && find 'a b' other linked -exec stat -c '%F %a %u:%g %N' {} + | sort; find 'a b' other -type f -exec sha256sum {} + | sort`);
    const original = await snapshot();
    const selection = { folders: ['/srv/a b', '/srv/a b/sub', '/srv/linked'] };
    const archive = await archiveOf(command, selection);
    const order = {
      folders: [
        { name: '/srv/a b', path: '/srv/a b' },
        { name: '/srv/a b/sub', path: '/srv/a b/sub' },
        { name: '/srv/linked', path: '/srv/other' },
      ],
    };
    await inside(`cd '/srv/a b' && printf changed > "it's" && rm ./-x 'ü ☃' '*[x]?' && chmod 600 "it's" && printf new > extra &&
      mv sub /srv/moved && ln -s /srv/moved sub && printf changed > /srv/moved/f && rm /srv/linked /srv/other/o`);
    assert.deepEqual((await restoreWith(command, archive, { ...order, mode: 'inplace' })).problems, []);
    assert.equal(await inside(`readlink '/srv/a b/sub' && cat /srv/moved/f '/srv/a b/extra'`), '/srv/moved\n5new');
    await inside(`cd '/srv/a b' && rm sub extra && mv /srv/moved sub`);
    assert.equal(await snapshot(), original);

    assert.deepEqual((await restoreWith(command, archive, { ...order, mode: 'folder', target: '/srv/new' })).problems, []);
    assert.equal(await inside(`cat '/srv/new/srv/a b/*[x]?' /srv/new/srv/other/o; readlink /srv/new/srv/linked; stat -c %a /srv/new`), '4o/srv/other\n700\n');
  });
});

describe('volumes are restored with their containers stopped', { skip: dockerMissing }, () => {
  const tag = randomBytes(4).toString('hex');
  const helper = `smtest-helper-${tag}`;
  const app = `smtest-app-${tag}`;
  const db = `smtest-dbuser-${tag}`;
  const [plain, other, data, own] = ['plain', 'other', 'data', 'own'].map((n) => `smtest-vol-${n}-${tag}`);
  const volumes = [plain, other, data, own];
  const command = ['docker', 'exec', '-i', helper];
  const paths = {};
  const docker = async (...args) => (await exec('docker', args, { timeout: 540_000 })).stdout.trim();
  const inApp = (script) => docker('exec', app, 'sh', '-c', script);
  const remove = () => {
    spawnSync('docker', ['rm', '-f', '-v', helper, app, db], { timeout: 60_000 });
    spawnSync('docker', ['volume', 'rm', '-f', ...volumes], { timeout: 60_000 });
  };

  before(async () => {
    process.on('exit', remove);
    for (const name of volumes) {
      await docker('volume', 'create', name);
      paths[name] = await docker('volume', 'inspect', '-f', '{{.Mountpoint}}', name);
    }
    await run(app, 'alpine:3', ['--init', '-v', `${plain}:/data`, '-v', `${other}:/other`, '-v', `${own}:/own`], ['sleep', '600']);
    // Only created: a stopped database container counts as well.
    await docker('create', '--name', db, '-v', `${data}:/var/lib/postgresql/data`, 'postgres:16-alpine');
    // Bind mounts of the folders, so the helper is not a user of the volumes.
    await run(helper, 'docker:cli', [
      '-v', '/var/run/docker.sock:/var/run/docker.sock',
      ...volumes.flatMap((name) => ['-v', `${paths[name]}:${paths[name]}`]),
    ], ['sleep', '600']);
  });

  after(() => {
    remove();
    process.removeListener('exit', remove);
  });

  for (const tar of ['BusyBox', 'GNU']) {
    test(`with ${tar} tar`, async (t) => {
      if (tar === 'GNU') {
        const added = await sh(command, 'apk add --no-cache tar');
        if (added.code !== 0) return t.skip('GNU tar could not be added to the helper.');
      }
      await inApp(`rm -rf /data/* /other/* /own/*; mkdir -p /data/dir && printf one > /data/f && printf two > '/data/dir/a b' &&
        chown -R 1234:1234 /data && chmod 750 /data && printf k > /own/app.db && printf k > /own/secret.key`);
      const snapshot = (at) => inApp(`cd ${at} && find . -exec stat -c '%a %u:%g %n' {} + | sort; cat f 'dir/a b'`);
      const original = await snapshot('/data');
      const archive = await archiveOf(command, { volumes: [plain, data, own] });
      await inApp(`printf changed > /data/f; rm '/data/dir/a b'; chown 0:0 /data; chmod 777 /data`);
      const started = await docker('inspect', '-f', '{{.State.StartedAt}}', app);

      const order = {
        mode: 'inplace',
        volumes: [
          { name: plain, path: paths[plain] },
          // Another volume than the one the path in the archive names.
          { name: other, path: paths[plain] },
          { name: data, path: paths[data] },
          { name: own, path: paths[own] },
        ],
      };
      const { problems, whole, log } = await restoreWith(command, archive, order);
      assert.deepEqual(whole, ['v0', 'v1'], log);
      assert.deepEqual(problems, [
        `${data}: Database files cannot be put back while mixed with newer ones. Restore the database itself, or restore this volume into a new folder.`,
        `${own}: This volume belongs to Holdfast itself.`,
      ], log);
      assert.equal(await snapshot('/data'), original);
      assert.equal(await snapshot('/other'), original);
      assert.equal(await docker('inspect', '-f', '{{.State.Running}}', app), 'true');
      assert.notEqual(await docker('inspect', '-f', '{{.State.StartedAt}}', app), started);

      // An older backup: the folder of the volume is searched for in the archive.
      await inApp('rm /data/f');
      assert.deepEqual((await restoreWith(command, archive, { mode: 'inplace', volumes: [{ name: plain, path: null }] })).problems, []);
      assert.equal(await snapshot('/data'), original);
    });
  }
});

describe('databases go back into their containers', { skip: dockerMissing }, () => {
  const tag = randomBytes(4).toString('hex');
  const pg = `smtest-pg-${tag}`;
  const maria = `smtest-maria-${tag}`;
  const limited = `smtest-mariauser-${tag}`;
  const names = [pg, maria, limited];
  const here = [];
  const clients = [];
  const remove = () => spawnSync('docker', ['rm', '-f', '-v', ...names], { timeout: 60_000 });
  const inside = async (name, script) => (await exec('docker', ['exec', name, 'sh', '-c', script])).stdout.trim();
  const psql = (database, sql) => inside(pg, `psql -X -A -t -v ON_ERROR_STOP=1 -U owner -d ${database} -c "${sql}"`);
  const root = (sql) => inside(maria, `mariadb -N -uroot -p"$(cat /etc/hostname)" -e "${sql}"`);
  const user = (sql) => inside(limited, `mariadb -N -uapp -p"$MARIADB_PASSWORD" shop -e "${sql}"`);

  async function until(work) {
    for (let i = 0; i < 300; i += 1) {
      try {
        return await work();
      } catch {
        await delay(300);
      }
    }
    return work();
  }

  before(async () => {
    process.on('exit', remove);
    const env = (...list) => list.flatMap((e) => ['-e', e]);
    await run(pg, 'postgres:16-alpine', env('POSTGRES_PASSWORD=smtest-pg-pw', 'POSTGRES_USER=owner'));
    await run(maria, 'mariadb:11', env('MARIADB_ROOT_PASSWORD_FILE=/etc/hostname'));
    await run(limited, 'mariadb:11', env('MARIADB_RANDOM_ROOT_PASSWORD=1', 'MARIADB_DATABASE=shop', 'MARIADB_USER=app', "MARIADB_PASSWORD=p w$x'y"));
    const table = "CREATE TABLE notes (id int PRIMARY KEY, body text); INSERT INTO notes VALUES (1, 'kept'), (2, 'also')";
    await until(() => inside(pg, 'pg_isready -h 127.0.0.1 -U owner'));
    await psql('owner', "CREATE ROLE shopper LOGIN PASSWORD 'smtest-shopper'");
    await psql('owner', 'CREATE DATABASE shop OWNER shopper');
    await psql('shop', table);
    await until(() => inside(maria, 'mariadb -h127.0.0.1 -uroot -p"$(cat /etc/hostname)" -e "select 1"'));
    await root(`CREATE DATABASE shop; USE shop; ${table}`);
    await until(() => inside(limited, 'mariadb -h127.0.0.1 -uapp -p"$MARIADB_PASSWORD" shop -e "select 1"'));
    await user(table);
  });

  after(() => {
    for (const client of clients) client.kill();
    remove();
    process.removeListener('exit', remove);
    for (const dir of here) rmSync(dir, { recursive: true, force: true });
  });

  const damage = "DELETE FROM notes WHERE id = 2; UPDATE notes SET body = 'changed'; INSERT INTO notes VALUES (3, 'newer')";
  const select = 'SELECT id, body FROM notes ORDER BY id';
  const order = (databases) => ({ mode: 'inplace', databases });

  test('PostgreSQL, with a client connected', async () => {
    const id = `postgres:docker:${pg}`;
    const made = await archiveOf(['env'], { databases: [id] });
    await psql('shop', damage);
    await psql('owner', 'CREATE TABLE newer (x int)');
    const client = spawn('docker', ['exec', pg, 'psql', '-U', 'owner', '-d', 'shop', '-c', 'SELECT pg_sleep(120)']);
    clients.push(client);
    await until(async () => assert.equal(await psql('owner', "SELECT count(*) FROM pg_stat_activity WHERE datname = 'shop'"), '1'));
    const { problems, whole, log } = await restoreWith(['env'], made, order([id]));
    assert.deepEqual([problems, whole], [[], ['d0']], log);
    assert.equal(await psql('shop', select), '1|kept\n2|also');
    assert.equal(await psql('owner', "SELECT to_regclass('newer') IS NULL"), 't');
    assert.equal(await psql('owner', "SELECT string_agg(datname, ',') FROM pg_database WHERE NOT datallowconn"), 'template0');

    // Into a new folder the dump arrives as a file, and the database stays as it is.
    const target = path.join(scratch, 'dumps');
    await psql('shop', damage);
    assert.deepEqual((await restoreWith(['env'], made, { mode: 'folder', target, databases: [id] })).problems, []);
    assert.match(readFileSync(path.join(target, `databases/postgres-docker-${pg}.sql`), 'utf8'), /kept/);
    assert.equal(await psql('shop', select), '1|changed\n3|newer');
  });

  test('a PostgreSQL dump from before cannot replace a database', async () => {
    const id = `postgres:docker:${pg}`;
    const dir = mkdtempSync(path.join(scratch, 'old-'));
    execFileSync('mkdir', [path.join(dir, 'databases')]);
    writeFileSync(path.join(dir, `databases/postgres-docker-${pg}.sql`), execFileSync('docker', ['exec', pg, 'pg_dumpall', '-U', 'owner']));
    const archive = execFileSync('tar', ['-czf', '-', '-C', dir, 'databases']);
    const { problems } = await restoreWith(['env'], archive, order([id]));
    assert.deepEqual(problems, [
      `PostgreSQL in container ${pg}: This backup is too old to put this database back in place. Restore it into a new folder.`,
    ]);
  });

  test('MariaDB as root and as the database user, and a missing container', async () => {
    const list = [`mysql:docker:${maria}`, `mysql:docker:${limited}`];
    const archive = await archiveOf(['env'], { databases: list });
    await root(`USE shop; ${damage}; CREATE TABLE newer (x int)`);
    await user(`${damage}; CREATE TABLE newer (x int)`);
    const { problems, whole, log } = await restoreWith(['env'], archive, order(list));
    assert.deepEqual([problems, whole], [[], ['d0', 'd1']], log);
    assert.equal(await root(`USE shop; ${select}`), '1\tkept\n2\talso');
    assert.equal(await user(select), '1\tkept\n2\talso');
    assert.equal(await root('USE shop; SHOW TABLES'), 'notes');
    assert.equal(await user('SHOW TABLES'), 'notes');
    assert.ok(!log.includes("p w$x'y"));

    await exec('docker', ['stop', limited]);
    const stopped = await restoreWith(['env'], archive, order([list[1]]));
    assert.deepEqual(stopped.problems, [`Database not restored, the container is not running: ${limited}`]);
  });
});

test('a long problem line keeps its reason', async () => {
  const long = (end) => `./var/www/${'n'.repeat(400)}/${end}`;
  const stderr = new PassThrough();
  const problems = [];
  readReport(stderr, 'M', problems);
  stderr.end(`M problem Not everything could be put back: tar: ${long('index.js')}: Cannot hard link to '${long('1d8e')}': No such file or directory\n`);
  await delay(10);
  assert.ok(problems[0].length <= 300, problems[0]);
  assert.match(problems[0], /index\.js: Cannot hard link to '\.\/var\/www\/n+…n+\/1d8e': No such file or directory$/);
});

for (const [tar, image] of [['GNU', 'debian:stable-slim'], ['BusyBox', 'alpine:3']]) {
  describe(`hard links to files that are not restored, with ${tar} tar`, { skip: dockerMissing }, () => {
    const name = `smtest-${randomBytes(6).toString('hex')}`;
    // The app runs the scripts with LC_ALL=C.
    const command = ['docker', 'exec', '-i', '-e', 'LC_ALL=C', name];
    const inside = async (script) => (await exec('docker', ['exec', name, 'sh', '-c', script])).stdout;
    const remove = () => spawnSync('docker', ['rm', '-f', '-v', name], { timeout: 60_000 });
    // BusyBox reports a chosen folder with [ or * in its name as not found, with or without links.
    const [a, b, c, vol] = ['/srv/a', tar === 'GNU' ? '/srv/b [1].^$*&' : '/srv/b .^$&', '/srv/c', '/srv/vols/v1/_data'];
    const at = (dir, file) => shellQuote(`${dir}/${file}`);
    const names = [
      'plain', 'with space', `it's "q"`, '[br]*?(x){y}', 'back\\slash', 'new\nline', 'tab\tx', 'ü ☃ বাংলা', '-dash', 'do$^.', 'x -> y', 'q link to z',
    ];
    let archive;

    // Every file below the folders: name, mode, owner, time, number of names and content.
    const snapshot = async (...dirs) => {
      const out = await inside(`find ${dirs.map(shellQuote).join(' ')} -type f -exec sh -c 'for f; do
        printf "%s|%s|" "$f" "$(stat -c "%a %u:%g %Y %h" "$f")"; cat "$f"; printf "\\036"; done' sh {} +`);
      return out.split('\x1e').sort();
    };
    const content = (entries, from, to) =>
      entries.map((e) => e.replace(from, to).replace(/\|[^|]*\|/, '|')).sort();
    const same = async (one, other) => (await inside(`[ ${one} -ef ${other} ] && echo yes || echo no`)).trim() === 'yes';
    const restore = async (order) => {
      const done = await restoreWith(command, archive, order);
      assert.equal(await inside(`find / /dev/shm -xdev -name '.server-manager-links*'`), '', 'no helper folder is left');
      return done;
    };
    const folders = (...list) => list.map((dir) => ({ name: dir, path: dir }));
    const reset = () =>
      inside(`rm -rf /srv /dev/shm/far && mkdir -p ${[a, `${b}/sub`, c, vol].map(shellQuote).join(' ')}
        i=0
        for n in ${names.map(shellQuote).join(' ')}; do
          i=$((i + 1))
          printf 'content %s' $i >${shellQuote(a)}/"$n"
          ln ${shellQuote(a)}/"$n" ${shellQuote(b)}/"l $n"
        done
        chown 1234:1234 ${at(a, 'plain')} && chmod 640 ${at(a, 'plain')} && touch -d '2020-01-02 03:04:05' ${at(a, 'plain')}
        ln ${at(a, 'plain')} ${at(b, 'two')} && ln ${at(a, 'plain')} ${at(b, 'sub/far1')} && ln ${at(a, 'plain')} ${at(b, 'sub/far2')}
        printf own >${at(b, 'own1')} && ln ${at(b, 'own1')} ${at(b, 'own2')} && ln ${at(b, 'own1')} ${at(c, 'from-b')}
        ln ${at(a, 'with space')} ${at(c, 'from-a')}
        ln ${at(a, 'plain')} ${at(vol, 'linked')} && printf v >${at(vol, 'own')}`);
    let wanted;

    before(async () => {
      process.on('exit', remove);
      await run(name, image, [], ['sleep', '600']);
      await reset();
      wanted = await snapshot(b);
      archive = await archiveOf(command, { folders: [a, b, c, vol] });
    });
    after(() => {
      remove();
      process.removeListener('exit', remove);
    });

    const inPlaceOfB = async () => {
      const { problems, log } = await restore({ mode: 'inplace', folders: folders(b) });
      assert.deepEqual(problems, [], log);
      // Content, mode, owner and time as before; only the number of names differs.
      const strip = (entries) => entries.map((e) => e.replace(/ \d+\|/, '|'));
      assert.deepEqual(strip(await snapshot(b)), strip(wanted));
      assert.ok(await same(at(b, 'own1'), at(b, 'own2')), 'links inside stay links');
      for (const other of ['two', 'sub/far1', 'sub/far2']) assert.ok(await same(at(b, 'l plain'), at(b, other)), other);
    };

    test('in place, the other folder is gone', async () => {
      await reset();
      await inside(`rm -rf ${shellQuote(a)} ${shellQuote(b)}`);
      await inPlaceOfB();
      assert.equal(await inside(`ls -A ${shellQuote(a)} 2>/dev/null || true`), '');
    });

    test('in place, the other folder has other content and stays as it is', async () => {
      await reset();
      await inside(`rm -rf ${shellQuote(b)} && cd ${shellQuote(a)} && for f in ./*; do rm "$f"; printf newer >"$f"; done`);
      const before = await snapshot(a);
      await inPlaceOfB();
      assert.deepEqual(await snapshot(a), before);
      assert.ok(!(await same(at(a, 'plain'), at(b, 'l plain'))));
    });

    test('a folder that is on another file system gets copies', async () => {
      await reset();
      await inside(`rm -rf ${at(b, 'sub')} && mkdir /dev/shm/far && ln -s /dev/shm/far ${at(b, 'sub')}`);
      const { problems, log } = await restore({ mode: 'inplace', folders: folders(b) });
      assert.deepEqual(problems, [], log);
      assert.equal(await inside('cat /dev/shm/far/far1 /dev/shm/far/far2; stat -c "%a %u:%g %h" /dev/shm/far/far1'), 'content 1content 1640 1234:1234 2\n');
    });

    test('into a new folder, and two chosen folders around one that is not', async () => {
      await reset();
      const target = '/srv/new & [x]\\1';
      const { problems, log } = await restore({ mode: 'folder', target, folders: folders(b) });
      assert.deepEqual(problems, [], log);
      assert.deepEqual(content(await snapshot(`${target}${b}`), target, ''), content(wanted, '', ''));
      assert.ok(await same(at(target + b, 'l plain'), at(target + b, 'two')));
      assert.ok(!(await same(at(a, 'plain'), at(target + b, 'two'))));
      assert.equal(await inside(`ls -A ${shellQuote(`${target}/srv`)}`), `${b.slice(5)}\n`);

      const both = '/srv/both';
      assert.deepEqual((await restore({ mode: 'folder', target: both, folders: folders(a, c) })).problems, []);
      assert.equal(await inside(`cat ${both}/srv/c/from-b ${both}/srv/c/from-a; ls ${both}/srv`), 'owncontent 2a\nc\n');
      assert.ok(await same(`${both}/srv/c/from-a`, shellQuote(`${both}${a}/with space`)));
    });

    test('smart restore, in place and beside it', async () => {
      await reset();
      await inside(`rm -rf ${shellQuote(a)} ${shellQuote(b)} ${shellQuote(c)}`);
      const steps = [
        { kind: 'folders', text: 'Folders', folders: folders(b) },
        { kind: 'aside', text: 'Beside', to: '/srv/side', folders: folders(c) },
      ];
      const { problems, log } = await restore({ mode: 'smart', folders: folders(b, c), plan: { steps } });
      assert.deepEqual(problems, [], log);
      assert.deepEqual(content(await snapshot(b), '', ''), content(wanted, '', ''));
      assert.equal(await inside('cat /srv/side/srv/c/from-a /srv/side/srv/c/from-b'), 'content 2own');
    });

    test('a volume, also when its old data is set aside', async () => {
      await reset();
      // Stands in for Docker: one volume, used by a stopped database container when the file says so.
      await inside(`mkdir -p /usr/local/bin && cat >/usr/local/bin/docker <<'E'
#!/bin/sh
case "$*" in
  *Mountpoint*) cat /tmp/mountpoint ;;
  'ps -a -q'*) [ -f /tmp/used ] && echo c1 ;;
  *Config.Image*) echo postgres:16 ;;
esac
exit 0
E
chmod 755 /usr/local/bin/docker; rm -f /tmp/used; echo ${vol} >/tmp/mountpoint; rm -rf ${a}; printf changed >${vol}/own; rm ${vol}/linked`);
      const order = { mode: 'inplace', volumes: [{ name: 'v1', path: vol }] };
      assert.deepEqual((await restore(order)).problems, []);
      assert.equal(await inside(`cat ${vol}/linked ${vol}/own; stat -c '%a %u:%g' ${vol}/linked`), 'content 1v640 1234:1234\n');
      await inside(`touch /tmp/used; printf changed >${vol}/own`);
      const { problems } = await restore({ ...order, cold: ['v1'] });
      assert.match(problems.join('\n'), /^v1: No container was seen running on it/);
      assert.equal(await inside(`cat ${vol}/linked ${vol}/own`), 'content 1v');
      // A volume under another name than in the backup: every folder above its files is left out.
      await inside(`rm /tmp/used; mkdir /srv/elsewhere; echo /srv/elsewhere >/tmp/mountpoint`);
      assert.deepEqual((await restore(order)).problems, []);
      assert.equal(await inside(`cat /srv/elsewhere/linked /srv/elsewhere/own; ls -A /srv/elsewhere`), 'content 1vlinked\nown\n');
      await inside('rm /usr/local/bin/docker');
    });

    test('a target that this tar cannot name for sure is said, never guessed', async () => {
      // BusyBox shows a tab and a newline in the target of a link as the same ?.
      await reset();
      await inside(`cd ${shellQuote(a)} && for n in 'q\tq' 'q\nq'; do n=$(printf "$n"); printf 'live' >"$n"; ln "$n" ${shellQuote(c)}/"$(printf %s "$n" | od -An -c | tr -d ' ')"; done`);
      const other = await archiveOf(command, { folders: [a, c] });
      await inside(`rm ${shellQuote(c)}/*`);
      const marker = archive;
      archive = other;
      const { problems } = await restore({ mode: 'inplace', folders: folders(c) });
      archive = marker;
      if (tar === 'GNU') {
        assert.deepEqual(problems, []);
        assert.equal(await inside(`cat ${shellQuote(c)}/q*`), 'livelive');
      } else {
        assert.equal(problems.length, 1, problems.join('\n'));
        assert.match(problems[0], /this tar cannot tell where their content is: 2, for example /);
        assert.equal(await inside(`ls ${shellQuote(c)} | grep -c '^q' || true`), '0\n');
      }
    });

    test('more than 10 errors are counted, and a long path keeps its reason', async () => {
      await reset();
      await inside(`cd ${shellQuote(b)} && for f in ./l*; do rm "$f"; mkdir -p "$f/full"; done`);
      const { problems } = await restore({ mode: 'inplace', folders: folders(b) });
      assert.equal(problems.length, 11, problems.join('\n'));
      assert.equal(problems[10], 'Not everything could be put back: and 2 more errors.');
      assert.match(problems[0], /could not be linked or copied: \/srv\/b/);

      const deep = `${b}/${'d'.repeat(200)}/${'e'.repeat(200)}`;
      await reset();
      await inside(`mkdir -p ${shellQuote(deep)} && ln ${at(a, 'plain')} ${at(deep, 'deep.js')}`);
      archive = await archiveOf(command, { folders: [a, b] });
      await inside(`rm ${at(deep, 'deep.js')} && mkdir -p ${at(deep, 'deep.js/full')}`);
      const { log } = await restore({ mode: 'inplace', folders: folders(b) });
      const stderr = new PassThrough();
      const shown = [];
      readReport(stderr, /^(\S+) /m.exec(log)[1], shown);
      stderr.end(log);
      await delay(10);
      assert.equal(shown.length, 1, log);
      assert.match(shown[0], /could not be linked or copied: .*…d*e+\/deep\.js$/);
    });
  });
}
