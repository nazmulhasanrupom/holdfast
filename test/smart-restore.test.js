import assert from 'node:assert/strict';
import { execFile, spawn, spawnSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { Readable } from 'node:stream';
import { DatabaseSync } from 'node:sqlite';
import { after, before, describe, test } from 'node:test';
import { promisify } from 'node:util';
import { backupScript, newBackupMarker } from '../src/backup-script.js';
import { migrations, openDb } from '../src/db.js';
import { inspectArchive } from '../src/inspect.js';
import { planItems, planRestore } from '../src/restore-plan.js';
import { PREPARE, applyScript, liveScript, parseLive, receiveScript, verifyScript } from '../src/restore-script.js';
import { startApp } from './fixtures/app.js';
import { dockerMissing, startSshd } from './fixtures/sshd/container.js';

const exec = promisify(execFile);
const docker = async (...args) => (await exec('docker', args, { timeout: 540_000 })).stdout.trim();

test('the restores made before are kept', () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'sm-migrate-'));
  const old = new DatabaseSync(path.join(dir, 'app.db'));
  for (const sql of migrations.slice(0, -1)) old.exec(sql);
  old.exec(`PRAGMA user_version = ${migrations.length - 1};
    INSERT INTO servers (name, host, port, username, auth_type, secret_enc, created_at) VALUES ('a', 'h', 22, 'u', 'key', 'x', 0);
    INSERT INTO restores (id, server_id, backup_name, mode, items, state, created_at) VALUES (7, 1, 'f', 'folder', '{}', 'done', 0)`);
  old.close();
  const db = openDb(dir);
  db.exec(`INSERT INTO restores (server_id, backup_name, mode, items, state, created_at) VALUES (1, 'g', 'smart', '{}', 'done', 0)`);
  assert.deepEqual(db.prepare('SELECT id, mode FROM restores ORDER BY id').all().map((r) => [r.id, r.mode]), [
    [7, 'folder'],
    [8, 'smart'],
  ]);
  db.close();
  rmSync(dir, { recursive: true, force: true });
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

async function archiveOf(command, selection) {
  const marker = newBackupMarker();
  const { out, log } = await sh(command, backupScript(selection, marker));
  assert.ok(log.includes(`${marker} complete`) && !log.includes(`${marker} problem`), log);
  const { manifest } = await inspectArchive(Readable.from([out]), { full: true });
  return { archive: out, manifest };
}

async function lookAt(command) {
  const marker = newBackupMarker();
  const { out, log } = await sh(command, liveScript(marker));
  const live = parseLive(out.toString(), marker, 'root');
  assert.ok(live, log);
  return live;
}

/** The same steps as the app takes for "put everything back". */
async function putBack(command, archive, plan, more = {}) {
  const marker = newBackupMarker();
  const order = { mode: 'smart', plan, ...planItems(plan), stamp: 'test', ...more };
  const dir = (await sh(command, PREPARE)).out.toString().split('\n')[0];
  assert.match(dir, /^\/var\/tmp\/server-manager\./);
  assert.equal((await sh(command, receiveScript(dir, archive.length), archive)).code, 0);
  const verified = await sh(command, verifyScript(dir, archive.length, order, marker));
  assert.ok(verified.log.includes(`${marker} complete`), verified.log);
  const applied = await sh(command, applyScript(dir, order, marker));
  assert.ok(applied.log.includes(`${marker} complete`), applied.log);
  assert.notEqual((await sh(command, `ls -d '${dir}'`)).code, 0, 'the temporary folder is removed');
  const said = (kind) =>
    applied.log.split('\n').filter((l) => l.startsWith(`${marker} ${kind} `)).map((l) => l.slice(marker.length + kind.length + 2));
  return { problems: said('problem'), steps: said('step'), log: applied.log };
}

describe('put back on a server without Docker', { skip: dockerMissing }, () => {
  let server, command, saved;
  const folders = ['/root', '/home/plain', '/etc/ssh', '/etc/myapp'];

  before(async () => {
    server = await startSshd();
    const { stdout } = await exec('docker', ['ps', '-q', '--filter', `publish=${server.port}`]);
    command = ['docker', 'exec', '-i', stdout.trim()];
    await server.inside(String.raw`
      set -e
      echo 0123456789abcdef > /etc/machine-id
      mkdir -p /etc/myapp /srv && echo backed-up > /etc/myapp/conf
      mkdir -p /root/.ssh /home/plain/.ssh && chmod 700 /root/.ssh /home/plain/.ssh
      printf 'ssh-ed25519 OLD old' > /root/.ssh/authorized_keys
      echo 'ssh-ed25519 OLDPLAIN old' > /home/plain/.ssh/authorized_keys
      chmod 600 /root/.ssh/authorized_keys /home/plain/.ssh/authorized_keys
      chown -R nopass:nopass /home/plain
      echo 'NotAnOption yes' > /etc/ssh/sshd_config.d/99-bad.conf`);
    saved = await archiveOf(command, { folders });
  });

  after(() => server?.remove());

  /** The server as it is before a restore. */
  const change = () =>
    server.inside(String.raw`
      set -e
      rm -rf /var/restore-test /etc/ssh.from-backup-test /etc/ssh/sshd_config.d/99-bad.conf
      echo changed > /etc/myapp/conf
      printf 'ssh-ed25519 APP app\n' > /root/.ssh/authorized_keys
      echo 'ssh-ed25519 PLAIN app' > /home/plain/.ssh/authorized_keys
      chown -R plain:plain /home/plain`);

  const keys = () =>
    server.inside(String.raw`cat /root/.ssh/authorized_keys /home/plain/.ssh/authorized_keys
      stat -c '%U %a' /root/.ssh/authorized_keys /home/plain /home/plain/.ssh /home/plain/.ssh/authorized_keys`);
  const expected =
    'ssh-ed25519 OLD old\nssh-ed25519 APP app\nssh-ed25519 OLDPLAIN old\nssh-ed25519 PLAIN app\nroot 600\nplain 755\nplain 700\nplain 600\n';

  test('on the same machine everything goes in place, and the server stays reachable', async () => {
    await change();
    const plan = planRestore(saved.manifest, saved.manifest.contents, await lookAt(command));
    assert.equal(plan.sameMachine, true);
    assert.deepEqual(plan.steps.map((s) => s.kind), ['folders']);
    const { problems, steps, log } = await putBack(command, saved.archive, plan, { login: 'plain' });
    assert.equal(steps.length, 1);
    assert.equal(problems.length, 1, log);
    assert.match(problems[0], /the old \/etc\/ssh was put back/);
    assert.equal(await server.inside('cat /etc/myapp/conf'), 'backed-up\n');
    await server.inside('/usr/sbin/sshd -t && test -f /etc/ssh.from-backup-test/sshd_config.d/99-bad.conf');
    assert.equal((await keys()).replace(/(plain) 7[05]0\n/, '$1 755\n'), expected);
  });

  test('on another machine /etc goes into a side folder', async () => {
    await change();
    const live = { ...(await lookAt(command)), machineId: 'f'.repeat(64) };
    assert.equal(live.docker, false);
    const plan = planRestore(saved.manifest, saved.manifest.contents, live, { side: '/var/restore-test' });
    const { problems, log } = await putBack(command, saved.archive, plan, { login: 'plain' });
    assert.deepEqual(problems, [], log);
    assert.equal(await server.inside('cat /etc/myapp/conf /var/restore-test/etc/myapp/conf'), 'changed\nbacked-up\n');
    assert.equal(await server.inside('stat -c %a /var/restore-test; ls /etc/ssh/sshd_config.d'), '700\n00-smtest.conf\n');
    assert.equal((await keys()).replace(/(plain) 7[05]0\n/, '$1 755\n'), expected);
  });

  test('a backup without a description, and volumes where there is no Docker', async () => {
    await change();
    const live = await lookAt(command);
    const contents = {
      folders: [{ name: '/root', path: '/root' }],
      volumes: [{ name: 'smtest-none', path: '/var/lib/docker/volumes/smtest-none/_data' }],
      databases: ['postgres:docker:smtest-none'],
    };
    const plan = planRestore(null, contents, live);
    assert.deepEqual(plan.warnings, ['Install Docker first, then check again.']);
    assert.equal(plan.problems.length, 2);
    assert.deepEqual((await putBack(command, saved.archive, plan)).problems, []);
    assert.match(await server.inside('cat /root/.ssh/authorized_keys'), /OLD old\nssh-ed25519 APP/);
  });
});

describe('put back a compose project', { skip: dockerMissing }, () => {
  const tag = randomBytes(4).toString('hex');
  const project = `smtest${tag}`;
  const helper = `smtest-helper-${tag}`;
  const gone = `smtest-gone-${tag}`;
  const halt = `smtest-halt-${tag}`;
  const volumes = [`${project}_dbdata`, `${project}_appdata`];
  const dir = `/tmp/smtest-${tag}`;
  const db = `${project}-db-1`;
  const app = `${project}-app-1`;
  const command = ['docker', 'exec', '-i', helper];
  const inHelper = (script) => docker('exec', helper, 'sh', '-c', script);
  const psql = (sql) => docker('exec', db, 'psql', '-X', '-A', '-t', '-U', 'postgres', '-d', 'shop', '-c', sql);
  const projectContainers = () =>
    spawnSync('docker', ['ps', '-aq', '--filter', `label=com.docker.compose.project=${project}`], { encoding: 'utf8' })
      .stdout.split('\n').filter(Boolean);
  const remove = () => {
    spawnSync('docker', ['rm', '-f', '-v', helper, gone, halt, ...projectContainers()], { timeout: 60_000 });
    spawnSync('docker', ['volume', 'rm', '-f', ...volumes], { timeout: 60_000 });
    spawnSync('docker', ['network', 'rm', `${project}_default`], { timeout: 60_000 });
  };
  const compose = `services:
  db:
    image: postgres:16-alpine
    environment: { POSTGRES_PASSWORD: smtest-pw }
    volumes: [dbdata:/var/lib/postgresql/data]
  app:
    image: alpine:3
    command: [sleep, "600"]
    init: true
    volumes: [appdata:/data]
volumes: { dbdata: {}, appdata: {} }
`;
  const ready = async () => {
    await inHelper(`i=0; until docker exec ${db} pg_isready -q -h 127.0.0.1; do i=$((i+1)); [ $i -lt 100 ]; sleep 0.3; done`);
  };

  before(async () => {
    process.on('exit', remove);
    const mounts = [];
    for (const name of volumes) {
      await docker('volume', 'create', name);
      const at = await docker('volume', 'inspect', '-f', '{{.Mountpoint}}', name);
      mounts.push('-v', `${at}:${at}`);
    }
    await docker('run', '-d', '--name', helper, '-v', '/var/run/docker.sock:/var/run/docker.sock', ...mounts, 'docker:cli', 'sleep', '600');
    for (const name of [gone, halt]) await docker('run', '-d', '--init', '--name', name, 'alpine:3', 'sleep', '600');
    await inHelper(`mkdir -p ${dir} && cat > ${dir}/compose.yml <<'END'\n${compose}END\ncd ${dir} && docker compose -p ${project} up -d 2>&1`);
    await ready();
    await docker('exec', db, 'createdb', '-U', 'postgres', 'shop');
    await psql("CREATE TABLE notes (body text); INSERT INTO notes VALUES ('kept')");
    await docker('exec', app, 'sh', '-c', 'echo uploaded > /data/file');
  });

  after(() => {
    remove();
    process.removeListener('exit', remove);
  });

  test('files, volume, database and containers come back', async () => {
    const saved = await archiveOf(command, {
      folders: [dir],
      volumes,
      databases: [`postgres:docker:${db}`],
    });
    // Only what this test made: the description lists every container of this machine.
    const manifest = {
      ...saved.manifest,
      containers: saved.manifest.containers.filter((c) => c.project === project || c.name === gone || c.name === halt),
    };
    assert.equal(manifest.containers.length, 4);
    assert.deepEqual(manifest.containers.find((c) => c.name === db).volumes, [volumes[0]]);

    // As on a new machine.
    await docker('rm', '-f', gone, ...projectContainers());
    await docker('volume', 'rm', volumes[0]);
    await docker('stop', '-t', '1', halt);
    await inHelper(`docker network rm ${project}_default; rm -rf ${dir}; rm -f "$(docker volume inspect -f '{{.Mountpoint}}' ${volumes[1]})/file"`);

    const live = await lookAt(command);
    assert.equal(live.docker, true);
    assert.equal(live.compose, 'v2');
    const plan = planRestore(manifest, manifest.contents, live);
    assert.deepEqual(plan.steps.map((s) => s.kind), ['folders', 'volume', 'start', 'compose-db', 'database', 'compose-up', 'check']);
    assert.match(plan.notes.join('\n'), new RegExp(`Start it by hand: ${gone}`));

    const { problems, steps, log } = await putBack(command, saved.archive, plan);
    assert.deepEqual(problems, [`Not running after the restore: ${gone}`], log);
    assert.equal(steps.length, plan.steps.length);
    await ready();
    assert.equal(await psql('SELECT body FROM notes'), 'kept');
    assert.equal(await docker('exec', app, 'cat', '/data/file'), 'uploaded');
    assert.equal(await docker('inspect', '-f', '{{.State.Running}}', halt), 'true');
  });
});

describe('another server, and a new install', { skip: dockerMissing }, () => {
  let a, b, first, second;
  const seed = `mkdir -p /srv/data /etc/myapp && echo from-a > /srv/data/file && echo old-setting > /etc/myapp/conf`;
  const onB = () => b.inside('cat /srv/data/file /var/restore-*/etc/myapp/conf; ls /etc/myapp 2>/dev/null || true');
  const clearB = () => b.inside('rm -rf /srv/data /var/restore-*');

  before(async () => {
    [a, b] = await Promise.all([startSshd(), startSshd()]);
    await a.inside(`echo aaaa > /etc/machine-id && ${seed}`);
    await b.inside('echo bbbb > /etc/machine-id');
    first = await startApp({ google: true });
  });

  after(() => {
    second?.stop();
    first?.stop();
    a?.remove();
    b?.remove();
  });

  const add = (web, name, port) => web.addServer({ name, port, password: 'smtest-root-pw' });
  const restoreRow = (web, id) => web.db.prepare('SELECT * FROM restores WHERE server_id = ? ORDER BY id DESC').get(id);

  async function checkAndRestore(web, url, to, name) {
    const started = await web.get(`${url}?to=${to}&check=1`);
    assert.equal(started.status, 303);
    assert.equal(started.headers.get('location'), `${url}?to=${to}`);
    await web.restores.checkOf(to).done;
    const page = await (await web.get(`${url}?to=${to}`)).text();
    assert.match(page, /This is another machine/);
    assert.match(page, /not over the running \/etc/);
    const state = await (await web.get(`${url}/state?to=${to}`)).json();
    assert.match(state.state, /:0$/);
    const wrong = await web.post(url, { mode: 'smart', to, confirm: 'no' });
    assert.equal(wrong.status, 400);
    const response = await web.post(url, { mode: 'smart', to, confirm: name });
    assert.equal(response.status, 303);
    assert.equal(response.headers.get('location'), `/servers/${to}/backups`);
    await web.restores.wait(to);
    const row = restoreRow(web, to);
    assert.deepEqual([row.mode, row.state, row.problems, row.error], ['smart', 'done', null, null]);
    assert.match(row.notes, /The old settings are in \/var\/restore-/);
    assert.match(await (await web.get(`/servers/${to}/backups`)).text(), /As it was[\s\S]*<summary>Notes<\/summary>/);
  }

  test('a backup of one server is put back on another one', async () => {
    const source = add(first, 'alpha', a.port);
    await first.connectDrive(source);
    first.db
      .prepare('INSERT INTO backup_settings (server_id, selection) VALUES (?, ?)')
      .run(source, JSON.stringify({ folders: ['/srv/data', '/etc/myapp'], volumes: [], databases: [] }));
    const { id } = first.backups.startBackup(source);
    await first.backups.wait(source);
    assert.equal(first.db.prepare('SELECT state FROM backups WHERE id = ?').get(id).state, 'done');
    const to = add(first, 'beta', b.port);
    await checkAndRestore(first, `/servers/${source}/backups/${id}/restore`, to, 'beta');
    assert.equal(await onB(), 'from-a\nold-setting\n');
    await clearB();
  });

  test('after the app is lost, a new one finds the backup by itself', async () => {
    second = await startApp({ fake: first.fake });
    const server = add(second, 'fresh box', b.port);
    await second.connectDrive(server);
    const base = `/servers/${server}/backups`;
    const page = await (await second.get(base)).text();
    assert.match(page, /Older backups found in this Google Drive/);
    assert.match(page, /<dd>alpha<\/dd>/);
    const key = /name="key" value="(\w+)"/.exec(page)[1];

    assert.equal((await second.post('/import/show', { server })).status, 303);
    assert.match(await (await second.get('/import')).text(), /alpha/);
    assert.equal((await second.post(`${base}/older/search`)).status, 303);
    await second.app.locals.imports.wait();
    const again = /name="key" value="(\w+)"/.exec(await (await second.get(base)).text())[1];
    assert.notEqual(again, key);

    const imported = await second.post(`${base}/older/restore`, { key: again });
    assert.equal(imported.status, 303);
    const url = imported.headers.get('location').replace('?check=1', '');
    assert.match(url, /\/restore$/);
    assert.doesNotMatch(await (await second.get(base)).text(), /Older backups found/);
    await checkAndRestore(second, url, server, 'fresh box');
    assert.equal(await onB(), 'from-a\nold-setting\n');
  });
});
