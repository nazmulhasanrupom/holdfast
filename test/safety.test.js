import assert from 'node:assert/strict';
import { execFile, spawnSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { existsSync } from 'node:fs';
import path from 'node:path';
import { after, before, describe, test } from 'node:test';
import { promisify } from 'node:util';
import { startApp } from './fixtures/app.js';
import { dockerMissing, startSshd } from './fixtures/sshd/container.js';

const exec = promisify(execFile);
const docker = async (...args) => (await exec('docker', args, { timeout: 540_000 })).stdout.trim();

const select = (web, id, selection) =>
  web.db
    .prepare(
      `INSERT INTO backup_settings (server_id, selection) VALUES (?, ?)
       ON CONFLICT(server_id) DO UPDATE SET selection = excluded.selection`,
    )
    .run(id, JSON.stringify({ folders: [], volumes: [], databases: [], ...selection }));
const backupRow = (web, id) => web.db.prepare('SELECT * FROM backups WHERE id = ?').get(id);
const safetyRows = (web, serverId) =>
  web.db.prepare(`SELECT * FROM backups WHERE server_id = ? AND "trigger" = 'safety' ORDER BY id`).all(serverId);

async function backUp(web, serverId, selection) {
  select(web, serverId, selection);
  const { id, error } = web.backups.startBackup(serverId);
  assert.equal(error, undefined);
  await web.backups.wait(serverId);
  return backupRow(web, id);
}

/** The same request as a button of the restore page, and the row of the restore afterwards. */
async function restore(web, from, backupId, form, to = from) {
  const response = await web.post(`/servers/${from}/backups/${backupId}/restore`, form);
  assert.equal(response.status, 303, `restore of ${backupId}`);
  await web.restores.wait(to);
  return web.db.prepare('SELECT * FROM restores WHERE server_id = ? ORDER BY id DESC').get(to);
}

describe('a safety backup of folders', { skip: dockerMissing }, () => {
  let a, b, web, one, two, source;
  const data = 'cat /srv/data/f /etc/myapp/conf';

  before(async () => {
    [a, b] = await Promise.all([startSshd(), startSshd()]);
    await a.inside('echo aaaa > /etc/machine-id; mkdir -p /srv/data /etc/myapp; echo saved > /srv/data/f; echo saved-conf > /etc/myapp/conf');
    await b.inside('echo bbbb > /etc/machine-id');
    web = await startApp({ google: true });
    const add = (name, port) => web.addServer({ name, port, password: 'smtest-root-pw' });
    one = add('one', a.port);
    two = add('two', b.port);
    source = await backUp(web, one, { folders: ['/srv/data', '/etc/myapp'] });
    assert.equal(source.state, 'done');
  });

  after(() => {
    web?.stop();
    a?.remove();
    b?.remove();
  });

  const inPlace = (safety) => ({
    mode: 'inplace',
    confirm: 'one',
    folder: '/srv/data',
    ...(safety && { safety: 'on' }),
  });
  const change = () => a.inside('echo changed > /srv/data/f; echo changed-conf > /etc/myapp/conf');

  test('unticked, and into a new folder, no safety backup is made', async () => {
    await change();
    let row = await restore(web, one, source.id, inPlace(false));
    assert.deepEqual([row.state, row.safety_backup_id], ['done', null]);
    row = await restore(web, one, source.id, { mode: 'folder', target: '/srv/copy', folder: '/srv/data', safety: 'on' });
    assert.deepEqual([row.state, row.safety_backup_id], ['done', null]);
    assert.deepEqual(safetyRows(web, one), []);
    assert.equal(await a.inside(data), 'saved\nchanged-conf\n');
  });

  test('it holds what is overwritten, and undo brings the changed state back', async () => {
    await change();
    const row = await restore(web, one, source.id, inPlace(true));
    assert.deepEqual([row.state, row.error], ['done', null]);
    assert.equal(await a.inside(data), 'saved\nchanged-conf\n');
    const saved = backupRow(web, row.safety_backup_id);
    assert.deepEqual([saved.server_id, saved.trigger, saved.state, saved.problems], [one, 'safety', 'done', null]);
    assert.deepEqual(JSON.parse(saved.contents).folders.map((f) => f.path), ['/srv/data']);

    const list = await (await web.get(`/servers/${one}/backups`)).text();
    assert.match(list, />Safety<\/td>/);
    const link = `/servers/${one}/backups/${saved.id}/restore`;
    assert.ok(list.includes(`href="${link}">Undo</a>`));
    const page = await (await web.get(link)).text();
    assert.match(page, /This puts back what was there before the restore of <time[\s\S]*Files that the restore added stay\./);
    assert.match(page, /name="safety" checked/);
    await web.restores.checkOf(one).done;

    const undone = await restore(web, one, saved.id, { mode: 'smart', to: one, confirm: 'one', safety: 'on' });
    assert.deepEqual([undone.state, undone.error, undone.problems], ['done', null, null]);
    assert.equal(await a.inside(data), 'changed\nchanged-conf\n');
    assert.ok(undone.safety_backup_id > saved.id);
    // The undo can be undone, and a new backup does not delete safety backups.
    await backUp(web, one, { folders: ['/srv/data'] });
    assert.equal(safetyRows(web, one).length, 2);
  });

  test('a target without the items has nothing to save', async () => {
    const row = await restore(web, one, source.id, { mode: 'smart', to: two, confirm: 'two', safety: 'on' }, two);
    assert.deepEqual([row.state, row.safety_backup_id, row.problems], ['done', null, null]);
    assert.match(row.notes, /Nothing to save first\./);
    assert.deepEqual(safetyRows(web, two), []);
    assert.equal(await b.inside('cat /srv/data/f'), 'saved\n');
  });

  test('from one server to another, the safety backup is of the other one', async () => {
    await b.inside('echo of-two > /srv/data/f');
    const row = await restore(web, one, source.id, { mode: 'smart', to: two, confirm: 'two', safety: 'on' }, two);
    assert.equal(row.state, 'done');
    const saved = backupRow(web, row.safety_backup_id);
    // /etc goes aside on another machine, so it is not saved.
    assert.deepEqual([saved.server_id, JSON.parse(saved.contents).folders.map((f) => f.path)], [two, ['/srv/data']]);
    assert.equal(await b.inside('cat /srv/data/f'), 'saved\n');
    await restore(web, two, saved.id, { mode: 'inplace', confirm: 'two', folder: '/srv/data' });
    assert.equal(await b.inside('cat /srv/data/f'), 'of-two\n');
  });

  test('a safety backup that fails stops the restore and changes nothing', async () => {
    await change();
    const before = web.db.prepare('SELECT count(*) AS n FROM backups').get().n;
    // The host database cannot be dumped: there is a tool, and it fails.
    await a.inside(`printf '#!/bin/sh\\necho no server >&2\\nexit 1\\n' > /usr/local/bin/mysqldump && chmod +x /usr/local/bin/mysqldump`);
    web.db.prepare('UPDATE backups SET contents = ? WHERE id = ?').run(
      JSON.stringify({ folders: [{ name: '/srv/data', path: '/srv/data' }], volumes: [], databases: ['mysql:host'] }),
      source.id,
    );
    const row = await restore(web, one, source.id, { ...inPlace(true), database: 'mysql:host' });
    await a.inside('rm /usr/local/bin/mysqldump');
    web.db.prepare('UPDATE backups SET contents = ? WHERE id = ?').run(source.contents, source.id);
    assert.equal(row.state, 'failed');
    assert.equal(
      row.error,
      'The safety backup did not work, so nothing was restored: Database dump failed (MySQL on the server): no server. You can untick it and try again.',
    );
    assert.equal(row.safety_backup_id, null);
    assert.equal(await a.inside(data), 'changed\nchanged-conf\n');
    const failed = safetyRows(web, one).at(-1);
    assert.deepEqual([failed.state, web.db.prepare('SELECT count(*) AS n FROM backups').get().n], ['failed', before + 1]);
    assert.ok(!existsSync(web.backups.filePath(one, failed.id)));
  });

  test('old backups are deleted after a done one only', async () => {
    web.db.exec(`DELETE FROM retention`);
    assert.equal((await web.post(`/servers/${two}/backups/keep`, { enabled: 'on', keep: '1' })).status, 303);
    const own = () =>
      web.db.prepare(`SELECT id, state FROM backups WHERE server_id = ? AND "trigger" = 'manual' ORDER BY id`).all(two);
    const first = await backUp(web, two, { folders: ['/srv/data'] });
    const partial = await backUp(web, two, { folders: ['/srv/data', '/srv/gone'] });
    assert.deepEqual(own().map((row) => row.id), [first.id, partial.id]);
    const last = await backUp(web, two, { folders: ['/srv/data'] });
    assert.deepEqual(own().map((row) => row.id), [last.id]);
  });
});

describe('a safety backup of a compose project', { skip: dockerMissing }, () => {
  const tag = randomBytes(4).toString('hex');
  const project = `smtest${tag}`;
  const client = `smtest-client-${tag}`;
  const volume = `${project}_appdata`;
  const dbdata = `${project}_dbdata`;
  const dir = `/tmp/smtest-${tag}`;
  const db = `${project}-db-1`;
  const app = `${project}-app-1`;
  let sshd, web, server, source;
  const projectContainers = () =>
    spawnSync('docker', ['ps', '-aq', '--filter', `label=com.docker.compose.project=${project}`], { encoding: 'utf8' })
      .stdout.split('\n').filter(Boolean);
  const remove = () => {
    spawnSync('docker', ['rm', '-f', '-v', client, ...projectContainers()], { timeout: 60_000 });
    spawnSync('docker', ['volume', 'rm', '-f', volume, dbdata], { timeout: 60_000 });
    spawnSync('docker', ['network', 'rm', `${project}_default`], { timeout: 60_000 });
  };
  const psql = (sql) => docker('exec', db, 'psql', '-X', '-A', '-t', '-U', 'postgres', '-d', 'shop', '-c', sql);
  const file = () => docker('exec', app, 'cat', '/data/file');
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
volumes:
  dbdata: { external: true, name: ${dbdata} }
  appdata: { external: true, name: ${volume} }
`;
  // The server must see only the containers of this test, never the others of this machine.
  const wrapper = `#!/bin/sh
if [ "$*" = 'ps -a -q' ]; then exec docker-real ps -a -q --filter label=com.docker.compose.project=${project}; fi
exec docker-real "$@"
`;

  before(async () => {
    process.on('exit', remove);
    await docker('volume', 'create', volume);
    await docker('volume', 'create', dbdata);
    const at = await docker('volume', 'inspect', '-f', '{{.Mountpoint}}', volume);
    // The whole folder of the database volume: its files can be moved aside within it.
    const dbAt = path.dirname(await docker('volume', 'inspect', '-f', '{{.Mountpoint}}', dbdata));
    // The server of this test is an sshd container that can use this machine's Docker.
    sshd = await startSshd(['-v', '/var/run/docker.sock:/var/run/docker.sock', '-v', `${at}:${at}`, '-v', `${dbAt}:${dbAt}`]);
    const box = await docker('ps', '-q', '--filter', `publish=${sshd.port}`);
    await docker('create', '--name', client, 'docker:cli');
    const copy = (from, to) => exec('sh', ['-c', `docker cp ${client}:${from} - | docker cp - ${box}:${to}`]);
    await sshd.inside('mkdir -p /usr/local/libexec/docker');
    await copy('/usr/local/bin/docker', '/usr/local/bin/');
    await copy('/usr/local/libexec/docker/cli-plugins', '/usr/local/libexec/docker/');
    await sshd.inside(`cd /usr/local/bin && mv docker docker-real && cat > docker <<'END'\n${wrapper}END\nchmod +x docker`);
    await sshd.inside(`mkdir -p ${dir} && cat > ${dir}/compose.yml <<'END'\n${compose}END\ncd ${dir} && docker compose -p ${project} up -d 2>&1`);
    await docker('exec', db, 'sh', '-c', 'i=0; until pg_isready -q -h 127.0.0.1; do i=$((i+1)); [ $i -lt 100 ] || exit 1; sleep 0.3; done');
    await docker('exec', db, 'createdb', '-U', 'postgres', 'shop');
    await psql("CREATE TABLE notes (body text); INSERT INTO notes VALUES ('saved')");
    await docker('exec', app, 'sh', '-c', 'echo saved > /data/file');
    web = await startApp();
    server = web.addServer({ name: 'docker box', port: sshd.port, password: 'smtest-root-pw' });
    source = await backUp(web, server, { volumes: [volume], databases: [`postgres:docker:${db}`] });
    assert.deepEqual([source.state, source.problems], ['done', null]);
  });

  after(() => {
    web?.stop();
    sshd?.remove();
    remove();
    process.removeListener('exit', remove);
  });

  test('files of a volume and a database come back with undo', async () => {
    await psql("UPDATE notes SET body = 'changed'");
    await docker('exec', app, 'sh', '-c', 'echo changed > /data/file');
    const form = { mode: 'inplace', confirm: 'docker box', volume, database: `postgres:docker:${db}`, safety: 'on' };
    const row = await restore(web, server, source.id, form);
    assert.deepEqual([row.state, row.error, row.problems], ['done', null, null]);
    assert.deepEqual([await file(), await psql('SELECT body FROM notes')], ['saved', 'saved']);
    const saved = backupRow(web, row.safety_backup_id);
    assert.deepEqual(JSON.parse(saved.contents).databases, [`postgres:docker:${db}`]);
    assert.ok(JSON.parse(saved.manifest).containers.some((c) => c.name === db));

    const undone = await restore(web, server, saved.id, { mode: 'smart', to: server, confirm: 'docker box' });
    assert.deepEqual([undone.state, undone.error, undone.problems], ['done', null, null]);
    assert.deepEqual([await file(), await psql('SELECT body FROM notes')], ['changed', 'changed']);
  });

  test('a database that starts again on its old volume is saved first, and undo puts it back', async () => {
    const ready = () =>
      docker('exec', db, 'sh', '-c', 'i=0; until pg_isready -q -h 127.0.0.1; do i=$((i+1)); [ $i -lt 100 ] || exit 1; sleep 0.3; done');
    const beside = () => sshd.inside(`ls -d /var/lib/docker/volumes/${dbdata}/_data.before-* 2>/dev/null | wc -l`);
    await psql("UPDATE notes SET body = 'only on the old volume'");
    await docker('stop', '-t', '5', db);
    await docker('rm', db);
    const form = { mode: 'smart', to: server, confirm: 'docker box', safety: 'on' };
    const row = await restore(web, server, source.id, form);
    assert.deepEqual([row.state, row.error, row.problems], ['done', null, null]);
    assert.equal(await psql('SELECT body FROM notes'), 'saved');
    const saved = backupRow(web, row.safety_backup_id);
    assert.ok(JSON.parse(saved.contents).volumes.some((v) => v.name === dbdata));

    // The unpack fails: the volume keeps what it had.
    await sshd.inside(
      `printf '#!/bin/sh\\ncase "$*" in -xzf*${dbdata}*) echo smtest-broken >&2; exit 2 ;; esac\\nexec /usr/bin/tar "$@"\\n' > /usr/local/bin/tar && chmod +x /usr/local/bin/tar`,
    );
    const failed = await restore(web, server, saved.id, { ...form, safety: '' });
    await sshd.inside('rm /usr/local/bin/tar');
    assert.match(failed.problems, /left with the data it had before/);
    await ready();
    assert.deepEqual([await psql('SELECT body FROM notes'), (await beside()).trim()], ['saved', '0']);

    const undone = await restore(web, server, saved.id, form);
    assert.deepEqual([undone.state, undone.error, undone.problems], ['done', null, null]);
    assert.equal(await psql('SELECT body FROM notes'), 'only on the old volume');
    assert.equal((await beside()).trim(), '0');
    // What the undo replaced was saved as a dump, not as the files of a running database.
    const again = JSON.parse(backupRow(web, undone.safety_backup_id).contents);
    assert.deepEqual([again.databases, again.volumes.some((v) => v.name === dbdata)], [[`postgres:docker:${db}`], false]);
  });

  test('containers and volumes that are not there are left out', async () => {
    const missing = `smtest-none-${tag}`;
    const saved = await web.backups.safetyBackup(server, {
      folders: [`/srv/${missing}`],
      volumes: [missing],
      databases: [`postgres:docker:${missing}`, `mysql:docker:${missing}`],
    });
    assert.deepEqual(saved, { nothing: true });
    const stopped = safetyRows(web, server).length;
    await docker('stop', '-t', '1', db);
    const failed = await web.backups.safetyBackup(server, { folders: [], volumes: [], databases: [`postgres:docker:${db}`] });
    assert.match(failed.error, /Database dump failed/);
    assert.equal(safetyRows(web, server).length, stopped + 1);
  });
});
