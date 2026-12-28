import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import net from 'node:net';
import { after, before, describe, test } from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { MYSQL_NEEDS } from '../src/backup-script.js';
import { startApp } from './fixtures/app.js';
import { dockerMissing, startSshd } from './fixtures/sshd/container.js';

const save = (web, serverId, { folders = [], volumes = [], databases = [] }) =>
  web.db
    .prepare(
      `INSERT INTO backup_settings (server_id, selection) VALUES (?, ?)
       ON CONFLICT(server_id) DO UPDATE SET selection = excluded.selection`,
    )
    .run(serverId, JSON.stringify({ folders, volumes, databases }));

async function checked(web, serverId) {
  const preflight = web.app.locals.preflight;
  assert.deepEqual(preflight.start(serverId, { changed: true }), {});
  await preflight.wait(serverId);
  return preflight.state(serverId).result;
}

const lineOf = (result, title) => {
  const found = result.lines.find((entry) => entry.title === title);
  assert.ok(found, `no line "${title}" in ${JSON.stringify(result.lines)}`);
  return found;
};
const html = async (web, serverId) => (await web.get(`/servers/${serverId}/backups`)).text();

describe('the backup check without a server', () => {
  let web, silent, id;
  const sockets = [];
  before(async () => {
    web = await startApp({ google: true });
    // Accepts and says nothing, so a check of it hangs.
    silent = net.createServer((socket) => sockets.push(socket.on('error', () => {})));
    await new Promise((resolve) => silent.listen(0, '127.0.0.1', resolve));
    id = web.addServer({ name: 'gone', port: 1 });
  });
  after(() => {
    web.stop();
    for (const socket of sockets) socket.destroy();
    silent.close();
  });

  test('a server that cannot be reached is a plain problem, and every item has a line', async () => {
    assert.match(await html(web, id), /Not checked yet\.[\s\S]*Check now/);
    save(web, id, { folders: ['/srv/<script>x</script>'], volumes: ['data'], databases: ['mysql:host'] });
    const result = await checked(web, id);
    assert.equal(result.problems, 1);
    assert.match(lineOf(result, 'Server').what, /Connection refused/);
    for (const title of ['Volume data', 'MySQL or MariaDB on the server']) assert.equal(lineOf(result, title).status, 'warning');
    const page = await html(web, id);
    assert.match(page, /Not ready: 1 problem</);
    assert.ok(page.includes('/srv/&lt;script&gt;x') && !page.includes('<script>x'));
  });

  test('opening the page starts a check when the last one is old or missing', async () => {
    const preflight = web.app.locals.preflight;
    preflight.removeServer(id);
    assert.match(await html(web, id), /Checking the server…/);
    await preflight.wait(id);
    const { at } = preflight.state(id).result;
    await html(web, id);
    assert.equal(preflight.state(id).running, false);
    const realNow = Date.now;
    Date.now = () => at + 25 * 60 * 60_000;
    try {
      assert.match(await html(web, id), /Checking the server…/);
      await preflight.wait(id);
    } finally {
      Date.now = realNow;
    }
  });

  test('a login form needs a known database, a user name and a signed-in admin', async () => {
    const post = (form) => web.post(`/servers/${id}/backups/login`, form);
    const unknown = await post({ database: 'mysql:docker:other', username: 'root', password: 'smtest-secret' });
    assert.equal(unknown.status, 400);
    assert.match(await unknown.text(), /This database is not known/);
    assert.equal((await web.post(`/servers/${id}/backups/login/remove`, { database: 'mysql:docker:other' })).status, 400);
    const empty = await post({ database: 'mysql:host', username: '', password: 'smtest-secret' });
    assert.equal(empty.status, 400);
    const text = await empty.text();
    assert.match(text, /Enter the user name of the database/);
    assert.ok(!text.includes('smtest-secret') && !text.includes('data-poll'));
    const failed = await post({ database: 'mysql:host', username: 'bob', password: 'smtest-secret' });
    assert.equal(failed.status, 400);
    const shown = await failed.text();
    assert.match(shown, /Connection refused/);
    assert.match(shown, /value="bob"/);
    assert.ok(!shown.includes('smtest-secret'));
    assert.deepEqual(web.app.locals.logins.list(id), []);
    const out = await web.send(`/servers/${id}/backups/login`, {
      method: 'POST',
      headers: { cookie: '', 'content-type': 'application/x-www-form-urlencoded' },
      body: 'database=mysql%3Ahost&username=root&password=x',
    });
    assert.equal(out.status, 303);
    assert.equal(out.headers.get('location'), '/login');
  });

  test('a disconnected Google Drive is a problem', async () => {
    const drive = web.addServer({ name: 'drive box', port: 1 });
    save(web, drive, { folders: ['/srv'] });
    await web.connectDrive(drive);
    await web.app.locals.preflight.wait(drive);
    web.fake.quota = { limit: '1000000', usage: '0' };
    assert.equal(lineOf(await checked(web, drive), 'Google Drive').status, 'ok');
    web.fake.dropTokens('acc-1');
    web.fake.expireAccessTokens();
    const line = lineOf(await checked(web, drive), 'Google Drive');
    assert.equal(line.status, 'problem');
    assert.match(line.todo, /Connect Google Drive again/);
    assert.equal(line.missing, 'Everything. No backup can be made.');
  });

  test('a backup or a server delete drops a running check', async () => {
    const preflight = web.app.locals.preflight;
    const hung = web.addServer({ name: 'hung', port: silent.address().port });
    save(web, hung, { folders: ['/srv'] });
    preflight.start(hung);
    assert.equal(preflight.state(hung).running, true);
    assert.deepEqual(web.backups.startBackup(hung).error, undefined);
    assert.equal(preflight.state(hung).running, false);
    assert.match(preflight.start(hung).error, /backup or restore of this server is running/);
    for (const socket of sockets.splice(0)) socket.destroy();
    await web.backups.wait(hung);
    assert.equal(preflight.state(hung).result, null);

    preflight.start(hung);
    assert.equal((await web.post(`/servers/${hung}/delete`)).status, 303);
    assert.deepEqual(preflight.state(hung), { seq: 0, running: false, result: null });
    for (const socket of sockets.splice(0)) socket.destroy();
    await delay(100);
    assert.equal(preflight.state(hung).result, null);
  });
});

describe('the backup check against a real server', { skip: dockerMissing }, () => {
  const tag = randomBytes(4).toString('hex');
  const volume = `smtest-pre-vol-${tag}`;
  const stopped = `smtest-pre-db-${tag}`;
  const PASSWORD = `zq9-pre w'q"u#`;
  const database = 'MySQL or MariaDB on the server';
  const docker = (...args) => execFileSync('docker', args, { encoding: 'utf8', timeout: 540_000, stdio: 'pipe' }).trim();
  const remove = () => {
    spawnSync('docker', ['rm', '-f', stopped], { timeout: 60_000 });
    spawnSync('docker', ['volume', 'rm', '-f', volume], { timeout: 60_000 });
  };
  let sshd, web, id;

  before(async () => {
    process.on('exit', remove);
    docker('volume', 'create', volume);
    const mountpoint = docker('volume', 'inspect', '-f', '{{.Mountpoint}}', volume);
    // A database container that was never started.
    docker('create', '--name', stopped, 'alpine:3', 'true');
    sshd = await startSshd(['-v', '/var/run/docker.sock:/var/run/docker.sock', '-v', `${volume}:${mountpoint}`], {
      tag: 'smtest-preflight-sshd',
      run: 'apt-get update && apt-get install -y --no-install-recommends mariadb-server && rm -rf /var/lib/apt/lists/*',
      more: 'COPY --from=docker:cli /usr/local/bin/docker /usr/local/bin/docker',
    });
    await sshd.inside(`service mariadb start >/dev/null
      echo "CREATE DATABASE shop; CREATE TABLE shop.notes (body text);
        CREATE USER little@localhost IDENTIFIED BY 'smtest-little'; GRANT ALL ON shop.* TO little@localhost;" | mariadb
      mkdir -p /srv/site /srv/half/open /srv/half/closed
      echo page >/srv/site/index
      echo x >'/srv/half/closed/<script>y'
      chmod 700 /srv/half/closed`);
    web = await startApp();
    id = web.addServer({ name: 'real', password: 'smtest-root-pw', port: sshd.port });
  });

  after(async () => {
    web?.stop();
    sshd?.remove();
    remove();
    process.removeListener('exit', remove);
  });

  const clean = async () => assert.equal((await sshd.inside('ls -A /var/tmp')).trim(), '');

  test('everything in order says ready to back up', async () => {
    save(web, id, { folders: ['/srv/site'], volumes: [volume], databases: ['mysql:host'] });
    const result = await checked(web, id);
    assert.deepEqual([result.problems, result.warnings], [0, 0], JSON.stringify(result.lines));
    for (const title of ['Server', 'Root access', 'Temporary folder', 'Docker', '/srv/site', `Volume ${volume}`, database, "Holdfast's disk"]) {
      assert.equal(lineOf(result, title).status, 'ok', title);
    }
    assert.match(lineOf(result, '/srv/site').what, /About \d+ KB/);
    assert.match(await html(web, id), /Ready to back up[\s\S]*Checked <time/);
    await clean();
  });

  test('a missing folder, volume and stopped or unknown container are problems', async () => {
    save(web, id, {
      folders: ['/srv/site', '/srv/nothing', '/proc'],
      volumes: [`${volume}-none`],
      databases: [`mysql:docker:${stopped}`, `postgres:docker:${stopped}-none`],
    });
    const result = await checked(web, id);
    assert.equal(result.problems, 5, JSON.stringify(result.lines));
    assert.match(lineOf(result, '/srv/nothing').what, /Not found or not readable/);
    assert.equal(lineOf(result, '/srv/nothing').missing, 'This folder is not in the backup.');
    assert.match(lineOf(result, '/proc').what, /system folder/);
    assert.match(lineOf(result, `Volume ${volume}-none`).what, /Docker volume not found/);
    assert.equal(lineOf(result, `MySQL or MariaDB in container ${stopped}`).what, 'The container is not running.');
    assert.equal(lineOf(result, `PostgreSQL in container ${stopped}-none`).what, 'The container was not found.');
    assert.match(await html(web, id), /Not ready: 5 problems[\s\S]*Back up now/);
    await clean();
  });

  test('a user that cannot read everything is told what stays closed', async () => {
    const plain = web.addServer({ name: 'plain', username: 'plain', password: 'smtest-plain-pw', port: sshd.port });
    save(web, plain, { folders: ['/srv/half', '/srv/site'] });
    const result = await checked(web, plain);
    assert.equal(lineOf(result, 'Root access').status, 'warning');
    assert.equal(lineOf(result, '/srv/site').status, 'ok');
    const half = lineOf(result, '/srv/half');
    assert.equal(half.status, 'problem');
    assert.match(half.what, /Not everything can be read, for example: \/srv\/half\/closed/);
    await clean();
  });

  test('a password is asked for, a wrong one is refused and the right one makes it ready', async () => {
    await sshd.inside(`mariadb <<'SMTEST'
ALTER USER root@localhost IDENTIFIED BY '${PASSWORD.replaceAll("'", "\\'")}';
SMTEST`);
    save(web, id, { databases: ['mysql:host'] });
    let result = await checked(web, id);
    assert.equal(lineOf(result, database).what, MYSQL_NEEDS);
    assert.match(await html(web, id), /name="username"[\s\S]*type="password" autocomplete="new-password"/);

    const login = (username, password) => web.post(`/servers/${id}/backups/login`, { database: 'mysql:host', username, password });
    const wrong = await login('root', 'zq9-not-it');
    assert.equal(wrong.status, 400);
    const text = await wrong.text();
    assert.match(text, /The database refused this login/);
    assert.match(text, /value="root"/);
    assert.ok(!text.includes('zq9'));
    assert.equal(web.app.locals.logins.get(id, 'mysql:host'), null);

    const right = await login('root', PASSWORD);
    assert.equal(right.status, 303);
    await web.app.locals.preflight.wait(id);
    result = web.app.locals.preflight.state(id).result;
    assert.deepEqual([result.problems, result.warnings], [0, 0], JSON.stringify(result.lines));
    const page = await html(web, id);
    assert.match(page, /Ready to back up[\s\S]*Change login[\s\S]*Remove login/);
    assert.ok(!page.includes('zq9'));

    assert.equal((await web.post(`/servers/${id}/backups/login/remove`, { database: 'mysql:host' })).status, 303);
    await web.app.locals.preflight.wait(id);
    assert.equal(web.app.locals.preflight.state(id).result.problems, 1);
    await clean();
  });

  test('a user that may not read all databases is a warning', async () => {
    const response = await web.post(`/servers/${id}/backups/login`, {
      database: 'mysql:host',
      username: 'little',
      password: 'smtest-little',
    });
    // Root has a password, so only the typed login can have worked.
    assert.equal(response.status, 303, await response.text());
    await web.app.locals.preflight.wait(id);
    const result = web.app.locals.preflight.state(id).result;
    assert.equal(lineOf(result, database).status, 'warning', JSON.stringify(result.lines));
    assert.match(await html(web, id), /Ready, with warnings[\s\S]*may not read all databases/);
    web.app.locals.logins.remove(id, 'mysql:host');
    await clean();
  });

  test('what the server says is shown as text', async () => {
    await sshd.inside(`printf '#!/bin/sh\\necho "<script>alert(1)</script>" >&2\\nexit 2\\n' >/usr/local/bin/mariadb-dump
      chmod 755 /usr/local/bin/mariadb-dump`);
    save(web, id, { databases: ['mysql:host'] });
    const result = await checked(web, id);
    assert.equal(lineOf(result, database).status, 'problem');
    const page = await html(web, id);
    assert.ok(page.includes('&lt;script&gt;alert(1)') && !page.includes('<script>alert'));
    await sshd.inside('rm /usr/local/bin/mariadb-dump');
    await clean();
  });
});
