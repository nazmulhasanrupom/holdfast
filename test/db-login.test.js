import assert from 'node:assert/strict';
import { execFileSync, spawn, spawnSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { after, before, describe, test } from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { gunzipSync } from 'node:zlib';
import { MYSQL_NEEDS, POSTGRES_NEEDS, backupScript, newBackupMarker, testScript } from '../src/backup-script.js';
import { cleanLogin, loginData, testDatabase } from '../src/db-logins.js';
import { PREPARE, applyScript, receiveScript, verifyScript } from '../src/restore-script.js';
import { asRoot, connect, detectSudo } from '../src/ssh.js';
import { startApp } from './fixtures/app.js';
import { dockerMissing, startSshd } from './fixtures/sshd/container.js';

// Every character that could break a shell, an option file or a password file.
const PASSWORD = `zq9 w'q"u\\o#t$e x:%;`;
const sqlText = (text) => `'${text.replace(/\\/g, '\\\\').replace(/'/g, "\\'")}'`;

describe('saved database logins', () => {
  let web;
  before(async () => (web = await startApp()));
  after(() => web.stop());

  test('are checked, stored encrypted, listed without the password and go with the server', () => {
    const logins = web.app.locals.logins;
    const id = web.addServer({ name: 'db box' });
    assert.ok(cleanLogin({ username: '', password: 'x' }).error);
    assert.ok(cleanLogin({ username: 'a\nb', password: 'x' }).error);
    assert.ok(cleanLogin({ username: 'a\tb', password: 'x' }).error);
    assert.ok(cleanLogin({ username: 'a'.repeat(129), password: 'x' }).error);
    for (const password of ['a\nb', 'a\rb', 'a\0b', 'a'.repeat(513)]) {
      assert.ok(cleanLogin({ username: 'root', password }).error, JSON.stringify(password));
    }
    assert.ok(logins.save(id, 'redis:host', { username: 'root', password: 'x' }).error);
    assert.ok(logins.save(id, 'mysql:docker:../x', { username: 'root', password: 'x' }).error);
    assert.deepEqual(logins.save(id, 'mysql:host', { username: 'root', password: 'old' }), {});
    assert.deepEqual(logins.save(id, 'mysql:host', { username: 'root', password: PASSWORD }), {});
    assert.deepEqual(logins.get(id, 'mysql:host'), { username: 'root', password: PASSWORD });
    const listed = logins.list(id);
    assert.deepEqual(listed.map((l) => [l.databaseId, l.username]), [['mysql:host', 'root']]);
    assert.ok(!JSON.stringify(listed).includes('secret') && !JSON.stringify(listed).includes('zq9'));
    assert.ok(!JSON.stringify(web.db.prepare('SELECT * FROM database_logins').all()).includes('zq9'));
    logins.save(id, 'postgres:host', { username: 'a:b', password: 'c\\d:e' });
    assert.match(loginData('@@M', logins.forDatabases(id, ['postgres:host', 'mysql:docker:none'])), /\*:\*:\*:a\\:b:c\\\\d\\:e\n/);
    logins.remove(id, 'mysql:host');
    assert.equal(logins.get(id, 'mysql:host'), null);
    web.db.prepare('DELETE FROM servers WHERE id = ?').run(id);
    assert.deepEqual(logins.list(id), []);
    assert.equal(loginData('@@M', []), '');
  });

  test('a password is never part of a script, and data keeps stdin open after sudo', () => {
    const login = { databaseId: 'mysql:host', username: 'root', password: 'smtest-secret' };
    const data = loginData('@@M', [login]);
    const script = backupScript({ databases: ['mysql:host'] }, '@@M', { logins: true });
    assert.ok(!script.includes('smtest-secret'));
    const made = asRoot('password', script, 'sudo-pw', data);
    assert.ok(!made.command.includes('smtest-secret') && !made.command.includes('sudo-pw'));
    assert.equal(made.input, `sudo-pw\n${data}`);
    // Without data, stdin of a sudo script is closed as before.
    assert.match(asRoot('password', 'true', 'x').command, /exec <\/dev\/null/);
    assert.equal(testScript('mysql:elsewhere', '@@M'), null);
  });

  test('every backup records what was asked for', () => {
    const id = web.addServer({ name: 'asked', port: 1 });
    const selection = { folders: ['/srv'], volumes: [], databases: ['mysql:host'] };
    web.db.prepare('INSERT INTO backup_settings (server_id, selection) VALUES (?, ?)').run(id, JSON.stringify(selection));
    const { id: backup } = web.backups.startBackup(id);
    const row = web.db.prepare('SELECT selection, parent_id FROM backups WHERE id = ?').get(backup);
    assert.deepEqual([JSON.parse(row.selection), row.parent_id], [selection, null]);
  });
});

describe('databases with a password on the server', { skip: dockerMissing }, () => {
  let sshd, web, conn;
  const ids = {};
  const logged = [];
  const originals = {};

  const sql = (text) =>
    sshd.inside(`cat <<'SMTEST' | mariadb --defaults-file=/root/smtest.cnf -N\n${text}\nSMTEST`);
  /** Only the server password is set; no file on the server knows it. */
  const rootPassword = (password) => sql(`ALTER USER root@localhost IDENTIFIED BY ${sqlText(password)};
    FLUSH PRIVILEGES;`).then(() => writeLogin(password));
  const writeLogin = (password) =>
    sshd.inside(`printf '%s' '${Buffer.from(`[client]\nuser=root\npassword="${password.replace(/[\\"]/g, '\\$&')}"\n`).toString('base64')}' | base64 -d >/root/smtest.cnf`);
  const file = (name, content, owner = 'root', mode = '600') =>
    sshd.inside(`mkdir -p "$(dirname ${name})" && printf '%s' '${Buffer.from(content).toString('base64')}' | base64 -d >${name} && chown ${owner} ${name} && chmod ${mode} ${name}`);

  before(async () => {
    for (const name of ['log', 'error', 'warn']) {
      originals[name] = console[name];
      console[name] = (...args) => logged.push(args.join(' '));
    }
    sshd = await startSshd([], {
      tag: 'smtest-db-sshd',
      run: `apt-get update && apt-get install -y --no-install-recommends mariadb-server postgresql \\
        && rm -rf /var/lib/apt/lists/* && useradd -r psaadm && useradd -r diradmin`,
    });
    await sshd.inside('service mariadb start >/dev/null && service postgresql start >/dev/null');
    await sshd.inside(`printf '[client]\\nuser=root\\n' >/root/smtest.cnf
      echo "CREATE DATABASE shop; CREATE TABLE shop.notes (body text); INSERT INTO shop.notes VALUES ('smtest-row');" | mariadb
      mkdir -p /srv/site && echo page >/srv/site/index`);
    await rootPassword(PASSWORD);
    web = await startApp();
    ids.root = web.addServer({ name: 'root box', password: 'smtest-root-pw', port: sshd.port });
    ids.sudo = web.addServer({ name: 'sudo box', username: 'sudopw', password: 'smtest-sudo-pw', port: sshd.port });
    conn = await connect(web.db.prepare('SELECT * FROM servers WHERE id = ?').get(ids.root), { crypto: web.crypto });
  });

  after(() => {
    conn?.end();
    web?.stop();
    sshd?.remove();
    Object.assign(console, originals);
  });

  const row = (id) => web.db.prepare('SELECT * FROM backups WHERE id = ?').get(id);
  async function backUp(serverId, databases, folders = ['/srv/site']) {
    web.db
      .prepare(
        `INSERT INTO backup_settings (server_id, selection) VALUES (?, ?)
         ON CONFLICT(server_id) DO UPDATE SET selection = excluded.selection`,
      )
      .run(serverId, JSON.stringify({ folders, volumes: [], databases }));
    const { id, error } = web.backups.startBackup(serverId);
    assert.equal(error, undefined);
    await web.backups.wait(serverId);
    return row(id);
  }
  const archiveText = (serverId, backup) =>
    gunzipSync(execFileSync('cat', [web.backups.filePath(serverId, backup.id)], { maxBuffer: 1e8 }), {
      maxOutputLength: 1e8,
    }).toString('latin1');
  async function restore(serverId, backup, databases) {
    const { id, error } = web.restores.startRestore(serverId, backup.id, { items: { databases }, mode: 'inplace' });
    assert.equal(error, undefined);
    await web.restores.wait(serverId);
    return web.db.prepare('SELECT * FROM restores WHERE id = ?').get(id);
  }
  const notes = async () => (await sql('SELECT body FROM shop.notes')).trim();
  const clean = async () => assert.equal((await sshd.inside('ls -A /var/tmp')).trim(), '');

  test('without a login the dump fails and says what to do', async () => {
    const backup = await backUp(ids.root, ['mysql:host']);
    assert.equal(backup.state, 'partial', backup.error);
    assert.equal(backup.problems, `Database dump failed (MySQL on the server): ${MYSQL_NEEDS}`);
    const tested = await testDatabase(conn, 'root', 'mysql:host');
    assert.deepEqual(tested, { ok: false, needsLogin: true, source: null, message: MYSQL_NEEDS });
    const wrong = await testDatabase(conn, 'root', 'mysql:host', { username: 'root', password: 'not it' });
    assert.deepEqual(wrong, tested);
    await clean();
  });

  test('with a saved login backup and restore work, and the password shows nowhere', async () => {
    web.app.locals.logins.save(ids.root, 'mysql:host', { username: 'root', password: PASSWORD });
    assert.deepEqual(await testDatabase(conn, 'root', 'mysql:host', web.app.locals.logins.get(ids.root, 'mysql:host')), {
      ok: true,
      needsLogin: false,
      source: 'saved',
      message: '',
    });
    // Records every command line and environment on the server while the dump runs.
    await sshd.inside(String.raw`
      printf '#!/bin/sh\necho "$0 $*" >>/root/argv\nsleep 1\nexec /usr/bin/mariadb-dump "$@"\n' >/usr/local/bin/mariadb-dump
      chmod 755 /usr/local/bin/mariadb-dump`);
    const sampler = spawn('docker', ['exec', ...(await containerName()), 'sh', '-c',
      'while [ ! -e /root/stop ]; do cat /proc/[0-9]*/cmdline /proc/[0-9]*/environ >>/root/seen 2>/dev/null; sleep 0.05; done']);
    const sampled = new Promise((resolve) => sampler.on('close', resolve));
    let backup;
    try {
      backup = await backUp(ids.root, ['mysql:host']);
    } finally {
      await sshd.inside('touch /root/stop');
      await sampled;
    }
    assert.deepEqual([backup.state, backup.problems, backup.error], ['done', null, null]);
    const seen = await sshd.inside('cat /root/seen /root/argv');
    assert.match(seen, /--defaults-file=\/var\/tmp\/server-manager\.\w+\/server-manager-login\/mysql-host/);
    const leak = seen.indexOf('zq9');
    assert.equal(leak < 0 ? '' : JSON.stringify(seen.slice(leak - 200, leak + 100)), '', 'the password is in ps output');
    await sshd.inside('rm /usr/local/bin/mariadb-dump /root/seen /root/argv /root/stop');

    const archive = archiveText(ids.root, backup);
    assert.ok(archive.includes('smtest-row'));
    assert.ok(!archive.includes(PASSWORD) && !archive.includes('server-manager-login'));
    await sql("DELETE FROM shop.notes; INSERT INTO shop.notes VALUES ('changed')");
    const restored = await restore(ids.root, backup, ['mysql:host']);
    assert.deepEqual([restored.state, restored.problems, restored.error], ['done', null, null]);
    assert.equal(await notes(), 'smtest-row');
    const pages = await (await web.get(`/servers/${ids.root}/backups`)).text();
    // Opening the page starts a backup check, which uses a temporary folder of its own.
    await web.app.locals.preflight.wait(ids.root);
    for (const text of [pages, logged.join('\n'), JSON.stringify([backup, restored])]) assert.ok(!text.includes('zq9'));
    await clean();
  });

  test('the login follows the sudo password on stdin, and /var/tmp as a folder holds no login', async () => {
    web.app.locals.logins.save(ids.sudo, 'mysql:host', { username: 'root', password: PASSWORD });
    const backup = await backUp(ids.sudo, ['mysql:host'], ['/var/tmp']);
    assert.deepEqual([backup.state, backup.problems, backup.error], ['done', null, null]);
    const archive = archiveText(ids.sudo, backup);
    assert.ok(archive.includes('smtest-row') && !archive.includes(PASSWORD));
    await sql("UPDATE shop.notes SET body = 'changed'");
    const restored = await restore(ids.sudo, backup, ['mysql:host']);
    assert.deepEqual([restored.state, restored.problems, restored.error], ['done', null, null]);
    assert.equal(await notes(), 'smtest-row');
    await clean();
  });

  test('a password file of the server or of a hosting panel is found and used', async () => {
    web.app.locals.logins.remove(ids.root, 'mysql:host');
    const option = `"${PASSWORD.replace(/[\\"]/g, '\\$&')}"`;
    const found = async (source, content, owner, mode) => {
      await file(source, content, owner, mode);
      const tested = await testDatabase(conn, 'root', 'mysql:host');
      await sshd.inside(`rm ${source}`);
      return tested;
    };
    const works = async (source, content, owner) =>
      assert.deepEqual(await found(source, content, owner), { ok: true, needsLogin: false, source, message: '' });
    // The client reads root's own file by itself, as before.
    assert.equal((await found('/root/.my.cnf', `[client]\nuser=root\npassword=${option}\n`)).source, 'server');
    await works('/usr/local/directadmin/conf/my.cnf', `[client]\nuser=root\npassword=${option}\n`, 'diradmin');
    await works('/etc/cyberpanel/mysqlPassword', `${PASSWORD}\n`);
    await works('/root/.digitalocean_password', `root_mysql_pass="${PASSWORD}"\n`);
    // Hestia and Vesta quote with ', so their password cannot hold one.
    const plain = PASSWORD.replace("'", '');
    await rootPassword(plain);
    for (const source of ['/usr/local/hestia/conf/mysql.conf', '/usr/local/vesta/conf/mysql.conf']) {
      await works(source, `HOST='localhost' USER='root' PASSWORD='${plain}' CHARSETS='UTF8' MAX_DB='500'\n`);
    }
    await rootPassword(PASSWORD);
    await sql(`CREATE USER admin@localhost IDENTIFIED BY ${sqlText(PASSWORD)};
      GRANT ALL ON *.* TO admin@localhost WITH GRANT OPTION; FLUSH PRIVILEGES;`);
    await works('/etc/psa/.psa.shadow', `${PASSWORD}\n`, 'psaadm');

    // A file that others could have written, or that is not the panel's, is not read.
    for (const [owner, mode] of [['root', '620'], ['root', '602'], ['plain', '600']]) {
      const tested = await found('/etc/cyberpanel/mysqlPassword', `${PASSWORD}\n`, owner, mode);
      assert.equal(tested.needsLogin, true, `${owner} ${mode}`);
    }
    const saved = await (async () => {
      await file('/root/.digitalocean_password', `root_mysql_pass="${PASSWORD}"\n`);
      return testDatabase(conn, 'root', 'mysql:host', { username: 'root', password: 'not it' });
    })();
    assert.equal(saved.message, 'The saved login did not work. Holdfast used /root/.digitalocean_password.');

    // Backup and restore with the panel file alone. The password is not copied to Holdfast.
    const backup = await backUp(ids.root, ['mysql:host']);
    assert.deepEqual([backup.state, backup.problems], ['done', null]);
    assert.ok(!archiveText(ids.root, backup).includes(PASSWORD));
    await sql("UPDATE shop.notes SET body = 'changed'");
    const restored = await restore(ids.root, backup, ['mysql:host']);
    assert.deepEqual([restored.state, restored.problems, restored.error], ['done', null, null]);
    assert.equal(await notes(), 'smtest-row');
    assert.equal(web.app.locals.logins.get(ids.root, 'mysql:host'), null);
    await sshd.inside('rm /root/.digitalocean_password');

    const without = await restore(ids.root, backup, ['mysql:host']);
    assert.equal(without.problems, `Database not restored (MySQL on the server): ${MYSQL_NEEDS}`);
    await clean();
  });

  test('PostgreSQL on the server with a password', async () => {
    const query = (text) => sshd.inside(`PGPASSFILE=/root/smtest.pgpass psql -h 127.0.0.1 -U boss -d postgres -X -A -t -c "${text}"`);
    await sshd.inside(`su postgres -c "psql -q -c \\"CREATE ROLE boss SUPERUSER LOGIN PASSWORD 'smtest:pg\\\\pw'\\""
      su postgres -c "psql -q -c 'CREATE DATABASE store'"
      su postgres -c "psql -q -d store -c \\"CREATE TABLE t (body text); INSERT INTO t VALUES ('smtest-pg-row')\\""
      sed -i 's/peer$/scram-sha-256/' /etc/postgresql/*/main/pg_hba.conf
      service postgresql reload >/dev/null`);
    await file('/root/smtest.pgpass', '*:*:*:boss:smtest\\:pg\\\\pw\n');
    assert.deepEqual(await testDatabase(conn, 'root', 'postgres:host'), {
      ok: false,
      needsLogin: true,
      source: null,
      message: POSTGRES_NEEDS,
    });
    web.app.locals.logins.save(ids.root, 'postgres:host', { username: 'boss', password: 'smtest:pg\\pw' });
    const tested = await testDatabase(conn, 'root', 'postgres:host', web.app.locals.logins.get(ids.root, 'postgres:host'));
    assert.deepEqual([tested.ok, tested.source], [true, 'saved'], tested.message);
    const backup = await backUp(ids.root, ['postgres:host']);
    assert.deepEqual([backup.state, backup.problems], ['done', null]);
    assert.ok(!archiveText(ids.root, backup).includes('smtest:pg'));
    await query('DROP DATABASE store');
    const restored = await restore(ids.root, backup, ['postgres:host']);
    assert.deepEqual([restored.state, restored.problems, restored.error], ['done', null, null]);
    assert.match(await sshd.inside("PGPASSFILE=/root/smtest.pgpass psql -h 127.0.0.1 -U boss -d store -X -A -t -c 'SELECT body FROM t'"), /smtest-pg-row/);
    await clean();
  });

  async function containerName() {
    const names = execFileSync('docker', ['ps', '--format', '{{.Names}} {{.Ports}}'], { encoding: 'utf8' });
    return [names.split('\n').find((line) => line.includes(`:${sshd.port}->`)).split(' ')[0]];
  }
});

describe('database containers with a changed password', { skip: dockerMissing }, () => {
  const tag = randomBytes(4).toString('hex');
  const maria = `smtest-login-maria-${tag}`;
  const pg = `smtest-login-pg-${tag}`;
  const scratch = mkdtempSync(path.join(tmpdir(), 'sm-login-'));
  const remove = () => spawnSync('docker', ['rm', '-f', '-v', maria, pg], { timeout: 60_000 });
  const inside = (name, script) => execFileSync('docker', ['exec', '-i', name, 'sh'], { input: script, encoding: 'utf8', stdio: 'pipe' }).trim();

  /** Runs `sh -c script` on this machine, with data on stdin. */
  const sh = (script, input = '') =>
    new Promise((resolve) => {
      const child = spawn('sh', ['-c', script], { timeout: 200_000 });
      const out = [];
      const log = [];
      child.stdout.on('data', (chunk) => out.push(chunk));
      child.stderr.on('data', (chunk) => log.push(chunk));
      child.stdin.on('error', () => {});
      child.on('close', (code) => resolve({ code, out: Buffer.concat(out), log: Buffer.concat(log).toString() }));
      child.stdin.end(input);
    });

  async function until(work) {
    for (let i = 0; i < 300; i += 1) {
      try {
        return work();
      } catch {
        await delay(300);
      }
    }
    return work();
  }

  before(async () => {
    process.on('exit', remove);
    execFileSync('docker', ['run', '-d', '--name', maria, '-e', 'MARIADB_ROOT_PASSWORD=smtest-old', 'mariadb:11'], { timeout: 540_000 });
    execFileSync('docker', ['run', '-d', '--name', pg, '-e', 'POSTGRES_PASSWORD=smtest-old', 'postgres:16-alpine'], { timeout: 540_000 });
    await until(() => inside(maria, 'mariadb -h127.0.0.1 -uroot -psmtest-old -e "select 1"'));
    await until(() => inside(pg, 'pg_isready -h 127.0.0.1'));
    // The variables of the containers are now out of date.
    inside(maria, `mariadb -uroot -psmtest-old <<'SMTEST'
CREATE DATABASE shop; CREATE TABLE shop.notes (body text); INSERT INTO shop.notes VALUES ('smtest-row');
ALTER USER root@localhost IDENTIFIED BY ${sqlText(PASSWORD)};
SMTEST`);
    inside(pg, `psql -q -U postgres <<'SMTEST'
CREATE DATABASE store;
\\c store
CREATE TABLE t (body text); INSERT INTO t VALUES ('smtest-pg-row');
ALTER USER postgres PASSWORD 'smtest new';
SMTEST
sed -i 's/trust$/scram-sha-256/' "$PGDATA/pg_hba.conf"
kill -HUP "$(head -n 1 "$PGDATA/postmaster.pid")"`);
  });

  after(() => {
    remove();
    process.removeListener('exit', remove);
    rmSync(scratch, { recursive: true, force: true });
  });

  test('the saved login goes first, and backup and restore work', async () => {
    const databases = [`mysql:docker:${maria}`, `postgres:docker:${pg}`];
    const logins = [
      { databaseId: databases[0], username: 'root', password: PASSWORD },
      { databaseId: databases[1], username: 'postgres', password: 'smtest new' },
    ];
    const marker = newBackupMarker();
    const failed = await sh(backupScript({ databases }, marker));
    assert.ok(failed.log.includes(`(MySQL in container ${maria}): ${MYSQL_NEEDS}`), failed.log);
    assert.ok(failed.log.includes(`(PostgreSQL in container ${pg}): ${POSTGRES_NEEDS}`), failed.log);

    for (const login of logins) {
      const tested = await sh(testScript(login.databaseId, marker, { login: true }), loginData(marker, [login]));
      assert.ok(tested.log.includes(`${marker} tested 0 saved`), tested.log);
      assert.ok(!tested.log.includes(`${marker} problem`), tested.log);
    }

    const made = await sh(backupScript({ databases }, marker, { logins: true }), loginData(marker, logins));
    assert.ok(made.log.includes(`${marker} complete`) && !made.log.includes(`${marker} problem`), made.log);
    const archive = gunzipSync(made.out).toString('latin1');
    assert.ok(archive.includes('smtest-row') && archive.includes('smtest-pg-row'));
    assert.ok(!archive.includes(PASSWORD) && !made.log.includes('zq9'));

    inside(maria, `mariadb --defaults-extra-file=/dev/stdin -e "DELETE FROM shop.notes" <<'SMTEST'
[client]
user=root
password="${PASSWORD.replace(/[\\"]/g, '\\$&')}"
SMTEST`);
    const order = { mode: 'inplace', databases, logins: true };
    const dir = (await sh(PREPARE)).out.toString().split('\n')[0];
    assert.equal((await sh(receiveScript(dir, made.out.length), made.out)).code, 0);
    const checked = await sh(verifyScript(dir, made.out.length, order, marker));
    assert.ok(checked.log.includes(`${marker} complete`), checked.log);
    const applied = await sh(applyScript(dir, order, marker), loginData(marker, logins));
    assert.ok(applied.log.includes(`${marker} complete`), applied.log);
    assert.ok(!applied.log.includes(`${marker} problem`), applied.log);
    assert.ok(!applied.log.includes('zq9'));
    assert.equal((await sh(`ls -d '${dir}'`)).code === 0, false, 'the temporary folder is removed');
    const count = inside(maria, `mariadb --defaults-extra-file=/dev/stdin -N -e "SELECT body FROM shop.notes" <<'SMTEST'
[client]
user=root
password="${PASSWORD.replace(/[\\"]/g, '\\$&')}"
SMTEST`);
    assert.equal(count, 'smtest-row');
  });
});
