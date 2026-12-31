import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, readdirSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { Readable } from 'node:stream';
import { before, after, describe, test } from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { inspectArchive } from '../src/inspect.js';
import { USERS_RESTORE_SH, replaceList, savedUsers } from '../src/mysql-users.js';
import { NOTHING_LEFT } from '../src/restore-retry.js';
import { startApp } from './fixtures/app.js';
import {
  PASSWORD, ROOT, SMALL, TINY, backUp, exec, hex, lit, query, ready, remove, renamed, repack, restore, scratch, start, tag, within,
} from './fixtures/mysql.js';
import { dockerMissing, startSshd } from './fixtures/sshd/container.js';

/** Replaces the first statement of one kind of one account. */
const broken = (user, host, kind) => (text) => {
  const lines = text.split('\n');
  const at = lines.findIndex((line) => line.startsWith(`account h${hex(user)} h${hex(host)} `));
  assert.ok(at >= 0, text);
  const line = lines.findIndex((l, i) => i > at && l.startsWith(`${kind} `));
  lines[line] = `${kind} ${hex('GRANT NONSENSE')}`;
  return lines.join('\n');
};

/** Every command line on this machine while work runs. */
async function watched(work) {
  const seen = new Set();
  let on = true;
  const loop = (async () => {
    while (on) {
      for (const pid of readdirSync('/proc')) {
        if (!/^\d+$/.test(pid)) continue;
        try {
          seen.add(readFileSync(`/proc/${pid}/cmdline`, 'utf8'));
        } catch {
          // Gone already.
        }
      }
      await delay(10);
    }
  })();
  try {
    return { result: await work(), seen: () => [...seen].join('\n') };
  } finally {
    on = false;
    await loop;
  }
}

async function secretsOf(name, password) {
  const hashes = await query(name, "SELECT HEX(authentication_string) FROM mysql.user WHERE User NOT IN ('mariadb.sys') AND authentication_string <> '';", { password });
  return hashes.split('\n').flatMap((h) => {
    const value = Buffer.from(h, 'hex');
    // The hash itself, without the leading star of MariaDB, and as hex.
    return [value.toString('latin1').replace(/^\*/, '').slice(0, 30), h];
  });
}
const clean = (text, secrets) => {
  for (const secret of [PASSWORD, ...secrets]) assert.ok(!text.includes(secret), `a secret shows: ${secret.slice(0, 8)}`);
};

test('the accounts of the server itself never get into the list, and only listed ones can be replaced', () => {
  const line = (user, host, kind = 'user') => `mysql:host account h${hex(user)} h${hex(host)} ${kind}`;
  const users = savedUsers(Buffer.from(['mysql:host scope all', line('App', 'DB.example'), line('root', '%'), line('', 'localhost'),
    line('PUBLIC', ''), line("o'd ü", '%'), line('bad\nname', '%'), 'mysql:other account h41 h25 user', 'garbage'].join('\n')));
  assert.deepEqual(users, {
    'mysql:host': { scope: 'all', accounts: [{ user: 'App', host: 'DB.example', kind: 'user' }, { user: "o'd ü", host: '%', kind: 'user' }] },
  });
  assert.equal(savedUsers(undefined), null);
  const manifest = { databaseUsers: users };
  const ask = (user, host, database = 'mysql:host') => replaceList(manifest, ['mysql:host'], [{ database, user, host }]);
  assert.deepEqual(ask('App', 'db.EXAMPLE'), [{ database: 'mysql:host', user: 'App', host: 'DB.example' }]);
  for (const wrong of [ask('app', 'DB.example'), ask('root', '%'), ask('App', 'DB.example', 'mysql:docker:x'), replaceList(manifest, [], [{ database: 'mysql:host', user: 'App', host: 'db.example' }]), replaceList(null, ['mysql:host'], 'x')]) {
    assert.equal(wrong, null);
  }
});

test('only the system database is left out of a dump, the rest byte for byte', () => {
  const section = (name, body) => `--\n-- Current Database: \`${name}\`\n--\n\nCREATE DATABASE /*!32312 IF NOT EXISTS*/ \`${name}\`;\n\nUSE \`${name}\`;\n${body}\n`;
  const routine = "DELIMITER ;;\nCREATE PROCEDURE p()\nBEGIN\nSELECT '\nUSE `mysql`;\n';\nEND ;;\nDELIMITER ;\n";
  const kept = `-- head\n${section('blog', `INSERT INTO t VALUES ('a\tb\r ü \xff');\n${routine}`)}`;
  const last = section('shop', 'CREATE TABLE u (x int);');
  const views = '--\n-- Current Database: `mysql`\n--\n\nUSE `mysql`;\nCREATE VIEW `user` AS SELECT 1;\n';
  const dump = `${kept}${section('mysql', 'INSERT INTO global_priv VALUES (1);')}${last}${views}`;
  const out = execFileSync('sh', ['-c', `${USERS_RESTORE_SH}\nu_no_system`], { input: dump }).toString();
  assert.ok(!/global_priv|CREATE VIEW|DATABASE [^\n]*`mysql`|Database: `mysql`/.test(out), out);
  // The "--" before a section goes with the section before it.
  assert.equal(out, `${kept}${last}--\n`);
});

const names = Object.fromEntries(['maria', 'mariaTo', 'my', 'myTo', 'old', 'oldTo'].map((n) => [n, `smtest-u${n}-${tag}`]));

// The limit is for the images too, which may have to be pulled.
describe('database users', { skip: dockerMissing, timeout: 600_000 }, () => {
  // Started together: a MySQL server takes long to set itself up.
  let pairs;
  before(() => {
    const pair = (from, to, image, options) =>
      Promise.all([
        start(from, image, ROOT.source, options).then(() => ready(from, ROOT.source)),
        start(to, image, ROOT.target, options).then(() => ready(to, ROOT.target)),
      ]);
    pairs = { maria: pair(names.maria, names.mariaTo, 'mariadb:10.11', SMALL), my: pair(names.my, names.myTo, 'mysql:8.4', TINY) };
    pairs.my.catch(() => {});
  });

  describe('MariaDB 10.11 to a new MariaDB 10.11', () => {
    const [from, to] = [names.maria, names.mariaTo];
    const id = `mysql:docker:${to}`;
    const label = `MySQL in container ${to}`;
    const odd = "o'd `n\\a ü";
    const src = (text, more) => query(from, text, { password: ROOT.source, ...more });
    const dst = (text, more) => query(to, text, { password: ROOT.target, ...more });
    const as = (user, password, text, name = to) => query(name, text, { user, password, tcp: true });
    const order = (more = {}) => ({ mode: 'inplace', databases: [id], ...more });
    const drop = () =>
      dst(`SET sql_mode=''; DROP USER IF EXISTS app@'%', one@'%', rolled@'%', ${lit(odd)}@'%', keep@'%', less@'%', shopper@'%'; DROP ROLE IF EXISTS r1;`);
    let archive, secrets;

    before(async () => {
      await pairs.maria;
      const user = (name, password) => `CREATE USER ${lit(name)}@'%' IDENTIFIED BY ${lit(password)};`;
      await src(`CREATE DATABASE shop; CREATE TABLE shop.notes (id int PRIMARY KEY, body text); INSERT INTO shop.notes VALUES (1, 'kept'), (2, 'also');
        CREATE DATABASE blog; CREATE TABLE blog.posts (id int); INSERT INTO blog.posts VALUES (7);
        CREATE DATABASE \`we\`\`ird db\`; CREATE TABLE \`we\`\`ird db\`.t (id int); INSERT INTO \`we\`\`ird db\`.t VALUES (9);
        ${user('app', PASSWORD)} GRANT ALL ON shop.* TO app@'%';
        ${user('one', 'one pw')} GRANT SELECT ON blog.* TO one@'%'; GRANT SELECT ON \`we\`\`ird db\`.* TO one@'%';
        CREATE ROLE r1; GRANT SELECT ON shop.* TO r1;
        ${user('rolled', 'rolled pw')} GRANT r1 TO rolled@'%'; SET DEFAULT ROLE r1 FOR rolled@'%';
        ${user('shopper', 'shopper pw')} GRANT ALL ON shop.* TO shopper@'%';
        CREATE DEFINER=shopper@'%' PROCEDURE shop.p() SELECT 1;
        GRANT EXECUTE ON PROCEDURE shop.p TO rolled@'%';
        ${user(odd, 'odd pw')} GRANT SELECT (id) ON shop.notes TO ${lit(odd)}@'%';
        GRANT INSERT ON \`sho%\`.* TO ${lit(odd)}@'%';
        ${user('keep', 'keep source')} GRANT SELECT ON shop.* TO keep@'%';
        ${user('less', 'less source')} GRANT SELECT, UPDATE ON shop.* TO less@'%';`);
      await dst(`${user('keep', 'keep target')} GRANT SELECT ON shop.* TO keep@'%'; ${user('less', 'less target')}`);
      secrets = await secretsOf(from, ROOT.source);
    });
    after(() => remove(from, to));

    test('the app logs in with its old password, and root keeps the password of the target', async () => {
      const backup = await watched(() => backUp(['env'], `mysql:docker:${from}`));
      clean(backup.result.log, secrets);
      clean(backup.seen(), secrets);
      archive = backup.result.archive;
      const listed = execFileSync('tar', ['-tvzf', '-'], { input: archive }).toString();
      assert.match(listed, /^-rw------- .* databases\/mysql-docker-\S+\.users$/m);

      const { manifest } = await inspectArchive(Readable.from([archive]));
      const saved = manifest.databaseUsers[`mysql:docker:${from}`];
      assert.equal(saved.scope, 'all');
      assert.deepEqual(saved.accounts.map((a) => a.user).sort(), ['app', 'keep', 'less', odd, 'one', 'r1', 'rolled', 'shopper']);

      const moved = renamed(archive, from, to);
      const run = await watched(() => restore(['env'], moved, order()));
      const { problems, notes, whole, log } = run.result;
      clean(log, secrets);
      clean(run.seen(), secrets);
      assert.deepEqual(problems, [`${label}: The database user 'less'@'%' was already on the server, was kept and lacks rights that the backup has.`], log);
      assert.deepEqual(notes, [`${label}: The database user 'keep'@'%' was already on the server and was kept.`], log);
      assert.deepEqual(whole, ['d 0']);

      assert.equal(await as('app', PASSWORD, 'SELECT body FROM shop.notes ORDER BY id;'), 'kept\nalso');
      assert.equal(await as('one', 'one pw', 'SELECT id FROM blog.posts;'), '7');
      assert.equal(await as('one', 'one pw', 'SELECT id FROM \`we\`\`ird db\`.t;'), '9');
      assert.equal(await as('rolled', 'rolled pw', 'SELECT COUNT(*) FROM shop.notes;'), '2');
      assert.equal(await as(odd, 'odd pw', 'SELECT id FROM shop.notes ORDER BY id;'), '1\n2');
      assert.equal(await as('keep', 'keep target', 'SELECT 1;'), '1');
      assert.equal(await dst('SELECT 1;', { tcp: true }), '1');
      await assert.rejects(query(to, 'SELECT 1;', { password: ROOT.source, tcp: true }), /1045/);
    });

    test('an account that is on the server is replaced when asked', async () => {
      const replaceUsers = ['keep', 'less'].map((user) => ({ database: id, user, host: '%' }));
      const { problems, log } = await restore(['env'], renamed(archive, from, to), order({ replaceUsers }));
      assert.deepEqual(problems, [], log);
      assert.equal(await as('keep', 'keep source', 'SELECT 1;'), '1');
      assert.equal(await as('less', 'less source', 'UPDATE shop.notes SET body = body; SELECT 1;'), '1');
    });

    test('a failed step names the account, and a failed replacement keeps the old one', async () => {
      await dst(`DROP USER app@'%'; ALTER USER keep@'%' IDENTIFIED BY 'keep target';`);
      const missing = await restore(['env'], renamed(archive, from, to, broken('app', '%', 'create')), order());
      assert.deepEqual(missing.problems, [`${label}: The database user 'app'@'%' was not restored (error 1064).`], missing.log);
      clean(missing.log, secrets);

      const replaceUsers = [{ database: id, user: 'keep', host: '%' }];
      const kept = await restore(['env'], renamed(archive, from, to, broken('keep', '%', 'grant')), order({ replaceUsers }));
      assert.ok(kept.problems.includes(`${label}: The database user 'keep'@'%' was not replaced (error 1064). The one on the server was kept.`), kept.log);
      assert.equal(await as('keep', 'keep target', 'SELECT COUNT(*) FROM shop.notes;'), '2');
      await assert.rejects(as('keep', 'keep source', 'SELECT 1;'), /1045/);
    });

    test('a dump of some databases brings only the users of those', async () => {
      const login = { databaseId: `mysql:docker:${from}`, username: 'shopper', password: 'shopper pw' };
      const partial = await backUp(['env'], `mysql:docker:${from}`, [login]);
      const sql = execFileSync('tar', ['-xzOf', '-', `databases/mysql-docker-${from}.sql`], { input: partial.archive }).toString();
      assert.ok(!sql.includes('Database: `blog`'));
      await drop();
      const { problems, log } = await restore(['env'], renamed(partial.archive, from, to), order());
      assert.deepEqual(problems, [], log);
      const users = await dst("SELECT User FROM mysql.user WHERE User NOT IN ('root', 'mariadb.sys', 'healthcheck', 'mysql') ORDER BY BINARY User;");
      assert.deepEqual(users.split('\n').sort(), ['app', 'keep', 'less', odd, 'r1', 'rolled', 'shopper']);
      assert.equal(await as('app', PASSWORD, 'SELECT COUNT(*) FROM shop.notes;'), '2');
    });

    test('a backup from before says that the users have to be made by hand', async () => {
      await drop();
      const old = async (...what) => {
        const { stdout } = await exec('docker', ['exec', '-e', `MYSQL_PWD=${ROOT.source}`, from, 'mariadb-dump', '-uroot', '--single-transaction', '--routines', ...what], { maxBuffer: 1e8, timeout: 60_000 });
        const dir = mkdtempSync(path.join(scratch, 'old-'));
        mkdirSync(path.join(dir, 'databases'));
        writeFileSync(path.join(dir, `databases/mysql-docker-${to}.sql`), stdout);
        return execFileSync('tar', ['-czf', '-', '-C', dir, 'databases'], { maxBuffer: 1e8, timeout: 60_000 });
      };
      const plain = await restore(['env'], await old('--databases', 'shop'), order());
      assert.deepEqual(plain.problems, [`${label}: This backup has no database users. Create them by hand. Databases: shop.`], plain.log);
      const whole = await restore(['env'], await old('--all-databases'), order());
      assert.deepEqual(whole.problems, [`${label}: The database users in this old backup cannot be put back safely. Create them by hand. Databases: blog, shop, we\`ird db.`], whole.log);
      assert.deepEqual(whole.whole, ['d 0']);
      assert.equal(await dst("SELECT COUNT(*) FROM mysql.user WHERE User = 'app';"), '0');
      assert.equal(await dst('SELECT 1;', { tcp: true }), '1');
      await assert.rejects(query(to, 'SELECT 1;', { password: ROOT.source, tcp: true }), /1045/);
    });

    test('a container that the restore makes takes the accounts of the backup', async () => {
      const project = `smtestu${tag}`;
      const box = `${project}-db-1`;
      const dir = mkdtempSync(path.join(scratch, 'compose-'));
      const file = path.join(dir, 'compose.yaml');
      writeFileSync(file, `services:\n  db:\n    image: mariadb:10.11\n    command: ["--innodb-buffer-pool-size=32M"]\n    environment:\n      MARIADB_ROOT_PASSWORD: ${ROOT.target}\n      MARIADB_USER: app\n      MARIADB_PASSWORD: made by the image\n    volumes: [data:/var/lib/mysql]\nvolumes:\n  data: {}\n`);
      const down = () => spawnSync('docker', ['compose', '-p', project, '-f', file, 'down', '-v'], { timeout: 120_000 });
      try {
        const step = { project, service: 'db', text: 'x' };
        const plan = {
          steps: [
            { ...step, kind: 'compose-db', workingDir: dir, files: [file], services: ['db'], wait: [{ kind: 'mysql', service: 'db', name: box }] },
            { ...step, kind: 'database', id: `mysql:docker:${box}` },
          ],
        };
        const smart = { mode: 'smart', databases: [`mysql:docker:${box}`], folders: [], volumes: [], plan, stamp: 'x' };
        const { problems, notes, log } = await restore(['env'], renamed(archive, from, box), smart);
        assert.deepEqual([problems, notes], [[], []], log);
        assert.equal(await as('app', PASSWORD, 'SELECT COUNT(*) FROM shop.notes;', box), '2');
      } finally {
        down();
      }
    });

    // The server itself, not a container: the scripts run inside it.
    test('MySQL on the server: the database user alone saves itself, and root everything', async () => {
      const [on, over] = [['docker', 'exec', '-i', from], ['docker', 'exec', '-i', to]];
      const nobody = ['docker', 'exec', '-i', '-u', 'nobody', from];
      await src(`CREATE DATABASE wordpress; CREATE TABLE wordpress.wp_posts (id int); INSERT INTO wordpress.wp_posts VALUES (5);
        CREATE USER wp_user@localhost IDENTIFIED BY ${lit(PASSWORD)}; GRANT ALL ON wordpress.* TO wp_user@localhost;`);
      const cnf = (name, password) => exec('docker', ['exec', name, 'sh', '-c', 'printf "[client]\\nuser=root\\npassword=%s\\n" "$1" >/root/.my.cnf', 'sh', password], { timeout: 30_000 });
      const login = { databaseId: 'mysql:host', username: 'wp_user', password: PASSWORD };
      const own = await backUp(nobody, 'mysql:host', [login]);
      clean(own.log, secrets);
      await cnf(to, ROOT.target);
      const first = await restore(over, own.archive, { mode: 'inplace', databases: ['mysql:host'] });
      clean(first.log, secrets);
      assert.deepEqual(first.problems, [], first.log);
      assert.deepEqual(first.notes, ["MySQL on the server: This backup holds only the database user that made it, 'wp_user'@'localhost'. Other users are not in it."]);
      const posts = () => query(to, 'SELECT id FROM wordpress.wp_posts;', { user: 'wp_user', password: PASSWORD });
      assert.equal(await posts(), '5');

      await cnf(from, ROOT.source);
      const all = await backUp(on, 'mysql:host');
      await dst('DROP USER wp_user@localhost;');
      const second = await restore(over, all.archive, { mode: 'inplace', databases: ['mysql:host'] });
      clean(second.log, secrets);
      assert.ok(!second.problems.some((p) => p.includes('wp_user')), second.log);
      assert.equal(await posts(), '5');
      for (const name of [from, to]) assert.equal((await exec('docker', ['exec', name, 'ls', '-A', '/var/tmp'], { timeout: 30_000 })).stdout, '');
    });
  });

  /** The app user of a new MySQL: the same test for 8.4 and, shortly, 8.0. */
  async function mysqlMoves(from, to, more) {
    const src = (text) => query(from, text, { password: ROOT.source });
    const dst = (text, how) => query(to, text, { password: ROOT.target, ...how });
    const as = (user, password, text) => query(to, text, { user, password, tcp: true });
    const id = `mysql:docker:${to}`;
    await src(`CREATE DATABASE shop; CREATE TABLE shop.notes (id int PRIMARY KEY); INSERT INTO shop.notes VALUES (1), (2);
      CREATE USER app@'%' IDENTIFIED BY ${lit(PASSWORD)}; GRANT ALL ON shop.* TO app@'%';
      CREATE ROLE r1; GRANT SELECT ON shop.* TO r1;
      CREATE USER rolled@'%' IDENTIFIED BY 'rolled pw' REQUIRE SSL; GRANT r1 TO rolled@'%'; SET DEFAULT ROLE r1 TO rolled@'%';`);
    const secrets = await secretsOf(from, ROOT.source);
    const backup = await watched(() => backUp(['env'], `mysql:docker:${from}`));
    clean(backup.result.log, secrets);
    clean(backup.seen(), secrets);
    const archive = renamed(backup.result.archive, from, to);
    const run = await watched(() => restore(['env'], archive, { mode: 'inplace', databases: [id] }));
    clean(run.result.log, secrets);
    clean(run.seen(), secrets);
    assert.deepEqual(run.result.problems, [], run.result.log);
    assert.equal(await as('app', PASSWORD, 'SELECT id FROM shop.notes ORDER BY id;'), '1\n2');
    assert.equal(await as('rolled', 'rolled pw', 'SELECT COUNT(*) FROM shop.notes;'), '2');
    assert.equal(await dst('SELECT 1;', { tcp: true }), '1');
    await assert.rejects(query(to, 'SELECT 1;', { password: ROOT.source, tcp: true }), /1045/);
    await more?.({ archive, dst, as, id, from });
  }

  describe('MySQL 8', () => {
    test('8.4 to a new 8.4, with a replaced account', async () => {
      await pairs.my;
      await mysqlMoves(names.my, names.myTo, async ({ archive, dst, as, id, from }) => {
        await dst("ALTER USER app@'%' IDENTIFIED BY 'on the target';");
        const kept = await restore(['env'], archive, { mode: 'inplace', databases: [id] });
        assert.deepEqual(kept.problems, [], kept.log);
        assert.equal(await as('app', 'on the target', 'SELECT 1;'), '1');
        const replaceUsers = [{ database: id, user: 'app', host: '%' }];
        const replaced = await restore(['env'], archive, { mode: 'inplace', databases: [id], replaceUsers });
        assert.deepEqual(replaced.problems, [], replaced.log);
        assert.equal(await as('app', PASSWORD, 'SELECT COUNT(*) FROM shop.notes;'), '2');

        // Only the app's own login is left, and MySQL does not show a user its own password hash.
        await query(from, "ALTER USER root@localhost IDENTIFIED BY 'changed'; ALTER USER root@'%' IDENTIFIED BY 'changed';", { password: ROOT.source });
        const login = { databaseId: `mysql:docker:${from}`, username: 'app', password: PASSWORD };
        const own = await backUp(['env'], `mysql:docker:${from}`, [login]);
        const { manifest } = await inspectArchive(Readable.from([own.archive]));
        assert.deepEqual(manifest.databaseUsers[`mysql:docker:${from}`], { scope: 'own', accounts: [{ user: 'app', host: '%', kind: 'own' }] });
        // MySQL 8 writes no database into such a dump, so the list goes beside the dump of before.
        const list = execFileSync('tar', ['-xzOf', '-', `databases/mysql-docker-${from}.users`], { input: own.archive, timeout: 60_000 });
        const mixed = repack(archive, (dir) => writeFileSync(path.join(dir, `mysql-docker-${names.myTo}.users`), list));
        await dst("DROP USER app@'%';");
        const without = await restore(['env'], mixed, { mode: 'inplace', databases: [id] });
        assert.deepEqual(without.problems, [`MySQL in container ${names.myTo}: The database user 'app'@'%' is in this backup without its password. Create it by hand.`], without.log);
        clean(without.log, []);
      });
      remove(names.my, names.myTo);
    });

    test('8.0 to a new 8.0', async () => {
      await Promise.all([
        start(names.old, 'mysql:8.0', ROOT.source, TINY).then(() => ready(names.old, ROOT.source)),
        start(names.oldTo, 'mysql:8.0', ROOT.target, TINY).then(() => ready(names.oldTo, ROOT.target)),
      ]);
      await mysqlMoves(names.old, names.oldTo);
      remove(names.old, names.oldTo);
    });
  });

  describe('through the app', () => {
    let sshd, web, serverId;
    const originals = {};
    const logged = [];
    const sql = (text) => sshd.inside(`echo ${Buffer.from(text).toString('base64')} | base64 -d | mariadb -N`);

    before(async () => {
      for (const name of ['log', 'error', 'warn']) {
        originals[name] = console[name];
        console[name] = (...args) => logged.push(args.join(' '));
      }
      // The image of the tests of database logins.
      sshd = await startSshd([], {
        tag: 'smtest-db-sshd',
        run: `apt-get update && apt-get install -y --no-install-recommends mariadb-server postgresql \\
        && rm -rf /var/lib/apt/lists/* && useradd -r psaadm && useradd -r diradmin`,
      });
      await sshd.inside('service mariadb start >/dev/null && mkdir -p /srv/site && echo page >/srv/site/index');
      await sql(`CREATE DATABASE shop; CREATE TABLE shop.notes (id int);
        CREATE USER app@'%' IDENTIFIED BY ${lit(PASSWORD)}; GRANT ALL ON shop.* TO app@'%';
        CREATE USER lim@localhost IDENTIFIED BY 'lim pw'; GRANT ALL ON shop.* TO lim@localhost; GRANT SELECT ON mysql.* TO lim@localhost;`);
      web = await startApp();
      serverId = web.addServer({ name: 'db box', password: 'smtest-root-pw', port: sshd.port });
    });
    after(() => {
      web?.stop();
      sshd?.remove();
      Object.assign(console, originals);
    });

    async function restored(backup, more = {}) {
      const { id, error } = web.restores.startRestore(serverId, backup.id, { items: { databases: ['mysql:host'] }, mode: 'inplace', ...more });
      assert.equal(error, undefined);
      await within(web.restores.wait(serverId), 'the restore');
      return web.db.prepare('SELECT * FROM restores WHERE id = ?').get(id);
    }

    test('a restore is done when the users are back, and partly done with the name when one is not', async () => {
      web.db
        .prepare('INSERT INTO backup_settings (server_id, selection) VALUES (?, ?)')
        .run(serverId, JSON.stringify({ folders: ['/srv/site'], volumes: [], databases: ['mysql:host'] }));
      const started = web.backups.startBackup(serverId);
      await within(web.backups.wait(serverId), 'the backup');
      const backup = web.db.prepare('SELECT * FROM backups WHERE id = ?').get(started.id);
      assert.deepEqual([backup.state, backup.problems], ['done', null], backup.error);
      assert.deepEqual(JSON.parse(backup.manifest).databaseUsers['mysql:host'].accounts.map((a) => a.user), ['app', 'lim']);

      assert.deepEqual(web.restores.startRestore(serverId, backup.id, {
        items: { databases: ['mysql:host'] }, mode: 'inplace', replaceUsers: [{ database: 'mysql:host', user: 'root', host: 'localhost' }],
      }), { error: 'An item in the form is not in this backup. Reload the page and try again.' });

      await sql("DROP USER app@'%';");
      const good = await restored(backup);
      assert.deepEqual([good.state, good.problems, good.error], ['done', null, null]);
      assert.equal(await query(sshd.name, 'SELECT COUNT(*) FROM shop.notes;', { user: 'app', password: PASSWORD, tcp: true }), '0');

      // This login may read the accounts, but not make one.
      web.app.locals.logins.save(serverId, 'mysql:host', { username: 'lim', password: 'lim pw' });
      await sql("DROP USER app@'%';");
      const bad = await restored(backup, { replaceUsers: [{ database: 'mysql:host', user: 'app', host: '%' }] });
      assert.equal(bad.state, 'partial', bad.error);
      assert.equal(bad.problems, "MySQL on the server: The database user 'app'@'%' was not restored (error 1227).");
      assert.deepEqual(JSON.parse(bad.items).replaceUsers, [{ database: 'mysql:host', user: 'app', host: '%' }]);
      assert.equal(web.restores.retryOf(bad.id).error, NOTHING_LEFT);

      const stored = JSON.stringify(['backups', 'restores'].map((table) => web.db.prepare(`SELECT * FROM ${table}`).all()));
      const hashes = (await sql("SELECT SUBSTR(authentication_string, 2) FROM mysql.user WHERE User = 'lim';")).trim();
      for (const secret of [PASSWORD, 'lim pw', hashes]) assert.ok(!stored.includes(secret) && !logged.join('\n').includes(secret));
    });
  });
});
