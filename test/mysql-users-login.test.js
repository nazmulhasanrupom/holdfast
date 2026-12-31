// The logins of a backup and a restore of MySQL and MariaDB: the saved login's own user, a login
// that may not read everything, and scripts that stay short enough for a server to run.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { writeFileSync } from 'node:fs';
import path from 'node:path';
import { before, describe, test } from 'node:test';
import { checkSelection } from '../src/backup.js';
import { backupScript, newBackupMarker, testScript } from '../src/backup-script.js';
import { loginData } from '../src/db-logins.js';
import { planItems, planRestore } from '../src/restore-plan.js';
import { applyScript, liveScript, parseLive, verifyScript } from '../src/restore-script.js';
import { asRoot, shellQuote, tooLong } from '../src/ssh.js';
import {
  PASSWORD, ROOT, SMALL, TINY, backUp, exec, lit, query, ready, remove, renamed, repack, restore, said, sh, start, tag,
} from './fixtures/mysql.js';
import { dockerMissing } from './fixtures/sshd/container.js';

test('the longest list of folders gives scripts that a server can still run', () => {
  const lists = {
    long: (i) => `/srv/d${String(i).padStart(3, '0')}/${'a'.repeat(580)}`,
    quotes: (i) => `/srv/d${i}/${"'".repeat(30)}`,
    many: (i) => `/srv/d${i}`,
  };
  for (const [kind, make] of Object.entries(lists)) {
    const folders = [];
    let quoted = 0;
    for (let i = 0; i < 100; i += 1) {
      quoted += shellQuote(shellQuote(make(i))).length;
      if (quoted > 60_000) break;
      folders.push(make(i));
    }
    const boxes = ['a', 'b', 'c'].map((x) => `project-database-${x}-1`);
    const databases = ['mysql:host', ...boxes.map((box) => `mysql:docker:${box}`), 'postgres:host'];
    const candidates = { volumes: [], databases: databases.map((id) => ({ id })) };
    assert.equal(checkSelection({ folders, databases }, candidates).error, undefined, kind);

    const items = folders.map((name) => ({ name, path: name }));
    const marker = newBackupMarker();
    const dir = '/var/tmp/server-manager.abcdefgh';
    const password = 'p'.repeat(200);
    const plan = planRestore(null, { folders: items, databases }, null);
    const scripts = {
      backup: backupScript({ folders, databases }, marker, { logins: true, safety: true }),
      verify: verifyScript(dir, 1, { folders: items, databases }, marker),
      'by hand': applyScript(dir, { mode: 'inplace', folders: items, databases, logins: true, safety: true }, marker),
      smart: applyScript(dir, { mode: 'smart', plan, ...planItems(plan), logins: true, safety: true, stamp: 's' }, marker),
    };
    for (const [name, script] of Object.entries(scripts)) {
      const built = asRoot('password', script, password);
      assert.ok(!tooLong(built) && Buffer.byteLength(built.command) < 131_072, `${kind} ${name} ${built.command.length}`);
    }
  }
  assert.ok(tooLong(asRoot('root', 'x'.repeat(131_072))));
});

const names = Object.fromEntries(
  ['from', 'to', 'eleven', 'my', 'old'].map((n) => [n, `smtest-l${n}-${tag}`]),
);
const lines = (text) => text.split('\n').filter(Boolean);
const sqlOf = (archive, name) =>
  execFileSync('tar', ['-xzOf', '-', `databases/${name}.sql`], { input: archive, maxBuffer: 1e8, timeout: 60_000 }).toString();
const login = (databaseId, username, password) => ({ databaseId, username, password });

/** Two databases for a login that may not read everything, and a login that may read none. */
const LIMITED = `CREATE DATABASE shop; CREATE TABLE shop.notes (id int PRIMARY KEY); INSERT INTO shop.notes VALUES (1), (2);
  CREATE DATABASE \`-odd db\`; CREATE TABLE \`-odd db\`.t (id int); INSERT INTO \`-odd db\`.t VALUES (3);
  CREATE DATABASE blog; CREATE TABLE blog.posts (id int); INSERT INTO blog.posts VALUES (7);
  CREATE USER lim@'%' IDENTIFIED BY ${lit(PASSWORD)}; GRANT ALL ON shop.* TO lim@'%'; GRANT ALL ON \`-odd db\`.* TO lim@'%';
  CREATE USER none@'%' IDENTIFIED BY 'none pw';`;
const HELD = ['-odd db', 'shop'];
const held = (sql) => [...new Set(lines(sql).flatMap((line) => /^USE `(.*)`;$/.exec(line)?.[1] ?? []))].sort();

/** The dump of the limited login holds its databases, and they come back. */
async function limited(name, command = ['env'], id = `mysql:docker:${name}`) {
  const member = id.replaceAll(':', '-');
  const root = (text) => query(name, text, { password: ROOT.source });
  const own = await backUp(command, id, [login(id, 'lim', PASSWORD)]);
  const sql = sqlOf(own.archive, member);
  assert.deepEqual(held(sql), HELD, own.log);
  assert.match(sql, /CREATE TABLE `notes`/);

  const none = await backUp(command, id, [login(id, 'none', 'none pw')], { fails: true });
  const where = id === 'mysql:host' ? 'MySQL on the server' : `MySQL in container ${name}`;
  assert.deepEqual(none.problems, [
    `Database dump failed (${where}): This login sees no database. Add a database login that may read them.`,
    'Nothing could be backed up.',
  ], none.log);

  if (id === 'mysql:host') return;
  await root('DROP DATABASE shop; DROP DATABASE `-odd db`;');
  const back = await restore(command, own.archive, { mode: 'inplace', databases: [id] });
  assert.deepEqual(back.problems.filter((p) => !p.includes('database users')), [], back.log);
  assert.equal(await root('SELECT id FROM shop.notes ORDER BY id; SELECT id FROM `-odd db`.t;'), '1\n2\n3');
}

describe('database users and logins', { skip: dockerMissing, timeout: 600_000 }, () => {
  // Started together: a server takes long to set itself up.
  const servers = {};
  before(() => {
    const server = (key, image, password, options, env) => {
      servers[key] = start(names[key], image, password, options, env).then(() => ready(names[key], password));
      servers[key].catch(() => {});
    };
    server('from', 'mariadb:10.11', ROOT.source, SMALL);
    server('to', 'mariadb:10.11', ROOT.target, SMALL);
    server('eleven', 'mariadb:11', ROOT.source, SMALL);
    server('my', 'mysql:8.4', ROOT.source, TINY, ['MYSQL_USER=owner', 'MYSQL_PASSWORD=owner pw', 'MYSQL_DATABASE=owned']);
    server('old', 'mysql:8.0', ROOT.source, TINY);
  });

  describe('the user of the saved login', () => {
    const [from, to] = [names.from, names.to];
    const id = `mysql:docker:${to}`;
    const label = `MySQL in container ${to}`;
    const dst = (text) => query(to, text, { password: ROOT.target });
    const wp = (password) => query(to, 'SELECT id FROM wordpress.wp_posts;', { user: 'wp_user', password });
    const order = (more = {}) => ({ mode: 'inplace', databases: [id], ...more });
    const kept = (host) => `${label}: The database user 'wp_user'@'${host}' was already on the server and was kept.`;
    let archive;

    before(async () => {
      await Promise.all([servers.from, servers.to]);
      await query(from, `CREATE DATABASE wordpress; CREATE TABLE wordpress.wp_posts (id int); INSERT INTO wordpress.wp_posts VALUES (5);
        CREATE USER wp_user@localhost IDENTIFIED BY ${lit(PASSWORD)}; GRANT ALL ON wordpress.* TO wp_user@localhost;
        CREATE USER wp_user@'%' IDENTIFIED BY 'any host'; GRANT SELECT ON wordpress.* TO wp_user@'%';`, { password: ROOT.source });
      archive = renamed((await backUp(['env'], `mysql:docker:${from}`)).archive, from, to);
    });

    test('is made when it is missing, and can log in', async () => {
      const { problems, notes, log } = await restore(['env'], archive, order(), [login(id, 'wp_user', PASSWORD)]);
      assert.deepEqual([problems, notes], [[], []], log);
      assert.equal(await wp(PASSWORD), '5');
    });

    test('is kept when it is there, even when ticked', async () => {
      await dst("ALTER USER wp_user@localhost IDENTIFIED BY 'on the target';");
      const replaceUsers = ['localhost', '%'].map((host) => ({ database: id, user: 'wp_user', host }));
      const { problems, notes, log } = await restore(['env'], archive, order({ replaceUsers }), [login(id, 'wp_user', PASSWORD)]);
      assert.deepEqual(problems, [], log);
      assert.deepEqual(notes.sort(), [kept('%'), kept('localhost')], log);
      assert.equal(await wp('on the target'), '5');
    });

    test('is not made for another host while the restore logs in with that name', async () => {
      await dst("DROP USER wp_user@localhost; GRANT ALL ON wordpress.* TO wp_user@'%';");
      const { problems, notes, log } = await restore(['env'], archive, order(), [login(id, 'wp_user', 'any host')]);
      assert.deepEqual(problems, [`${label}: The database user 'wp_user'@'localhost' was not restored: the restore logs in with this user name.`], log);
      assert.deepEqual(notes, [kept('%')], log);
      assert.equal(await dst("SELECT COUNT(*) FROM mysql.user WHERE User = 'wp_user';"), '1');
    });

    test('a dump with no database in it is never a good restore', async () => {
      const empty = repack(archive, (dir) => writeFileSync(path.join(dir, `mysql-docker-${to}.sql`), '-- MariaDB dump\n'));
      const { problems, whole, log } = await restore(['env'], empty, order());
      assert.deepEqual(problems, [`Database not restored, no database was found in the backup: ${label}`], log);
      assert.deepEqual(whole, []);
      remove(to);
    });

    test('the look at the target reads the user names, with the saved login on stdin', async () => {
      const box = `mysql:docker:${from}`;
      const gone = `mysql:docker:smtest-lnone-${tag}`;
      const marker = newBackupMarker();
      const databases = [box, gone];
      const script = liveScript(marker, { databases, logins: true });
      assert.ok(!script.includes(PASSWORD) && !script.includes('authentication_string'), script);
      const { out, log } = await sh(['env'], script, loginData(marker, [login(box, 'wp_user', PASSWORD)]));
      const live = parseLive(out.toString(), marker, 'root', databases);
      assert.ok(live, log);
      assert.deepEqual(Object.keys(live.dbUsers), [box], out.toString());
      const found = live.dbUsers[box].filter((u) => u.user === 'wp_user').map((u) => u.host).sort();
      assert.deepEqual(found, ['%', 'localhost']);
      assert.equal(parseLive(out.toString(), marker, 'root').dbUsers, undefined);
    });

    test('the backup check says when only the login’s own user can be read', async () => {
      const nobody = ['docker', 'exec', '-i', '-u', 'nobody', from];
      const check = async (command) => {
        const marker = newBackupMarker();
        const data = loginData(marker, [login('mysql:host', 'wp_user', PASSWORD)]);
        const { log } = await sh(command, testScript('mysql:host', marker, { login: true }), data);
        assert.ok(!log.includes(PASSWORD), log);
        return [said(log, marker, 'own'), said(log, marker, 'tested')];
      };
      const hex = (text) => `h${Buffer.from(text).toString('hex').toUpperCase()}`;
      assert.deepEqual(await check(nobody), [[`${hex('wp_user')} ${hex('localhost')}`], ['0 saved']]);
      await exec('docker', ['exec', from, 'sh', '-c', 'printf "[client]\\nuser=root\\npassword=%s\\n" "$1" >/root/.my.cnf', 'sh', ROOT.source], { timeout: 30_000 });
      assert.deepEqual(await check(['docker', 'exec', '-i', from]), [[], ['0 saved']]);
      remove(from);
    });
  });

  describe('a login that may not read everything', () => {
    test('MariaDB 11', async () => {
      await servers.eleven;
      await query(names.eleven, LIMITED, { password: ROOT.source });
      await limited(names.eleven);
      remove(names.eleven);
    });

    test('MySQL 8.0', async () => {
      await servers.old;
      await query(names.old, LIMITED, { password: ROOT.source });
      await limited(names.old);
      remove(names.old);
    });

    test('MySQL 8.4: the saved login, on the server, and the user of the container', async () => {
      const name = names.my;
      const root = (text) => query(name, text, { password: ROOT.source });
      await servers.my;
      await root(LIMITED);
      await limited(name);
      // On the server itself.
      await limited(name, ['docker', 'exec', '-i', '-u', 'nobody', name], 'mysql:host');

      // Root's password changed by hand: the user that the image made is left.
      await root(`CREATE DATABASE extra; CREATE TABLE extra.t (id int); GRANT ALL ON extra.* TO owner@'%';
        ALTER USER root@'%' IDENTIFIED BY 'changed'; ALTER USER root@localhost IDENTIFIED BY 'changed';`);
      const own = await backUp(['env'], `mysql:docker:${name}`);
      assert.deepEqual(held(sqlOf(own.archive, `mysql-docker-${name}`)), ['extra', 'owned'], own.log);
      remove(name);
    });
  });
});
