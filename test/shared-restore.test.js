import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { after, before, describe, test } from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import ssh2 from 'ssh2';
import { discover } from '../src/discovery.js';
import { planRestore } from '../src/restore-plan.js';
import { DEFINER_AWK, movableSites } from '../src/restore-sites.js';
import { startApp } from './fixtures/app.js';
import { dockerMissing, startSshd } from './fixtures/sshd/container.js';

// Every character that could break a shell, PHP or an option file.
const PASSWORD = `zq9 w'q"u\\o#t$e ;x`;
const COPY = `jx4 '"\\\\#$; co'py\\`;
const php = (text) => `'${text.replace(/['\\]/g, '\\$&')}'`;
const sqlText = (text) => `'${text.replace(/\\/g, '\\\\').replace(/'/g, "\\'")}'`;

// Row data that looks like the lines which are rewritten.
const TRAP = [
  'DELIMITER ;;',
  'CREATE DEFINER=`root`@`localhost` PROCEDURE `x`()',
  '/*!50003 CREATE*/ /*!50017 DEFINER=`root`@`localhost`*/ /*!50003 TRIGGER t',
  '/*!50013 DEFINER=`root`@`localhost` SQL SECURITY DEFINER */',
  '-- Dump completed',
].join('\n');

test('a plan on shared hosting holds the sites only', () => {
  const manifest = { sites: [{ name: 'shop', folder: '/h/www/shop/public_html' }, { name: 'bad name', folder: '/x' }] };
  const contents = {
    folders: [{ name: '/h/www/shop/public_html', path: '/h/www/shop/public_html' }, { name: '/etc', path: '/etc' }],
    volumes: [{ name: 'v', path: null }],
    databases: ['mysql:site:shop', 'mysql:host'],
  };
  const plan = planRestore(manifest, contents, { access: 'none', docker: false }, { shared: true });
  assert.deepEqual(plan.steps.map((s) => s.kind), ['folders', 'database']);
  assert.deepEqual(plan.warnings, []);
  assert.match(plan.notes.join(), /not part of a site: \/etc, v, mysql:host/);
  assert.deepEqual(movableSites(manifest, contents), [
    { name: 'shop', folder: '/h/www/shop/public_html', at: '/h/www/shop/public_html', database: true },
  ]);
  assert.deepEqual(movableSites(null, contents), []);
});

test('the lines that need an administrator are left out at import, and only those', { skip: spawnSync('awk', ['BEGIN {}']).status !== 0 }, () => {
  const kept = [
    "INSERT INTO `t` VALUES ('SET @@GLOBAL.GTID_PURGED=1;\\nSET @@SESSION.SQL_LOG_BIN= 0;');",
    'DELIMITER ;;',
    "/*!50003 SET sql_mode              = 'STRICT_TRANS_TABLES' */ ;;",
    'SET @@SESSION.SQL_LOG_BIN= 0;',
    'DELIMITER ;',
  ];
  const dump = [
    'SET @MYSQLDUMP_TEMP_LOG_BIN = @@SESSION.SQL_LOG_BIN;',
    'SET @@SESSION.SQL_LOG_BIN= 0;',
    "SET @@GLOBAL.GTID_PURGED=/*!80000 '+'*/ 'aaaa:1-5,",
    "bbbb:1-3';",
    kept[0],
    kept[1],
    "/*!50003 SET sql_mode              = 'STRICT_TRANS_TABLES,NO_AUTO_CREATE_USER' */ ;;",
    ...kept.slice(3),
    'SET @@SESSION.SQL_LOG_BIN = @MYSQLDUMP_TEMP_LOG_BIN;',
  ].join('\n');
  const out = execFileSync('awk', [DEFINER_AWK], { input: `${dump}\n`, env: { ...process.env, ME: 'u@%' }, encoding: 'utf8' });
  assert.equal(out, `${kept.join('\n')}\n`);
});

describe('restoring sites of shared hosting', { skip: dockerMissing }, () => {
  const MYSQL = 'mysql:8.4';
  const tag = randomBytes(4).toString('hex');
  const network = `smtest-srestore-net-${tag}`;
  const maria = `smtest-srestore-db-${tag}`;
  const home = '/home/customer';
  const www = `${home}/www`;
  const root = (site) => `${www}/${site}.example.com/public_html`;
  const SHOP = 'mysql:site:shop-example-com';
  const logged = [];
  const originals = {};
  const dir = mkdtempSync(path.join(tmpdir(), 'sm-srestore-'));
  let sshd, web, id, keys, backup;

  const remove = () => {
    spawnSync('docker', ['rm', '-f', '-v', maria], { timeout: 60_000 });
    spawnSync('docker', ['network', 'rm', network], { timeout: 60_000 });
  };
  const sql = (text) =>
    execFileSync('docker', ['exec', '-i', maria, 'mariadb', '-uroot', '-psmtest-root', '-N', '--raw'], { input: text, encoding: 'utf8' });
  const one = (text) => sql(text).replace(/\n$/, '');
  const file = (name, content, mode = '644') =>
    sshd.inside(`mkdir -p "$(dirname ${name})" && printf '%s' '${Buffer.from(content).toString('base64')}' | base64 -d >${name} && chmod ${mode} ${name} && chown -R customer: ${home}`);
  const read = async (name) => Buffer.from(await sshd.inside(`base64 ${name}`), 'base64').toString();
  const wordpress = (name, user, password, prefix = 'wp_') => `<?php
// define('DB_NAME', 'old_db');
/* define('DB_PASSWORD', 'old-password'); */
define( 'DB_NAME', "${name}" );define('DB_USER',"${user}");
define('DB_PASSWORD', ${password});   # keep
define('DB_HOST', 'db:3306');
define('DB_PASSWORD', 'second');
$table_prefix = '${prefix}';
require_once ABSPATH . 'wp-settings.php';
`;
  /** What PHP itself reads from a wp-config.php. */
  async function constants(name) {
    const code = 'define("ABSPATH", "/tmp/stub/"); include $argv[1]; echo json_encode([DB_NAME, DB_USER, DB_PASSWORD, DB_HOST]);';
    return JSON.parse(await sshd.inside(`mkdir -p /tmp/stub && touch /tmp/stub/wp-settings.php && php -d error_reporting=0 -r '${code}' ${name}`));
  }

  before(async () => {
    for (const name of ['log', 'error', 'warn']) {
      originals[name] = console[name];
      console[name] = (...args) => logged.push(args.join(' '));
    }
    process.on('exit', remove);
    execFileSync('docker', ['network', 'create', network], { timeout: 60_000 });
    execFileSync('docker', ['run', '-d', '--name', maria, '--network', network, '--network-alias', 'db',
      '-e', 'MARIADB_ROOT_PASSWORD=smtest-root', 'mariadb:11'], { timeout: 540_000 });
    sshd = await startSshd(['--network', network], {
      tag: 'smtest-shared-restore-sshd',
      run: `apt-get update && apt-get install -y --no-install-recommends mariadb-client php-cli libncurses6 \\
        && rm -rf /var/lib/apt/lists/* && useradd -m -d /home/customer -s /bin/sh customer`,
      // The real clients of MySQL 8. They are used only where a test puts them in the path.
      more: `COPY --from=${MYSQL} /usr/bin/mysql /usr/bin/mysqldump /opt/mysql8/`,
    });
    for (let i = 0; ; i += 1) {
      try {
        execFileSync('docker', ['exec', maria, 'mariadb', '-h127.0.0.1', '-uroot', '-psmtest-root', '-e', 'select 1'], { stdio: 'pipe' });
        break;
      } catch (error) {
        if (i > 200) throw error;
        await delay(300);
      }
    }
    for (const [name, user, password] of [['shop_db', 'shop', PASSWORD], ['copy_db', 'copy', COPY], ['typed_db', 'typed', COPY]]) {
      sql(`CREATE DATABASE ${name}; CREATE USER ${user}@'%' IDENTIFIED BY ${sqlText(password)};
        GRANT SELECT, INSERT, UPDATE, DELETE, CREATE, DROP, ALTER, INDEX, TRIGGER, CREATE VIEW, SHOW VIEW,
          LOCK TABLES, REFERENCES, CREATE ROUTINE, ALTER ROUTINE ON ${name}.* TO ${user}@'%';`);
    }
    // The trigger and the view belong to root, as after a move made by the host.
    sql(`USE shop_db; CREATE TABLE notes (body text); INSERT INTO notes VALUES ('smtest-first'), (${sqlText(TRAP)});
      CREATE TRIGGER stamp BEFORE INSERT ON notes FOR EACH ROW SET NEW.body = NEW.body;
      CREATE VIEW seen AS SELECT body FROM notes;
      CREATE PROCEDURE count_notes() SELECT COUNT(*) FROM notes;
      GRANT SHOW CREATE ROUTINE ON shop_db.* TO shop@'%';
      USE copy_db; CREATE TABLE other_options (v int); INSERT INTO other_options VALUES (7);`);

    keys = ssh2.utils.generateKeyPairSync('ed25519');
    await file(`${home}/.ssh/authorized_keys`, `${keys.public}\n`);
    await file(`${root('shop')}/wp-config.php`, wordpress('shop_db', 'shop', php(PASSWORD)), '640');
    await file(`${root('shop')}/index.php`, 'smtest-shop-page');
    await file(`${root('shop')}/wp-content/theme.css`, 'smtest-theme');
    await file(`${root('copy')}/wp-config.php`, wordpress('copy_db', 'copy', php(COPY), 'other_'), '600');
    await file(`${root('copy')}/keep.txt`, 'smtest-keep');

    web = await startApp();
    id = addSite(web, 'siteground');
    await discover({ db: web.db, crypto: web.crypto }, id);
    web.db.prepare('INSERT OR REPLACE INTO backup_settings (server_id, selection) VALUES (?, ?)')
      .run(id, JSON.stringify({ folders: [root('shop')], volumes: [], databases: [SHOP] }));
    const { id: made, error } = web.backups.startBackup(id);
    assert.equal(error, undefined);
    await web.backups.wait(id);
    backup = web.db.prepare('SELECT * FROM backups WHERE id = ?').get(made);
    assert.deepEqual([backup.state, backup.problems, backup.error], ['done', null, null]);
  });

  after(() => {
    web?.stop();
    sshd?.remove();
    remove();
    rmSync(dir, { recursive: true, force: true });
    process.removeListener('exit', remove);
    Object.assign(console, originals);
  });

  function addSite(app, name) {
    const secret = app.crypto.encrypt(JSON.stringify({ privateKey: keys.private }));
    return Number(app.db
      .prepare(`INSERT INTO servers (name, host, port, username, auth_type, secret_enc, created_at)
        VALUES (?, '127.0.0.1', ?, 'customer', 'key', ?, 0)`)
      .run(name, sshd.port, secret).lastInsertRowid);
  }

  async function restore(options, app = web, server = id, from = backup) {
    const { id: job, error } = app.restores.startRestore(server, from.id, options);
    assert.equal(error, undefined);
    await app.restores.wait(server);
    return app.db.prepare('SELECT * FROM restores WHERE id = ?').get(job);
  }
  const both = { items: { folders: [root('shop')], databases: [SHOP] }, mode: 'inplace' };
  const move = (folder, more = {}, safety = true) => ({
    mode: 'move',
    safety,
    move: { source: 'shop-example-com', folder, login: null, ...more },
  });
  const rows = () => one('SELECT body FROM shop_db.notes ORDER BY body');
  const noTemp = async () => {
    const left = () => sshd.inside(`ls -A /var/tmp; ls -A ${home} | grep server-manager || true; find ${www} -name '.wp-config*'`);
    for (let i = 0; i < 100 && (await left()).trim(); i += 1) await delay(200);
    assert.equal((await left()).trim(), '');
  };
  const secrets = (text) => {
    for (const part of ['zq9', 'jx4']) {
      assert.ok(!text.includes(part), `a password shows: ${text.slice(text.indexOf(part) - 200, text.indexOf(part) + 50)}`);
    }
  };
  const undo = (row, app = web) => {
    const saved = app.db.prepare('SELECT * FROM backups WHERE id = ?').get(row.safety_backup_id);
    return restore({ mode: 'smart', from: saved.server_id }, app, saved.server_id, saved);
  };

  test('to the same place: files and tables come back, other tables stay, and it can be undone', async () => {
    const before = rows();
    await sshd.inside(`echo changed >${root('shop')}/index.php`);
    sql("DELETE FROM shop_db.notes WHERE body = 'smtest-first'; CREATE TABLE shop_db.extra (v int);");
    const changed = rows();
    const done = await restore({ ...both, safety: true });
    assert.deepEqual([done.state, done.error, done.problems], ['done', null, null], done.notes);
    assert.deepEqual(JSON.parse(done.finished), { folders: [root('shop')], volumes: [], databases: [SHOP] });
    assert.equal(await read(`${root('shop')}/index.php`), 'smtest-shop-page');
    assert.equal(rows(), before);
    assert.ok(before.includes(TRAP), before);
    assert.match(done.notes, /not in the backup stayed: 1 \(extra\)/);
    assert.match(done.notes, /belonged to another database user/);
    assert.equal(one("SELECT DEFINER FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA = 'shop_db'"), 'shop@%');
    assert.equal(one("SELECT DEFINER FROM information_schema.VIEWS WHERE TABLE_SCHEMA = 'shop_db'"), 'shop@%');
    assert.equal(one("SELECT DEFINER FROM information_schema.ROUTINES WHERE ROUTINE_SCHEMA = 'shop_db'"), 'shop@%');
    secrets(JSON.stringify(done) + logged.join('\n'));
    await noTemp();

    const back = await undo(done);
    assert.deepEqual([back.state, back.error, back.problems], ['done', null, null], back.notes);
    assert.equal(await read(`${root('shop')}/index.php`), 'changed\n');
    assert.equal(rows(), changed);
    await noTemp();
    await restore(both);
  });

  test('a login that does not work changes no file', async () => {
    sql("ALTER USER shop@'%' IDENTIFIED BY 'gone';");
    await sshd.inside(`echo mine >${root('shop')}/index.php`);
    try {
      const failed = await restore(both);
      assert.equal(failed.state, 'failed');
      assert.match(failed.error, /cannot be restored: The database refused the login\..*Nothing was changed/);
      assert.equal(await read(`${root('shop')}/index.php`), 'mine\n');
      secrets(JSON.stringify(failed));
    } finally {
      sql(`ALTER USER shop@'%' IDENTIFIED BY ${sqlText(PASSWORD)};`);
    }
    await noTemp();
  });

  test('a wrong password in the wp-config.php of the server is mended by the one in the backup', async () => {
    await file(`${root('shop')}/wp-config.php`, wordpress('shop_db', 'shop', "'not it'"), '640');
    const done = await restore(both);
    assert.deepEqual([done.state, done.error, done.problems], ['done', null, null]);
    assert.deepEqual(await constants(`${root('shop')}/wp-config.php`), ['shop_db', 'shop', PASSWORD, 'db:3306']);
    await noTemp();
  });

  test('the login from before is used when the restored one does not work, and it is said', async () => {
    sql(`CREATE USER later@'%' IDENTIFIED BY 'smtest-later'; GRANT ALL ON shop_db.* TO later@'%';
      ALTER USER shop@'%' IDENTIFIED BY 'gone';`);
    await file(`${root('shop')}/wp-config.php`, wordpress('shop_db', 'later', "'smtest-later'"), '640');
    try {
      const done = await restore(both);
      assert.deepEqual([done.state, done.error, done.problems], ['done', null, null]);
      assert.match(done.notes, /define\('DB_USER', 'later'\); define\('DB_HOST', 'db:?/);
      assert.ok(!done.notes.includes('smtest-later'));
    } finally {
      sql(`ALTER USER shop@'%' IDENTIFIED BY ${sqlText(PASSWORD)}; DROP USER later@'%';`);
      await file(`${root('shop')}/wp-config.php`, wordpress('shop_db', 'shop', php(PASSWORD)), '640');
    }
    await noTemp();
  });

  /** Runs work while the dump in the archive of the backup is another one. */
  async function withDump(change, work) {
    const archive = web.backups.filePath(id, backup.id);
    const whole = readFileSync(archive);
    const unpacked = mkdtempSync(path.join(dir, 'dump-'));
    const names = execFileSync('tar', ['-tzf', archive], { encoding: 'utf8' }).trim().split('\n');
    execFileSync('tar', ['-xzf', archive, '-C', unpacked]);
    const dump = path.join(unpacked, 'databases/mysql-site-shop-example-com.sql');
    writeFileSync(dump, change(readFileSync(dump, 'utf8')));
    writeFileSync(path.join(dir, 'names'), `${names.join('\n')}\n`);
    execFileSync('tar', ['-czf', archive, '-C', unpacked, '--no-recursion', '-T', path.join(dir, 'names')]);
    web.db.prepare('UPDATE backups SET size = ? WHERE id = ?').run(statSync(archive).size, backup.id);
    try {
      await work();
    } finally {
      writeFileSync(archive, whole);
      web.db.prepare('UPDATE backups SET size = ? WHERE id = ?').run(backup.size, backup.id);
    }
  }
  // The last one: the text of the trap row holds the same words.
  const cut = (dump) => dump.slice(0, dump.lastIndexOf('-- Dump completed on'));

  test('a database copy that was cut off is not imported', async () => {
    await withDump(cut, async () => {
      await sshd.inside(`echo mine >${root('shop')}/index.php`);
      const before = rows();
      const failed = await restore(both);
      assert.equal(failed.state, 'failed');
      assert.match(failed.error, /is not complete.*Nothing was changed/);
      assert.equal(await read(`${root('shop')}/index.php`), 'mine\n');
      assert.equal(rows(), before);
    });
    await noTemp();
  });

  test('the import stops at the first error, says so, and the safety backup undoes it', async () => {
    const before = rows();
    const bad = 'CREATE TABLE later (t text) COLLATE=smtest_no_such_ci;\nDROP TABLE IF EXISTS `notes`;\n';
    await withDump((dump) => dump.replace(/^DROP TABLE IF EXISTS `notes`;$/m, (line) => `${bad}${line}`), async () => {
      const failed = await restore({ ...both, safety: true });
      assert.equal(failed.state, 'partial', failed.error);
      // The files are whole, the database is not: a retry takes only the database.
      assert.deepEqual(JSON.parse(failed.finished), { folders: [root('shop')], volumes: [], databases: [] });
      assert.match(failed.problems, /Unknown collation: 'smtest_no_such_ci'/);
      assert.match(failed.problems, /stopped at the first error.*safety backup can undo it/);
      // What comes after the error was not run.
      assert.equal(rows(), before);
      const back = await undo(failed);
      assert.equal(back.state, 'done', back.problems ?? back.error);
    });
    await noTemp();
  });

  test('when /var/tmp cannot be used, a restore uses a folder in the home folder', async () => {
    await sshd.inside('chmod 755 /var/tmp');
    try {
      await sshd.inside(`echo mine >${root('shop')}/index.php`);
      const done = await restore({ ...both, safety: true });
      assert.deepEqual([done.state, done.error, done.problems], ['done', null, null], done.notes);
      assert.equal(await read(`${root('shop')}/index.php`), 'smtest-shop-page');
      await noTemp();
    } finally {
      await sshd.inside('chmod 1777 /var/tmp');
    }
  });

  test('a move as root gives the files to the owner of the target folder', async () => {
    await sshd.inside(`mkdir -p /root/.ssh /var/www/shop && cp ${home}/.ssh/authorized_keys /root/.ssh/ && chmod 700 /root/.ssh &&
      chmod 600 /root/.ssh/authorized_keys && chown -R root: /root/.ssh && chown customer: /var/www/shop`);
    const server = addSite(web, 'rooted');
    web.db.prepare("UPDATE servers SET username = 'root' WHERE id = ?").run(server);
    const login = { database: 'typed_db', host: 'db:3306', username: 'typed', password: COPY };
    const { id: job, error } = web.restores.startRestore(server, backup.id, { ...move('/var/www/shop', { login }), from: id });
    assert.equal(error, undefined);
    await web.restores.wait(server);
    const done = web.db.prepare('SELECT * FROM restores WHERE id = ?').get(job);
    assert.deepEqual([done.state, done.error, done.problems], ['done', null, null], done.notes);
    const owners = await sshd.inside("cd /var/www/shop && stat -c '%U' index.php wp-content wp-content/theme.css wp-config.php");
    assert.deepEqual(owners.trim().split('\n'), Array(4).fill('customer'));
    assert.deepEqual(await constants('/var/www/shop/wp-config.php'), ['typed_db', 'typed', COPY, 'db:3306']);
    await noTemp();
  });

  test('a move to another folder and database sets the four lines only, and can be undone', async () => {
    const config = `${root('copy')}/wp-config.php`;
    const own = await read(config);
    const source = wordpress('shop_db', 'shop', php(PASSWORD));
    const done = await restore(move(root('copy')));
    assert.deepEqual([done.state, done.error, done.problems], ['done', null, null], done.notes);
    assert.equal(done.target_folder, root('copy'));
    assert.deepEqual(JSON.parse(done.finished), { folders: [root('shop')], volumes: [], databases: [SHOP] });
    assert.match(done.notes, /address of the site did not change/);
    assert.match(done.notes, /not in the backup stayed: 1 \(other_options\)/);

    const expected = source
      .replace('"shop_db" )', "'copy_db' )")
      .replace('"shop")', "'copy')")
      .replace(php(PASSWORD), () => php(COPY));
    assert.equal(await read(config), expected);
    assert.deepEqual(await constants(config), ['copy_db', 'copy', COPY, 'db:3306']);
    assert.equal((await sshd.inside(`stat -c '%a %U' ${config}`)).trim(), '640 customer');
    assert.equal(await read(`${root('copy')}/wp-content/theme.css`), 'smtest-theme');
    assert.equal(await read(`${root('copy')}/keep.txt`), 'smtest-keep');
    assert.equal(one('SELECT COUNT(*) FROM copy_db.notes'), '2');
    assert.equal(one('SELECT v FROM copy_db.other_options'), '7');
    assert.equal(await read(`${root('shop')}/wp-config.php`), source);
    secrets(JSON.stringify(done) + logged.join('\n') + (await (await web.get(`/servers/${id}/backups`)).text()));
    await noTemp();

    sql("DELETE FROM copy_db.notes; INSERT INTO copy_db.notes VALUES ('after');");
    const back = await undo(done);
    assert.deepEqual([back.state, back.error, back.problems], ['done', null, null], back.notes);
    assert.equal(await read(config), own);
    // The target had no notes table before: what the move added stays.
    assert.equal(one('SELECT v FROM copy_db.other_options'), '7');
    assert.equal(await read(`${root('copy')}/keep.txt`), 'smtest-keep');
    await noTemp();
  });

  test('a move with a typed login, from the page, into an empty folder', async () => {
    await sshd.inside(`mkdir -p ${www}/new.example.com/public_html && chown -R customer: ${www}`);
    const target = `${www}/new.example.com/public_html`;
    const address = `/servers/${id}/backups/${backup.id}/restore`;
    const page = await (await web.get(address)).text();
    assert.match(page, /Move a site to another place/);
    assert.ok(page.includes(`from ${root('shop')}`), page);
    const form = {
      mode: 'move', to: id, source: 'shop-example-com', site: '', folder: target, login: 'typed',
      database: 'typed_db', host: 'db:3306', username: 'typed', password: COPY, safety: 'on', confirm: 'wrong',
    };
    const unconfirmed = await web.post(address, form);
    assert.equal(unconfirmed.status, 400);
    secrets(await unconfirmed.text());
    const started = await web.post(address, { ...form, confirm: 'siteground' });
    assert.equal(started.status, 303, await started.text());
    await web.restores.wait(id);
    const done = web.db.prepare('SELECT * FROM restores ORDER BY id DESC').get();
    assert.deepEqual([done.state, done.error, done.problems], ['done', null, null], done.notes);
    assert.deepEqual(await constants(`${target}/wp-config.php`), ['typed_db', 'typed', COPY, 'db:3306']);
    assert.equal((await sshd.inside(`stat -c '%a %U' ${target}/wp-config.php`)).trim(), '640 customer');
    assert.equal(one('SELECT COUNT(*) FROM typed_db.notes'), '2');
    assert.equal(web.db.prepare('SELECT COUNT(*) AS n FROM database_logins').get().n, 0);
    secrets(JSON.stringify(web.db.prepare('SELECT * FROM restores').all()) + JSON.stringify(web.db.prepare('SELECT * FROM backups').all()) + logged.join('\n'));
    const list = await (await web.get(`/servers/${id}/backups`)).text();
    assert.match(list, new RegExp(`Moved to ${target}`));
    secrets(list);
    await noTemp();

    sql("DELETE FROM typed_db.notes;");
    const back = await undo(done);
    assert.deepEqual([back.state, back.error, back.problems], ['done', null, null], back.notes);
    await noTemp();
  });

  test('a wrong target folder is refused and nothing is changed', async () => {
    for (const folder of [`${www}/../x`, 'relative', '/etc', '']) {
      assert.ok(web.restores.startRestore(id, backup.id, move(folder)).error, folder);
    }
    await sshd.inside(`mkdir -p /srv/open /tmp/elsewhere && chmod 777 /srv/open && ln -sfn ${root('copy')} ${www}/link && chown -h customer: ${www}/link`);
    await sshd.inside(`ln -sfn /srv ${www}/out && chown -h customer: ${www}/out`);
    const cases = [
      [`${www}/link`, /is a link/],
      ['/srv/open', /not inside the home folder/],
      [`${www}/out/open`, /not inside the home folder/],
      [home, /not inside the home folder/],
      [`${www}/missing`, /does not exist/],
    ];
    for (const [folder, message] of cases) {
      const failed = await restore(move(folder, {}, false));
      assert.equal(failed.state, 'failed', folder);
      assert.match(failed.error, message, folder);
      assert.match(failed.error, /Nothing was changed/);
    }
    assert.equal((await sshd.inside('ls -A /srv/open')).trim(), '');
    // A login that does not work is told before anything happens, also without its password.
    const wrong = await restore(move(root('copy'), { login: { database: 'typed_db', host: 'db', username: 'typed', password: 'jx4 wrong' } }));
    assert.match(wrong.error, /target database cannot be used.*Nothing was changed/);
    assert.equal(wrong.safety_backup_id, null);
    secrets(JSON.stringify(wrong));
    await noTemp();
  });

  test('imported into another Holdfast, then restored and moved there', async () => {
    const other = await startApp();
    try {
      const server = addSite(other, 'second');
      const bytes = readFileSync(web.backups.filePath(id, backup.id));
      const started = await (await other.post('/import/upload', { name: backup.file_name, size: bytes.length })).json();
      const sent = await other.send(`/import/upload/${started.id}?offset=0`, {
        method: 'POST', headers: { 'content-type': 'application/octet-stream' }, body: bytes,
      });
      assert.equal(sent.status, 200);
      let added;
      for (let i = 0; i < 100; i += 1) {
        added = await other.post('/import/add', [['pick', started.id], [`server-${started.id}`, String(server)]]);
        if (added.status === 303) break;
        await delay(100);
      }
      const imported = other.db.prepare("SELECT * FROM backups WHERE \"trigger\" = 'import'").get();
      assert.equal(imported.state, 'done');

      await sshd.inside(`echo mine >${root('shop')}/index.php`);
      const same = await restore({ ...both, safety: true }, other, server, imported);
      assert.deepEqual([same.state, same.error, same.problems], ['done', null, null], same.notes);
      assert.equal(await read(`${root('shop')}/index.php`), 'smtest-shop-page');
      const moved = await restore(move(root('copy')), other, server, imported);
      assert.deepEqual([moved.state, moved.error, moved.problems], ['done', null, null], moved.notes);
      assert.deepEqual(await constants(`${root('copy')}/wp-config.php`), ['copy_db', 'copy', COPY, 'db:3306']);
      await noTemp();
    } finally {
      other.stop();
    }
  });

  test('put everything back on shared hosting takes the site and its database', async () => {
    await discover({ db: web.db, crypto: web.crypto }, id);
    await sshd.inside(`echo mine >${root('shop')}/index.php`);
    const done = await restore({ mode: 'smart', from: id, safety: true });
    assert.deepEqual([done.state, done.error, done.problems], ['done', null, null], done.notes);
    assert.equal(await read(`${root('shop')}/index.php`), 'smtest-shop-page');
    await noTemp();
  });

  test('a cancel in the middle says what was begun, and the temporary folder goes', async () => {
    await sshd.inside(String.raw`
      printf '#!/bin/sh\ncase "$*" in *--binary-mode*) sleep 4 ;; esac\nexec /usr/bin/mariadb "$@"\n' >/usr/local/bin/mariadb
      chmod 755 /usr/local/bin/mariadb`);
    try {
      const { id: job } = web.restores.startRestore(id, backup.id, both);
      for (let i = 0; i < 300 && !/Importing/.test(web.restores.progress(id)?.step ?? ''); i += 1) await delay(50);
      await web.restores.removeServer(id);
      await web.restores.wait(id);
      const row = web.db.prepare('SELECT * FROM restores WHERE id = ?').get(job);
      assert.equal(row.state, 'failed');
      assert.match(row.error, /The server was deleted\. Check the server\. Begun until then: .*Importing the database of the site shop-example-com\..*goes on by itself/);
      await noTemp();
    } finally {
      await sshd.inside('rm -f /usr/local/bin/mariadb');
    }
  });

  // SiteGround may run MySQL 8: GTIDs, a binary log, and a user with rights on its database only.
  describe('with a MySQL 8 server', () => {
    const mysql = `smtest-srestore-my-${tag}`;
    const MINE = 'mysql:site:mysql-example-com';
    const items = () => ({ folders: [root('mysql')], databases: [MINE] });
    const removeMysql = () => spawnSync('docker', ['rm', '-f', '-v', mysql], { timeout: 60_000 });
    const client = (user, password, text) =>
      execFileSync('docker', ['exec', '-i', '-e', `MYSQL_PWD=${password}`, mysql, 'mysql', `-u${user}`, '-N', '--raw'], {
        input: text,
        encoding: 'utf8',
        stdio: ['pipe', 'pipe', 'pipe'],
      });
    const admin = (text) => client('root', 'smtest-root', text);
    const notes = (db) => admin(`SELECT body FROM ${db}.notes ORDER BY body`);
    const objects = (db) =>
      admin(`SELECT CONCAT('trigger ', TRIGGER_NAME) FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA = '${db}';
        SELECT CONCAT('view ', TABLE_NAME) FROM information_schema.VIEWS WHERE TABLE_SCHEMA = '${db}';
        SELECT CONCAT(ROUTINE_TYPE, ' ', ROUTINE_NAME) FROM information_schema.ROUTINES WHERE ROUTINE_SCHEMA = '${db}' ORDER BY 1;`);
    const ALL = 'trigger stamp\nview seen\nFUNCTION one_f\nPROCEDURE count_notes\n';
    /** The clients of MariaDB are moved away, and those of MySQL 8 take their place. */
    const useMysqlClient = (on) =>
      sshd.inside(on
        ? `for f in mariadb mariadb-dump; do mv /usr/bin/$f /usr/bin/$f.away; done
           for f in mysql mysqldump; do ln -s /opt/mysql8/$f /usr/local/bin/$f; done`
        : `rm -f /usr/local/bin/mysql /usr/local/bin/mysqldump
           for f in mariadb mariadb-dump; do [ ! -e /usr/bin/$f.away ] || mv /usr/bin/$f.away /usr/bin/$f; done`);

    async function backUpMine() {
      const { id: made, error } = web.backups.startBackup(id);
      assert.equal(error, undefined);
      await web.backups.wait(id);
      const row = web.db.prepare('SELECT * FROM backups WHERE id = ?').get(made);
      assert.deepEqual([row.state, row.problems, row.error], ['done', null, null]);
      return row;
    }
    const done = (row) => assert.deepEqual([row.state, row.error, row.problems], ['done', null, null], row.notes);

    before(async () => {
      process.on('exit', removeMysql);
      execFileSync('docker', ['run', '-d', '--name', mysql, '--network', network, '--network-alias', 'mysql',
        '--tmpfs', '/var/lib/mysql:rw,size=1g', '-e', 'MYSQL_ROOT_PASSWORD=smtest-root', MYSQL,
        '--gtid-mode=ON', '--enforce-gtid-consistency=ON', '--log-bin-trust-function-creators=ON',
        '--skip-name-resolve'], { timeout: 540_000 });
      for (let i = 0; ; i += 1) {
        try {
          // Only the server that stays listens on TCP.
          execFileSync('docker', ['exec', mysql, 'mysql', '-h127.0.0.1', '-uroot', '-psmtest-root', '-e', 'select 1'], { stdio: 'pipe' });
          break;
        } catch (error) {
          if (i > 300) throw error;
          await delay(300);
        }
      }
      for (const [name, user, password] of [['my_db', 'mine', PASSWORD], ['my_copy', 'mcopy', COPY]]) {
        admin(`CREATE DATABASE ${name}; CREATE USER ${user}@'%' IDENTIFIED BY ${sqlText(password)};
          GRANT SELECT, INSERT, UPDATE, DELETE, CREATE, DROP, ALTER, INDEX, TRIGGER, CREATE VIEW, SHOW VIEW,
            LOCK TABLES, REFERENCES, CREATE ROUTINE, ALTER ROUTINE, EXECUTE ON ${name}.* TO ${user}@'%';`);
      }
      client('mine', PASSWORD, `USE my_db; CREATE TABLE notes (body text); INSERT INTO notes VALUES ('smtest-first'), (${sqlText(TRAP)});
        CREATE TRIGGER stamp BEFORE INSERT ON notes FOR EACH ROW SET NEW.body = NEW.body;
        CREATE VIEW seen AS SELECT body FROM notes;
        CREATE PROCEDURE count_notes() SELECT COUNT(*) FROM notes;
        CREATE FUNCTION one_f() RETURNS int DETERMINISTIC RETURN 1;`);
      const config = (name, user, password) => wordpress(name, user, password).replace('db:3306', 'mysql:3306');
      await file(`${root('mysql')}/wp-config.php`, config('my_db', 'mine', php(PASSWORD)), '640');
      await file(`${root('mysql')}/index.php`, 'smtest-mysql-page');
      await file(`${root('mycopy')}/wp-config.php`, config('my_copy', 'mcopy', php(COPY)), '600');
      await discover({ db: web.db, crypto: web.crypto }, id);
      web.db.prepare('UPDATE backup_settings SET selection = ? WHERE server_id = ?')
        .run(JSON.stringify({ folders: [root('mysql')], volumes: [], databases: [MINE] }), id);
    });

    after(async () => {
      await useMysqlClient(false);
      removeMysql();
      process.removeListener('exit', removeMysql);
    });

    for (const [name, real] of [['the MySQL 8 client', true], ['the MariaDB client', false]]) {
      test(`${name}: backup, restore to the same place, undo, move to another database`, async () => {
        await useMysqlClient(real);
        try {
          const before = notes('my_db');
          const made = await backUpMine();
          const dump = execFileSync('tar', ['-xzOf', web.backups.filePath(id, made.id), 'databases/mysql-site-mysql-example-com.sql'], { encoding: 'utf8' });
          assert.ok(!/^SET @@(GLOBAL\.GTID_PURGED|SESSION\.SQL_LOG_BIN)/m.test(dump));
          for (const part of [/TRIGGER `?stamp/, /VIEW `?seen/, /PROCEDURE `?count_notes/, /FUNCTION `?one_f/]) assert.match(dump, part);

          admin("DELETE FROM my_db.notes; INSERT INTO my_db.notes VALUES ('changed'); DROP VIEW my_db.seen; DROP PROCEDURE my_db.count_notes;");
          const changed = notes('my_db');
          const back = await restore({ items: items(), mode: 'inplace', safety: true }, web, id, made);
          done(back);
          assert.deepEqual([notes('my_db'), objects('my_db')], [before, ALL]);

          const undone = await undo(back);
          done(undone);
          assert.equal(notes('my_db'), changed);
          done(await restore({ items: items(), mode: 'inplace' }, web, id, made));

          admin('DROP DATABASE my_copy; CREATE DATABASE my_copy;');
          const moved = await restore({ mode: 'move', safety: true, move: { source: 'mysql-example-com', folder: root('mycopy'), login: null } }, web, id, made);
          done(moved);
          assert.deepEqual([notes('my_copy'), objects('my_copy')], [before, ALL]);
          assert.equal(client('mcopy', COPY, 'CALL my_copy.count_notes(); SELECT my_copy.one_f(); SELECT COUNT(*) FROM my_copy.seen;'), '2\n1\n2\n');
          assert.match(admin("SELECT DEFINER FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA = 'my_copy'"), /^mcopy@%/);
          secrets(JSON.stringify([back, undone, moved]) + logged.join('\n'));
          await noTemp();
        } finally {
          await useMysqlClient(false);
        }
      });
    }

    test('a MySQL 8 server without TLS takes both clients', async () => {
      admin("SET GLOBAL ssl_key = 'gone.pem'; ALTER INSTANCE RELOAD TLS NO ROLLBACK ON ERROR; FLUSH PRIVILEGES;");
      assert.equal(admin("SHOW STATUS LIKE 'Current_tls_key'").trim(), 'Current_tls_key\tgone.pem');
      try {
        // Both clients. The server forgets the logins it knows, so each connection starts anew.
        for (const real of [true, false]) {
          await useMysqlClient(real);
          admin('FLUSH PRIVILEGES;');
          const made = await backUpMine();
          admin('FLUSH PRIVILEGES;');
          done(await restore({ items: items(), mode: 'inplace', safety: true }, web, id, made));
        }
      } finally {
        await useMysqlClient(false);
        admin("SET GLOBAL ssl_key = 'server-key.pem'; ALTER INSTANCE RELOAD TLS;");
      }
      await noTemp();
    });

    test('a server that lets only its administrator make triggers is told before anything changes', async () => {
      const made = await backUpMine();
      admin('SET GLOBAL log_bin_trust_function_creators = 0;');
      try {
        await sshd.inside(`echo mine >${root('mysql')}/index.php`);
        const before = notes('my_db');
        const failed = await restore({ items: items(), mode: 'inplace', safety: true }, web, id, made);
        assert.equal(failed.state, 'failed');
        assert.match(failed.error, /holds triggers or functions.*Nothing was changed/);
        assert.equal(await read(`${root('mysql')}/index.php`), 'mine\n');
        assert.equal(notes('my_db'), before);
      } finally {
        admin('SET GLOBAL log_bin_trust_function_creators = 1;');
      }
      await noTemp();
    });

    test('a site of MySQL 8 moves to a MariaDB server, and the MySQL client works with MariaDB', async () => {
      const made = await backUpMine();
      sql('DROP DATABASE typed_db; CREATE DATABASE typed_db;');
      const login = { database: 'typed_db', host: 'db:3306', username: 'typed', password: COPY };
      done(await restore({ mode: 'move', safety: true, move: { source: 'mysql-example-com', folder: root('copy'), login } }, web, id, made));
      assert.equal(one('SELECT COUNT(*) FROM typed_db.seen'), '2');
      await useMysqlClient(true);
      try {
        done(await restore({ ...both, safety: true }));
      } finally {
        await useMysqlClient(false);
      }
      await noTemp();
    });
  });
});
