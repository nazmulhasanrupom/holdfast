import assert from 'node:assert/strict';
import { execFileSync, spawn, spawnSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { after, before, describe, test } from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import ssh2 from 'ssh2';
import { backupScript } from '../src/backup-script.js';
import { discover, parseDiscovery } from '../src/discovery.js';
import { planRestore } from '../src/restore-plan.js';
import { shellQuote } from '../src/ssh.js';
import { cleanSiteDatabase, nameSites, parseDbHost, placeSite, siteShell } from '../src/sites.js';
import { startApp } from './fixtures/app.js';
import { dockerMissing, startSshd } from './fixtures/sshd/container.js';

// Every character that could break a shell, PHP or an option file.
const PASSWORD = `zq9 w'q"u\\o#t$e ;x`;
const TYPED = `kv7 '"\\#$; typed`;
const php = (text) => `'${text.replace(/['\\]/g, '\\$&')}'`;
const sqlText = (text) => `'${text.replace(/\\/g, '\\\\').replace(/'/g, "\\'")}'`;
const option = (text) => `"${text.replace(/[\\"]/g, '\\$&')}"`;

const config = (body) => `<?php
${body}
$table_prefix = 'wp_';
require_once ABSPATH . 'wp-settings.php';
`;

describe('reading wp-config.php', { skip: spawnSync('awk', ['BEGIN {}']).status !== 0 }, () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'sm-wp-'));
  const home = path.join(dir, 'home');
  after(() => rmSync(dir, { recursive: true, force: true }));

  /** Runs the shell function on this machine. Returns {name, options} or {said}. */
  function read(content, { link } = {}) {
    rmSync(home, { recursive: true, force: true });
    mkdirSync(path.join(home, 'web'), { recursive: true });
    if (link) {
      writeFileSync(path.join(dir, link), content);
      symlinkSync(path.join(dir, link), path.join(home, 'web', 'wp-config.php'));
    } else writeFileSync(path.join(home, 'web', 'wp-config.php'), content);
    const script = `umask 077; L=${shellQuote(path.join(dir, 'login'))}
${siteShell(shellQuote)}
if wp_login ${shellQuote(path.join(home, 'web'))} "$L/options"; then printf 'ok\\n%s\\n' "$SITE_DB"; cat "$L/options"
else printf 'no\\n%s\\n' "$SAID"; fi`;
    const out = execFileSync('sh', ['-c', script], { env: { HOME: home, PATH: process.env.PATH }, encoding: 'utf8' });
    const [state, value, ...options] = out.trimEnd().split('\n');
    return state === 'ok' ? { name: value, options } : { said: value };
  }
  const login = (user, password, ...more) => ['[client]', `user=${option(user)}`, `password=${option(password)}`, ...more];
  const defines = (host = 'localhost') =>
    `define('DB_NAME', 'shop_db');\ndefine('DB_USER', 'shop');\ndefine('DB_PASSWORD', ${php(PASSWORD)});\ndefine('DB_HOST', '${host}');`;

  test('takes quotes, spaces and several defines on a line, and skips what is commented out', () => {
    const found = read(
      config(`// define('DB_NAME', 'old1');
# define('DB_NAME', 'old2');
/* define('DB_NAME', 'old3');
define('DB_PASSWORD', 'old'); */
  define ( "DB_NAME" , "shop_db" ) ; define('DB_USER','shop'); // define('DB_PASSWORD', 'old4');
$note = "define('DB_NAME', 'old5')";
if ( ! defined( 'DB_PASSWORD' ) ) define( 'DB_PASSWORD', ${php(PASSWORD)} );
define( 'DB_PASSWORD', 'second' );
define('DB_HOST', 'db.example.com:3307');`),
    );
    assert.deepEqual(found, {
      name: 'shop_db',
      options: login('shop', PASSWORD, 'host="db.example.com"', 'port=3307'),
    });
    const double = read(config(`define('DB_NAME', 'n'); define('DB_USER', 'u'); define("DB_PASSWORD", "a\\"b\\\\c\\$d\\q$ #x");`));
    assert.deepEqual(double.options, login('u', 'a"b\\c$d\\q$ #x', 'host="localhost"'));
  });

  test('knows the forms of DB_HOST', () => {
    const forms = {
      localhost: ['host="localhost"'],
      '127.0.0.1': ['host="127.0.0.1"'],
      'db:3306': ['host="db"', 'port=3306'],
      'localhost:/var/lib/my sql/x.sock': ['host="localhost"', 'socket="/var/lib/my sql/x.sock"'],
      '[2001:db8::1]:3310': ['host="2001:db8::1"', 'port=3310'],
      '::1': ['host="::1"'],
    };
    for (const [host, lines] of Object.entries(forms)) {
      assert.deepEqual(read(config(defines(host))).options, login('shop', PASSWORD, ...lines), host);
      const parsed = parseDbHost(host);
      assert.equal(`host="${parsed.host}"`, lines[0], host);
    }
    for (const host of ['db host', 'db:0', 'db:70000', 'db:x', 'localhost:/a"b', '-o x', 'a;b']) {
      assert.match(read(config(defines(host))).said, /no plain database login/, host);
      assert.equal(parseDbHost(host), null, host);
    }
  });

  test('a value that is not a plain string asks for a login', () => {
    const values = ["getenv('PW')", '$password', "'a' . 'b'", '"a$b"', '"{$a}"', '"a\\n"', 'PW', "'two\nlines'"];
    for (const value of values) {
      const found = read(config(`define('DB_NAME', 'n'); define('DB_USER', 'u'); define('DB_PASSWORD', ${value});`));
      assert.equal(found.said, 'wp-config.php holds no plain database login. Add the database by hand.', value);
    }
    // The first define is the one that counts, also when it cannot be read.
    assert.ok(read(config(`define('DB_NAME', getenv('N')); ${defines()}`)).said);
    for (const name of ['-h', 'a/b', 'a.b', '']) {
      assert.ok(read(config(`define('DB_NAME', '${name}'); define('DB_USER', 'u'); define('DB_PASSWORD', 'p');`)).said, name);
    }
  });

  test('a link out of the home folder is not followed, and a big file is not read', () => {
    assert.match(read(config(defines()), { link: 'outside.php' }).said, /link out of the home folder/);
    assert.match(read(config(`${defines()}\n//${'x'.repeat(300_000)}`)).said, /too big/);
  });
});

describe('sites of shared hosting', () => {
  const M = '@@SM-0123456789abcdef';
  const output = (sections) =>
    [`${M} begin`, ...Object.entries(sections).map(([name, body]) => `${M} ${name}\n${body}`), `${M} end`].join('\n');
  const roots = [
    '/home/customer/www/shop.example.com/public_html\t1\t\t100',
    '/home/customer/www/blog.example.com/public_html\t1\t/home/customer/www/blog.example.com/wp-config.php\t',
    '/home/customer/public_html\t\t\t5',
    'not a path\t1\t\t',
  ].join('\n');

  test('are found, named and ticked in place of the system folders', () => {
    const found = parseDiscovery(output({ webroots: roots, folders: '/etc\t10\n/home\t20', databases: 'mysql' }), M);
    assert.equal(found.shared, true);
    assert.deepEqual(
      found.siteFolders.map((s) => [s.name, s.wordpress]),
      [['shop-example-com', true], ['blog-example-com', true], ['public-html', false]],
    );
    const ticked = (list) => list.filter((item) => item.tick !== false).map((item) => item.path ?? item.container);
    assert.deepEqual(ticked(found.candidates.folders), [
      '/home/customer/www/shop.example.com/public_html',
      '/home/customer/www/blog.example.com/public_html',
      '/home/customer/www/blog.example.com/wp-config.php',
      '/home/customer/public_html',
    ]);
    assert.deepEqual(ticked(found.candidates.databases), ['shop-example-com', 'blog-example-com']);

    // A server with root has no such section and stays as it was.
    const root = parseDiscovery(output({ folders: '/etc\t10', databases: 'mysql' }), M);
    assert.deepEqual([root.shared, root.siteFolders], [false, []]);
    assert.deepEqual(root.candidates.folders, [{ path: '/etc', sizeKb: 10 }]);
    assert.deepEqual(root.candidates.databases, [{ kind: 'mysql', where: 'host', container: null }]);
  });

  test('keep their names, and typed values are checked', () => {
    const rows = [{ database_id: 'mysql:site:shop', folder: '/a/shop.com/public_html' }];
    const named = nameSites([{ root: '/a/shop.com/public_html' }, { root: '/b/www/shop/public_html' }], rows);
    assert.deepEqual(named.map((s) => s.name), ['shop', 'shop-2']);
    const db = { prepare: () => ({ all: () => rows }) };
    const place = (folder) => placeSite(db, 1, named, { folder, database: 'x' }).databaseId;
    assert.deepEqual([place('/b/www/shop'), place('/a/shop.com/public_html'), place(null)], [
      'mysql:site:shop-2',
      'mysql:site:shop',
      'mysql:site:x',
    ]);
    assert.ok(cleanSiteDatabase({ database: 'ok_db', folder: '/a//b/' }).entry);
    for (const bad of [{ database: '' }, { database: '-x' }, { database: 'a.b' }, { database: 'x', folder: 'a/b' },
      { database: 'x', folder: '/a/../b' }, { database: 'x', host: 'a b' }]) {
      assert.ok(cleanSiteDatabase(bad).error, JSON.stringify(bad));
    }
    // A script gets nothing of a value that is not one, and no password at all.
    const script = backupScript({ databases: ['mysql:site:a'] }, '@@M', { sites: { 'mysql:site:a': { database: '--all-databases' } } });
    assert.match(script, /mysql_site 'a' '' ''; name='mysql:site:a'/);
    assert.ok(!backupScript({ folders: ['/srv'] }, '@@M').includes('wp_login'));
  });

  test('a restore plan says where a site database goes', () => {
    const plan = planRestore(null, { databases: ['mysql:site:shop'] });
    assert.match(plan.steps[0].text, /database of the site shop into the database named in its wp-config\.php/);
  });
});

describe('a shared hosting account', { skip: dockerMissing }, () => {
  const tag = randomBytes(4).toString('hex');
  const network = `smtest-shared-net-${tag}`;
  const maria = `smtest-shared-db-${tag}`;
  const www = '/home/customer/www';
  const root = (site) => `${www}/${site}.example.com/public_html`;
  const logged = [];
  const originals = {};
  let sshd, web, id, box;

  const remove = () => {
    spawnSync('docker', ['rm', '-f', '-v', maria], { timeout: 60_000 });
    spawnSync('docker', ['network', 'rm', network], { timeout: 60_000 });
  };
  const sql = (text) =>
    execFileSync('docker', ['exec', '-i', maria, 'mariadb', '-uroot', '-psmtest-root', '-N'], { input: text, encoding: 'utf8' });
  const file = (name, content, owner = 'customer') =>
    sshd.inside(`mkdir -p "$(dirname ${name})" && printf '%s' '${Buffer.from(content).toString('base64')}' | base64 -d >${name} && chown -h -R ${owner}: /home/${owner}`);
  const wordpress = (name, user, password, head = '') =>
    config(`${head}define( 'DB_NAME', "${name}" );define('DB_USER','${user}');
/* define('DB_PASSWORD', 'old-password'); */
define('DB_PASSWORD', ${password});
define('DB_HOST', 'db:3306');`);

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
      tag: 'smtest-shared-sshd',
      run: `apt-get update && apt-get install -y --no-install-recommends mariadb-client \\
        && rm -rf /var/lib/apt/lists/* && useradd -m -d /home/customer -s /bin/sh customer \\
        && useradd -m -s /bin/sh other && printf '%s\\n' customer:smtest-customer-pw | chpasswd`,
    });
    box = execFileSync('docker', ['ps', '--format', '{{.Names}} {{.Ports}}'], { encoding: 'utf8' })
      .split('\n').find((line) => line.includes(`:${sshd.port}->`)).split(' ')[0];
    for (let i = 0; ; i += 1) {
      try {
        execFileSync('docker', ['exec', maria, 'mariadb', '-h127.0.0.1', '-uroot', '-psmtest-root', '-e', 'select 1'], { stdio: 'pipe' });
        break;
      } catch (error) {
        if (i > 200) throw error;
        await delay(300);
      }
    }
    for (const [name, user, password] of [['shop_db', 'shop', PASSWORD], ['blog_db', 'blog', PASSWORD], ['crm_db', 'crm', TYPED]]) {
      sql(`CREATE DATABASE ${name}; CREATE TABLE ${name}.notes (body text); INSERT INTO ${name}.notes VALUES ('smtest-${user}-row');
        CREATE USER ${user}@'%' IDENTIFIED BY ${sqlText(password)};
        GRANT SELECT, INSERT, UPDATE, DELETE, CREATE, DROP, TRIGGER ON ${name}.* TO ${user}@'%';`);
    }
    sql(`CREATE TRIGGER shop_db.stamp BEFORE INSERT ON shop_db.notes FOR EACH ROW SET NEW.body = NEW.body;`);

    const keys = ssh2.utils.generateKeyPairSync('ed25519');
    await file('/home/customer/.ssh/authorized_keys', `${keys.public}\n`);
    await file(`${root('shop')}/wp-config.php`, wordpress('shop_db', 'shop', php(PASSWORD), "// define('DB_NAME', 'old_db');\n"));
    await file(`${root('shop')}/index.php`, 'smtest-shop-page');
    await file(`${www}/blog.example.com/wp-config.php`, wordpress('blog_db', 'blog', php(PASSWORD)));
    await file(`${root('blog')}/index.php`, 'smtest-blog-page');
    await file(`${root('crm')}/wp-config.php`, wordpress('crm_db', 'crm', "getenv('CRM_PASSWORD')"));
    await file(`${root('static')}/index.html`, 'smtest-static-page');

    web = await startApp();
    const secret = web.crypto.encrypt(JSON.stringify({ privateKey: keys.private }));
    id = Number(web.db
      .prepare(`INSERT INTO servers (name, host, port, username, auth_type, secret_enc, created_at)
        VALUES ('siteground', '127.0.0.1', ?, 'customer', 'key', ?, 0)`)
      .run(sshd.port, secret).lastInsertRowid);
    await discover({ db: web.db, crypto: web.crypto }, id);
  });

  after(() => {
    web?.stop();
    sshd?.remove();
    remove();
    process.removeListener('exit', remove);
    Object.assign(console, originals);
  });

  const server = () => web.db.prepare('SELECT * FROM servers WHERE id = ?').get(id);
  const info = () => JSON.parse(server().info);
  const selection = () => JSON.parse(web.db.prepare('SELECT selection FROM backup_settings WHERE server_id = ?').get(id).selection);
  const page = async (url = `/servers/${id}/backups`) => {
    const text = await (await web.get(url)).text();
    await web.app.locals.preflight.wait(id);
    return text;
  };
  async function checked() {
    await web.post(`/servers/${id}/backups/check`);
    await web.app.locals.preflight.wait(id);
    return web.app.locals.preflight.state(id).result;
  }
  const lineOf = (result, title) => result.lines.find((l) => l.title === title);
  async function backUp() {
    const { id: backup, error } = web.backups.startBackup(id);
    assert.equal(error, undefined);
    await web.backups.wait(id);
    return web.db.prepare('SELECT * FROM backups WHERE id = ?').get(backup);
  }
  const tar = (backup, ...args) =>
    execFileSync('tar', ['-z', ...args.slice(0, 1), '-f', web.backups.filePath(id, backup.id), ...args.slice(1)], {
      encoding: 'utf8',
    });
  const member = (backup, name) => tar(backup, '-xO', name);
  const noTemp = async () => {
    const left = () => sshd.inside('ls -A /var/tmp; ls -A /home/customer | grep server-manager || true');
    for (let i = 0; i < 100 && (await left()).trim(); i += 1) await delay(200);
    assert.equal((await left()).trim(), '');
  };
  const secrets = (text) => {
    for (const part of ['zq9', 'kv7']) assert.ok(!text.includes(part), `a password shows: ${text.slice(text.indexOf(part) - 200, text.indexOf(part) + 50)}`);
  };

  const SITES = ['mysql:site:blog-example-com', 'mysql:site:crm-example-com', 'mysql:site:shop-example-com'];

  test('the sites and their databases are found and ticked, not the system folders', async () => {
    assert.equal(server().info_state, 'ready', server().info_error);
    const found = info();
    assert.equal(found.access, 'none');
    assert.equal(found.shared, true);
    assert.equal((await sshd.inside('pgrep -c "mysqld|mariadbd" || true')).trim(), '0');
    assert.deepEqual(found.candidates.databases.map((d) => d.container).sort(), [
      'blog-example-com', 'crm-example-com', 'shop-example-com',
    ]);
    const text = await page();
    const ticked = [...text.matchAll(/name="(?:folder|database)" value="([^"]*)" checked/g)].map((m) => m[1]);
    assert.deepEqual(ticked.sort(), [
      root('blog'), `${www}/blog.example.com/wp-config.php`, root('crm'), root('shop'), root('static'), ...SITES,
    ].sort());
    assert.match(text, /This is shared hosting/);
    assert.match(await page(`/servers/${id}`), /Site shop-example-com/);
    // Information from an older version has no list of sites yet.
    const { siteFolders, shared, ...old } = found;
    web.db.prepare('UPDATE servers SET info = ? WHERE id = ?').run(JSON.stringify(old), id);
    assert.match(await page(), /Press Refresh once/);
    web.db.prepare('UPDATE servers SET info = ? WHERE id = ?').run(JSON.stringify(found), id);
  });

  test('a security check offers the sites, not the server that others use too', async () => {
    const form = await page(`/checks/new?server=${id}`);
    assert.ok(!form.includes(`<option value="${id}"`), form);
    for (const site of ['shop', 'blog']) assert.ok(form.includes(`value="${id}:${site}.example.com"`), form);
    assert.match(form, /other customers use the same server/);
    const refused = await web.post('/checks', { pick: `${id}`, groups: 'web' });
    assert.equal(refused.status, 400);
    assert.match(await refused.text(), /Other customers use this server too\. Pick one of your sites\./);
  });

  test('the check tests each login, and a database can be added by hand', async () => {
    // Saved before: the system folders stay ticked, with a note.
    await web.post(`/servers/${id}/backups/selection`, { more: '/etc', action: 'save' });
    await web.app.locals.preflight.wait(id);
    assert.match(await page(), /System folders are ticked: \/etc\./);
    const form = new URLSearchParams([
      ...[root('shop'), root('blog'), root('crm'), `${www}/blog.example.com/wp-config.php`].map((f) => ['folder', f]),
      ...SITES.map((d) => ['database', d]),
      ['action', 'save'],
    ]);
    await web.send(`/servers/${id}/backups/selection`, { method: 'POST', body: form });
    await web.app.locals.preflight.wait(id);

    let result = await checked();
    assert.equal(lineOf(result, 'Root access'), undefined);
    assert.equal(lineOf(result, 'Shared hosting').status, 'ok');
    for (const site of ['shop', 'blog']) {
      const line = lineOf(result, `MySQL or MariaDB of the site ${site}-example-com`);
      assert.deepEqual([line.status, line.what], ['ok', 'A test dump worked with the login in wp-config.php.']);
    }
    const crm = lineOf(result, 'MySQL or MariaDB of the site crm-example-com');
    assert.equal(crm.status, 'problem');
    assert.match(crm.what, /no plain database login/);
    assert.match(crm.todo, /Add a database by hand/);

    const entry = { folder: root('crm'), database: 'crm_db', host: 'db:3306', username: 'crm', password: 'not it' };
    const wrong = await web.post(`/servers/${id}/backups/database`, entry);
    assert.equal(wrong.status, 400);
    const refused = await wrong.text();
    assert.match(refused, /The database refused this login/);
    assert.ok(!refused.includes('not it'));
    const added = await web.post(`/servers/${id}/backups/database`, { ...entry, password: TYPED });
    assert.equal(added.status, 303);
    await web.app.locals.preflight.wait(id);
    const row = web.db.prepare("SELECT * FROM site_databases WHERE database_id = 'mysql:site:crm-example-com'").get();
    assert.deepEqual([row.folder, row.db_name, row.host, row.port], [root('crm'), 'crm_db', 'db', 3306]);
    result = await checked();
    assert.equal(lineOf(result, 'MySQL or MariaDB of the site crm-example-com').status, 'ok');
    secrets(JSON.stringify(result) + (await page()) + logged.join('\n'));
    // A refresh keeps what was typed.
    await discover({ db: web.db, crypto: web.crypto }, id);
    assert.equal(web.db.prepare("SELECT db_name FROM site_databases WHERE database_id = 'mysql:site:crm-example-com'").get().db_name, 'crm_db');
    await noTemp();
  });

  test('the backup holds the files and a dump of each database, and no password shows', async () => {
    // Records every command line and environment on the server while the dumps run.
    await sshd.inside(String.raw`
      printf '#!/bin/sh\necho "$0 $*" >>/tmp/argv\nsleep 1\nexec /usr/bin/mariadb-dump "$@"\n' >/usr/local/bin/mariadb-dump
      chmod 755 /usr/local/bin/mariadb-dump`);
    const sampler = spawn('docker', ['exec', box, 'sh', '-c',
      'while [ ! -e /tmp/stop ]; do cat /proc/[0-9]*/cmdline /proc/[0-9]*/environ >>/tmp/seen 2>/dev/null; sleep 0.05; done']);
    const sampled = new Promise((resolve) => sampler.on('close', resolve));
    let backup;
    try {
      backup = await backUp();
    } finally {
      await sshd.inside('touch /tmp/stop');
      await sampled;
    }
    assert.deepEqual([backup.state, backup.problems, backup.error], ['done', null, null]);
    // Too much to bring here: it is searched where it is.
    const find = (pattern) => sshd.inside(`cat /tmp/seen /tmp/argv | tr '\\0' '\\n' | grep -a -m 3 -o -e ${shellQuote(pattern)} || true`);
    assert.match(await find('--defaults-file=[^ ]*server-manager-login/wp-shop-example-com'), /\/var\/tmp\/server-manager\./);
    assert.equal((await find('.\\{0,100\\}zq9.\\{0,50\\}')) + (await find('.\\{0,100\\}kv7.\\{0,50\\}')), '');
    await sshd.inside('rm /usr/local/bin/mariadb-dump /tmp/seen /tmp/argv /tmp/stop');

    const names = tar(backup, '-t');
    for (const site of ['shop', 'blog']) assert.ok(names.includes(`${root(site).slice(1)}/index.php`), names);
    assert.ok(names.includes(`${www.slice(1)}/blog.example.com/wp-config.php`));
    for (const [site, user] of [['shop', 'shop'], ['blog', 'blog'], ['crm', 'crm']]) {
      const dump = member(backup, `databases/mysql-site-${site}-example-com.sql`);
      assert.ok(dump.includes(`smtest-${user}-row`), dump);
      // It can go into a database of any name.
      assert.ok(!/^(USE|CREATE DATABASE) /m.test(dump), dump);
      secrets(dump);
    }
    assert.match(member(backup, 'databases/mysql-site-shop-example-com.sql'), /TRIGGER/);
    const manifest = member(backup, 'server-manager/manifest.json');
    assert.deepEqual(JSON.parse(manifest).sites, [
      { name: 'shop-example-com', folder: root('shop'), kind: 'wordpress' },
      { name: 'blog-example-com', folder: root('blog'), kind: 'wordpress' },
      { name: 'crm-example-com', folder: root('crm'), kind: 'typed', database: 'crm_db' },
    ].sort((a, b) => a.name.localeCompare(b.name)));
    // The description that Holdfast keeps is the one read back from the archive.
    assert.deepEqual(JSON.parse(backup.manifest).sites, JSON.parse(manifest).sites);
    assert.deepEqual(JSON.parse(backup.manifest).contents.databases.sort(), SITES);
    secrets(manifest + JSON.stringify(backup) + logged.join('\n') + (await page()) + names);
    await noTemp();
  });

  test('a restore puts the files and the database back, or both into a new folder', async () => {
    const backup = web.db.prepare("SELECT * FROM backups WHERE state = 'done' ORDER BY id DESC").get();
    const restore = async (mode, more = {}) => {
      const items = { folders: [root('shop')], databases: ['mysql:site:shop-example-com'] };
      const { id: job, error } = web.restores.startRestore(id, backup.id, { items, mode, ...more });
      assert.equal(error, undefined);
      await web.restores.wait(id);
      return web.db.prepare('SELECT * FROM restores WHERE id = ?').get(job);
    };
    await sshd.inside(`echo changed >${root('shop')}/index.php`);
    const inplace = await restore('inplace', { safety: true });
    assert.deepEqual([inplace.state, inplace.error, inplace.problems], ['done', null, null]);
    assert.equal(await sshd.inside(`cat ${root('shop')}/index.php`), 'smtest-shop-page');
    const folder = await restore('folder', { targetFolder: '/home/customer/back' });
    assert.deepEqual([folder.state, folder.problems, folder.error], ['done', null, null]);
    assert.match(await sshd.inside('cat /home/customer/back/databases/mysql-site-shop-example-com.sql'), /smtest-shop-row/);
    await sshd.inside('rm -r /home/customer/back');
  });

  test('when /var/tmp cannot be used, a folder in the home folder is used and removed', async () => {
    await sshd.inside('chmod 755 /var/tmp');
    try {
      const result = await checked();
      assert.match(lineOf(result, 'Temporary folder').what, /A folder in your home folder is used/);
      assert.equal(lineOf(result, 'MySQL or MariaDB of the site shop-example-com').status, 'ok');
      const backup = await backUp();
      assert.deepEqual([backup.state, backup.problems, backup.error], ['done', null, null]);
      assert.ok(!tar(backup, '-t').includes('.server-manager.'));
      await noTemp();
    } finally {
      await sshd.inside('chmod 1777 /var/tmp');
    }
  });

  test('the temporary folder is removed after a cancel', async () => {
    await sshd.inside(String.raw`
      printf '#!/bin/sh\ntouch /tmp/dumping\nsleep 3\nexec /usr/bin/mariadb-dump "$@"\n' >/usr/local/bin/mariadb-dump
      chmod 755 /usr/local/bin/mariadb-dump`);
    try {
      web.backups.startBackup(id);
      for (let i = 0; i < 100; i += 1) {
        if ((await sshd.inside('ls /tmp/dumping 2>/dev/null || true')).trim()) break;
        await delay(100);
      }
      web.backups.abort(id, 'Stopped.');
      await web.backups.wait(id);
      await noTemp();
    } finally {
      await sshd.inside('rm -f /usr/local/bin/mariadb-dump /tmp/dumping');
    }
  });

  test('a wrong login in wp-config.php and a link out of the home folder are reported', async () => {
    await file(`${root('shop')}/wp-config.php`, wordpress('shop_db', 'shop', "'not it'"));
    await file('/home/other/wp-config.php', wordpress('blog_db', 'blog', php(PASSWORD)), 'other');
    await sshd.inside(`chmod 755 /home/other && chmod 644 /home/other/wp-config.php &&
      ln -sf /home/other/wp-config.php ${www}/blog.example.com/wp-config.php`);
    const backup = await backUp();
    assert.equal(backup.state, 'partial', backup.error);
    assert.deepEqual(backup.problems.split('\n').filter((line) => line.startsWith('Database')).sort(), [
      'Database dump failed (MySQL of the site blog-example-com): wp-config.php is a link out of the home folder, so it was not read. Add the database by hand.',
      'Database dump failed (MySQL of the site shop-example-com): The database refused the login of wp-config.php.',
    ]);
    const names = tar(backup, '-t');
    assert.ok(names.includes('databases/mysql-site-crm-example-com.sql') && !names.includes('mysql-site-shop'));
    assert.ok(!names.includes('mysql-site-blog'));
    const result = await checked();
    assert.equal(lineOf(result, 'MySQL or MariaDB of the site shop-example-com').status, 'problem');
    await noTemp();
  });

  test('a typed database can be removed again', async () => {
    const removed = await web.post(`/servers/${id}/backups/database/remove`, { database: 'mysql:site:crm-example-com' });
    assert.equal(removed.status, 303);
    await web.app.locals.preflight.wait(id);
    assert.equal(web.app.locals.logins.get(id, 'mysql:site:crm-example-com'), null);
    const row = web.db.prepare("SELECT * FROM site_databases WHERE database_id = 'mysql:site:crm-example-com'").get();
    assert.deepEqual([row.folder, row.db_name], [root('crm'), null]);
    assert.ok(selection().databases.includes('mysql:site:crm-example-com'));
    assert.equal((await web.post(`/servers/${id}/backups/database/remove`, { database: 'mysql:host' })).status, 400);
  });
});
