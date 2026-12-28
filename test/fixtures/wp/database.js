// A database server and a web server with planted WordPress sites, for the tests of the database
// checks. Nothing here is real: the accounts, pages and passwords are made up.
import assert from 'node:assert/strict';
import { execFile, execFileSync, spawnSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { setTimeout as delay } from 'node:timers/promises';
import { promisify } from 'node:util';
import { startApp } from '../app.js';
import { startSshd } from '../sshd/container.js';

// Characters that could break a shell, PHP, SQL or an option file.
export const PASSWORD = `zq9 w'q"u\\o#t$e ;x`;
const php = (text) => `'${text.replace(/['\\]/g, '\\$&')}'`;
export const text = (value) => `'${String(value).replace(/\\/g, '\\\\').replace(/'/g, "\\'")}'`;

export const config = (database, { prefix = 'wp_', host = 'db', password = PASSWORD } = {}) => `<?php
define('DB_NAME', '${database}');
define('DB_USER', '${database}');
define('DB_PASSWORD', ${php(password)});
define('DB_HOST', '${host}');
// $table_prefix = 'old_';
$table_prefix = '${prefix}';
`;

/** The role list of one user as WordPress stores it. */
export const caps = (...names) => `a:${names.length}:{${names.map((n) => `s:${n.length}:"${n}";b:1;`).join('')}}`;

export const tables = (p) => `
CREATE TABLE ${p}users (ID bigint PRIMARY KEY, user_login varchar(60), user_registered datetime, user_pass varchar(100), user_email varchar(100));
CREATE TABLE ${p}usermeta (umeta_id bigint AUTO_INCREMENT PRIMARY KEY, user_id bigint, meta_key varchar(255), meta_value longtext);
${posts(p)}`;

export const posts = (p) => `
CREATE TABLE ${p}posts (ID bigint PRIMARY KEY, post_title text, post_status varchar(20), post_type varchar(20));
CREATE TABLE ${p}postmeta (meta_id bigint AUTO_INCREMENT PRIMARY KEY, post_id bigint, meta_key varchar(255), meta_value longtext);`;

export const user = (p, id, login, meta, { registered = '2020-03-04 05:06:07', key = `${p}capabilities` } = {}) => `
INSERT IGNORE INTO ${p}users VALUES (${id}, ${text(login)}, '${registered}', 'smtest-hash-${id}', 'smtest-mail-${id}@secret.example');
INSERT INTO ${p}usermeta (user_id, meta_key, meta_value) VALUES (${id}, '${key}', ${text(meta)});`;

/** An Elementor page with one form. fields: [{ field_type, ... }]. */
export const form = (...fields) =>
  JSON.stringify([
    { elType: 'section', elements: [{ elType: 'column', elements: [{ elType: 'widget', widgetType: 'form', settings: { form_fields: [{ field_type: 'email' }, ...fields] }, elements: [] }] }] },
  ]);
export const upload = (more = {}) => ({ field_type: 'upload', field_label: 'smtest-field-label', ...more });

export const page = (p, id, title, data, { status = 'publish', type = 'page' } = {}) => `
INSERT INTO ${p}posts VALUES (${id}, ${text(title)}, '${status}', '${type}');
INSERT INTO ${p}postmeta (post_id, meta_key, meta_value) VALUES (${id}, '_elementor_data', ${text(data)});`;

export const plugin = (name, version) => `<?php\n/*\nPlugin Name: ${name}\nVersion: ${version}\n*/\n`;

/**
 * image: the database server. client: its command line program. add: what the web server gets on
 * top of the test sshd. Returns the helpers; remove() takes everything away.
 */
export async function startStack({ name, image, client, options = [], env, add }) {
  const tag = randomBytes(4).toString('hex');
  const network = `smtest-${name}-net-${tag}`;
  const database = `smtest-${name}-db-${tag}`;
  let sshd;
  let web;
  const logged = [];
  const originals = {};
  const removeDocker = () => {
    spawnSync('docker', ['rm', '-f', '-v', database], { timeout: 60_000 });
    spawnSync('docker', ['network', 'rm', network], { timeout: 60_000 });
  };
  process.on('exit', removeDocker);
  const remove = () => {
    web?.stop();
    sshd?.remove();
    removeDocker();
    process.removeListener('exit', removeDocker);
    Object.assign(console, originals);
  };

  const exec = promisify(execFile);
  await exec('docker', ['network', 'create', network], { timeout: 60_000 });
  const started = exec(
    'docker',
    ['run', '-d', '--name', database, '--network', network, '--network-alias', 'db', '--tmpfs', '/var/lib/mysql', ...env.flatMap((v) => ['-e', v]), image, ...options],
    { timeout: 540_000 },
  );
  [sshd] = await Promise.all([startSshd(['--network', network], add), started]);

  const sql = (statements) =>
    execFileSync('docker', ['exec', '-i', database, client, '-uroot', '-psmtest-root', '-N', '--raw'], {
      input: statements,
      encoding: 'utf8',
      stdio: ['pipe', 'pipe', 'pipe'],
    });
  for (let i = 0; ; i += 1) {
    try {
      await exec('docker', ['exec', database, client, '-h127.0.0.1', '-uroot', '-psmtest-root', '-e', 'select 1']);
      break;
    } catch (error) {
      if (i > 400) throw error;
      await delay(300);
    }
  }
  const ip = execFileSync('docker', ['inspect', '-f', '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}', sshd.name], { encoding: 'utf8' }).trim();

  /** A database with its own user, who may do anything with it: the check still only reads. */
  const create = (db, statements) =>
    sql(`CREATE DATABASE ${db}; CREATE USER '${db}'@'%' IDENTIFIED BY ${text(PASSWORD)};
      GRANT ALL ON ${db}.* TO '${db}'@'%'; USE ${db}; SET SESSION sql_mode = ''; ${statements}`);

  const put = (file, content, mode = '644') =>
    sshd.inside(`mkdir -p "$(dirname ${file})" && printf '%s' '${Buffer.from(content).toString('base64')}' | base64 -d >${file} && chmod ${mode} ${file}`);
  /** A WordPress folder. plugins: { folder: [name, version] }. */
  async function site(folder, wpConfig, plugins = {}) {
    await put(`${folder}/wp-includes/version.php`, "<?php\n$wp_version = '6.8';\n");
    await put(`${folder}/wp-config.php`, wpConfig, '640');
    for (const [slug, [title, version]] of Object.entries(plugins)) {
      await put(`${folder}/wp-content/plugins/${slug}/${slug}.php`, plugin(title, version));
    }
  }

  for (const method of ['log', 'error', 'warn']) {
    originals[method] = console[method];
    console[method] = (...args) => logged.push(args.join(' '));
  }
  // Every name of a site is this server.
  web = await startApp({ scanOptions: { lookup: async () => [{ address: ip, family: 4 }] } });
  web.db.prepare("INSERT INTO settings (key, value) VALUES ('app_url', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value").run(web.base);

  function addServer(label, { username = 'root', password = 'smtest-root-pw', info = null } = {}) {
    const id = web.addServer({ name: label, username, password });
    web.db.prepare('UPDATE servers SET host = ?, info = ? WHERE id = ?').run(ip, info && JSON.stringify(info), id);
    return id;
  }

  const seen = [];
  /** One WordPress check of a server, while the process list of the server is watched. */
  async function scan(serverId, site) {
    const { scans } = web.app.locals;
    const target = await scans.saveTarget({ serverId, site, options: { groups: ['wordpress'] }, user: 'admin' });
    const { id, error } = await scans.startScan(target);
    assert.equal(error, undefined);
    let running = true;
    const watch = (async () => {
      while (running) seen.push(await sshd.inside('ps -eo args; cat /proc/[0-9]*/environ 2>/dev/null | tr "\\0" "\\n" | grep -a MYSQL || true'));
    })();
    await scans.wait(id);
    running = false;
    await watch;
    const { crypto } = web.app.locals;
    const found = web.db
      .prepare('SELECT * FROM findings WHERE scan_id = ? ORDER BY id')
      .all(id)
      .map((f) => ({ ...f, evidence: f.evidence_enc ? crypto.decrypt(f.evidence_enc) : '' }));
    const [tool] = web.db.prepare('SELECT * FROM scan_tools WHERE scan_id = ?').all(id);
    assert.deepEqual([tool.state, tool.error], ['done', null]);
    const missed = JSON.parse(tool.missed ?? '[]').join('\n');
    const of = (start) => found.filter((f) => f.dedupe_key.startsWith(start));
    return { id, found, of, tool, missed };
  }

  /** The page and both reports of a check, and nothing secret anywhere. */
  async function output(id) {
    const read = async (url) => (await web.get(url)).text();
    const shown = await read(`/checks/scans/${id}`);
    const html = await read(`/checks/scans/${id}/report.html`);
    const json = await read(`/checks/scans/${id}/report.json`);
    const rows = ['findings', 'scan_tools', 'scans', 'outbox', 'wp_admins'].map((t) => web.db.prepare(`SELECT * FROM ${t}`).all());
    const { crypto } = web.app.locals;
    const evidence = rows[0].map((f) => (f.evidence_enc ? crypto.decrypt(f.evidence_enc) : ''));
    const everything = [shown, html, json, JSON.stringify(rows), ...evidence, ...logged, ...seen].join('\n');
    for (const secret of [PASSWORD, 'zq9 w', 'smtest-hash', 'smtest-mail', 'secret.example', 'smtest-field-label']) {
      assert.ok(!everything.includes(secret), `${secret} came out`);
    }
    return { page: shown, html, json: JSON.parse(json) };
  }

  /** Every file below the folders with its content, and no temporary folder left. */
  const files = async (...folders) => {
    assert.equal(await sshd.inside("ls -d /var/tmp/server-manager.* /home/*/.server-manager.* 2>/dev/null || true"), '');
    return sshd.inside(`find ${folders.join(' ')} -type f -exec sha256sum {} + | sort`);
  };

  return { web: () => web, sshd, sql, create, put, site, addServer, scan, output, files, logged, remove };
}
