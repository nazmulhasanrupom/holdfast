import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdtempSync, mkdirSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { after, before, describe, test } from 'node:test';
import { gzipSync } from 'node:zlib';
import { loadCrypto } from '../src/crypto.js';
import { openDb } from '../src/db.js';
import { wordpressAdapter } from '../src/scan/adapters.js';
import { createScans } from '../src/scan/engine.js';
import { buildReport } from '../src/scan/report.js';
import { score } from '../src/scan/score.js';
import { discoverScript, lookScript, readDiscovery, readLook, readRecords, uploadFolders } from '../src/scan/wp-collect.js';
import { fileFindings } from '../src/scan/wp-files.js';
import { dockerMissing, startSshd } from './fixtures/sshd/container.js';
import { CONTENT_MARK, DB_PASSWORD, FILES, logLine } from './fixtures/wp/site.js';

const work = mkdtempSync(path.join(tmpdir(), 'smtest-wpfiles-'));
after(() => rmSync(work, { recursive: true, force: true }));

function plant(folder, files = FILES) {
  for (const [name, text] of Object.entries(files)) {
    mkdirSync(path.join(folder, path.dirname(name)), { recursive: true });
    writeFileSync(path.join(folder, name), text);
  }
  return folder;
}
const sh = (script) => readRecords(execFileSync('sh', ['-c', script], { maxBuffer: 1e7, env: { ...process.env, HOME: work } }).toString(), 'M1');
const discover = (roots) => readDiscovery(sh(discoverScript({ mark: 'M1', roots, shared: true })));
const look = (folders, allowed) =>
  readLook(sh(lookScript({ mark: 'M1', uploads: folders.map((f) => ({ path: f })), logs: [], allowed, cutoff: 0 })));
const sha = (text) => createHash('sha256').update(text).digest('hex');

describe('finding WordPress and PHP in uploads', () => {
  const root = path.join(work, 'www');
  const shop = path.join(root, 'shop');
  const uploads = path.join(shop, 'wp-content/uploads');
  before(() => {
    plant(shop);
    symlinkSync('/etc/passwd', path.join(uploads, 'link.php'));
    symlinkSync('/etc', path.join(uploads, 'away'));
    plant(path.join(root, 'moved'), {
      'core/wp-includes/version.php': '<?php\n',
      // One folder above, with the content folder and the uploads folder moved.
      'wp-config.php': `<?php\n// define('UPLOADS', 'commented');\ndefine('DB_PASSWORD', '${DB_PASSWORD}');\ndefine('WP_CONTENT_DIR', '${root}/moved/app');\ndefine("UPLOADS", "media");\n`,
      'app/uploads/a.php': '<?php\n',
    });
    plant(path.join(root, 'odd'), { 'wp-includes/version.php': '', 'wp-config.php': "<?php\ndefine('WP_CONTENT_DIR', __DIR__ . '/x');\n" });
    plant(path.join(root, 'shop/node_modules/x'), { 'wp-includes/version.php': '' });
  });

  test('the sites, and only the two settings of wp-config.php', () => {
    const found = discover([root, path.join(work, 'missing')]);
    assert.equal(found.done, true);
    assert.deepEqual(found.sites.map((s) => s.folder), [`${root}/moved/core`, `${root}/odd`, shop]);
    const [moved, odd, plain] = found.sites;
    assert.deepEqual(moved.consts, { WP_CONTENT_DIR: `${root}/moved/app`, UPLOADS: 'media' });
    assert.deepEqual(odd.consts, { WP_CONTENT_DIR: null });
    assert.deepEqual(plain.consts, {});
    assert.deepEqual(uploadFolders(moved), [`${root}/moved/app/uploads`, `${root}/moved/core/wp-content/uploads`, `${root}/moved/core/media`]);
    assert.ok(!JSON.stringify([...found.sites]).includes(DB_PASSWORD));
  });

  test('PHP files by name, the harmless index.php left out, links not followed, nothing of the content', () => {
    const found = look([uploads], [root]);
    const names = found.files.map((f) => `${f.type} ${path.relative(uploads, f.path)}`).sort();
    assert.deepEqual(names, [
      'link link.php',
      'php 2026/01/index.php',
      "php 2026/01/odd 'name\n\twith\u001b.phtml",
      'php 2026/01/photo.php.jpg',
      'php 2026/01/shell.php',
    ]);
    assert.deepEqual(found.harmless.map((f) => path.relative(uploads, f.path)).sort(), ['2026/index.php', 'index.php']);
    assert.deepEqual(
      found.confs.map((c) => `${c.directive} ${path.relative(uploads, c.path)}`).sort(),
      ['AddHandler elementor/forms/.htaccess', 'auto_prepend_file elementor/.user.ini'],
    );
    assert.ok(found.dirlinks.has(0));
    const shell = found.files.find((f) => f.path.endsWith('shell.php'));
    assert.equal(shell.sha, sha(FILES['wp-content/uploads/2026/01/shell.php']));
    assert.equal(shell.size, Buffer.byteLength(FILES['wp-content/uploads/2026/01/shell.php']));
    assert.ok(Math.abs(shell.when - Date.now() / 1000) < 600);
    assert.ok(!JSON.stringify(found, (k, v) => (v instanceof Set || v instanceof Map ? [...v] : v)).includes(CONTENT_MARK));
  });

  test('an uploads folder that is a link out of the websites is not looked at', () => {
    const out = plant(path.join(work, 'elsewhere'), { 'x.php': '<?php\n' });
    const link = path.join(root, 'linked');
    symlinkSync(out, link);
    const found = look([link], [root]);
    assert.deepEqual(found.files, []);
    assert.deepEqual(found.notes, [{ note: 'outside', n: 0 }]);
  });

  test('a harmless index.php holds only comments, however it is written', () => {
    const cases = {
      a: ['', true],
      b: ['<?php\n', true],
      c: ['\ufeff<?php\n/**\n * x\n */\n# y\n// z ?>\n', true],
      d: ['<?php // a ?> <b>', false],
      e: ['<?php /* */ system($_GET[1]);', false],
      f: ['<?php\n#[A] system(1);', false],
      g: ['<?php \0system(1);', false],
      h: ['<?= 1 ?>', false],
      i: [`<?php //${'x'.repeat(300)}`, false],
      j: ['<?php /* never closed', false],
    };
    const folder = path.join(root, 'index');
    plant(folder, Object.fromEntries(Object.entries(cases).map(([name, [text]]) => [`${name}/index.php`, text])));
    const found = look([folder], [root]);
    assert.deepEqual(
      found.harmless.map((f) => path.basename(path.dirname(f.path))).sort(),
      Object.keys(cases).filter((name) => cases[name][1]),
    );
  });

  test('one finding per file up to 20, the rest counted, and the grade it gives', () => {
    const files = Array.from({ length: 25 }, (_, i) => ({ type: 'php', size: 1, when: i, sha: 'a'.repeat(64), path: `/s/wp-content/uploads/${i}.php` }));
    const found = fileFindings({ folder: '/s', files });
    assert.equal(found.length, 21);
    assert.equal(found[0].where_at, '/s/wp-content/uploads/24.php');
    assert.equal(found[0].dedupe_key, 'wp:php:/s:wp-content/uploads/24.php');
    assert.match(found[0].evidence, /^Path: .*\nSize: 1 bytes\nChanged: 1970-01-01 00:00:24 UTC\nSHA-256: a{64}$/);
    assert.match(found[0].fix, /keys in wp-config\.php/);
    assert.match(found[20].evidence, /^5 more PHP files/);
    assert.equal(score(found.slice(0, 1)).grade, 'D');
    assert.equal(score(found.slice(0, 3)).grade, 'F');
  });
});

describe('through the engine on a real server', { skip: dockerMissing }, () => {
  const SITE = '/var/www/shop';
  const OWN_SITE = '/home/plain/www/own.test/public_html';
  const NGINX = `server {
  listen 8080;
  server_name shop.test;
  root ${SITE};
  access_log /var/log/nginx/shop.access.log;
  location ~ \\.php$ { fastcgi_pass 127.0.0.1:1; }
  location ~* /uploads/.*\\.php$ { deny all; }
}
`;
  let server;
  let ip;
  let gateway;

  const b64 = (text) => gzipSync(text).toString('base64');
  // Packed, so that a long log still fits on one command line.
  const put = async (name, text) => server.inside(`mkdir -p "$(dirname ${name})" && echo ${b64(text)} | base64 -d | gzip -d > ${name}`);
  const listing = () => server.inside("find /var/www /home /etc/nginx /var/log/nginx -printf '%s %m %T@ %p\\0' | sort -z | sha256sum");

  before(async () => {
    server = await startSshd([], {
      tag: 'smtest-wp-sshd',
      run: 'apt-get update && apt-get install -y --no-install-recommends nginx && rm -rf /var/lib/apt/lists/*',
    });
    ip = (await server.inside('hostname -i')).trim().split(' ')[0];
    const source = plant(path.join(work, 'planted'));
    const tar = execFileSync('tar', ['-C', source, '-cf', '-', '.']).toString('base64');
    for (const folder of [SITE, OWN_SITE]) {
      await server.inside(`mkdir -p ${folder} && echo ${tar} | base64 -d | tar -xf - -C ${folder}`);
    }
    await put('/etc/nginx/conf.d/shop.conf', NGINX);
    await server.inside('nginx');
    // The address Holdfast comes from, as the server sees it.
    gateway = (await server.inside("ip route | awk '/default/ { print $3 }'")).trim();
    const log = [
      logLine('198.51.100.7', 'POST /wp-content/uploads/2026/01/shell.php HTTP/1.1', 200),
      logLine('198.51.100.7', 'GET /wp-content/uploads/2026/01/gone.php HTTP/1.1', 200),
      logLine('198.51.100.7', 'GET /wp-content/uploads/index.php HTTP/1.1', 200, { bytes: 0 }),
      ...Array.from({ length: 1001 }, (_, i) => logLine('198.51.100.8', `GET /a${i} HTTP/1.1`, 404)),
      ...Array.from({ length: 1002 }, (_, i) => logLine(gateway, `GET /b${i} HTTP/1.1`, 404)),
    ].join('');
    await put('/var/log/nginx/shop.access.log', log);
    await put('/home/plain/www/own.test/logs/own.test-2026.log', logLine('198.51.100.9', 'GET /wp-content/uploads/2026/01/shell.php HTTP/1.1', 200));
    await server.inside('chown -R plain:plain /home/plain/www');
  });
  after(() => server?.remove());

  function setup(t) {
    const dataDir = mkdtempSync(path.join(work, 'data-'));
    const db = openDb(dataDir);
    const crypto = loadCrypto(dataDir);
    const lookup = async (host) => [{ address: host === 'own.test' || host === 'shop.test' ? ip : host, family: 4 }];
    const scans = createScans({ db, crypto, scanOptions: { adapters: [wordpressAdapter], lookup } });
    t.after(() => {
      scans.close();
      db.close();
    });
    const logged = [];
    for (const method of ['log', 'error', 'warn']) t.mock.method(console, method, (...args) => logged.push(args.join(' ')));
    const addServer = (user, password, info = null) =>
      Number(
        db
          .prepare(
            `INSERT INTO servers (name, host, port, username, auth_type, secret_enc, info, created_at)
             VALUES (?, ?, 22, ?, 'password', ?, ?, 0)`,
          )
          .run(`box ${user}`, ip, user, crypto.encrypt(JSON.stringify({ password })), info && JSON.stringify(info)).lastInsertRowid,
      );
    const scan = async (targetId) => {
      const { id, error } = await scans.startScan(targetId);
      assert.equal(error, undefined);
      // What is seen in the process list while the check runs.
      let running = true;
      const seen = [];
      const watch = (async () => {
        while (running) seen.push(await server.inside('ps -eo args'));
      })();
      await scans.wait(id);
      running = false;
      await watch;
      const found = db
        .prepare('SELECT * FROM findings WHERE scan_id = ? ORDER BY id')
        .all(id)
        .map((f) => ({ ...f, evidence: f.evidence_enc ? crypto.decrypt(f.evidence_enc) : '' }));
      const row = db.prepare('SELECT * FROM scans WHERE id = ?').get(id);
      const rows = db.prepare('SELECT * FROM scan_tools WHERE scan_id = ?').all(id);
      const [tool] = rows;
      const report = buildReport({ target: { name: 'x' }, scan: row, findings: found, rows, offered: scans.groups(), label: scans.toolLabel });
      const everything = JSON.stringify([found, rows, row, report, logged]) + seen.join('');
      for (const secret of [DB_PASSWORD, CONTENT_MARK, 'smtest-agent', 'referrer.example']) {
        assert.ok(!everything.includes(secret), `${secret} came out`);
      }
      const by = (key) => found.find((f) => f.dedupe_key === key);
      return { row, tool, found, by, missed: tool.missed ? JSON.parse(tool.missed) : [] };
    };
    return { db, scans, addServer, scan };
  }

  test('as root: the files, the nginx rule and the logs, and nothing is changed', async (t) => {
    const { scans, addServer, scan } = setup(t);
    const serverId = addServer('root', 'smtest-root-pw');
    const before = await listing();
    const target = await scans.saveTarget({ serverId, options: { groups: ['wordpress'] } });
    const { row, tool, found, by, missed } = await scan(target);
    assert.deepEqual([tool.state, tool.error], ['done', null]);
    // Both planted copies are on this server.
    assert.match(tool.summary, /^2 sites, \d+ problems\.$/);
    assert.equal(row.score_grade, 'F');
    const up = 'wp-content/uploads';
    assert.equal(by(`wp:php:${SITE}:${up}/2026/01/shell.php`).severity, 'critical');
    assert.ok(by(`wp:php:${SITE}:${up}/2026/01/index.php`));
    assert.equal(by(`wp:php:${SITE}:${up}/index.php`), undefined);
    assert.equal(by(`wp:name:${SITE}:${up}/2026/01/photo.php.jpg`).severity, 'info');
    assert.equal(by(`wp:conf:${SITE}:${up}/elementor/forms/.htaccess:AddHandler`).severity, 'high');
    const nginx = by(`wp:nginx:${SITE}:shop.test`);
    assert.equal(nginx.severity, 'high');
    assert.match(nginx.evidence, /Answered by: \/etc\/nginx\/conf\.d\/shop\.conf:6: location ~ \\\.php\$/);
    assert.match(nginx.evidence, /Never used for it: .*shop\.conf:7:/);
    assert.match(by(`wp:ran:${SITE}:/wp-content/uploads/2026/01/shell.php`).evidence, /The file is there now/);
    assert.match(by(`wp:ran:${SITE}:/wp-content/uploads/2026/01/gone.php`).evidence, /gone now/);
    assert.equal(by(`wp:ran:${SITE}:/wp-content/uploads/index.php`), undefined);
    assert.equal(by(`wp:404:${SITE}:198.51.100.8`).severity, 'medium');
    assert.equal(by(`wp:404:${SITE}:${gateway}`).title, 'This is the address of Holdfast itself');
    // The other copy has no server block: said, not called clean.
    assert.ok(missed.some((line) => line.includes(OWN_SITE) && /not checked/.test(line)), missed.join('\n'));
    assert.equal(await listing(), before);

    const again = await scan(target);
    assert.deepEqual(again.found.map((f) => f.dedupe_key).sort(), found.map((f) => f.dedupe_key).sort());
  });

  test('one website of a server, and one that no setting names', async (t) => {
    const { db, scans, addServer, scan } = setup(t);
    const serverId = addServer('root', 'smtest-root-pw', { sites: [{ name: 'shop.test' }, { name: 'own.test' }] });
    const shop = await scan(await scans.saveTarget({ serverId, site: 'shop.test', options: { groups: ['wordpress'] } }));
    assert.match(shop.tool.summary, /^1 site, /);
    assert.ok(shop.found.every((f) => !f.where_at.includes(OWN_SITE)));
    const unknown = await scan(await scans.saveTarget({ serverId, site: 'own.test', options: { groups: ['wordpress'] } }));
    assert.equal(unknown.tool.state, 'skipped');
    assert.match(unknown.missed.join('\n'), /names own\.test, so no folder was looked at/);
    assert.equal(db.prepare('SELECT COUNT(*) AS n FROM findings WHERE scan_id = ?').get(unknown.row.id).n, 0);
  });

  test('shared hosting: a login without root, only its own site folders', async (t) => {
    const { scans, addServer, scan } = setup(t);
    const serverId = addServer('plain', 'smtest-plain-pw', { shared: true, siteFolders: [{ root: OWN_SITE }] });
    const before = await listing();
    const { tool, found, by, missed } = await scan(await scans.saveTarget({ serverId, site: 'own.test', options: { groups: ['wordpress', 'host'] } }));
    assert.deepEqual([tool.state, tool.error], ['done', null]);
    assert.match(tool.summary, /^1 site, /);
    assert.ok(by(`wp:php:${OWN_SITE}:wp-content/uploads/2026/01/shell.php`));
    assert.match(by(`wp:ran:${OWN_SITE}:/wp-content/uploads/2026/01/shell.php`).evidence, /198\.51\.100\.9/);
    assert.ok(found.every((f) => !f.where_at.startsWith(SITE) && !/nginx/.test(f.dedupe_key)));
    assert.match(missed.join('\n'), /whether the web server runs PHP/);
    assert.equal(await listing(), before);
  });

  test('a server without WordPress', async (t) => {
    const { scans, addServer, scan } = setup(t);
    const serverId = addServer('nopass', 'smtest-nopass-pw');
    await server.inside(`mv ${SITE}/wp-includes /tmp/a && mv ${OWN_SITE}/wp-includes /tmp/b`);
    t.after(() => server.inside(`mv /tmp/a ${SITE}/wp-includes; mv /tmp/b ${OWN_SITE}/wp-includes`));
    const { tool } = await scan(await scans.saveTarget({ serverId, options: { groups: ['wordpress'] } }));
    assert.deepEqual([tool.state, tool.summary], ['skipped', 'No WordPress was found.']);
  });
});
