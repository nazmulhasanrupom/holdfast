import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { after, before, describe, test } from 'node:test';
import { wordpressAdapter } from '../src/scan/adapters.js';
import { coreFindings, createChecksumLists, parseList, pluginFindings, readSums } from '../src/scan/wp-checksums.js';
import { NO_KEY } from '../src/scan/wp-software.js';
import { startApp } from './fixtures/app.js';
import { dockerMissing, startSshd } from './fixtures/sshd/container.js';
import { FEED_KEY, startRemote } from './fixtures/wp/remote.js';

const work = mkdtempSync(path.join(tmpdir(), 'smtest-wpsums-'));
after(() => rmSync(work, { recursive: true, force: true }));
const md5 = (text) => createHash('md5').update(text).digest('hex');
const sha256 = (text) => createHash('sha256').update(text).digest('hex');
const listOf = (files) => Object.fromEntries(Object.entries(files).map(([file, text]) => [file, md5(text)]));

test('lists: one hash or several, md5 or sha256, and no odd paths', () => {
  const list = parseList({ 'a.php': { md5: md5('a'), sha256: sha256('a') }, 'b.php': { md5: [md5('b'), md5('c')] } });
  assert.deepEqual(list, { algo: 'md5', files: { 'a.php': [md5('a')], 'b.php': [md5('b'), md5('c')] } });
  assert.deepEqual(parseList({ 'a.php': { sha256: [sha256('a')] } }), { algo: 'sha256', files: { 'a.php': [sha256('a')] } });
  assert.equal(parseList({ '../a': md5('a'), '/etc/passwd': md5('a'), 'x\ny': md5('a'), ok: 'not a hash' }), null);
  assert.equal(parseList(false), null);
});

describe('getting the lists', () => {
  test('kept on disk, a missing one for a day, and nothing odd is asked for', async (t) => {
    const remote = await startRemote({ core: { '6.8/en_US': listOf({ 'index.php': 'i' }) }, plugins: { 'good/1.0': { 'good.php': { md5: md5('g') } } } });
    t.after(() => remote.stop());
    const lists = createChecksumLists({ dataDir: mkdtempSync(path.join(work, 'd-')), ...remote.endpoints });
    // No list in German: the English one.
    assert.deepEqual((await lists.core('6.8', 'de_DE')).files, { 'index.php': [md5('i')] });
    assert.equal((await lists.plugin('good', '1.0')).algo, 'md5');
    assert.equal(await lists.plugin('paid', '1.0'), null);
    const asked = remote.state.requests.length;
    assert.ok(await lists.core('6.8', 'de_DE'));
    assert.ok(await lists.plugin('good', '1.0'));
    assert.equal(await lists.plugin('paid', '1.0'), null);
    for (const [slug, version] of [['../x', '1.0'], ['a/b', '1.0'], ['good', '1.0/../2'], ['good', '1.0?x=1'], ['', '1'], ['good', '']]) {
      assert.equal(await lists.plugin(slug, version), null);
    }
    assert.equal(await lists.core('6.8&locale=x', 'en_US'), null);
    assert.equal(remote.state.requests.length, asked);
  });

  test('wordpress.org that cannot be reached is said, not taken as no list', async () => {
    const lists = createChecksumLists({ dataDir: mkdtempSync(path.join(work, 'd-')), core: 'http://127.0.0.1:9/', plugins: 'http://127.0.0.1:9/', gapMs: 0 });
    await assert.rejects(lists.plugin('good', '1.0'), { unreachable: true });
    await assert.rejects(lists.core('6.8', 'en_US'), { unreachable: true });
  });
});

const found = (files, more = '') => readSums(`${Object.entries(files).map(([f, t]) => `${md5(t)}  ./${f}`).join('\n')}\n#rc 0\n${more}#end\n`);
const CORE = { 'index.php': 'i', 'wp-load.php': 'l', 'wp-admin/a.php': 'a', 'wp-includes/b.php': 'b', 'wp-includes/c.php': 'c', 'readme.html': 'r', 'wp-content/x.php': 'x' };
const core = (files, more) => coreFindings({ folder: '/s', version: '6.8', list: parseList(listOf(CORE)), found: found(files, more) });

describe('what does not fit', () => {
  test('a clean core, with the harmless files that owners and hosts add', () => {
    const { findings, missing } = core({
      ...CORE,
      'readme.html': 'other',
      'wp-config.php': 'secret',
      'wp-config-sample.php': 's',
      'wp-includes/languages/de_DE.mo': 'm',
      'wp-includes/languages/de_DE.l10n.php': 'm',
      'wp-admin/error_log': 'e',
    });
    assert.deepEqual([findings, missing], [[], []]);
  });

  test('changed, added and missing files of the core', () => {
    const { 'wp-load.php': gone, ...rest } = CORE;
    const { findings, missing } = core(
      { ...rest, 'wp-includes/b.php': 'bad', 'wp-admin/evil.php': 'e', 'wp-admin/note.txt': 'n', 'wp-includes/languages/shell.php': 's', 'own.php': 'o' },
      '#link wp-includes/link.php\n#odd 1\n',
    );
    assert.equal(gone, 'l');
    assert.deepEqual(missing, ['wp-load.php']);
    assert.deepEqual(findings.map((f) => [f.severity, f.dedupe_key]), [['high', 'wp:core:/s'], ['medium', 'wp:core-top:/s']]);
    assert.match(findings[0].evidence, /^Version: 6\.8\n1 changed, 5 that do not belong there\.\n/);
    assert.ok(findings[0].evidence.indexOf('evil.php') < findings[0].evidence.indexOf('note.txt'));
    assert.match(findings[0].fix, /Reinstall version 6\.8/);
    assert.equal(findings[1].evidence, 'file: own.php');
  });

  test('an update that stopped half way is said, and at most 20 paths are shown', () => {
    const files = Object.fromEntries(Array.from({ length: 30 }, (_, i) => [`wp-includes/f${i}.php`, 'new']));
    const [finding] = coreFindings({
      folder: '/s',
      version: '6.9',
      list: parseList(listOf(files)),
      found: found(Object.fromEntries(Object.keys(files).map((f) => [f, 'old'])), '#maintenance\n'),
    }).findings;
    assert.match(finding.evidence, /Most files do not match version 6\.9/);
    assert.match(finding.evidence, /\.maintenance/);
    assert.match(finding.evidence, /and 10 more/);
  });

  const item = { type: 'plugin', dir: 'good', name: 'Good', version: '1.0' };
  const FILES = { 'good.php': 'g', 'inc/a.php': 'a', 'inc/b.php': 'b', 'inc/c.php': 'c', 'readme.txt': 'r' };
  const plugin = (files) => pluginFindings({ folder: '/s', item, list: parseList(listOf(FILES)), found: found(files) });

  test('a plugin with a changed and an added PHP file; other new files and the readme do not count', () => {
    assert.deepEqual(plugin({ ...FILES, 'readme.txt': 'x', 'cache/data.json': 'd' }).findings, []);
    const [finding] = plugin({ ...FILES, 'inc/a.php': 'bad', 'inc/door.php': 'd' }).findings;
    assert.deepEqual([finding.severity, finding.title], ['high', 'Plugin files differ from wordpress.org: Good']);
    assert.match(finding.evidence, /1 changed, 1 added\./);
  });

  test('a paid plugin with the name of a free one cannot be verified', () => {
    const result = plugin({ 'good.php': 'paid', 'inc/a.php': 'paid', 'pro/x.php': 'x' });
    assert.deepEqual([result.verify, result.findings], [false, []]);
  });
});

describe('through the engine on a real server', { skip: dockerMissing }, () => {
  const SITE = '/var/www/shop';
  const header = (name, version) => `<?php\n/*\n * Plugin Name: ${name}\n * Version: ${version}\n */\n// smtest-content-mark\n`;
  const CORE_FILES = {
    'wp-includes/version.php': "<?php\n$wp_version = '6.8';\n",
    'index.php': '<?php\n// front\n',
    'wp-admin/admin.php': '<?php\n// admin\n',
    'wp-includes/load.php': '<?php\n// load\n',
  };
  const GOOD = { 'good.php': header('Good', '1.0'), 'inc.php': '<?php\n// inc\n' };
  const planted = {
    ...CORE_FILES,
    'wp-includes/load.php': '<?php\n// smtest-content-mark changed\n',
    'wp-includes/door.php': '<?php\n// smtest-content-mark added\n',
    'wp-config.php': "<?php\ndefine('DB_PASSWORD', 'smtest-wp-secret');\n",
    'wp-content/plugins/good/good.php': GOOD['good.php'],
    'wp-content/plugins/good/inc.php': '<?php\n// smtest-content-mark changed\n',
    'wp-content/plugins/elementor-pro/elementor-pro.php': header('Elementor Pro', '4.2.1'),
  };
  let server;
  let remote;
  let web;
  let ip;

  before(async () => {
    server = await startSshd();
    ip = (await server.inside('hostname -i')).trim().split(' ')[0];
    const source = path.join(work, 'planted');
    for (const [name, text] of Object.entries(planted)) {
      mkdirSync(path.join(source, path.dirname(name)), { recursive: true });
      writeFileSync(path.join(source, name), text);
    }
    const tar = execFileSync('tar', ['-C', source, '-cf', '-', '.']).toString('base64');
    await server.inside(`mkdir -p ${SITE} && echo ${tar} | base64 -d | tar -xf - -C ${SITE}`);
    remote = await startRemote({
      core: { '6.8/en_US': listOf(CORE_FILES) },
      plugins: { 'good/1.0': Object.fromEntries(Object.entries(GOOD).map(([f, t]) => [f, { md5: md5(t), sha256: sha256(t) }])) },
    });
    web = await startApp({
      wpEndpoints: remote.endpoints,
      scanOptions: { adapters: [wordpressAdapter], lookup: async (host) => [{ address: host, family: 4 }] },
    });
  });
  after(() => {
    web?.stop();
    remote?.stop();
    server?.remove();
  });

  const listing = () => server.inside(`find /var/www -printf '%s %m %T@ %p\\0' | sort -z | sha256sum; find /var/www -type f -exec md5sum {} + | sort`);

  test('known holes and changed files, without and with a key, and nothing is changed', async (t) => {
    const logged = [];
    for (const method of ['log', 'error', 'warn']) t.mock.method(console, method, (...args) => logged.push(args.join(' ')));
    const { crypto, db } = web;
    const serverId = Number(
      db
        .prepare(`INSERT INTO servers (name, host, port, username, auth_type, secret_enc, created_at) VALUES ('box', ?, 22, 'root', 'password', ?, 0)`)
        .run(ip, crypto.encrypt(JSON.stringify({ password: 'smtest-root-pw' }))).lastInsertRowid,
    );
    const { scans } = web.app.locals;
    const target = await scans.saveTarget({ serverId, options: { groups: ['wordpress'] } });
    const scan = async () => {
      const { id, error } = await scans.startScan(target);
      assert.equal(error, undefined);
      await scans.wait(id);
      const found = db
        .prepare('SELECT * FROM findings WHERE scan_id = ? ORDER BY id')
        .all(id)
        .map((f) => ({ ...f, evidence: f.evidence_enc ? crypto.decrypt(f.evidence_enc) : '' }));
      const [tool] = db.prepare('SELECT * FROM scan_tools WHERE scan_id = ?').all(id);
      const page = await (await web.get(`/checks/scans/${id}`)).text();
      const by = (key) => found.find((f) => f.dedupe_key === key);
      const missed = JSON.parse(tool.missed ?? '[]').join('\n');
      const everything = JSON.stringify([found, tool, logged]) + page;
      for (const secret of ['smtest-wp-secret', 'smtest-content-mark', FEED_KEY]) assert.ok(!everything.includes(secret), `${secret} came out`);
      return { found, tool, by, missed, page };
    };
    const before = await listing();

    const first = await scan();
    assert.deepEqual([first.tool.state, first.tool.error], ['done', null]);
    const hole = first.by(`wp:hole:${SITE}:plugin:elementor-pro`);
    assert.deepEqual([hole.severity, hole.cve], ['critical', 'CVE-2026-32475']);
    assert.ok(first.missed.includes(NO_KEY), first.missed);
    assert.ok(first.page.includes(NO_KEY) && first.page.includes('CVE-2026-32475'));
    const changed = first.by(`wp:core:${SITE}`);
    assert.equal(changed.severity, 'high');
    assert.match(changed.evidence, /changed: wp-includes\/load\.php/);
    assert.match(changed.evidence, /not part of WordPress: wp-includes\/door\.php/);
    assert.match(first.by(`wp:changed:${SITE}:good`).evidence, /changed: inc\.php/);
    assert.match(first.by(`wp:unverified:${SITE}`).evidence, /^plugin Elementor Pro 4\.2\.1$/);
    // Only versions, the language and folder names went to wordpress.org.
    assert.deepEqual(
      remote.state.requests.map((r) => r.path + r.query),
      ['/core?version=6.8&locale=en_US', '/plugins/elementor-pro/4.2.1.json', '/plugins/good/1.0.json'],
    );

    await web.post('/settings', { action: 'wp_key', wp_key: FEED_KEY });
    await web.app.locals.wp.feed.wait();
    const second = await scan();
    const again = second.found.filter((f) => f.dedupe_key === `wp:hole:${SITE}:plugin:elementor-pro`);
    assert.equal(again.length, 1);
    assert.match(again[0].evidence, /Source: Wordfence Intelligence/);
    assert.ok(!second.missed.includes(NO_KEY));
    assert.equal(await listing(), before);

    await server.inside(`sed -i 's/4\\.2\\.1/4.2.2/' ${SITE}/wp-content/plugins/elementor-pro/elementor-pro.php`);
    assert.equal((await scan()).by(`wp:hole:${SITE}:plugin:elementor-pro`), undefined);
  });
});
