import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, mkdirSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { after, describe, test } from 'node:test';
import { shellQuote } from '../src/ssh.js';
import { discoverScript, readDiscovery } from '../src/scan/wp-collect.js';
import { feedRows } from '../src/scan/wp-feed.js';
import { head, insideScript, readRecords } from '../src/scan/wp-ssh.js';
import { compareVersions, holeFindings, inRange, readVersions, versionsScript } from '../src/scan/wp-versions.js';
import { record } from './fixtures/wp/remote.js';

const work = mkdtempSync(path.join(tmpdir(), 'smtest-wpver-'));
after(() => rmSync(work, { recursive: true, force: true }));

function plant(folder, files) {
  for (const [name, text] of Object.entries(files)) {
    mkdirSync(path.join(folder, path.dirname(name)), { recursive: true });
    writeFileSync(path.join(folder, name), text);
  }
  return folder;
}
const run = (script) => readRecords(execFileSync('sh', ['-c', script], { maxBuffer: 1e7 }).toString(), 'M1');
const header = (name, version, more = '') => `<?php\n/**\n * Plugin Name: ${name}\n * Version: ${version}\n${more} */\necho 'smtest-content-mark';\n`;

function read(folder) {
  const sites = [{ folder, plugins: `${folder}/wp-content/plugins`, mu: `${folder}/wp-content/mu-plugins`, themes: `${folder}/wp-content/themes` }];
  const records = run(`${head('M1', 30)}${insideScript([folder])}${versionsScript(shellQuote, sites)}rec done\n`);
  assert.equal(records.at(-1).kind, 'done');
  return { ...readVersions(records, 1)[0], records };
}

test('version_compare as PHP does it', () => {
  const rising = ['1.0.dev', '1.0alpha', '1.0beta', '1.0RC1', '1.0', '1.0.1', '1.0pl1', '1.1', '1.9', '1.10', '2.0'];
  for (let i = 1; i < rising.length; i += 1) {
    assert.equal(compareVersions(rising[i - 1], rising[i]), -1, `${rising[i - 1]} < ${rising[i]}`);
    assert.equal(compareVersions(rising[i], rising[i - 1]), 1);
  }
  for (const [a, b, result] of [
    ['4.2.1-beta1', '4.2.1', -1],
    ['4.2.1', '4.2.2', -1],
    ['1.0', '1.0.0', -1],
    ['1.0-alpha', '1.0.a', 0],
    ['1.0_1', '1.0.1', 0],
    ['1.0a', '1.0b', -1],
    ['1.0', '1.0a', 1],
    ['01.002', '1.2', 0],
  ]) {
    assert.equal(compareVersions(a, b), result, `${a} against ${b}`);
  }
});

test('ranges, with their ends as the feed says', () => {
  const range = (from, fromInclusive, to, toInclusive) => ({ from, fromInclusive, to, toInclusive });
  assert.ok(inRange('4.2.1', range('*', true, '4.2.1', true)));
  assert.ok(!inRange('4.2.1', range('*', true, '4.2.1', false)));
  assert.ok(!inRange('4.0', range('4.0', false, '*', false)));
  assert.ok(inRange('4.0', range('4.0', true, '*', false)));
  assert.ok(!inRange('3.9', range('4.0', true, '5.0', true)));
});

describe('reading headers on a server', () => {
  const site = plant(path.join(work, 'site'), {
    'wp-includes/version.php': "<?php\n$wp_version = '6.8.1';\n$wp_local_package = 'de_DE';\n",
    'wp-content/plugins/elementor-pro/elementor-pro.php': header('Elementor Pro', '4.2.1', ' * Text Domain: elementor-pro\n').replaceAll('\n', '\r\n'),
    'wp-content/plugins/elementor-pro/aaa.php': '<?php // no header\n',
    'wp-content/plugins/hello.php': '<?php\n# Plugin Name: Hello\n// Version: 1.7.2 ?>\n',
    'wp-content/plugins/index.php': '<?php\n// Silence is golden.\n',
    'wp-content/plugins/hostile/hostile.php': header(`<script>alert(1)</script>\u001b[31m\ttab ${'x'.repeat(9000)}`, '1.0'),
    'wp-content/plugins/late/late.php': `<?php\n//${'y'.repeat(9000)}\n// Plugin Name: Too late\n`,
    'wp-content/plugins/noversion/main.php': '<?php\n// Plugin Name: No Version\n',
    'wp-content/mu-plugins/loader.php': header('Loader', '2.0'),
    'wp-content/themes/shop/style.css': '/*\nTheme Name: Shop\nVersion: 3.1\nUpdate URI: https://themes.example/shop\n*/\nbody{}\n',
  });
  plant(path.join(work, 'outside'), { 'away.php': header('Away', '1.0') });
  symlinkSync(path.join(work, 'outside'), path.join(site, 'wp-content/plugins/linked'));

  test('every plugin and theme, read as WordPress reads it', () => {
    const { core, items, notes, records } = read(site);
    assert.deepEqual(core, { version: '6.8.1', locale: 'de_DE' });
    const by = (name) => items.find((item) => item.name === name);
    assert.deepEqual(
      [by('Elementor Pro').dir, by('Elementor Pro').main, by('Elementor Pro').version, by('Elementor Pro').domain],
      ['elementor-pro', 'elementor-pro.php', '4.2.1', 'elementor-pro'],
    );
    assert.deepEqual([by('Hello').dir, by('Hello').main, by('Hello').version], ['', 'hello.php', '1.7.2']);
    assert.equal(by('Loader').mu, true);
    assert.deepEqual([by('Shop').type, by('Shop').version, by('Shop').uri], ['theme', '3.1', 'https://themes.example/shop']);
    assert.equal(by('No Version').version, '');
    // Beyond the first 8 KB there is no header, as in WordPress.
    assert.equal(by('late').name, 'late');
    const hostile = items.find((item) => item.dir === 'hostile');
    assert.ok(hostile.name.startsWith('<script>') && hostile.name.length <= 200 && !/\p{Cc}/u.test(hostile.name));
    assert.equal(by('Away'), undefined);
    assert.ok(notes.has('swoutside'));
    assert.ok(!JSON.stringify(records.map((r) => r.take(20))).includes('smtest-content-mark'));
  });

  test('a plugins folder that wp-config.php moved', () => {
    const moved = plant(path.join(work, 'moved'), {
      'wp-includes/version.php': "<?php\n$wp_version = '6.8';\n",
      'wp-config.php': "<?php\ndefine('WP_PLUGIN_DIR', '/var/www/x/ext');\ndefine('WPMU_PLUGIN_DIR', __DIR__ . '/mu');\ndefine('DB_PASSWORD', 'smtest-secret');\n",
    });
    const found = readDiscovery(run(discoverScript({ mark: 'M1', roots: [work], shared: true })));
    const consts = found.sites.find((s) => s.folder.endsWith(path.basename(moved))).consts;
    assert.deepEqual(consts, { WP_PLUGIN_DIR: '/var/www/x/ext', WPMU_PLUGIN_DIR: null });
  });

  test('at most 300, and the rest is said', () => {
    const many = plant(
      path.join(work, 'many'),
      Object.fromEntries(Array.from({ length: 305 }, (_, i) => [`wp-content/plugins/p${i}.php`, header(`P${i}`, '1.0')])),
    );
    const { items, notes } = read(many);
    assert.equal(items.length, 300);
    assert.equal(notes.get('swmany'), 5);
  });
});

const plugin = (dir, version, more = {}) => ({ type: 'plugin', mu: false, dir, main: `${dir}.php`, name: dir, version, uri: '', domain: dir, real: '', ...more });
const pro = (version, more) => plugin('elementor-pro', version, { name: 'Elementor Pro', ...more });
const site = (items, core = { version: '6.8' }) => ({ core, items });

// What the database of the feed gives back.
const finder = (...records) => {
  const rows = records.flatMap(feedRows).map((row) => ({ ...row, ranges: JSON.parse(row.ranges), fixed: JSON.parse(row.fixed) }));
  return (type, slug) => rows.filter((row) => row.type === type && row.slug === slug);
};
const PRO = record({ id: 'a', slug: 'elementor-pro', name: 'Elementor Pro', to: '4.2.1', fixed: ['4.2.2'], cve: 'CVE-2026-32475', rating: 'Critical', score: 9.8 });

describe('known holes', () => {
  for (const [name, find] of [
    ['without a key', undefined],
    ['with the feed', finder(PRO)],
  ]) {
    test(`Elementor Pro 4.2.1 is critical, ${name}`, () => {
      const { findings } = holeFindings('/s', site([pro('4.2.1')]), find);
      assert.equal(findings.length, 1);
      const [hole] = findings;
      assert.deepEqual([hole.severity, hole.cve, hole.title], ['critical', 'CVE-2026-32475', 'Known hole in plugin Elementor Pro 4.2.1']);
      assert.match(hole.evidence, /Installed version: 4\.2\.1\nFixed version: 4\.2\.2\nHoles: CVE-2026-32475\n/);
      assert.match(hole.evidence, find ? /wordfence\.com\/threat-intel.*\nSource: Wordfence Intelligence\. Copyright 2012-2026 Defiant/ : /cve\.org/);
      assert.match(hole.fix, /to version 4\.2\.2 or newer.*\n.*does not remove files.*PHP files in uploads/);
      for (const [version, found] of [['4.2.2', 0], ['4.3', 0], ['4.2.1-beta1', 1], ['3.0', 1]]) {
        assert.equal(holeFindings('/s', site([pro(version)]), find).findings.length, found, version);
      }
    });
  }

  test('a renamed folder is found by its main file, an add-on with the same text domain is not', () => {
    const renamed = pro('4.2.0', { dir: 'pro-elements-copy', main: 'elementor-pro.php', domain: 'elementor-pro' });
    assert.equal(holeFindings('/s', site([renamed])).findings.length, 1);
    const addon = plugin('my-addon', '1.0', { name: 'My Add-on', domain: 'elementor-pro' });
    assert.equal(holeFindings('/s', site([addon])).findings.length, 0);
  });

  test('several holes: one finding, the worst level, at most 10 numbers, and no fix', () => {
    const many = Array.from({ length: 12 }, (_, i) =>
      record({ id: `m${i}`, slug: 'form', to: '2.0', fixed: ['2.1'], cve: `CVE-2025-${1000 + i}`, rating: 'Low', score: 2 }),
    );
    const open = record({ id: 'n', slug: 'form', to: '*', cve: 'CVE-2025-9999', rating: 'High' });
    const note = record({ id: 'i', slug: 'form', to: '9', cve: 'CVE-2025-8888', rating: 'Critical', informational: true });
    const [hole, ...rest] = holeFindings('/s', site([plugin('form', '1.0')]), finder(...many, open, note)).findings;
    assert.equal(rest.length, 0);
    assert.equal(hole.severity, 'high');
    assert.equal(hole.cve, 'CVE-2025-9999');
    assert.equal(hole.evidence.match(/CVE-/g).length, 10);
    assert.match(hole.evidence, /and 3 more/);
    assert.ok(!hole.evidence.includes('CVE-2025-8888'));
    assert.match(hole.fix, /to version 2\.1 or newer.*\nNot every hole has a fixed version: remove it or turn it off until there is one\./);
  });

  test('core and themes by their slug; no version is not clean', () => {
    const find = finder(
      record({ id: 'c', type: 'core', slug: 'wordpress', name: 'WordPress', to: '6.8', fixed: ['6.8.1'], rating: 'Medium' }),
      record({ id: 't', type: 'theme', slug: 'shop', to: '3.1', rating: 'High' }),
    );
    const theme = { type: 'theme', mu: false, dir: 'shop', main: 'style.css', name: 'Shop', version: '3.1', uri: '', domain: '' };
    const { findings, unread } = holeFindings('/s', site([theme, plugin('x', ''), plugin('y', 'trunk')]), find);
    assert.deepEqual(findings.map((f) => [f.title, f.severity]), [
      ['Known hole in WordPress 6.8', 'medium'],
      ['Known hole in theme Shop 3.1', 'high'],
    ]);
    assert.match(findings[1].fix, /There is no fixed version: remove it/);
    assert.deepEqual(unread, ['x', 'y']);
  });
});
