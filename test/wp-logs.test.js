import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, mkdirSync, rmSync, symlinkSync, utimesSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { after, describe, test } from 'node:test';
import { gzipSync } from 'node:zlib';
import { lookScript, readLook, readRecords } from '../src/scan/wp-collect.js';
import { cutoffDay, isCloudflare, logBase, logFindings } from '../src/scan/wp-logs.js';
import { logLine } from './fixtures/wp/site.js';

const work = mkdtempSync(path.join(tmpdir(), 'smtest-wplogs-'));
after(() => rmSync(work, { recursive: true, force: true }));

const DIRS = ['/wp-content/uploads/'];
const lines = (n, make) => Array.from({ length: n }, (_, i) => make(i)).join('');

/** Runs the script of a look here, with sh, on log files of this machine. */
function count(files, { dirs = DIRS, seconds } = {}) {
  const folder = mkdtempSync(path.join(work, 'logs-'));
  for (const [name, text] of Object.entries(files)) writeFileSync(path.join(folder, name), name.endsWith('.gz') ? gzipSync(text) : text);
  const base = path.join(folder, 'access.log');
  const script = lookScript({ mark: 'M1', uploads: [], logs: [{ file: base, dirs }], allowed: [], cutoff: cutoffDay(), seconds });
  const look = readLook(readRecords(execFileSync('sh', ['-c', script], { maxBuffer: 1e7 }).toString(), 'M1'));
  assert.equal(look.done, true);
  return { folder, base, look, counts: look.counts.get(0) };
}

const site = (files = [], harmless = []) => ({ folder: '/var/www/shop', files: new Set(files), harmless: new Set(harmless), complete: true });

describe('the web logs', () => {
  test('rotated and packed files are counted together, older days are not', () => {
    const old = new Date(Date.now() - 30 * 86_400_000);
    const { counts } = count({
      'access.log': lines(600, (i) => logLine('198.51.100.7', `GET /a${i} HTTP/1.1`, 404)),
      'access.log.1': lines(300, (i) => logLine('198.51.100.7', `GET /b${i} HTTP/1.1`, 404)),
      'access.log.2.gz': lines(150, (i) => logLine('198.51.100.7', `GET /c${i} HTTP/1.1`, 404)),
      'access.log-20261201': lines(5, () => logLine('198.51.100.7', 'GET /old HTTP/1.1', 404, { day: old })),
      // Under the limit: said nothing about.
      'access.log.3': lines(900, () => logLine('203.0.113.5', 'GET /x HTTP/1.1', 404)),
    });
    assert.equal(counts.lines, 1955);
    assert.equal(counts.parsed, 1955);
    assert.deepEqual(counts.missing.map((m) => [m.ip, m.count]), [['198.51.100.7', 1050]]);
  });

  test('PHP in uploads that answered 200, hostile lines, IPv6 and a host name first', () => {
    const { counts } = count({
      'access.log': [
        logLine('2001:db8::5', 'POST /wp-content/uploads/2026/01/shell.php?cmd=secret HTTP/1.1', 200, { bytes: 0 }),
        logLine('2001:db8::5', 'GET /wp-content//uploads/2026/01/shell%2Ephp HTTP/1.1', 200),
        logLine('198.51.100.9', 'GET /wp-content/uploads/2026/01/shell.php/x.jpg HTTP/1.1', 200, { vhost: 'shop.example:443 ' }),
        logLine('198.51.100.9', 'GET /wp-content/uploads/2026/01/photo.jpg HTTP/1.1', 200),
        logLine('198.51.100.9', 'GET /wp-content/uploads/2026/01/gone.PHP HTTP/1.1', 403),
        // A request that tries to look like another answer.
        logLine('198.51.100.9', 'GET /x\\" 200 /wp-content/uploads/a.php HTTP/1.1', 404),
        logLine('198.51.100.9', 'GET /?f=/wp-content/uploads/a.php HTTP/1.1', 200),
        logLine('198.51.100.9', 'GET /wp-content/uploads/%0a%1b<b>.php HTTP/1.1', 200),
        'garbage " 200 [x] /wp-content/uploads/b.php\n',
        `not-an-ip - - [${'x'.repeat(5000)}\n`,
      ].join(''),
    });
    assert.equal(counts.parsed, 8);
    assert.deepEqual(
      counts.hits.map((h) => [h.ip, h.count, h.path]).sort(),
      [
        ['198.51.100.9', 1, '/wp-content/uploads/2026/01/shell.php/x.jpg'],
        ['198.51.100.9', 1, '/wp-content/uploads/??<b>.php'.replace(/[<>]/g, '?')],
        ['2001:db8::5', 2, '/wp-content/uploads/2026/01/shell.php'],
      ].sort(),
    );
    // Nothing of the user agent, the referrer or the query leaves the server.
    assert.doesNotMatch(JSON.stringify(counts), /smtest-agent|referrer|secret/);
  });

  test('another log format is counted as not parsed, and a link is not followed', () => {
    const { counts, folder, base } = count({ 'access.log': '{"ip":"198.51.100.9","status":404}\n'.repeat(3) });
    assert.deepEqual([counts.lines, counts.parsed], [3, 0]);
    const secret = path.join(folder, 'secret');
    writeFileSync(secret, logLine('198.51.100.1', 'GET /wp-content/uploads/a.php HTTP/1.1', 200));
    rmSync(base);
    symlinkSync(secret, base);
    mkdirSync(path.join(folder, 'access.log.d'));
    const script = lookScript({ mark: 'M2', uploads: [], logs: [{ file: base, dirs: DIRS }], allowed: [], cutoff: cutoffDay() });
    assert.equal(readLook(readRecords(execFileSync('sh', ['-c', script]).toString(), 'M2')).counts.size, 0);
  });

  test('a file that was not changed for more than a week is not read', () => {
    const folder = mkdtempSync(path.join(work, 'old-'));
    const file = path.join(folder, 'access.log');
    writeFileSync(file, logLine('198.51.100.1', 'GET /wp-content/uploads/a.php HTTP/1.1', 200));
    utimesSync(file, new Date(0), new Date(0));
    const script = lookScript({ mark: 'M3', uploads: [], logs: [{ file, dirs: DIRS }], allowed: [], cutoff: cutoffDay() });
    assert.equal(readLook(readRecords(execFileSync('sh', ['-c', script]).toString(), 'M3')).counts.size, 0);
  });
});

describe('findings from the logs', () => {
  const counts = (missing, hits) => ({ lines: 1, parsed: 1, missing, hits });
  const entry = (ip, more = {}) => ({ ip, count: 2, first: '01/Jan/2026:00:00:01 +0000', last: '01/Jan/2026:00:00:02 +0000', ...more });
  const hit = (ip, file) => entry(ip, { path: `/wp-content/uploads/${file}` });
  const find = (hits, missing = [], sites = [site(['2026/a.php'], ['index.php'])], own = '10.0.0.9') =>
    logFindings([{ file: '/var/log/nginx/access.log', sites, dirs: DIRS, counts: counts(missing, hits) }], own);

  test('a file that is there, one that is gone, and the harmless index.php', () => {
    const found = find([hit('198.51.100.9', '2026/a.php'), hit('198.51.100.8', '2026/a.php'), hit('198.51.100.9', 'b.php'), hit('198.51.100.9', 'index.php')]);
    assert.deepEqual(found.map((f) => [f.severity, f.category, f.dedupe_key]), [
      ['critical', 'compromise', 'wp:ran:/var/www/shop:/wp-content/uploads/2026/a.php'],
      ['critical', 'compromise', 'wp:ran:/var/www/shop:/wp-content/uploads/b.php'],
    ]);
    assert.match(found[0].evidence, /The file is there now\./);
    assert.match(found[0].evidence, /198\.51\.100\.8: 2 answers 200, 01\/Jan/);
    assert.match(found[1].evidence, /It answered then and is gone now\./);
  });

  test('many 404 is medium, Holdfast itself is information, Cloudflare gets a hint', () => {
    const found = find([], [entry('104.16.1.1', { count: 1500 }), entry('::ffff:10.0.0.9', { count: 2000, ip: '10.0.0.9' })]);
    assert.deepEqual(found.map((f) => [f.severity, f.title]), [
      ['medium', 'One address asked for many pages that do not exist'],
      ['info', 'This is the address of Holdfast itself'],
    ]);
    assert.match(found[0].evidence, /set_real_ip_from/);
    assert.match(found[0].why, /no break-in/);
    assert.equal(find([hit('10.0.0.9', 'b.php')])[0].severity, 'info');
    assert.ok(isCloudflare('2606:4700::1') && !isCloudflare('198.51.100.1') && !isCloudflare('nonsense'));
  });

  test('the name of a log without what rotation adds', () => {
    for (const name of ['access.log', 'access.log.1', 'access.log.2.gz', 'access.log-20261201', 'access.log-20261201.gz']) {
      assert.equal(logBase(`/var/log/nginx/${name}`), '/var/log/nginx/access.log', name);
    }
  });
});
