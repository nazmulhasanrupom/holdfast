import assert from 'node:assert/strict';
import { mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { describe, test } from 'node:test';
import { loadCrypto } from '../src/crypto.js';
import { openDb } from '../src/db.js';
import { ADAPTERS, nmapAdapter } from '../src/scan/adapters.js';
import { BUSY, NEEDS_PERMISSION, SHARED_SERVER, createScans } from '../src/scan/engine.js';
import { ScopeError } from '../src/scan/scope.js';

const ADDRESSES = {
  'site.test': '93.184.216.34',
  'other.test': '93.184.216.35',
  'box.test': '10.0.0.5',
  'own.test': '10.0.0.5',
  'inside.test': '10.0.0.9',
};
const lookup = async (host) => {
  if (!ADDRESSES[host]) throw new Error('ENOTFOUND');
  return [{ address: ADDRESSES[host], family: 4 }];
};

const finding = (extra = {}) => ({
  category: 'headers',
  severity: 'medium',
  title: 'Missing header',
  where_at: 'https://site.test/',
  evidence: 'SECRET-EVIDENCE-1234',
  why: 'why',
  fix: 'fix',
  dedupe_key: 'headers:one',
  ...extra,
});

const adapter = (id, run) => ({ id, label: id.toUpperCase(), group: 'web', applies: () => true, run });
const quick = adapter('quick', async ({ onFinding }) => {
  onFinding(finding());
  return { summary: '1 finding' };
});
/** Runs until it is let go, or stopped by its signal. */
function gated() {
  const open = [];
  const seen = [];
  const run = ({ target, signal }) =>
    new Promise((resolve, reject) => {
      seen.push(target);
      open.push(resolve);
      signal.addEventListener('abort', () => reject(signal.reason));
    });
  return { adapter: adapter('gated', run), open, seen };
}

function setup(t, { adapters = [quick], limits, dataDir = mkdtempSync(path.join(tmpdir(), 'sm-scan-')) } = {}) {
  const db = openDb(dataDir);
  const crypto = loadCrypto(dataDir);
  const scans = createScans({ db, crypto, scanOptions: { adapters, lookup, limits: { graceMs: 50, ...limits } } });
  t.after(() => {
    scans.close();
    if (db.isOpen) db.close();
    rmSync(dataDir, { recursive: true, force: true });
  });
  const typed = (url = 'https://site.test') =>
    scans.saveTarget({ url, options: { groups: ['web'] }, attested: true, user: 'admin' });
  const row = (id) => db.prepare('SELECT * FROM scans WHERE id = ?').get(id);
  const tools = (id) => db.prepare('SELECT * FROM scan_tools WHERE scan_id = ? ORDER BY id').all(id);
  const run = async (target) => {
    const { id, error } = await scans.startScan(target, { user: 'admin' });
    assert.equal(error, undefined);
    await scans.wait(id);
    return row(id);
  };
  const addServer = (host, sites = []) =>
    Number(
      db
        .prepare(
          `INSERT INTO servers (name, host, port, username, auth_type, secret_enc, info, created_at)
           VALUES (?, ?, 22, 'root', 'password', 'x', ?, 0)`,
        )
        .run(`box ${host}`, host, JSON.stringify({ sites: sites.map((name) => ({ name, server: 'nginx' })) }))
        .lastInsertRowid,
    );
  return { db, scans, dataDir, typed, row, tools, run, addServer };
}

describe('who may be checked', () => {
  const options = { groups: ['web'] };

  test('a typed address needs permission, on the form and again at the start', async (t) => {
    const { db, scans, typed } = setup(t);
    await assert.rejects(scans.saveTarget({ url: 'https://site.test', options }), new ScopeError(NEEDS_PERMISSION));
    const id = await typed();
    const stored = db.prepare('SELECT * FROM scan_targets WHERE id = ?').get(id);
    assert.equal(stored.attested_by, 'admin');
    assert.ok(stored.attested_at > 0);
    db.prepare('UPDATE scan_targets SET attested_at = NULL').run();
    assert.deepEqual(await scans.startScan(id), { error: NEEDS_PERMISSION });
  });

  test('a private address is refused for a typed address', async (t) => {
    const { typed } = setup(t);
    await assert.rejects(typed('http://box.test'), /private address/);
  });

  test('a server and a site name on its own address need no permission', async (t) => {
    const gate = gated();
    const { scans, addServer, row } = setup(t, { adapters: [gate.adapter] });
    const serverId = addServer('box.test', ['own.test', 'other.test', 'inside.test']);
    const self = await scans.saveTarget({ serverId, options });
    const own = await scans.saveTarget({ serverId, site: 'own.test', options });
    assert.notEqual(self, own);
    assert.equal(await scans.saveTarget({ serverId, site: 'own.test', options }), own);
    await assert.rejects(scans.saveTarget({ serverId, site: 'other.test', options }), new ScopeError(NEEDS_PERMISSION));
    await assert.rejects(scans.saveTarget({ serverId, site: 'inside.test', options, attested: true }), /private address/);
    await assert.rejects(scans.saveTarget({ serverId, site: 'site.test', options, attested: true }), /not found on this server/);
    const { id } = await scans.startScan(own);
    assert.equal(JSON.parse(row(id).scope).ip, '10.0.0.5');
    assert.ok(await scans.saveTarget({ serverId, site: 'other.test', options, attested: true, user: 'admin' }));
  });
});

describe('shared hosting', () => {
  const ALL = ['web', 'ports', 'ssh', 'tls', 'host', 'cve', 'zap'];
  const tool = (id, group) => ({ ...adapter(id, async () => ({ summary: 'ok' })), group });
  const adapters = ALL.map((group) => tool(group, group));
  const share = (db, id, folders) =>
    db.prepare('UPDATE servers SET info = ? WHERE id = ?').run(
      // The web server's own settings may name the site of another customer: it does not count.
      JSON.stringify({ shared: true, sites: [{ name: 'other.test' }], siteFolders: folders.map((root) => ({ root })) }),
      id,
    );
  const FOLDERS = ['/home/c/www/own.test/public_html', '/home/c/public_html', '/home/c/www/shop/public_html'];

  test('the server is no target, its sites are, with the website tools only', async (t) => {
    const { db, scans, addServer, row, tools } = setup(t, { adapters });
    const serverId = addServer('box.test');
    const before = await scans.saveTarget({ serverId, options: { groups: ALL } });
    share(db, serverId, FOLDERS);
    const server = db.prepare('SELECT * FROM servers WHERE id = ?').get(serverId);
    assert.deepEqual(scans.sitesOf(server), ['own.test']);
    await assert.rejects(scans.saveTarget({ serverId, options: { groups: ALL } }), new ScopeError(SHARED_SERVER));
    // A target saved before the server was known to be shared.
    assert.deepEqual(await scans.startScan(before), { error: SHARED_SERVER });
    await assert.rejects(scans.saveTarget({ serverId, site: 'other.test', options: { groups: ALL }, attested: true }), /not found/);

    const target = await scans.saveTarget({ serverId, site: 'own.test', options: { groups: ALL } });
    const { id } = await scans.startScan(target);
    await scans.wait(id);
    assert.deepEqual(tools(id).map((x) => x.tool), ['web', 'tls', 'zap']);
    assert.deepEqual(JSON.parse(row(id).scope).groups, ['web', 'tls', 'zap']);
    const ports = await scans.saveTarget({ serverId, site: 'own.test', options: { groups: ['ports', 'ssh'] } });
    assert.match((await scans.startScan(ports)).error, /only the website and HTTPS checks/);
    // The folder is gone, so the saved target of the site is refused too.
    share(db, serverId, []);
    assert.match((await scans.startScan(target)).error, /not found on this server/);
  });

  test('a typed address on the same machine gets no port scan', async (t) => {
    const { db, scans, addServer, typed, tools } = setup(t, { adapters: [quick, { ...nmapAdapter, group: 'web' }] });
    share(db, addServer('site.test'), []);
    const { id } = await scans.startScan(await typed());
    await scans.wait(id);
    const [, nmap] = tools(id);
    assert.deepEqual([nmap.tool, nmap.state], ['nmap', 'skipped']);
    assert.match(nmap.summary ?? nmap.error, /ports are not scanned/);
    // Another address is not touched by it.
    const { id: other } = await scans.startScan(await typed('https://other.test'));
    await scans.wait(other);
    assert.doesNotMatch(tools(other)[1].summary ?? tools(other)[1].error, /shared hosting/);
  });
});

test('a finished check has a score, and its evidence is encrypted in the database file', async (t) => {
  const { db, dataDir, typed, run, tools } = setup(t);
  const scan = await run(await typed());
  assert.equal(scan.state, 'done');
  assert.equal(scan.score_grade, 'A');
  assert.equal(scan.score_number, 95);
  assert.equal(JSON.parse(scan.counts).medium, 1);
  assert.equal(scan.created_by, 'admin');
  assert.deepEqual(tools(scan.id).map((r) => [r.state, r.summary]), [['done', '1 finding']]);
  assert.match(db.prepare('SELECT evidence_enc FROM findings').get().evidence_enc, /^v1:/);
  db.close();
  for (const file of readdirSync(dataDir)) {
    assert.ok(!readFileSync(path.join(dataDir, file)).includes('SECRET-EVIDENCE'), file);
  }
});

test('what a tool reports is checked and capped', async (t) => {
  const noisy = adapter('noisy', async ({ onFinding }) => {
    onFinding(null);
    onFinding(finding({ title: 7 }));
    onFinding(finding({ severity: 'huge', title: 'x'.repeat(1000), extra: 'ignored', category: { a: 1 }, dedupe_key: 3 }));
    for (let n = 0; n < 600; n += 1) onFinding(finding({ dedupe_key: `k${n}` }));
  });
  const { db, typed, run } = setup(t, { adapters: [noisy] });
  await run(await typed());
  const rows = db.prepare('SELECT * FROM findings ORDER BY id').all();
  assert.equal(rows.length, 500);
  assert.equal(rows[0].severity, 'info');
  assert.equal(rows[0].title.length, 300);
  assert.equal(rows[0].category, 'other');
  assert.equal(rows[0].tool, 'noisy');
});

test('one check per target, two at once, the others wait', async (t) => {
  const gate = gated();
  const { scans, typed, row } = setup(t, { adapters: [gate.adapter] });
  const targets = [await typed(), await typed('https://other.test'), await typed('http://site.test:8080')];
  const ids = [];
  for (const target of targets) ids.push((await scans.startScan(target)).id);
  assert.deepEqual(await scans.startScan(targets[0]), { id: ids[0], error: BUSY });
  const [first, second] = await Promise.all([scans.startScan(targets[2]), scans.startScan(targets[2])]);
  assert.equal(first.error, BUSY);
  assert.equal(second.error, BUSY);
  await new Promise((resolve) => setImmediate(resolve));
  assert.deepEqual(ids.map((id) => row(id).state), ['running', 'running', 'queued']);
  assert.equal(gate.seen.length, 2);
  gate.open[0]();
  await scans.wait(ids[0]);
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(row(ids[2]).state, 'running');
  assert.equal(gate.seen.at(-1).port, 8080);
});

test('cancel stops a running check and a waiting one', async (t) => {
  const gate = gated();
  const { scans, typed, row, tools } = setup(t, { adapters: [gate.adapter, quick], limits: { running: 1 } });
  const running = (await scans.startScan(await typed())).id;
  const waiting = (await scans.startScan(await typed('https://other.test'))).id;
  assert.equal(scans.cancel(waiting), true);
  assert.equal(row(waiting).state, 'cancelled');
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(scans.cancel(running), true);
  await scans.wait(running);
  assert.equal(row(running).state, 'cancelled');
  assert.equal(row(running).score_grade, null);
  assert.deepEqual(tools(running).map((r) => r.state), ['cancelled', 'cancelled']);
  assert.equal(scans.cancel(running), false);
});

test('a tool that runs too long and ignores its signal is left behind', async (t) => {
  let late;
  const deaf = adapter('deaf', ({ onFinding }) => {
    late = onFinding;
    return new Promise(() => {});
  });
  const { db, typed, run, tools } = setup(t, { adapters: [deaf, quick], limits: { toolMs: 50 } });
  const scan = await run(await typed());
  assert.equal(scan.state, 'partial');
  assert.deepEqual(tools(scan.id).map((r) => r.state), ['failed', 'done']);
  assert.match(tools(scan.id)[0].error, /too long/);
  late(finding({ dedupe_key: 'late' }));
  assert.equal(db.prepare('SELECT COUNT(*) AS n FROM findings').get().n, 1);
});

test('the whole check has a time limit', async (t) => {
  const gate = gated();
  const later = adapter('later', async () => ({}));
  const { db, typed, run, tools } = setup(t, { adapters: [quick, gate.adapter, later], limits: { totalMs: 60 } });
  const scan = await run(await typed());
  assert.equal(scan.state, 'partial');
  assert.match(scan.error, /30 minutes.*found by then is kept/);
  assert.equal(db.prepare('SELECT COUNT(*) AS n FROM findings').get().n, 1);
  assert.deepEqual(tools(scan.id).map((r) => r.state), ['done', 'failed', 'cancelled']);
  assert.match(tools(scan.id)[2].error, /Not run/);
});

test('every tool that reaches the target from outside runs in one lane, in a fixed order', () => {
  assert.deepEqual(
    ADAPTERS.filter((a) => !a.lane).map((a) => a.id),
    ['http', 'ssh-audit', 'testssl', 'nmap', 'nuclei', 'nikto', 'zap'],
  );
  assert.deepEqual(ADAPTERS.filter((a) => a.lane).map((a) => [a.id, a.lane]), [['wordpress', 'ssh'], ['lynis', 'ssh'], ['trivy', 'ssh']]);
});

test('a tool that crashes makes the check partial, and its error is not repeated', async (t) => {
  const crash = adapter('crash', () => {
    throw new Error('SECRET-EVIDENCE in an error');
  });
  t.mock.method(console, 'error', () => {});
  const { typed, run, tools } = setup(t, { adapters: [crash, quick] });
  const scan = await run(await typed());
  assert.equal(scan.state, 'partial');
  assert.equal(tools(scan.id)[0].error, 'The tool failed.');
  assert.ok(console.error.mock.calls.every((call) => !String(call.arguments).includes('SECRET')));
});

test('a check where every tool fails has no score', async (t) => {
  const down = adapter('down', () => {
    throw Object.assign(new Error('The site did not answer (ECONNREFUSED).'), { expose: true });
  });
  const { typed, run, tools } = setup(t, { adapters: [down] });
  const scan = await run(await typed());
  assert.equal(scan.state, 'failed');
  assert.equal(scan.score_grade, null);
  assert.match(tools(scan.id)[0].error, /did not answer/);
});

test('checks cut by a restart are marked at the next start', async (t) => {
  const gate = gated();
  const first = setup(t, { adapters: [gate.adapter], limits: { running: 1 } });
  const running = (await first.scans.startScan(await first.typed())).id;
  const waiting = (await first.scans.startScan(await first.typed('https://other.test'))).id;
  await new Promise((resolve) => setImmediate(resolve));
  first.scans.close();
  await first.scans.wait(running);
  first.db.close();
  const next = setup(t, { dataDir: first.dataDir });
  for (const id of [running, waiting]) {
    assert.equal(next.row(id).state, 'failed');
    assert.equal(next.row(id).error, 'The app restarted during this check.');
  }
  assert.deepEqual([next.tools(running)[0].state, next.tools(waiting)[0].state], ['failed', 'cancelled']);
});

test('only the last 20 checks of a target are kept, and findings go with their check', async (t) => {
  const { db, scans, typed, run } = setup(t);
  const target = await typed();
  for (let n = 0; n < 22; n += 1) await run(target);
  const count = (table) => db.prepare(`SELECT COUNT(*) AS n FROM ${table}`).get().n;
  assert.equal(count('scans'), 20);
  assert.equal(count('findings'), 20);
  assert.equal(count('scan_tools'), 20);
  await scans.removeScan(db.prepare('SELECT MAX(id) AS id FROM scans').get().id);
  assert.equal(count('findings'), 19);
  await scans.removeTarget(target);
  assert.equal(count('scans') + count('findings'), 0);
});

test('deleting a server stops its checks', async (t) => {
  const gate = gated();
  const { db, scans, addServer, row } = setup(t, { adapters: [gate.adapter] });
  const serverId = addServer('box.test');
  const { id } = await scans.startScan(await scans.saveTarget({ serverId, options: { groups: ['web'] } }));
  await new Promise((resolve) => setImmediate(resolve));
  await scans.removeServer(serverId);
  assert.equal(row(id).state, 'failed');
  db.prepare('DELETE FROM servers WHERE id = ?').run(serverId);
  assert.equal(db.prepare('SELECT COUNT(*) AS n FROM scan_targets').get().n, 0);
});

test('a tool that works over SSH runs beside the others, and cancel and restart cover both', async (t) => {
  const events = [];
  let release;
  const held = new Promise((resolve) => (release = resolve));
  const waits = (id, extra) => ({
    ...adapter(id, ({ signal }) => {
      events.push(id);
      return new Promise((resolve, reject) => {
        held.then(resolve);
        signal.addEventListener('abort', () => reject(signal.reason));
      });
    }),
    ...extra,
  });
  const lanes = [waits('first'), waits('onserver', { lane: 'ssh' }), waits('second')];
  const dataDir = mkdtempSync(path.join(tmpdir(), 'sm-scan-'));
  const { scans, typed, tools } = setup(t, { adapters: lanes, dataDir });
  const target = await typed();
  const { id } = await scans.startScan(target);
  while (events.length < 2) await new Promise((resolve) => setImmediate(resolve));
  assert.deepEqual(events, ['first', 'onserver']);
  assert.deepEqual(tools(id).map((row) => row.state), ['running', 'running', 'pending']);
  scans.cancel(id);
  await scans.wait(id);
  assert.deepEqual(tools(id).map((row) => row.state), ['cancelled', 'cancelled', 'cancelled']);
  assert.deepEqual(events, ['first', 'onserver']);

  // Both lanes are marked when the app stops in the middle.
  const next = await scans.startScan(target);
  while (events.length < 4) await new Promise((resolve) => setImmediate(resolve));
  scans.close();
  const again = setup(t, { adapters: lanes, dataDir });
  assert.deepEqual(again.tools(next.id).map((row) => row.state), ['failed', 'failed', 'cancelled']);
  release();
  assert.equal((await again.run(target)).state, 'done');
});

test('close waits until a stopped tool has ended', async (t) => {
  let cleaned = false;
  const slow = adapter('slow', ({ signal }) =>
    new Promise((_, reject) => {
      // As the scanner client does: it first tells the scanner to stop.
      signal.addEventListener('abort', () => setTimeout(() => ((cleaned = true), reject(signal.reason)), 20));
    }));
  const { scans, typed } = setup(t, { adapters: [slow], limits: { graceMs: 1000 } });
  await scans.startScan(await typed(), { user: 'admin' });
  await new Promise((resolve) => setTimeout(resolve, 20));
  await scans.close();
  assert.equal(cleaned, true);
});
