import assert from 'node:assert/strict';
import { test } from 'node:test';
import { setImmediate as soon } from 'node:timers/promises';
import { buildMessage } from '../src/mail.js';
import { NO_SAVED_PERMISSION, SKIPPED_BUSY, SHARED_SERVER } from '../src/scan/engine.js';
import { changeSince } from '../src/scan/report.js';
import { startApp } from './fixtures/app.js';

const finding = (key, severity = 'high') => ({
  category: key,
  severity,
  title: `SECRET-TITLE ${key}`,
  where_at: 'SECRET-PLACE',
  evidence: 'SECRET-EVIDENCE',
  fix: 'SECRET-FIX',
  dedupe_key: key,
});

const fields = (over = {}) => ({
  enabled: 'on',
  frequency: 'daily',
  weekday: '1',
  day: '1',
  time: '03:30',
  timezone: 'Europe/London',
  ...over,
});

/** An app with two made-up tools. found holds what each reports, or an Error that it throws. */
async function setup(t, { mails = true, jitter = () => 0, limits, dataDir } = {}) {
  const found = { a: [], b: [] };
  const addresses = { 'site.test': '93.184.216.34', 'box.test': '10.0.0.5', 'shop.test': '10.0.0.5' };
  const calls = [];
  let gate = null;
  const adapters = ['a', 'b'].map((id) => ({
    id,
    label: `Tool ${id}`,
    group: 'web',
    applies: () => true,
    async run({ onFinding }) {
      calls.push(id);
      await gate?.promise;
      if (found[id] instanceof Error) throw found[id];
      found[id].forEach(onFinding);
      return {};
    },
  }));
  const scanOptions = {
    adapters,
    jitter,
    limits,
    probe: async () => false,
    lookup: async (host) => {
      if (!addresses[host]) throw new Error('ENOTFOUND');
      return [{ address: addresses[host], family: 4 }];
    },
  };
  const web = await startApp({ google: true, scanOptions, dataDir });
  t.mock.method(console, 'warn', () => {});
  t.mock.method(console, 'error', () => {});
  t.after(() => web.stop());
  const { scans, mail } = web.app.locals;
  const { db, scheduler } = web;
  if (mails) mail.connected('admin@example.com', 'refresh-x');

  const typed = (over = {}) =>
    scans.saveTarget({ url: 'https://site.test', options: { groups: ['web'] }, attested: true, user: 'admin', ...over });
  const rows = (target) => db.prepare('SELECT * FROM scans WHERE target_id = ? ORDER BY id').all(target);
  const messages = () => db.prepare('SELECT * FROM outbox ORDER BY id').all();
  const repeat = async (target, over) => assert.equal((await web.post(`/checks/targets/${target}/schedule`, fields(over))).status, 303);
  /** What the timer does, without waiting for its time. */
  const due = async (target) => {
    await scheduler.checks.job(target).trigger();
    const row = rows(target).at(-1);
    await scans.wait(row.id);
    return rows(target).find((r) => r.id === row.id);
  };
  const manual = async (target) => {
    const { id } = await scans.startScan(target, { user: 'admin' });
    await scans.wait(id);
    return id;
  };
  const hold = () => {
    gate = {};
    gate.promise = new Promise((resolve) => (gate.release = resolve));
    return gate;
  };
  const addServer = (name) => {
    const id = web.addServer({ name });
    db.prepare("UPDATE servers SET host = '10.0.0.5', info = ? WHERE id = ?").run(
      JSON.stringify({ sites: [{ name: 'shop.test' }] }),
      id,
    );
    return id;
  };
  return { web, db, scans, scheduler, mail, found, addresses, calls, typed, rows, messages, repeat, due, manual, hold, addServer };
}

const onlyNumbers = (message) => assert.doesNotMatch(`${message.subject}\n${message.body}`, /SECRET/);

test('a mail only when a scheduled check finds something new or gets worse, once, without details', async (t) => {
  const m = await setup(t);
  const target = await m.typed();
  await m.repeat(target);
  m.found.a = [finding('one')];
  const first = await m.due(target);
  assert.deepEqual([first.trigger, first.state], ['schedule', 'done']);
  let [message, ...rest] = m.messages();
  assert.equal(rest.length, 0);
  assert.equal(message.subject, 'Security check found problems: https://site.test');
  assert.ok(message.body.includes(`${m.web.base}/checks/scans/${first.id}\n`));
  assert.match(message.body, /Grade: B \(first check\)\nNew critical or high findings: 1\n[\s\S]*0 critical, 1 high/);
  onlyNumbers(message);
  m.mail.checkEnded(first.id);
  assert.equal(m.messages().length, 1, 'one mail per check');

  await m.due(target);
  assert.equal(m.messages().length, 1, 'nothing got worse');

  m.found.a = [finding('one'), finding('two', 'critical')];
  await m.due(target);
  message = m.messages()[1];
  assert.equal(message.subject, 'Security check got worse: https://site.test');
  assert.match(message.body, /Grade: was B, now D\nNew critical or high findings: 1\n/);
  assert.doesNotMatch(message.body, /Not every tool/);
  onlyNumbers(message);

  m.found.a = [];
  await m.due(target);
  assert.equal(m.messages().length, 2, 'better is no reason');
  assert.match(await (await m.web.get('/checks')).text(), /status-ok">Better</);

  m.found.a = [1, 2, 3, 4, 5].map((n) => finding(`medium-${n}`, 'medium'));
  await m.due(target);
  assert.match(m.messages()[2].body, /Grade: was A, now C\nNew critical or high findings: 0\n/);
  const page = await (await m.web.get('/checks')).text();
  assert.match(page, /status-error">Worse</);
  assert.ok(page.includes(`<time datetime="${m.scheduler.checks.next(target).toISOString()}">`));

  m.found.a = [finding('new', 'critical')];
  await m.manual(target);
  assert.equal(m.messages().length, 3, 'a check started by hand sends nothing');
});

test('a failed check is mailed, also one cut by a restart', async (t) => {
  const m = await setup(t);
  const target = await m.typed();
  await m.repeat(target);
  m.found.a = m.found.b = new Error('SECRET-EVIDENCE');
  const scan = await m.due(target);
  assert.equal(scan.state, 'failed');
  assert.equal(m.messages()[0].subject, 'Security check failed: https://site.test');
  assert.ok(m.messages()[0].body.includes(`/checks/scans/${scan.id}\n`));
  onlyNumbers(m.messages()[0]);

  const gate = m.hold();
  await m.scheduler.checks.job(target).trigger();
  m.web.stop({ keepData: true });
  gate.release();
  const again = await setup(t, { dataDir: m.web.dataDir });
  assert.equal(again.messages().length, 2);
  assert.ok(again.scheduler.checks.next(target) > new Date(), 'the schedule is loaded again at start');
});

test('a partial check compares only the tools that ran to their end', async (t) => {
  const m = await setup(t);
  const target = await m.typed();
  await m.repeat(target);
  m.found.a = [finding('one', 'medium')];
  m.found.b = [finding('two'), finding('three', 'critical')];
  await m.due(target);
  assert.equal(m.messages().length, 1);
  m.found.b = new Error('down');
  assert.equal((await m.due(target)).state, 'partial');
  assert.doesNotMatch(await (await m.web.get('/checks')).text(), />(Better|Worse)</);
  m.found.b = [finding('two'), finding('three', 'critical')];
  await m.due(target);
  assert.equal(m.messages().length, 1, 'back again is neither new nor worse');

  m.found.b = new Error('down');
  m.found.a = [finding('one', 'medium'), finding('four')];
  await m.due(target);
  assert.match(m.messages()[1].body, /New critical or high findings: 1\n[\s\S]*only the tools that did/);
});

test('a sign of a break-in is mailed as numbers only, without a name or a path', async (t) => {
  const m = await setup(t);
  const target = await m.typed();
  await m.repeat(target);
  await m.due(target);
  assert.equal(m.messages().length, 0);
  const account = {
    category: 'compromise',
    severity: 'high',
    title: 'New administrator: smtest-eve (made 2026-12-28)',
    where_at: '/var/www/smtest-shop/public_html',
    evidence: 'Name: smtest-eve',
    dedupe_key: 'wp:admin:new:0:8:0',
  };
  const file = { ...account, severity: 'critical', title: 'PHP file in uploads', dedupe_key: 'wp:php:/var/www/smtest-shop:x.php' };
  m.found.a = [account, file];
  await m.due(target);
  const [message] = m.messages();
  assert.match(message.body, /New critical or high findings: 2\n[\s\S]*1 critical, 1 high/);
  assert.doesNotMatch(`${message.subject}\n${message.body}`, /smtest|administrator|uploads|public_html|\.php/);
});

test('changeSince', () => {
  const check = (tools, ...findings) => ({
    tools: Object.entries(tools).map(([tool, state]) => ({ tool, state })),
    findings: findings.map(([tool, key, severity = 'high']) => ({ tool, dedupe_key: key, severity, category: key })),
  });
  assert.equal(changeSince(check({ a: 'done' }), []).added.length, 0);
  assert.equal(changeSince(check({ a: 'failed' }, ['a', 'x']), []).added.length, 1, 'the first check');
  const old = check({ a: 'done' }, ['a', 'x']);
  assert.equal(changeSince(check({ a: 'failed' }), [old]).trend, null);
  assert.equal(changeSince(check({ a: 'done', b: 'done' }, ['a', 'x'], ['b', 'x']), [old]).added.length, 0);
  assert.equal(changeSince(check({ a: 'done', b: 'done' }, ['a', 'x'], ['b', 'y']), [old]).added.length, 1);
});

test('the card: save, refuse, run, switch off, delete', async (t) => {
  const m = await setup(t);
  const target = await m.typed();
  const id = await m.manual(target);
  const html = async () => (await m.web.get(`/checks/scans/${id}`)).text();
  let page = await html();
  assert.match(page, /Repeat this check[\s\S]*admin confirmed on <time/);
  assert.doesNotMatch(page, /Mails are off/);
  assert.ok(page.indexOf('<h2>Score</h2>') < page.indexOf('<h2>Repeat this check</h2>'));
  assert.equal(m.scheduler.checks.job(target), null);

  const bad = await m.web.post(`/checks/targets/${target}/schedule`, fields({ time: 'x' }));
  assert.equal(bad.status, 400);
  assert.match(await bad.text(), /Enter a time as hours and minutes/);
  await m.repeat(target, { frequency: 'weekly' });
  const next = m.scheduler.checks.next(target);
  assert.equal(next.toLocaleTimeString('en-GB', { timeZone: 'Europe/London' }), '03:30:00');
  assert.ok((await html()).includes(`Next run: <time datetime="${next.toISOString()}">`));
  await m.repeat(target, { enabled: '', time: '' });
  assert.equal(m.scheduler.checks.job(target), null);

  await m.repeat(target);
  assert.equal((await m.web.post(`/checks/targets/${target}/delete`)).status, 303);
  assert.equal(m.scheduler.checks.job(target), null);
});

test('no stored permission: no schedule, and a run that does not scan', async (t) => {
  const m = await setup(t);
  const target = await m.typed();
  await m.repeat(target);
  m.db.prepare('UPDATE scan_targets SET attested_at = NULL, attested_by = NULL').run();
  const scan = await m.due(target);
  assert.deepEqual([scan.state, scan.error, m.calls.length], ['failed', NO_SAVED_PERMISSION, 0]);
  assert.equal(m.messages()[0].subject, 'Security check failed: https://site.test');
  const refused = await m.web.post(`/checks/targets/${target}/schedule`, fields());
  assert.equal(refused.status, 400);
  assert.match(await refused.text(), /No permission to test this site is saved/);
});

test('a site name that moved away from its server is not scanned', async (t) => {
  const m = await setup(t);
  const server = m.addServer('web');
  const target = await m.scans.saveTarget({ serverId: server, site: 'shop.test', options: { groups: ['web'] } });
  await m.repeat(target);
  assert.equal((await m.due(target)).state, 'done');
  m.calls.length = 0;
  m.addresses['shop.test'] = '93.184.216.99';
  const scan = await m.due(target);
  assert.equal(scan.state, 'failed');
  assert.match(scan.error, /no longer points to the server/);
  assert.equal(m.calls.length, 0);

  assert.equal((await m.web.post(`/servers/${server}/delete`)).status, 303);
  assert.equal(m.scheduler.checks.job(target), null);
});

test('a schedule of a server that is shared hosting does not scan it', async (t) => {
  const m = await setup(t);
  const server = m.addServer('web');
  const target = await m.scans.saveTarget({ serverId: server, options: { groups: ['web'] } });
  await m.repeat(target);
  m.db.prepare('UPDATE servers SET info = ? WHERE id = ?').run(JSON.stringify({ shared: true, siteFolders: [] }), server);
  const scan = await m.due(target);
  assert.deepEqual([scan.state, scan.error, m.calls.length], ['failed', SHARED_SERVER, 0]);
  const form = await (await m.web.get(`/checks/new?server=${server}`)).text();
  assert.ok(!form.includes(`<option value="${server}"`), form);
  assert.match(form, /No site with a domain name was found/);
});

test('a run is skipped while the target is checked, and leaves a trace', async (t) => {
  const m = await setup(t);
  const target = await m.typed();
  await m.repeat(target);
  const gate = m.hold();
  const { id } = await m.scans.startScan(target);
  await m.scheduler.checks.job(target).trigger();
  const skipped = m.rows(target).at(-1);
  assert.deepEqual([skipped.trigger, skipped.state, skipped.error], ['schedule', 'cancelled', SKIPPED_BUSY]);
  assert.match(await (await m.web.get('/checks')).text(), new RegExp(`/checks/scans/${id}"`));
  gate.release();
  await m.scans.wait(id);
  assert.equal(m.messages().length, 0);
});

test('the check to compare with is not deleted by failed ones', async (t) => {
  const m = await setup(t, { limits: { keep: 3 } });
  const target = await m.typed();
  await m.repeat(target);
  m.found.a = [finding('one')];
  const first = await m.due(target);
  m.found.a = m.found.b = new Error('down');
  for (let i = 0; i < 5; i += 1) await m.due(target);
  assert.equal(m.rows(target)[0].id, first.id);
  assert.equal(m.rows(target).length, 4);
  const before = m.messages().length;
  m.found.a = [finding('one')];
  m.found.b = [];
  await m.due(target);
  assert.equal(m.messages().length, before, 'still known');
});

test('mails off: nothing is queued, and the card says so', async (t) => {
  const m = await setup(t, { mails: false });
  const target = await m.typed();
  await m.repeat(target);
  m.found.a = [finding('one')];
  const scan = await m.due(target);
  assert.equal(scan.state, 'done');
  assert.equal(m.messages().length, 0);
  assert.match(await (await m.web.get(`/checks/scans/${scan.id}`)).text(), /Mails are off[\s\S]*href="\/settings"/);
});

test('a hostile target name adds no header to the mail', async (t) => {
  const m = await setup(t);
  const server = m.addServer('web\r\nBcc: evil@example.com');
  const target = await m.scans.saveTarget({ serverId: server, options: { groups: ['web'] } });
  await m.repeat(target);
  m.found.a = [finding('one')];
  await m.due(target);
  const [message] = m.messages();
  assert.doesNotMatch(message.subject, /[\r\n]/);
  const raw = buildMessage({ from: 'a@example.com', to: 'b@example.com', subject: message.subject, body: message.body });
  assert.doesNotMatch(Buffer.from(raw, 'base64url').toString().split('\r\n\r\n')[0], /^Bcc:/m);
});

test('a scheduled run waits its random delay, and not after it was switched off', async (t) => {
  const m = await setup(t, { jitter: () => 60_000 });
  const target = await m.typed();
  await m.repeat(target);
  t.mock.timers.enable({ apis: ['setTimeout'] });
  await m.scheduler.checks.job(target).trigger();
  assert.equal(m.rows(target).length, 0);
  t.mock.timers.tick(60_000);
  t.mock.timers.reset();
  for (let i = 0; i < 100 && m.rows(target).at(-1)?.state !== 'done'; i += 1) await soon();
  assert.equal(m.rows(target).at(-1).state, 'done');

  t.mock.timers.enable({ apis: ['setTimeout'] });
  await m.scheduler.checks.job(target).trigger();
  m.scheduler.checks.remove(target);
  t.mock.timers.tick(60_000);
  t.mock.timers.reset();
  await soon();
  assert.equal(m.rows(target).length, 1);
});
