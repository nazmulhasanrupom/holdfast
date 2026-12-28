// The deep website check with ZAP: its plan and report here, and the real scanner container against a
// small website on a private network. A second server on that network must never be touched.
import assert from 'node:assert/strict';
import { execFile, execFileSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { after, before, describe, test } from 'node:test';
import { setTimeout as sleep } from 'node:timers/promises';
import { promisify } from 'node:util';
import { TOOLS } from '../scanner/tools.js';
import { RISKY, zapPlan } from '../scanner/zap.js';
import { createScannerClient } from '../src/scan/client.js';
import { parseZap } from '../src/scan/parse-zap.js';
import { startApp } from './fixtures/app.js';
import { dockerMissing } from './fixtures/sshd/container.js';

const tool = TOOLS.find((t) => t.id === 'zap');
const job = {
  host: 'site.test', ip: '93.184.216.34', port: 443, scheme: 'https', rate: 5,
  proxy: 'http://127.0.0.1:4000', dir: '/tmp/job-1', outputFile: '/tmp/job-1/report.json',
};

describe('the plan and the settings of ZAP', () => {
  const plan = JSON.parse(tool.files(job)['plan.yaml']);

  test('only a spider, the passive scan and a report', () => {
    assert.deepEqual(plan.jobs.map((j) => j.type), ['passiveScan-config', 'spider', 'passiveScan-wait', 'report']);
    assert.doesNotMatch(JSON.stringify(plan), /activeScan|spiderAjax|ajaxSpider|import|script|requestor|graphql|openapi|soap/i);
  });

  test('one context with the exact origin, and a small spider that sends no forms', () => {
    assert.deepEqual(plan.env.contexts, [
      { name: 'site', urls: ['https://site.test/'], includePaths: ['https://site\\.test(/.*)?'], excludePaths: [RISKY] },
    ]);
    const spider = plan.jobs[1].parameters;
    assert.equal(spider.url, 'https://site.test/');
    assert.deepEqual(
      [spider.maxDuration, spider.maxDepth, spider.maxChildren, spider.threadCount, spider.processForm, spider.postForm],
      [3, 4, 20, 1, false, false],
    );
    assert.deepEqual([spider.parseGit, spider.parseSVNEntries, spider.parseDsStore, spider.parseComments], [false, false, false, false]);
    assert.equal(plan.jobs[2].parameters.maxDuration, 2);
    assert.equal(plan.jobs[3].parameters.template, 'traditional-json');
    assert.equal(plan.jobs[3].parameters.reportDir, '/tmp/job-1');
    assert.equal(JSON.parse(zapPlan('http://[2001:db8::1]:8080', '/tmp/x')).env.contexts[0].includePaths[0],
      'http://\\[2001:db8::1\\]:8080(/.*)?');
  });

  test('addresses that do something are not followed; a host with such a word is', () => {
    const risky = new RegExp(RISKY.replace('(?i)', ''), 'i');
    for (const at of ['/logout', '/Account/Sign-Out', '/x?action=delete', '/cart/remove/1', '/u?do=unsubscribe',
      '/order/cancel', '/destroy', '/signout', '/log_off']) {
      assert.ok(risky.test(`https://site.test${at}`), at);
    }
    assert.ok(!risky.test('https://remove.test/about'));
    assert.ok(!risky.test('https://site.test/login'));
  });

  test('through the proxy, at the rate, quiet, small, and everything in the folder of the job', () => {
    const args = tool.args(job);
    const config = args.filter((a, i) => args[i - 1] === '-config');
    for (const entry of ['network.connection.httpProxy.enabled=true', 'network.connection.httpProxy.host=127.0.0.1',
      'network.connection.httpProxy.port=4000', 'network.ratelimit.rules.rule(0).reqsPerSec=5',
      'network.ratelimit.rules.rule(0).enabled=true', `globalexcludeurl.url_list.url(0).regex=${RISKY}`,
      'api.disable=true', 'start.checkForUpdates=false']) {
      assert.ok(config.includes(entry), entry);
    }
    for (const flag of ['-cmd', '-silent', '-Xmx512m', '-Duser.home=/tmp/job-1', '-Djdk.net.hosts.file=/tmp/job-1/hosts']) {
      assert.ok(args.includes(flag), flag);
    }
    assert.equal(args[args.indexOf('-dir') + 1], '/tmp/job-1/zap');
    for (const flag of ['-daemon', '-addoninstall', '-addonupdate', '-addoninstallall', '-quickurl', '-script']) {
      assert.ok(!args.includes(flag), flag);
    }
    // The target has no address for Java: only the proxy can reach it.
    assert.equal(tool.files(job).hosts, '127.0.0.1 localhost\n');
    assert.deepEqual([tool.limitMs, tool.single, tool.usesProxy, tool.mustUseProxy], [9 * 60_000, true, true, true]);
  });
});

describe('the report of ZAP', () => {
  const alert = (pluginid, extra = {}) => ({
    pluginid, alertRef: pluginid, name: `Alert ${pluginid}`, riskcode: '2', confidence: '2',
    desc: '<p>What it is &amp; why.</p>', solution: '<p>Do <b>this</b>.</p><p>And that.</p>', cweid: '693',
    instances: [{ uri: 'https://site.test/a?token=abc', param: '', evidence: '' }], ...extra,
  });
  const parse = (...alerts) => parseZap(JSON.stringify({ site: [{ alerts }] }));

  test('one finding for each kind of alert, with at most five addresses', () => {
    const instances = Array.from({ length: 9 }, (_, i) => ({ uri: `https://site.test/${i}?key=abc` }));
    const { findings, broken } = parse(alert('10055', { instances }));
    assert.equal(broken, false);
    assert.equal(findings.length, 1);
    const [one] = findings;
    assert.deepEqual([one.category, one.severity, one.dedupe_key], ['web', 'medium', 'zap:10055']);
    assert.equal(one.where_at, 'https://site.test/0?*****');
    assert.equal(one.evidence.split('\n').length, 5);
    assert.equal(one.why, 'What it is & why.\nCWE-693');
    assert.equal(one.fix, 'Do this.\nAnd that.');
  });

  test('false positives are dropped, and a doubtful alert counts one level less', () => {
    const { findings } = parse(
      alert('1', { confidence: '0' }), alert('2', { confidence: '1', riskcode: '3' }), alert('3', { riskcode: '0', confidence: '1' }),
    );
    assert.deepEqual(findings.map((f) => f.severity), ['medium', 'info']);
  });

  test('what our own checks report has the same key', () => {
    const { findings } = parse(
      alert('10035', { alertRef: '10035-1' }), alert('10038', { alertRef: '10038-1' }), alert('10020', { alertRef: '10020-1' }),
      alert('10021'), alert('10036', { alertRef: '10036-2' }), alert('10037'),
      alert('10040', { alertRef: '10040-1', riskcode: '2' }),
      alert('10010', { instances: ['a', 'b', 'a'].map((param) => ({ uri: 'https://site.test/', param, evidence: `Set-Cookie: ${param}` })) }),
      alert('10054', { instances: [{ uri: 'https://site.test/', param: 'a' }] }),
    );
    assert.deepEqual(findings.map((f) => `${f.category} ${f.dedupe_key}`), [
      'headers headers:hsts', 'headers headers:content-security-policy', 'headers headers:x-frame-options',
      'headers headers:x-content-type-options', 'version version:server', 'version version:x-powered-by',
      'content mixed:medium', 'cookies cookies:a', 'cookies cookies:b', 'cookies cookies:a',
    ]);
  });

  test('what could be a secret is hidden', () => {
    const { findings } = parse(alert('10062', {
      name: 'PII Disclosure', instances: [{ uri: 'https://user:pw@site.test/', evidence: '4111111111111111' }],
    }));
    assert.equal(findings[0].evidence, 'Address: https://*****@site.test/\nFound: ***** (16 characters)');
  });

  test('anything else is broken, and nothing is thrown', () => {
    for (const input of ['', 'no', '{}', '{"site":5}', null]) assert.equal(parseZap(input).broken, true);
    assert.deepEqual(parseZap('{"site":[]}'), { findings: [], sites: 0, broken: false });
    assert.equal(parse(null, 5, { pluginid: 'x' }).findings.length, 0);
  });
});

describe('ZAP in the check form and the time limit', () => {
  test('it is off for a new check, and on when the saved check had it', async (t) => {
    const app = await startApp();
    t.after(() => app.stop());
    const serverId = app.addServer({ name: 'box' });
    const box = /name="groups" value="zap">Deep website check \(ZAP, slow\)/;
    const form = async () => (await app.get(`/checks/new?server=${serverId}`)).text();
    assert.match(await form(), box);
    assert.match(await form(), /up to 45 minutes instead of 30/);
    assert.match(await form(), /name="groups" value="web" checked/);
    app.db
      .prepare('INSERT INTO scan_targets (server_id, host, name, options, created_at) VALUES (?, ?, ?, ?, 0)')
      .run(serverId, 'box.test', 'box', JSON.stringify({ site: null, groups: ['zap'], rate: 'gentle' }));
    assert.match(await form(), /name="groups" value="zap" checked>/);
  });

  test('only a check with a slow tool gets the longer limit', async (t) => {
    const wait = (id, slow) => ({
      id, label: id, group: 'web', slow, applies: () => true,
      run: ({ signal }) => sleep(400, { summary: 'ok' }, { signal }),
    });
    for (const [slow, state] of [[true, 'done'], [false, 'failed']]) {
      const app = await startApp({
        scanOptions: {
          adapters: [wait('one', slow)],
          lookup: async () => [{ address: '93.184.216.34', family: 4 }],
          limits: { totalMs: 100, slowTotalMs: 5000, graceMs: 50 },
        },
      });
      t.after(() => app.stop());
      const started = await app.post('/checks', [['pick', ''], ['url', 'https://site.test'], ['groups', 'web'], ['attested', 'yes']]);
      const id = Number(started.headers.get('location').split('/').pop());
      await app.app.locals.scans.wait(id);
      assert.equal(app.db.prepare('SELECT state FROM scan_tools WHERE scan_id = ?').get(id).state, state);
    }
  });
});

describe('ZAP against a website, in Docker', { skip: dockerMissing }, () => {
  const exec = promisify(execFile);
  const docker = async (...args) =>
    (await exec('docker', args, { cwd: path.join(import.meta.dirname, '..'), timeout: 540_000, maxBuffer: 8e6 })).stdout.trim();
  const work = mkdtempSync(path.join(tmpdir(), 'sm-zap-'));
  const id = randomBytes(6).toString('hex');
  const network = `smtest-net-${id}`;
  const [site, other, box] = ['site', 'other', 'box'].map((part) => `smtest-${id}-${part}`);
  let ip;
  let url;
  let tokenFile;
  let client;

  const clean = () => {
    for (const args of [['rm', '-f', site, other, box], ['network', 'rm', network]]) {
      try {
        execFileSync('docker', args, { stdio: 'ignore', timeout: 60_000 });
      } catch {
        // Not made.
      }
    }
    rmSync(work, { recursive: true, force: true });
    process.removeListener('exit', clean);
  };

  const address = (name) => docker('inspect', '-f', '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}', name);
  const requests = async () =>
    (await docker('logs', site)).split('\n').map((l) => /^(\d+) (\S+) (.*)$/.exec(l)).filter(Boolean)
      .map(([, at, method, to]) => ({ at: Number(at), method, to }));
  const javaRuns = async () => /^java$/m.test(await docker('exec', box, 'ps', '-e', '-o', 'comm='));
  const api = async (method, to, body) => {
    const response = await fetch(url + to, {
      method,
      headers: { authorization: `Bearer ${readFileSync(tokenFile, 'utf8')}` },
      body: body && JSON.stringify(body),
    });
    return { status: response.status, data: await response.json() };
  };
  const zapJob = (scheme) => ({ tool: 'zap', target: { host: ip, ip, port: scheme === 'http' ? 80 : 443, scheme }, rate: 15 });

  before(async () => {
    process.on('exit', clean);
    await docker('build', '-q', '-t', 'smtest-scanner', 'scanner');
    await docker('network', 'create', network);
    // Writes down every connection it gets.
    const listen = `const net = require('node:net');
      for (const port of [22, 80, 443]) net.createServer((s) => { console.log('connection', port); s.destroy(); }).listen(port);
      console.log('ready');`;
    await docker('run', '-d', '--name', other, '--network', network, '--init', 'node:24-slim', 'node', '-e', listen);
    // The website runs on the scanner image: it has node and openssl.
    await docker(
      'run', '-d', '--name', site, '--network', network, '--init', '-e', `OTHER=${await address(other)}`, 'smtest-scanner',
      'sh', '-c', 'openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=site.test -keyout /tmp/key.pem -out /tmp/cert.pem 2>/dev/null && exec node -e "$0"',
      readFileSync(path.join(import.meta.dirname, 'fixtures/scan/zap-site.cjs'), 'utf8'),
    );
    ip = await address(site);
    // As docker-compose.yml limits it.
    await docker(
      'run', '-d', '--name', box, '--network', network, '-p', '127.0.0.1::8090', '--init', '--read-only',
      '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges:true', '--tmpfs', '/tmp:size=512m,mode=1777',
      '--memory', '2g', '--pids-limit', '512', '--tmpfs', '/shared:mode=1777', 'smtest-scanner',
    );
    url = `http://${(await docker('port', box, '8090/tcp')).split('\n')[0]}`;
    for (let i = 0; !(await fetch(`${url}/healthz`).then((r) => r.ok, () => false)); i += 1) {
      assert.ok(i < 200, 'the scanner did not start');
      await sleep(100);
    }
    tokenFile = path.join(work, 'token');
    writeFileSync(tokenFile, await docker('exec', box, 'cat', '/shared/token'), { mode: 0o600 });
    client = createScannerClient({ url, tokenFile, pollMs: 200 });
  });
  after(clean);

  test('the image holds no active scan rule, and only the add-ons that are needed', async () => {
    const run = (...args) => docker('run', '--rm', '--network', 'none', 'smtest-scanner', ...args);
    assert.match(await run('/opt/jre/bin/java', '-cp', '/opt/zap-check', 'NoActiveRules', '/opt/zap'), /active scan rules: \[\]$/);
    const addOns = (await run('ls', '/opt/zap/plugin')).split('\n').map((file) => file.split(/[-.]/)[0]);
    assert.deepEqual(addOns.sort(),
      ['automation', 'callhome', 'commonlib', 'database', 'network', 'pscan', 'pscanrules', 'reports', 'spider']);
  });

  test('a whole check finds what is two clicks deep, only looks, and talks to the target alone', async (t) => {
    const app = await startApp({ scannerUrl: url, scannerTokenFile: tokenFile });
    t.after(() => app.stop());
    const serverId = app.addServer({ name: 'site' });
    app.db.prepare('UPDATE servers SET host = ? WHERE id = ?').run(ip, serverId);
    const started = await app.post('/checks', [['pick', String(serverId)], ['url', ''], ['groups', 'zap'], ['rate', 'gentle']]);
    assert.equal(started.status, 303);
    const page = started.headers.get('location');
    let done = false;
    const end = app.app.locals.scans.wait(Number(page.split('/').pop())).then(() => (done = true));

    // Every connection of the scanner, looked at again and again while ZAP runs.
    const seen = [];
    while (!done) {
      if (await javaRuns()) seen.push(await docker('exec', box, 'cat', '/proc/net/tcp', '/proc/net/tcp6'));
      await sleep(200);
    }
    await end;

    const tools = app.db.prepare('SELECT tool, state, error FROM scan_tools').all();
    assert.deepEqual(tools.map((row) => [row.tool, row.state, row.error]), [['zap', 'done', null]]);
    const rows = app.db.prepare('SELECT title, where_at, evidence_enc, dedupe_key FROM findings').all();
    const found = (key) => rows.find((f) => f.dedupe_key === key);
    assert.match(found('headers:x-content-type-options')?.where_at ?? '', /\/one\/two$/);
    assert.match(found('cookies:deep_session')?.title ?? '', /deep_session/);
    const shown = rows.map((f) => app.crypto.decrypt(f.evidence_enc)).join('\n');
    assert.doesNotMatch(shown, /FAKE-session-value/);

    const log = await requests();
    const paths = log.map((r) => r.to);
    for (const at of ['/one', '/one/two', '/hidden', '/go']) assert.ok(paths.includes(at), `${at} is not in ${paths}`);
    assert.deepEqual(log.filter((r) => !/^(GET|HEAD|OPTIONS)$/.test(r.method)), []);
    assert.deepEqual(paths.filter((at) => /log-?out|sign-?out|delete|remove|unsubscribe|cancel|destroy|search|post/i.test(at)), []);
    // Never more than the rate (5 a second) over any five seconds, with a little room.
    const most = Math.max(...log.map((r) => log.filter((o) => o.at >= r.at && o.at < r.at + 5000).length));
    assert.ok(most <= 5 * 5 + 2, `${most} requests in 5 seconds`);

    // Java listens only on itself, and connects to nothing but itself (its proxy) and the target.
    assert.ok(seen.length > 3, 'ZAP was not watched');
    const hex = (address_) => address_.split('.').map((n) => Number(n).toString(16).padStart(2, '0')).reverse().join('').toUpperCase();
    const local = /^(0{24})?(0000FFFF)?0100007F$|^0{24}01000000$|^(0{16}FFFF0000)?0100007F$|^(0{16}FFFF0000)?0B00007F$|^0B00007F$/;
    const itself = hex(await address(box));
    for (const line of seen.join('\n').split('\n')) {
      const [, from, to] = /^\s*\d+: ([0-9A-F]+:[0-9A-F]{4}) ([0-9A-F]+:[0-9A-F]{4}) /.exec(line) ?? [];
      if (!from) continue;
      const [fromIp, fromPort] = from.split(':');
      const [toIp] = to.split(':');
      // The API of the scanner itself.
      if (parseInt(fromPort, 16) === 8090) continue;
      if (/^0+$/.test(toIp)) assert.ok(local.test(fromIp), `listens on ${from}`);
      else assert.ok(local.test(toIp) || toIp.endsWith(hex(ip)) || toIp.endsWith(itself), `connected to ${to}`);
    }
  });

  test('over plain http the proxy refuses nothing: ZAP asks for nothing else', async () => {
    const before_ = (await requests()).length;
    const started = await api('POST', '/jobs', zapJob('http'));
    assert.equal(started.status, 201);
    // One at a time.
    assert.equal((await api('POST', '/jobs', zapJob('https'))).status, 429);
    let answer;
    do {
      await sleep(500);
      answer = await api('GET', `/jobs/${started.data.id}`);
    } while (answer.data.state === 'running');
    assert.equal(answer.data.ok, true, answer.data.stderr);
    assert.equal(answer.data.refused, 0);
    assert.equal(parseZap(answer.data.output).broken, false);
    const log = (await requests()).slice(before_);
    assert.ok(log.some((r) => r.to === '/one/two'));
    assert.deepEqual(log.filter((r) => r.method !== 'GET'), []);
    // Every request the website got went through the proxy.
    assert.equal(answer.data.requests, log.length);
  });

  test('a cancelled check ends the Java process', async () => {
    const controller = new AbortController();
    const { target, rate } = zapJob('https');
    const run = client.runTool({ tool: 'zap', target, rate, signal: controller.signal });
    const refused = assert.rejects(run, { name: 'AbortError' });
    for (let i = 0; !(await javaRuns()); i += 1) {
      assert.ok(i < 100, 'ZAP did not start');
      await sleep(100);
    }
    controller.abort();
    await refused;
    for (let i = 0; await javaRuns(); i += 1) {
      assert.ok(i < 100, 'Java still runs');
      await sleep(100);
    }
  });

  test('the other server on the network got no connection', async () => {
    assert.equal(await docker('logs', other), 'ready');
  });
});
