// The port scan and the HTTPS check, run by the real scanner container against a badly set up server
// on a private network. A second server on that network must never be touched.
import assert from 'node:assert/strict';
import { execFile, execFileSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { after, before, describe, test } from 'node:test';
import { setTimeout as sleep } from 'node:timers/promises';
import { promisify } from 'node:util';
import { PORTS } from '../scanner/ports.js';
import { TOOLS } from '../scanner/tools.js';
import { testsslAdapter } from '../src/scan/adapters.js';
import { createScannerClient } from '../src/scan/client.js';
import { parseNmap } from '../src/scan/parse-nmap.js';
import { startApp } from './fixtures/app.js';
import { dockerMissing } from './fixtures/sshd/container.js';

const SCRIPTS = 'ssl-cert,ssh2-enum-algos,redis-info,mongodb-info,memcached-info,mysql-info,docker-version';

describe('the argv of the tools', () => {
  const job = {
    host: 'site.test', ip: '93.184.216.34', port: 443, scheme: 'https', rate: 5,
    proxy: 'http://127.0.0.1:4000', dir: '/tmp/job-1', outputFile: '/tmp/job-1/output',
  };
  const argv = (id, extra) => TOOLS.find((t) => t.id === id).args({ ...job, ...extra });

  test('nmap', () => {
    assert.deepEqual(argv('nmap'), [
      '-sT', '-Pn', '-n', '--unprivileged', '-p', PORTS, '--max-rate', '5', '--max-retries', '1',
      '-sV', '--version-light', '--script', SCRIPTS, '-oX', '-', '93.184.216.34',
    ]);
    assert.deepEqual(argv('nmap', { ip: '2001:db8::1' }).slice(-2), ['-6', '2001:db8::1']);
  });

  test('ssh-audit', () => {
    assert.deepEqual(argv('ssh-audit', { port: 22 }), [
      '-I', '-B', '/opt/ssh-audit/paced.py', '5', '-j', '-n', '--skip-rate-test', '-t', '10', '-p', '22', '93.184.216.34',
    ]);
    // Never its denial of service tests.
    assert.doesNotMatch(argv('ssh-audit').join(' '), /dheat|conn-rate|--gex|-g |-P |policy/);
  });

  test('testssl', () => {
    assert.deepEqual(argv('testssl'), [
      '--ip', '93.184.216.34', '-n', 'none', '--proxy', '127.0.0.1:4000', '--warnings', 'off', '--quiet',
      '--color', '0', '--connect-timeout', '10', '--openssl-timeout', '10', '-p', '-s', '-f', '-S', '-P',
      '--jsonfile', '/tmp/job-1/output', 'site.test:443',
    ]);
    assert.deepEqual(argv('testssl', { host: '2001:db8::1', ip: '2001:db8::1' }).slice(-2), ['-6', '[2001:db8::1]:443']);
  });

  test('nuclei', () => {
    assert.deepEqual(argv('nuclei'), [
      '-u', 'https://site.test', '-t', '/opt/nuclei-templates', '-ud', '/opt/nuclei-templates', '-pt', 'http',
      '-p', 'http://127.0.0.1:4000', '-ni', '-duc', '-dut', '-dr', '-nh', '-no-stdin', '-rl', '1', '-rld', '200ms', '-c', '5',
      '-bs', '1', '-pc', '1', '-timeout', '10', '-retries', '0', '-jsonl', '-silent', '-nc', '-ot', '-rss', '4096',
    ]);
    assert.equal(argv('nuclei', { scheme: 'http', port: 8080 })[1], 'http://site.test:8080');
    assert.equal(argv('nuclei', { host: '2001:db8::1', ip: '2001:db8::1' })[1], 'https://[2001:db8::1]');
    const tool = TOOLS.find((t) => t.id === 'nuclei');
    // The name is read from a file, so that no DNS server is asked.
    assert.deepEqual(tool.files(job), { hosts: '93.184.216.34 site.test\n' });
    assert.deepEqual(tool.env(job), { HOSTS_PATH: '/tmp/job-1/hosts', DISABLE_CLOUD_UPLOAD: 'true' });
    assert.equal(tool.limitMs, 12 * 60_000);
  });

  test('nikto', () => {
    assert.deepEqual(argv('nikto'), [
      '-config', '/opt/nikto/nikto.conf', '-host', 'https://site.test', '-ssl', '-useproxy', 'http://127.0.0.1:4000',
      '-Tuning', '23bde', '-Cgidirs', 'none', '-maxtime', '600s', '-timeout', '10',
      '-nocheck', '-nointeractive', '-ask', 'no', '-Format', 'json', '-output', '/tmp/job-1/output',
    ]);
    assert.deepEqual(argv('nikto', { scheme: 'http', port: 80, rate: 15 }).slice(3, 5), ['http://site.test', '-nossl']);
    // The rate is kept by the patched library, not by -Pause: it also holds inside an https tunnel.
    const nikto = TOOLS.find((t) => t.id === 'nikto');
    assert.deepEqual(nikto.env({ rate: 5 }), { HOLDFAST_GAP: '0.200' });
    assert.deepEqual(nikto.env({ rate: 15 }), { HOLDFAST_GAP: '0.067' });
    for (const flag of ['-mutate', '-evasion', '-e', '-followredirects', '-id', '-Userdbs', '-update', '-Plugins', '-C']) {
      assert.ok(!argv('nikto').includes(flag), flag);
    }
    assert.doesNotMatch(argv('nikto')[argv('nikto').indexOf('-Tuning') + 1], /[045-9acx]/);
  });

  test('no script or flag that attacks, guesses or calls out', () => {
    const nmap = argv('nmap');
    for (const script of nmap[nmap.indexOf('--script') + 1].split(',')) {
      assert.doesNotMatch(script, /brute|auth|exploit|vuln|dos|fuzz|extern|broadcast|intrusive|default|all|safe|\*/);
    }
    assert.equal(nmap.filter((a) => a.startsWith('--script')).length, 1);
    for (const flag of ['-A', '-sC', '-sS', '-sU', '-O', '-D', '-S', '-f', '-iL', '-iR', '--traceroute']) {
      assert.ok(!nmap.includes(flag), flag);
    }
    const testssl = argv('testssl');
    for (const flag of ['-U', '--vulnerable', '-H', '-I', '-T', '-BB', '-R', '-c', '--full', '-9', '--phone-out', '--file', '--mass', '--parallel']) {
      assert.ok(!testssl.includes(flag), flag);
    }
    assert.equal(PORTS.split(',').some((part) => part === '6379'), true);
    assert.match(PORTS, /^[\d,-]+$/);
  });
});

describe('the weak server, in Docker', { skip: dockerMissing }, () => {
  const exec = promisify(execFile);
  const docker = async (...args) =>
    (await exec('docker', args, { cwd: path.join(import.meta.dirname, '..'), timeout: 540_000 })).stdout.trim();
  const work = mkdtempSync(path.join(tmpdir(), 'sm-weak-'));
  const id = randomBytes(6).toString('hex');
  const network = `smtest-net-${id}`;
  // The web tools have a server of their own, so that its access log is theirs alone.
  const [weak, web, other, real, fast] = ['weak', 'web', 'other', 'real', 'fast'].map((part) => `smtest-${id}-${part}`);
  let ip;
  let realRun;
  let webRun;
  let webApp;
  const clients = {};

  const clean = () => {
    for (const args of [['rm', '-f', weak, web, other, real, fast], ['network', 'rm', network]]) {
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

  /** A scanner as docker-compose.yml limits it. command replaces the one of the image. */
  async function scanner(name, command = []) {
    await docker(
      'run', '-d', '--name', name, '--network', network, '-p', '127.0.0.1::8090', '--init', '--read-only',
      '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges:true', '--tmpfs', '/tmp:size=256m,mode=1777',
      '--tmpfs', '/shared:mode=1777', 'smtest-scanner', ...command,
    );
    const url = `http://${(await docker('port', name, '8090/tcp')).split('\n')[0]}`;
    for (let i = 0; !(await fetch(`${url}/healthz`).then((r) => r.ok, () => false)); i += 1) {
      assert.ok(i < 200, `${name} did not start`);
      await sleep(100);
    }
    const tokenFile = path.join(work, name);
    writeFileSync(tokenFile, await docker('exec', name, 'cat', '/shared/token'), { mode: 0o600 });
    return { url, tokenFile, client: createScannerClient({ url, tokenFile, pollMs: 200 }) };
  }

  before(async () => {
    process.on('exit', clean);
    await docker('build', '-q', '-t', 'smtest-scanner', 'scanner');
    await docker('build', '-q', '-t', 'smtest-weak', 'test/fixtures/scan/weak');
    await docker('network', 'create', network);
    await docker('run', '-d', '--name', weak, '--network', network, 'smtest-weak');
    // Writes down every connection it gets.
    const listen = `const net = require('node:net');
      for (const port of [22, 80, 443, 6379, 8443]) net.createServer((s) => { console.log('connection', port); s.destroy(); }).listen(port);
      console.log('ready');`;
    await docker('run', '-d', '--name', other, '--network', network, '--init', 'node:24-slim', 'node', '-e', listen);
    ip = await address(weak);
    clients.real = await scanner(real);
    // The test-only table: the same tools, with a few ports for nmap.
    const few = `import('/app/server.js').then(async ({ startScanner }) => {
      const { TOOLS, TEMPLATES } = await import('/app/tools.js');
      const { PORTS } = await import('/app/ports.js');
      // A few ports for nmap, and a few templates for nuclei: the whole set takes minutes.
      const some = ['/http/exposures/configs', '/http/misconfiguration/http-missing-security-headers.yaml']
        .map((part) => TEMPLATES + part).join(',');
      const change = {
        nmap: (a) => (a === PORTS ? '22,80,443,6379' : a),
        nuclei: (a, i, all) => (all[i - 1] === '-t' ? some : a),
      };
      const tools = TOOLS.map((tool) => !change[tool.id] ? tool
        : { ...tool, args: (job) => tool.args(job).map(change[tool.id]) });
      await startScanner({ tools });
    })`;
    clients.fast = await scanner(fast, ['node', '-e', few]);
    // The real table takes over a minute at this rate, so it runs beside the other tests.
    realRun = clients.real.client.runTool({ tool: 'nmap', target: { host: ip, ip, port: null, scheme: null }, rate: 15 });
    realRun.catch(() => {});
    // The web tools take as long, so they run beside the other tests too.
    await docker('run', '-d', '--name', web, '--network', network, 'smtest-weak');
    webRun = scanSite(await address(web));
    webRun.catch(() => {});
  });
  after(() => {
    webApp?.stop();
    clean();
  });

  /** A whole check of the web tools against one server, started through the app. */
  async function scanSite(host) {
    webApp = await startApp({ scannerUrl: clients.fast.url, scannerTokenFile: clients.fast.tokenFile });
    const serverId = webApp.addServer({ name: 'weak' });
    webApp.db.prepare('UPDATE servers SET host = ? WHERE id = ?').run(host, serverId);
    const started = await webApp.post('/checks', [['pick', String(serverId)], ['url', ''], ['groups', 'web'], ['rate', 'normal']]);
    assert.equal(started.status, 303);
    const page = started.headers.get('location');
    await webApp.app.locals.scans.wait(Number(page.split('/').pop()));
    return page;
  }

  test('a cancelled check ends the nmap process in the container', async () => {
    const controller = new AbortController();
    const run = clients.fast.client.runTool({
      tool: 'nmap', target: { host: ip, ip, port: null, scheme: null }, rate: 5, signal: controller.signal,
    });
    const refused = assert.rejects(run, { name: 'AbortError' });
    const running = async () => /^nmap$/m.test(await docker('exec', fast, 'ps', '-e', '-o', 'comm='));
    for (let i = 0; !(await running()); i += 1) assert.ok(i < 50, 'nmap did not start');
    controller.abort();
    await refused;
    for (let i = 0; await running(); i += 1) {
      assert.ok(i < 50, 'nmap still runs');
      await sleep(100);
    }
  });

  test('the app finds what was planted', async (t) => {
    const app = await startApp({ scannerUrl: clients.fast.url, scannerTokenFile: clients.fast.tokenFile });
    t.after(() => app.stop());
    const serverId = app.addServer({ name: 'weak' });
    app.db.prepare('UPDATE servers SET host = ? WHERE id = ?').run(ip, serverId);
    const form = await (await app.get(`/checks/new?server=${serverId}`)).text();
    assert.match(form, /name="groups" value="ports" checked>Open ports/);
    assert.match(form, /name="groups" value="tls" checked>HTTPS and certificates/);
    const started = await app.post('/checks', [
      ['pick', String(serverId)], ['url', ''], ['groups', 'ports'], ['groups', 'tls'], ['rate', 'normal'],
    ]);
    assert.equal(started.status, 303);
    const page = started.headers.get('location');
    await app.app.locals.scans.wait(Number(page.split('/').pop()));

    const tools = app.db.prepare('SELECT tool, state, summary, error FROM scan_tools ORDER BY id').all();
    assert.deepEqual(tools.map((row) => [row.tool, row.state, row.error]), [['testssl', 'done', null], ['nmap', 'done', null]]);
    assert.equal(tools[1].summary, '3 open ports.');
    const found = app.db.prepare('SELECT severity, dedupe_key FROM findings').all().map((f) => `${f.severity} ${f.dedupe_key}`);
    for (const planted of ['critical exposed:6379', 'medium tls:old-versions', 'high certificate:expired', 'medium certificate:trust']) {
      assert.ok(found.includes(planted), `${planted} is missing in ${found}`);
    }
    const scan = app.db.prepare('SELECT state, score_grade FROM scans').get();
    assert.equal(scan.state, 'done');
    assert.match(scan.score_grade, /^[DF]$/);
    assert.match(await (await app.get(page)).text(), /Redis answers without a login, and is reachable from Holdfast/);
  });

  test('says when there is no HTTPS', async () => {
    const result = await testsslAdapter.run({
      target: { host: ip, ip, scheme: 'https', port: 8443 }, rate: 15, scanner: clients.fast.client, onFinding: assert.fail,
    });
    assert.deepEqual(result, { skipped: 'No HTTPS on this host.' });
  });

  test('the real table of ports finds the open ones', async () => {
    const result = await realRun;
    assert.equal(result.code, 0, result.stderr);
    const parsed = parseNmap(result.output);
    assert.equal(parsed.broken, false);
    assert.deepEqual(
      parsed.findings.filter((f) => f.category !== 'versions').map((f) => f.dedupe_key),
      ['exposed:6379', 'ports:open'],
    );
    assert.equal(parsed.ports, 3);
  });

  test('the web tools find the planted files, only look, keep the rate and hide the secrets', async () => {
    const page = await webRun;
    const app = webApp;

    const tools = app.db.prepare('SELECT tool, state, summary, error FROM scan_tools ORDER BY id').all();
    assert.deepEqual(tools.map((row) => [row.tool, row.state, row.error]),
      [['http', 'done', null], ['nuclei', 'done', null], ['nikto', 'done', null]]);
    const rows = app.db.prepare('SELECT tool, title, where_at, evidence_enc, dedupe_key FROM findings').all();
    const by = (tool) => rows.filter((f) => f.tool === tool).map((f) => f.dedupe_key);
    for (const key of ['exposure:git', 'exposure:env']) {
      assert.ok(by('http').includes(key), `${key} is missing in ${by('http')}`);
      assert.ok(by('nikto').includes(key), `nikto: ${key} is missing in ${by('nikto')}`);
    }
    assert.ok(by('nuclei').includes('exposure:git'), `nuclei: ${by('nuclei')}`);
    assert.ok(by('nuclei').includes('headers:x-frame-options'), `nuclei: ${by('nuclei')}`);

    const shown = rows.map((f) => `${f.title}\n${f.where_at}\n${f.evidence_enc ? app.crypto.decrypt(f.evidence_enc) : ''}`).join('\n');
    const html = await (await app.get(page)).text();
    for (const secret of ['FAKE-git-pass', 'FAKE-db-pass', 'FAKEawsSecretKey', 'FAKEfakeFAKE']) {
      assert.ok(!shown.includes(secret), `${secret} is in a finding`);
      assert.ok(!html.includes(secret), `${secret} is on the page`);
    }

    // The access log: time, status and the request line.
    const log = (await docker('logs', web))
      .split('\n').map((line) => /^(\d+\.\d+) \d{3} "(.*)"$/.exec(line)).filter(Boolean);
    assert.ok(log.length > 500, `only ${log.length} requests`);
    assert.deepEqual(log.map((line) => line[2]).filter((request) => !/^(GET|HEAD|OPTIONS) /.test(request)), []);
    // Never more than the rate (15 a second) over any five seconds, with a little room for the network.
    const times = log.map((line) => Number(line[1])).sort((a, b) => a - b);
    let first = 0;
    let most = 0;
    for (let i = 0; i < times.length; i += 1) {
      while (times[i] - times[first] >= 5) first += 1;
      most = Math.max(most, i - first + 1);
    }
    assert.ok(most <= 5 * 15 + 5, `${most} requests in 5 seconds`);
  });

  test('the other server on the network got no connection', async () => {
    assert.equal(await docker('logs', other), 'ready');
    // And it does write one down.
    const knock = `require('node:net').connect(22, '${await address(other)}').on('close', () => process.exit())`;
    await docker('exec', real, 'node', '-e', knock);
    for (let i = 0; (await docker('logs', other)) === 'ready'; i += 1) {
      assert.ok(i < 50, 'the listener records nothing');
      await sleep(100);
    }
  });
});
