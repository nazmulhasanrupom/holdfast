import assert from 'node:assert/strict';
import { execFile, execFileSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { once } from 'node:events';
import { chmodSync, existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { after, before, describe, test } from 'node:test';
import tls from 'node:tls';
import { setTimeout as sleep } from 'node:timers/promises';
import { promisify } from 'node:util';
import { isNever } from '../scanner/jobs.js';
import { startProxy } from '../scanner/proxy.js';
import { startScanner } from '../scanner/server.js';
import { TOOLS } from '../scanner/tools.js';
import { createScannerClient, NO_SCANNER } from '../src/scan/client.js';
import { isBlockedAddress } from '../src/scan/scope.js';
import { startApp } from './fixtures/app.js';
import { dockerMissing } from './fixtures/sshd/container.js';

const ROOT = path.join(import.meta.dirname, '..');
const work = mkdtempSync(path.join(tmpdir(), 'sm-scanner-'));
const jobsRoot = mkdtempSync(path.join(work, 'jobs-'));
after(() => rmSync(work, { recursive: true, force: true }));

function script(name, code) {
  const file = path.join(work, `${name}.cjs`);
  writeFileSync(file, code);
  return file;
}

// A tool that starts a child of its own, one that ignores SIGTERM. Both tell their process ids.
const DEAF = "process.on('SIGTERM', () => {}); setInterval(() => {}, 1000); process.stdout.write('ready')";
const tree = script(
  'tree',
  `const child = require('node:child_process').spawn(process.execPath, ['-e', ${JSON.stringify(DEAF)}], { stdio: ['ignore', 'pipe', 'ignore'] });
   child.stdout.once('data', () => require('node:fs').writeFileSync(process.argv[2], JSON.stringify([process.pid, child.pid])));
   setInterval(() => {}, 1000);`,
);
const pidFile = (host) => path.join(work, `${host}.pids`);

// A tool that ends and leaves a child behind, which holds its output open.
const leave = script(
  'leave',
  `const child = require('node:child_process').spawn(process.execPath, ['-e', 'setInterval(() => {}, 1000)'], { stdio: 'inherit' });
   require('node:fs').writeFileSync(process.argv[2], JSON.stringify([child.pid]));
   child.unref();`,
);
const web = script(
  'web',
  `const http = require('node:http');
   const [proxy, url] = process.argv.slice(2);
   const get = (path) => new Promise((done) => http.get({ host: '127.0.0.1', port: new URL(proxy).port, path }, (res) => {
     let body = '';
     res.on('data', (c) => (body += c)).on('end', () => done([res.statusCode, body]));
   }));
   Promise.all([get(url), get('http://other.test/')]).then((all) => console.log(JSON.stringify(all)));`,
);

const node = (id, args, extra = {}) => ({
  id,
  command: process.execPath,
  args,
  limitMs: 20_000,
  okCodes: [0],
  usesProxy: false,
  output: 'stdout',
  ...extra,
});
const show = script('show', 'console.log(JSON.stringify({ argv: process.argv.slice(2), env: process.env, cwd: process.cwd() }))');
const tools = [
  node('show', (job) => [show, job.host, job.ip, String(job.port), String(job.scheme), String(job.rate)]),
  node('tree', (job) => [tree, pidFile(job.host)]),
  node('short', (job) => [tree, pidFile(job.host)], { limitMs: 400 }),
  node('leave', (job) => [leave, pidFile(job.host)]),
  node('flood', () => ['-e', "const b = 'x'.repeat(65536); for (let i = 0; i < 64; i++) process.stdout.write(b)"]),
  node('report', (job) => ['-e', "require('node:fs').writeFileSync(process.argv[1], 'from the file')", job.outputFile], { output: 'file' }),
  node('broken', () => ['-e', "process.stderr.write('a'.repeat(9000) + 'END'); process.exit(3)"]),
  node('missing', () => [], { command: '/nonexistent-tool' }),
  node('web', (job) => [web, job.proxy, `http://${job.host}:${job.port}/x`], { usesProxy: true }),
];

const alive = (pid) => {
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
};

async function until(check, message, ms = 5000) {
  const end = Date.now() + ms;
  for (;;) {
    const value = await check();
    if (value) return value;
    assert.ok(Date.now() < end, message);
    await sleep(25);
  }
}

const pidsOf = async (host) => JSON.parse(await until(() => existsSync(pidFile(host)) && readFileSync(pidFile(host), 'utf8'), 'no pids'));
const gone = (pids) => until(() => pids.every((pid) => !alive(pid)), `still running: ${pids}`);

let count = 0;
async function scanner(t, options = {}) {
  const tokenFile = options.tokenFile ?? path.join(work, `token-${(count += 1)}`);
  const running = await startScanner({
    port: 0,
    host: '127.0.0.1',
    tools,
    tmpRoot: jobsRoot,
    ...options,
    tokenFile,
    limits: { killMs: 300, ...options.limits },
  });
  t.after(() => running.close());
  const url = `http://127.0.0.1:${running.port}`;
  const token = () => readFileSync(tokenFile, 'utf8');
  const call = async (method, where, body, auth = `Bearer ${token()}`) => {
    const response = await fetch(url + where, {
      method,
      headers: auth ? { authorization: auth } : {},
      body: typeof body === 'object' ? JSON.stringify(body) : body,
    });
    const type = response.headers.get('content-type');
    return { status: response.status, data: type === 'application/json' ? await response.json() : await response.text() };
  };
  const start = async (tool, target) => {
    const { status, data } = await call('POST', '/jobs', job(tool, target));
    assert.equal(status, 201, data.error);
    return data.id;
  };
  const finished = (id) =>
    until(async () => {
      const { data } = await call('GET', `/jobs/${id}`);
      return data.state === 'done' && data;
    }, 'the job did not end', 15_000);
  return { ...running, url, tokenFile, token, call, start, finished };
}

const TARGET = { host: 'site.test', ip: '93.184.216.34', port: 443, scheme: 'https' };
const job = (tool, target) => ({ tool, target: { ...TARGET, ...target }, rate: 5 });

describe('the job API', () => {
  test('health needs no token, everything else does', async (t) => {
    const s = await scanner(t);
    assert.deepEqual(await s.call('GET', '/healthz', undefined, null), { status: 200, data: 'ok' });
    for (const auth of [null, 'Bearer nope', `Bearer ${'0'.repeat(64)}`, s.token()]) {
      assert.equal((await s.call('POST', '/jobs', job('show'), auth)).status, 401);
      assert.equal((await s.call('GET', `/jobs/${'0'.repeat(36)}`, undefined, auth)).status, 401);
      assert.equal((await s.call('DELETE', `/jobs/${'0'.repeat(36)}`, undefined, auth)).status, 401);
    }
    assert.match(s.token(), /^[0-9a-f]{64}$/);
    assert.equal(statSync(s.tokenFile).mode & 0o777, 0o600);
    assert.deepEqual(readdirSync(work).filter((f) => f.endsWith('.tmp')), []);
  });

  test('each start writes a new token, also over an old file', async (t) => {
    const first = await scanner(t);
    const old = first.token();
    chmodSync(first.tokenFile, 0o644);
    const second = await scanner(t, { tokenFile: first.tokenFile });
    assert.notEqual(second.token(), old);
    assert.equal(statSync(second.tokenFile).mode & 0o777, 0o600);
  });

  test('a tool gets checked values, a small environment and a folder of its own', async (t) => {
    const s = await scanner(t);
    const done = await s.finished(await s.start('show'));
    assert.equal(done.code, 0);
    assert.equal(done.ok, true);
    const { argv, env, cwd } = JSON.parse(done.output);
    assert.deepEqual(argv, ['site.test', '93.184.216.34', '443', 'https', '5']);
    assert.deepEqual(Object.keys(env).sort(), ['HOME', 'LANG', 'PATH']);
    assert.equal(env.HOME, cwd);
    assert.ok(cwd.startsWith(jobsRoot));
    assert.ok(!existsSync(cwd), 'the folder is removed');
  });

  test('anything but a known tool and a plain target is refused', async (t) => {
    const s = await scanner(t);
    const good = job('show');
    const bad = [
      { ...good, tool: 'nmap' },
      { ...good, tool: '../show' },
      { ...good, args: ['-oN', '/tmp/x'] },
      { ...good, rate: 50 },
      { ...good, rate: '5' },
      { tool: 'show', target: good.target },
      { ...good, target: { ...TARGET, extra: 1 } },
      ...[
        { host: '-oN/tmp/x' },
        { host: '--script=x' },
        { host: 'a b' },
        { host: 'a;id' },
        { host: '$(id)' },
        { host: 'Site.test' },
        { host: 'site.test\n' },
        { host: ['site.test'] },
        { host: '10.0.0.1' },
        { ip: '-x' },
        { ip: 'site.test' },
        { ip: 'fe80::1%eth0' },
        { port: '443' },
        { port: 0 },
        { port: 65536 },
        { port: 1.5 },
        { port: null },
        { scheme: 'file' },
        { scheme: '' },
      ].map((target) => job('show', target)),
      [],
      null,
      'not json',
    ];
    for (const body of bad) {
      const { status } = await s.call('POST', '/jobs', body === null ? 'null' : body);
      assert.equal(status, 400, JSON.stringify(body));
    }
    assert.equal((await s.call('POST', '/jobs', ' '.repeat(17 * 1024))).status, 413);
    assert.deepEqual(readdirSync(jobsRoot), []);
  });

  test('metadata, link-local and multicast addresses are refused by the scanner itself', async (t) => {
    const s = await scanner(t);
    const never = [
      '169.254.169.254',
      '100.100.100.200',
      '168.63.129.16',
      '0.0.0.0',
      '0.1.2.3',
      '224.0.0.1',
      '255.255.255.255',
      'fe80::1',
      'ff02::1',
      'fd00:ec2::254',
      '::',
      '::ffff:169.254.169.254',
      '64:ff9b::a9fe:a9fe',
      '2002:a9fe:a9fe::1',
    ];
    for (const ip of never) {
      assert.equal((await s.call('POST', '/jobs', job('show', { ip, host: 'site.test' }))).status, 400, ip);
    }
    // The scanner and the app agree on what is never a target.
    for (const ip of [...never, '10.0.0.1', '127.0.0.1', '::1', '93.184.216.34', '2606:2800:220:1::1', 'fd00::5']) {
      assert.equal(isNever(ip), isBlockedAddress(ip, { allowPrivate: true }), ip);
    }
  });

  test('cancel kills the whole group, also a child that ignores SIGTERM', async (t) => {
    const s = await scanner(t);
    const id = await s.start('tree', { host: 'cancel.test' });
    const pids = await pidsOf('cancel.test');
    assert.deepEqual((await s.call('GET', `/jobs/${id}`)).data, { id, state: 'running' });
    assert.equal((await s.call('DELETE', `/jobs/${id}`)).status, 200);
    const done = await s.finished(id);
    assert.equal(done.stopped, 'cancelled');
    assert.equal(done.ok, false);
    await gone(pids);
  });

  test('the time limit of a tool stops it', async (t) => {
    const s = await scanner(t);
    const id = await s.start('short', { host: 'limit.test' });
    const done = await s.finished(id);
    assert.equal(done.timedOut, true);
    await gone(await pidsOf('limit.test'));
  });

  test('a job nobody asks about is killed', async (t) => {
    const s = await scanner(t, { limits: { idleMs: 500 } });
    const id = await s.start('tree', { host: 'lost.test' });
    await gone(await pidsOf('lost.test'));
    assert.equal((await s.finished(id)).stopped, 'lost');
  });

  test('what a tool leaves running is killed when it ends', async (t) => {
    const s = await scanner(t);
    const done = await s.finished(await s.start('leave', { host: 'leave.test' }));
    assert.equal(done.code, 0);
    await gone(await pidsOf('leave.test'));
  });

  test('stopping the scanner kills the jobs', async (t) => {
    const s = await scanner(t);
    await s.start('tree', { host: 'shutdown.test' });
    const pids = await pidsOf('shutdown.test');
    await s.close();
    await gone(pids);
  });

  test('output is capped, errors keep their end, a report file is read', async (t) => {
    const s = await scanner(t, { limits: { outputBytes: 100_000 } });
    const flood = await s.finished(await s.start('flood'));
    assert.equal(flood.output.length, 100_000);
    assert.equal(flood.truncated, true);
    const broken = await s.finished(await s.start('broken'));
    assert.equal(broken.code, 3);
    assert.equal(broken.ok, false);
    assert.equal(broken.stderr.length, 4096);
    assert.ok(broken.stderr.endsWith('END'));
    assert.equal((await s.finished(await s.start('report'))).output, 'from the file');
    const missing = await s.finished(await s.start('missing'));
    assert.equal(missing.code, null);
    assert.match(missing.stderr, /could not be started \(ENOENT\)/);
  });

  test('only so many jobs run at once, and a finished one is forgotten', async (t) => {
    const s = await scanner(t, { limits: { jobs: 2, keepMs: 300 } });
    const ids = [await s.start('tree', { host: 'one.test' }), await s.start('tree', { host: 'two.test' })];
    assert.equal((await s.call('POST', '/jobs', job('show'))).status, 429);
    for (const id of ids) await s.call('DELETE', `/jobs/${id}`);
    await s.finished(ids[0]);
    await until(async () => (await s.call('GET', `/jobs/${ids[0]}`)).status === 404, 'the job was kept');
    assert.equal((await s.call('DELETE', `/jobs/${ids[0]}`)).status, 404);
  });

  test('an HTTP tool gets a proxy that lets only the target through', async (t) => {
    const site = await serve(t, (req, res) => res.end(`${req.headers.host} ${req.url}`));
    const s = await scanner(t);
    const done = await s.finished(await s.start('web', { host: 'pinned.test', ip: '127.0.0.1', port: site, scheme: 'http' }));
    assert.deepEqual(JSON.parse(done.output), [
      [200, `pinned.test:${site} /x`],
      [403, ''],
    ]);
    assert.equal(done.refused, 1);
  });

  test('the tools of production', () =>
    assert.deepEqual(TOOLS.map((tool) => tool.id), ['nmap', 'ssh-audit', 'testssl', 'nuclei', 'nikto', 'zap']));

  test('the proxy lets only GET, HEAD and OPTIONS through', async (t) => {
    const methods = [];
    const site = await serve(t, (req, res) => {
      methods.push(req.method);
      res.end();
    });
    const proxy = await startProxy({ host: 'pinned.test', ip: '127.0.0.1', port: site, rate: 100 });
    t.after(() => proxy.close());
    const send = (method) =>
      new Promise((resolve, reject) => {
        const to = { host: '127.0.0.1', port: new URL(proxy.url).port, path: `http://pinned.test:${site}/`, method, agent: false };
        http.request(to, (res) => res.resume().on('end', () => resolve(res.statusCode))).on('error', reject).end();
      });
    for (const method of ['POST', 'PUT', 'DELETE', 'TRACE', 'PROPFIND', 'PURGE']) assert.equal(await send(method), 403, method);
    for (const method of ['GET', 'HEAD', 'OPTIONS']) assert.equal(await send(method), 200, method);
    assert.deepEqual(methods, ['GET', 'HEAD', 'OPTIONS']);
  });
});

/** A local server; returns its port. */
async function serve(t, listener, secure) {
  const server = secure ? https.createServer(secure, listener) : http.createServer(listener);
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => {
    server.closeAllConnections();
    server.close();
  });
  return server.address().port;
}

async function proxyFor(t, options) {
  const proxy = await startProxy({ host: 'pinned.test', ip: '127.0.0.1', port: 8080, rate: 15, ...options });
  t.after(() => proxy.close());
  const port = Number(new URL(proxy.url).port);
  const get = (url, headers = {}) =>
    new Promise((resolve, reject) => {
      const request = http.request({ host: '127.0.0.1', port, path: url, headers, agent: false });
      request.on('error', reject);
      request.on('response', (res) => {
        let body = '';
        res.on('data', (chunk) => (body += chunk));
        res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body }));
      });
      request.end();
    });
  const connect = (authority) =>
    new Promise((resolve, reject) => {
      const request = http.request({ host: '127.0.0.1', port, method: 'CONNECT', path: authority, agent: false });
      request.on('error', reject);
      request.on('connect', (res, socket) => {
        t.after(() => socket.destroy());
        resolve({ status: res.statusCode, socket });
      });
      request.end();
    });
  return { ...proxy, get, connect };
}

let noOpenssl = false;
try {
  execFileSync('openssl', ['version'], { stdio: 'ignore' });
} catch {
  noOpenssl = 'openssl is not installed';
}

describe('the scope proxy', () => {
  test('goes to the pinned address, whatever the name says', async (t) => {
    const port = await serve(t, (req, res) => res.end(req.headers.host));
    // example.com resolves to another machine; only the pinned address is used.
    const proxy = await proxyFor(t, { host: 'example.com', port });
    const answer = await proxy.get(`http://EXAMPLE.com:${port}/`, { host: 'evil.test' });
    assert.equal(answer.status, 200);
    assert.equal(answer.body, `example.com:${port}`);
    assert.equal((await proxy.get(`http://127.0.0.1:${port}/`)).status, 200);
  });

  test('refuses every other host and port, and counts them', async (t) => {
    let reached = 0;
    const port = await serve(t, (req, res) => res.end(String((reached += 1))));
    const proxy = await proxyFor(t, { ip: '93.184.216.34', port });
    const urls = [
      `http://other.test:${port}/`,
      `http://127.0.0.1:${port}/`,
      `http://localhost:${port}/`,
      `http://pinned.test:${port + 1}/`,
      'http://pinned.test:8090/',
      `http://pinned.test@127.0.0.1:${port}/`,
      `https://pinned.test:${port}/`,
      '/healthz',
    ];
    for (const url of urls) assert.equal((await proxy.get(url)).status, 403, url);
    for (const authority of [`other.test:443`, `127.0.0.1:${port}`, 'pinned.test:22', `[::1]:${port}`, 'pinned.test']) {
      assert.equal((await proxy.connect(authority)).status, 403, authority);
    }
    assert.equal(proxy.counts.refused, urls.length + 5);
    assert.equal(proxy.counts.requests, 0);
    assert.equal(reached, 0);
  });

  test('takes off the headers that belong to one connection only', async (t) => {
    let seen;
    const port = await serve(t, (req, res) => {
      seen = req.headers;
      res.writeHead(200, { connection: 'x-inner', 'x-inner': '1', 'set-cookie': ['a=1', 'b=2'] }).end();
    });
    const proxy = await proxyFor(t, { port });
    const sent = { connection: 'x-mine', 'x-mine': '1', 'proxy-authorization': 'Basic eA==', te: 'trailers', 'x-kept': '1' };
    const answer = await proxy.get(`http://pinned.test:${port}/`, sent);
    assert.equal(seen['x-kept'], '1');
    for (const name of ['x-mine', 'proxy-authorization', 'te']) assert.equal(seen[name], undefined, name);
    assert.equal(answer.headers['x-inner'], undefined);
    assert.deepEqual(answer.headers['set-cookie'], ['a=1', 'b=2']);
  });

  test('an https CONNECT works against a TLS server', { skip: noOpenssl }, async (t) => {
    const key = path.join(work, 'tls.key');
    const cert = path.join(work, 'tls.crt');
    execFileSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-keyout', key, '-out', cert, '-days', '2', '-subj', '/CN=pinned.test', '-addext', 'subjectAltName=DNS:pinned.test'], { stdio: 'ignore' });
    const secure = { key: readFileSync(key), cert: readFileSync(cert) };
    const port = await serve(t, (req, res) => res.end('over TLS'), secure);
    const proxy = await proxyFor(t, { port });
    const { status, socket } = await proxy.connect(`pinned.test:${port}`);
    assert.equal(status, 200);
    const encrypted = tls.connect({ socket, servername: 'pinned.test', ca: secure.cert });
    encrypted.write('GET / HTTP/1.1\r\nHost: pinned.test\r\nConnection: close\r\n\r\n');
    let text = '';
    for await (const chunk of encrypted) text += chunk;
    assert.match(text, /^HTTP\/1\.1 200[\s\S]*over TLS/);
  });

  test('keeps to the rate and drops nothing', async (t) => {
    const at = [];
    const port = await serve(t, (req, res) => res.end(String(at.push(Date.now()))));
    const proxy = await proxyFor(t, { port, rate: 5 });
    const answers = await Promise.all(Array.from({ length: 6 }, () => proxy.get(`http://pinned.test:${port}/`)));
    assert.ok(answers.every((a) => a.status === 200));
    assert.ok(at.at(-1) - at[0] >= 950, `${at.at(-1) - at[0]} ms for 6 requests at 5 a second`);
  });

  test('holds back what is over the limit of open connections', async (t) => {
    const held = [];
    const port = await serve(t, (req, res) => held.push(res));
    const proxy = await proxyFor(t, { port, maxOpen: 2 });
    const all = Promise.all(Array.from({ length: 4 }, () => proxy.get(`http://pinned.test:${port}/`)));
    await until(() => held.length === 2, 'two requests');
    await sleep(300);
    assert.equal(held.length, 2);
    held.splice(0).forEach((res) => res.end());
    await until(() => held.length === 2, 'the other two');
    held.splice(0).forEach((res) => res.end());
    assert.equal((await all).length, 4);
  });
});

describe('the app side', () => {
  const client = (s, options) => createScannerClient({ url: s.url, tokenFile: s.tokenFile, pollMs: 25, ...options });
  const target = { host: 'Site.Test.', ip: '93.184.216.34', port: null, scheme: null, serverId: 1, name: 'box' };

  test('runs a tool and sends only the four values of the target', async (t) => {
    const s = await scanner(t);
    const app = client(s);
    assert.equal(await app.available(), true);
    const result = await app.runTool({ tool: 'show', target, rate: 15 });
    assert.deepEqual(JSON.parse(result.output).argv, ['site.test', '93.184.216.34', '443', 'null', '15']);
    assert.deepEqual({ ...result, output: '' }, { code: 0, output: '', stderr: '', truncated: false, timedOut: false });
    await assert.rejects(app.runTool({ tool: 'nmap', target, rate: 15 }), { expose: true });
  });

  test('a stopped check stops the job, and so does its time limit', async (t) => {
    const s = await scanner(t);
    const app = client(s);
    const controller = new AbortController();
    const run = app.runTool({ tool: 'tree', target: { ...target, host: 'abort.test' }, rate: 5, signal: controller.signal });
    const refused = assert.rejects(run, { name: 'AbortError' });
    const pids = await pidsOf('abort.test');
    controller.abort();
    await refused;
    await gone(pids);

    const late = await app.runTool({ tool: 'tree', target: { ...target, host: 'late.test' }, rate: 5, limitMs: 800 });
    assert.equal(late.timedOut, true);
    await gone(await pidsOf('late.test'));
  });

  test('reads the token again after the scanner started anew', async (t) => {
    const first = await scanner(t);
    const app = client(first);
    await app.runTool({ tool: 'show', target, rate: 5 });
    const old = first.token();
    await first.close();
    await scanner(t, { tokenFile: first.tokenFile, port: first.port });
    assert.notEqual(first.token(), old);
    assert.equal((await app.runTool({ tool: 'show', target, rate: 5 })).code, 0);
  });

  test('says that the scanner is not there, and remembers it for a while', async (t) => {
    const s = await scanner(t);
    await s.close();
    const none = client(s, { cacheMs: 60_000 });
    assert.equal(await none.available(), false);
    await scanner(t, { tokenFile: s.tokenFile, port: s.port });
    assert.equal(await none.available(), false, 'still the cached answer');
    assert.equal(await client(s).available(), true);
    assert.equal(await client(s, { tokenFile: path.join(work, 'no-token') }).available(), false);
    await assert.rejects(client(s, { url: 'http://127.0.0.1:1' }).runTool({ tool: 'show', target, rate: 5 }), { expose: true });
  });
});

describe('a skipped tool', () => {
  const lookup = async () => [{ address: '93.184.216.34', family: 4 }];
  const needsScanner = {
    id: 'deep',
    label: 'Deep checks',
    group: 'web',
    applies: () => true,
    run: async ({ scanner: given }) => ((await given.available()) ? { summary: 'ran' } : { skipped: NO_SCANNER }),
  };
  const quick = { ...needsScanner, id: 'quick', label: 'Quick checks', run: async () => ({ summary: 'fine' }) };
  const form = { pick: '', url: 'https://site.test', groups: 'web', rate: 'gentle', attested: 'yes' };

  async function check(t, adapters) {
    const app = await startApp({ scanOptions: { adapters, lookup }, scannerUrl: 'http://127.0.0.1:1' });
    t.after(() => app.stop());
    const url = (await app.post('/checks', form)).headers.get('location');
    await app.app.locals.scans.wait(Number(url.split('/').pop()));
    return { scan: app.db.prepare('SELECT * FROM scans').get(), html: await (await app.get(url)).text() };
  }

  test('is shown with its reason and does not make the check partial', async (t) => {
    const { scan, html } = await check(t, [quick, needsScanner]);
    assert.equal(scan.state, 'done');
    assert.equal(scan.score_grade, 'A');
    assert.match(html, />Skipped<[\s\S]*The scanner container is not running\./);
  });

  test('gives no grade when nothing else ran', async (t) => {
    const { scan, html } = await check(t, [needsScanner]);
    assert.equal(scan.state, 'failed');
    assert.equal(scan.score_grade, null);
    assert.match(html, /No tool could run\./);
  });
});

describe('in Docker', { skip: dockerMissing }, () => {
  const exec = promisify(execFile);
  const docker = async (...args) => (await exec('docker', args, { cwd: ROOT, timeout: 540_000 })).stdout.trim();
  const name = `smtest-${randomBytes(6).toString('hex')}`;
  const [scannerName, appName] = [`${name}-scanner`, `${name}-app`];
  let compose;

  const clean = () => {
    for (const args of [['rm', '-f', scannerName, appName], ['volume', 'rm', '-f', name], ['network', 'rm', name]]) {
      try {
        execFileSync('docker', args, { stdio: 'ignore', timeout: 60_000 });
      } catch {
        // Not made.
      }
    }
    process.removeListener('exit', clean);
  };

  before(async () => {
    process.on('exit', clean);
    compose = JSON.parse(await docker('compose', '-f', 'docker-compose.yml', 'config', '--format', 'json'));
    await docker('build', '-q', '-t', 'smtest-scanner', 'scanner');
    await docker('build', '-q', '-t', 'smtest-app', '.');
    await docker('network', 'create', name);
    await docker('volume', 'create', name);
    // The app container is made first: it decides who owns the new volume.
    await docker('create', '--name', appName, '--network', name, '-v', `${name}:/shared:ro`, 'smtest-app');
    const s = compose.services.scanner;
    await docker(
      'run', '-d', '--name', scannerName, '--network', name, '--network-alias', 'scanner', '-v', `${name}:/shared`,
      ...(s.read_only ? ['--read-only'] : []),
      ...(s.init ? ['--init'] : []),
      ...s.cap_drop.flatMap((cap) => ['--cap-drop', cap]),
      ...s.security_opt.flatMap((option) => ['--security-opt', option]),
      ...s.tmpfs.flatMap((mount) => ['--tmpfs', mount]),
      '--memory', String(s.mem_limit), '--pids-limit', String(s.pids_limit),
      'smtest-scanner',
    );
    await docker('start', appName);
    await until(async () => (await docker('inspect', '-f', '{{.State.Health.Status}}', scannerName)) === 'healthy', 'not healthy', 60_000);
  });
  after(clean);

  test('compose never publishes the scanner and limits it', async () => {
    const s = compose.services.scanner;
    assert.equal(s.ports, undefined);
    assert.deepEqual(s.expose, ['8090']);
    assert.equal(s.read_only, true);
    assert.equal(s.init, true);
    assert.deepEqual(s.cap_drop, ['ALL']);
    assert.deepEqual(s.security_opt, ['no-new-privileges:true']);
    assert.equal(s.container_name, 'server-manager-scanner');
    assert.equal(compose.services['server-manager'].depends_on, undefined);
    const shared = compose.services['server-manager'].volumes.find((v) => v.target === '/shared');
    assert.equal(shared.read_only, true);
    assert.equal(await docker('port', scannerName), '');
  });

  test('the token belongs to an ordinary user and only that user reads it', async () => {
    assert.equal(await docker('exec', scannerName, 'id', '-u'), '1000');
    assert.equal(await docker('exec', scannerName, 'stat', '-c', '%a %u', '/shared/token'), '600 1000');
    assert.match(await docker('exec', scannerName, 'grep', 'CapEff', '/proc/self/status'), /0{16}$/);
  });

  test('the app reaches it with the default address and token file', async () => {
    const code = `import('/app/src/scan/client.js').then(async ({ createScannerClient }) => {
      const app = createScannerClient();
      const token = require('node:fs').readFileSync('/shared/token', 'utf8');
      const post = async (auth) => (await fetch('http://scanner:8090/jobs', { method: 'POST', headers: { authorization: auth }, body: '{}' })).status;
      console.log(await app.available(), await post('Bearer ' + token), await post('Bearer wrong'));
    })`;
    assert.equal(await docker('exec', appName, 'node', '-e', code), 'true 400 401');
  });

  test('a job can run on the read-only system', async () => {
    const code = `import('/app/jobs.js').then(async ({ createJobs }) => {
      const tool = { id: 't', command: 'node', args: (job) => ['-e', 'console.log(process.env.HOME, process.argv[1])', job.proxy], limitMs: 10000, usesProxy: true, output: 'stdout' };
      const jobs = createJobs({ tools: [tool] });
      const id = jobs.start({ tool: 't', target: { host: 'a.test', ip: '10.0.0.1', port: 80, scheme: 'http' }, rate: 5 });
      while (jobs.get(id).state === 'running') await new Promise((done) => setTimeout(done, 50));
      console.log(jobs.get(id).output.trim());
      await jobs.close();
    })`;
    assert.match(await docker('exec', scannerName, 'node', '-e', code), /^\/tmp\/job-\S+ http:\/\/127\.0\.0\.1:\d+$/);
  });
});
