import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { after, describe, test } from 'node:test';
import { runHttpChecks } from '../src/scan/http-checks.js';

const servers = [];
const dir = mkdtempSync(path.join(tmpdir(), 'sm-scan-http-'));

after(() => {
  for (const server of servers) {
    server.closeAllConnections();
    server.close();
  }
  rmSync(dir, { recursive: true, force: true });
});

async function serve(handler, tls) {
  const seen = [];
  const listener = (req, res) => {
    seen.push({ method: req.method, url: req.url, host: req.headers.host, at: performance.now() });
    handler(req, res);
  };
  const server = tls ? https.createServer(tls, listener) : http.createServer(listener);
  servers.push(server);
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  const target = { scheme: tls ? 'https' : 'http', host: 'site.test', ip: '127.0.0.1', port };
  return { server, seen, port, target };
}

async function check(target, options = {}) {
  const list = [];
  const result = await runHttpChecks(target, { rate: 15, onFinding: (f) => list.push(f), ...options });
  return { list, result, keys: list.map((f) => f.dedupe_key).sort() };
}

const reply = (res, status, headers, body = '') => {
  res.writeHead(status, headers);
  res.end(body);
};

function certificate(name, days) {
  const key = path.join(dir, `${name}${days}.key`);
  const cert = path.join(dir, `${name}${days}.crt`);
  execFileSync('openssl', [
    'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-keyout', key, '-out', cert,
    '-subj', `/CN=${name}`, '-addext', `subjectAltName=DNS:${name}`, '-days', String(days),
  ], { stdio: 'ignore' });
  return { key: readFileSync(key), cert: readFileSync(cert) };
}

let noOpenssl = false;
try {
  execFileSync('openssl', ['version'], { stdio: 'ignore' });
} catch {
  noOpenssl = 'openssl is not installed';
}

const GOOD_HEADERS = {
  'content-type': 'text/html',
  'content-security-policy': "default-src 'self'; frame-ancestors 'none'",
  'strict-transport-security': 'max-age=31536000',
  'x-content-type-options': 'nosniff',
  'referrer-policy': 'no-referrer',
  server: 'nginx',
  'set-cookie': 'sid=abc; Secure; HttpOnly; SameSite=Lax',
};
const good = (req, res) =>
  req.url === '/' ? reply(res, 200, GOOD_HEADERS, '<h1>Hello</h1>') : reply(res, 404, { 'content-type': 'text/html' }, 'no');

describe('https sites', { skip: noOpenssl }, () => {
  test('a good site has no findings, and is asked by its name at the pinned address', async () => {
    const tls = certificate('site.test', 90);
    const site = await serve(good, tls);
    const { list, result } = await check(site.target, { ca: tls.cert });
    assert.deepEqual(list, []);
    assert.equal(result.requests, site.seen.length);
    assert.ok(site.seen.length <= 30);
    assert.ok(site.seen.every((r) => r.method === 'GET' && r.host === `site.test:${site.port}`));
  });

  test('certificate problems are findings, not a crash', async () => {
    const site = await serve(good, certificate('other.test', 5));
    const { keys } = await check(site.target);
    assert.deepEqual(keys, ['certificate:name', 'certificate:soon', 'certificate:trust']);
  });

  test('for an IP address, another name in the certificate is only information', async () => {
    const site = await serve(good, certificate('other.test', 60));
    const { list } = await check({ ...site.target, host: '127.0.0.1' });
    const name = list.find((f) => f.dedupe_key === 'certificate:name');
    assert.equal(name.severity, 'info');
    assert.match(name.fix, /^Check the domain instead: other\.test\./);
  });

  test('mixed content is found', async () => {
    const tls = certificate('site.test', 91);
    const page = '<script src="http://cdn.test/a.js?token=1"></script><img src=\'http://cdn.test/a.png\'>';
    const site = await serve((req, res) => reply(res, req.url === '/' ? 200 : 404, GOOD_HEADERS, page), tls);
    const { list, keys } = await check(site.target, { ca: tls.cert });
    assert.deepEqual(keys, ['content:mixed:low', 'content:mixed:medium']);
    assert.ok(list.every((f) => !f.evidence.includes('token')));
  });
});

test('a weak site is reported, with secrets masked', async () => {
  const listing = '<html><head><title>Index of /uploads</title></head><body><h1>Index of /uploads</h1></body></html>';
  const files = {
    '/.git/HEAD': ['text/plain', 'ref: refs/heads/main\n'],
    '/.env': ['application/octet-stream', '# app\nDB_PASSWORD=hunter2\nKEY="-----BEGIN KEY-----\nc2VjcmV0=\n-----END KEY-----"\n'],
    '/.svn/entries': ['text/plain', '10\n\ndir\n123\n'],
    '/backup.sql': ['application/sql', '-- MySQL dump 10.13\nINSERT INTO users VALUES ("private-row");\n'],
    '/backup.zip': ['application/zip', 'PK\x03\x04rest'],
    '/uploads/': ['text/html', listing],
    '/server-status': ['text/html', '<title>Apache Status</title><h1>Apache Server Status for x</h1>'],
    '/phpinfo.php': ['text/html', '<title>phpinfo()</title><h1 class="p">PHP Version 8.1.2</h1>'],
  };
  const site = await serve((req, res) => {
    if (req.url === '/') {
      reply(res, 200, {
        'content-type': 'text/html',
        server: 'Apache/2.4.41',
        'set-cookie': ['session=topsecret; Path=/'],
        'x-long': 'x'.repeat(8000),
      }, 'hi');
    } else if (files[req.url]) reply(res, 200, { 'content-type': files[req.url][0] }, files[req.url][1]);
    else reply(res, 404, {}, 'no');
  });
  const { list, keys } = await check(site.target);
  assert.deepEqual(keys, [
    'cookies:session',
    'exposure:dump:/backup.sql',
    'exposure:dump:/backup.zip',
    'exposure:env',
    'exposure:git',
    'exposure:listing:/uploads',
    'exposure:phpinfo',
    'exposure:server-status',
    'exposure:svn',
    'headers:content-security-policy',
    'headers:referrer-policy',
    'headers:x-content-type-options',
    'headers:x-frame-options',
    'transport:https-redirect',
    'version:server',
  ]);
  const all = JSON.stringify(list);
  for (const secret of ['topsecret', 'hunter2', 'c2VjcmV0', 'private-row']) assert.ok(!all.includes(secret), secret);
  assert.match(list.find((f) => f.dedupe_key === 'exposure:env').evidence, /DB_PASSWORD=\*{5}\nKEY=\*{5}/);
  for (const f of list) {
    assert.equal(f.tool, 'http');
    assert.equal(f.cve, null);
    assert.ok(f.title && f.why && f.fix && f.where_at.startsWith('http://site.test'), f.dedupe_key);
    assert.ok(Buffer.byteLength(f.evidence) <= 4096);
  }
});

test('a site that answers 200 to everything gives no false file finding', async () => {
  const site = await serve((req, res) =>
    reply(res, 200, { 'content-type': req.url.endsWith('.sql') ? 'text/plain' : 'text/html' }, '<html>Welcome</html>'));
  const { list } = await check(site.target);
  assert.deepEqual(list.filter((f) => f.category === 'exposure'), []);
});

test('a redirect to another host is reported and not followed', async () => {
  const other = await serve((req, res) => reply(res, 200, {}, 'other'));
  const site = await serve((req, res) =>
    req.url === '/' ? reply(res, 302, { location: `http://127.0.0.1:${other.port}/x?key=abc` }) : reply(res, 404, {}));
  const { list, keys } = await check(site.target);
  assert.ok(keys.includes('transport:offsite'));
  assert.equal(other.seen.length, 0);
  assert.ok(site.seen.every((r) => r.url !== '/x?key=abc'));
  assert.ok(!JSON.stringify(list).includes('key=abc'));
});

test('a redirect on the same host is followed', async () => {
  const site = await serve((req, res) => {
    if (req.url === '/') reply(res, 302, { location: '/login' });
    else if (req.url === '/login') reply(res, 200, { 'content-type': 'text/html' }, 'sign in');
    else reply(res, 404, {});
  });
  const { list } = await check(site.target);
  assert.equal(list.find((f) => f.dedupe_key === 'headers:content-security-policy').where_at, `http://site.test:${site.port}/login`);
});

test('an https site on the usual port is also asked over plain http', { skip: noOpenssl }, async () => {
  const tls = certificate('site.test', 92);
  const site = await serve(good, tls);
  const open = await serve((req, res) => reply(res, 200, { 'content-type': 'text/html' }, 'plain'));
  const usualPorts = { https: site.port, http: open.port };
  const { keys } = await check(site.target, { ca: tls.cert, usualPorts });
  assert.deepEqual(keys, ['transport:https-redirect']);
  assert.deepEqual(open.seen.map((r) => r.url), ['/']);
  const closed = await serve((req, res) => reply(res, 301, { location: 'https://site.test/' }));
  assert.deepEqual((await check(site.target, { ca: tls.cert, usualPorts: { ...usualPorts, http: closed.port } })).keys, []);
});

test('the rate is respected', async () => {
  const site = await serve(good);
  await check(site.target, { rate: 10 });
  const span = site.seen.at(-1).at - site.seen[0].at;
  assert.ok(span >= (site.seen.length - 1) * 95, `${site.seen.length} requests in ${span} ms`);
});

test('abort stops the checks', async () => {
  const controller = new AbortController();
  // The third request never gets an answer, so the abort cuts a request that is running.
  let count = 0;
  const site = await serve((req, res) => {
    count += 1;
    if (count === 3) controller.abort();
    else good(req, res);
  });
  await assert.rejects(check(site.target, { signal: controller.signal }), { name: 'AbortError' });
  await new Promise((resolve) => setTimeout(resolve, 200));
  assert.equal(site.seen.length, 3);
});

test('a site that does not answer is a plain error', async () => {
  const site = await serve(good);
  site.server.close();
  await assert.rejects(check(site.target), /did not answer/);
  await assert.rejects(check({ ...site.target, ip: '169.254.169.254' }), /cannot be checked/);
});
