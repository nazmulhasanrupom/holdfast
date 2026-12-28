import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { createApp } from '../src/app.js';

test('pages and static files', async (t) => {
  const dataDir = mkdtempSync(path.join(tmpdir(), 'sm-pages-'));
  const { app, close } = createApp({ dataDir });
  const server = app.listen(0, '127.0.0.1');
  await new Promise((resolve) => server.once('listening', resolve));
  const base = `http://127.0.0.1:${server.address().port}`;
  t.after(() => {
    server.closeAllConnections();
    server.close();
    close();
    rmSync(dataDir, { recursive: true, force: true });
  });
  const get = (url, cookie) => fetch(base + url, { redirect: 'manual', headers: cookie ? { cookie } : {} });
  const post = (url, form) =>
    fetch(base + url, { method: 'POST', redirect: 'manual', headers: { origin: base }, body: new URLSearchParams(form) });

  assert.equal((await get('/setup')).status, 200);
  for (const url of [
    '/app.css',
    '/app.js',
    '/fonts/bricolage-grotesque/index.css',
    '/fonts/jetbrains-mono/files/jetbrains-mono-latin-wght-normal.woff2',
  ]) {
    assert.equal((await get(url)).status, 200, url);
  }

  const start = await (await get('/setup')).text();
  for (const [attribute, file] of [['href', 'app.css'], ['src', 'app.js']]) {
    const [, url] = new RegExp(`${attribute}="(/${file.replace('.', '\\.')}\\?v=[0-9a-f]{10})"`).exec(start);
    const got = await get(url);
    assert.equal(got.status, 200, url);
    assert.match(got.headers.get('cache-control'), /max-age=0/);
  }

  const password = 'correct horse battery';
  const setup = await post('/setup', { username: '<b>x</b>', password, confirm: password, app_url: base });
  const cookies = setup.headers.getSetCookie().map((c) => c.split(';')[0]);
  const session = cookies.find((c) => c.startsWith('sid='));
  assert.equal((await get('/login')).status, 200);
  assert.equal((await get('/', session)).headers.get('location'), '/servers');

  const first = await get('/servers', cookies.join('; '));
  assert.equal(first.status, 200);
  const html = await first.text();
  assert.match(html, /Your admin account is ready\./);
  assert.match(first.headers.getSetCookie().join(), /flash=;/);
  assert.match(html, /No servers yet/);
  assert.match(html, /href="\/servers\/new"/);
  assert.match(html, /href="\/servers" aria-current="page"/);
  assert.doesNotMatch(html, /\sstyle=|\son[a-z]+=/);

  const settings = await get('/settings', session);
  assert.equal(settings.status, 200);
  assert.match(await settings.text(), /href="\/settings" aria-current="page"/);
});
