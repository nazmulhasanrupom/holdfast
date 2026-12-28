import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { createApp } from '../src/app.js';

const PASSWORD = 'correct horse battery';

async function start(t) {
  const dataDir = mkdtempSync(path.join(tmpdir(), 'sm-auth-'));
  const { app, db, close } = createApp({ dataDir });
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
  const post = (url, form = {}, { cookie, origin = base, headers = {} } = {}) =>
    fetch(base + url, {
      method: 'POST',
      redirect: 'manual',
      headers: { ...(origin && { origin }), ...(cookie && { cookie }), ...headers },
      body: new URLSearchParams(form),
    });
  const count = (table) => db.prepare(`SELECT COUNT(*) AS n FROM ${table}`).get().n;
  return { base, db, get, post, count };
}

const account = (over = {}) => ({
  username: 'admin',
  password: PASSWORD,
  confirm: PASSWORD,
  app_url: 'http://manager.test',
  ...over,
});
const sessionCookie = (res) => res.headers.getSetCookie().find((c) => c.startsWith('sid=') && !c.startsWith('sid=;'));
const pair = (res) => sessionCookie(res).split(';')[0];
const goesTo = (res, location) => {
  assert.equal(res.status, 303);
  assert.equal(res.headers.get('location'), location);
};

test('before setup every page redirects to /setup, and setup works once', async (t) => {
  const { get, post, count } = await start(t);
  for (const url of ['/', '/login', '/settings', '/nothing']) goesTo(await get(url), '/setup');
  assert.equal(await (await get('/healthz')).text(), 'ok');

  const page = await get('/setup');
  assert.equal(page.status, 200);
  assert.match(page.headers.get('content-security-policy'), /default-src 'self'/);
  assert.equal(page.headers.get('cache-control'), 'no-store, no-transform');
  assert.equal(page.headers.get('x-powered-by'), null);

  assert.equal((await post('/setup', account({ password: 'short', confirm: 'short' }))).status, 400);
  assert.equal((await post('/setup', account({ confirm: 'something else' }))).status, 400);
  assert.equal((await post('/setup', account({ app_url: 'ftp://x' }))).status, 400);
  assert.equal(count('users'), 0);

  const both = await Promise.all([post('/setup', account()), post('/setup', account({ username: 'second' }))]);
  assert.equal(count('users'), 1);
  assert.equal(both.filter(sessionCookie).length, 1);

  goesTo(await post('/setup', account({ username: 'third' })), '/login');
  goesTo(await get('/setup'), '/login');
  assert.equal(count('users'), 1);
});

test('login, cookie flags, protected pages and logout', async (t) => {
  const { get, post, db, count } = await start(t);
  await post('/setup', account());

  goesTo(await get('/settings'), '/login');
  assert.equal((await get('/login')).status, 200);

  for (const form of [{ username: 'admin', password: 'wrong password' }, { username: 'ghost', password: PASSWORD }]) {
    const bad = await post('/login', form);
    assert.equal(bad.status, 401);
    assert.equal(sessionCookie(bad), undefined);
  }

  const good = await post('/login', { username: 'admin', password: PASSWORD });
  goesTo(good, '/');
  const flags = sessionCookie(good);
  assert.match(flags, /HttpOnly/);
  assert.match(flags, /SameSite=Lax/);
  assert.match(flags, /Path=\//);
  assert.match(flags, /Max-Age=2592000/);
  assert.doesNotMatch(flags, /Secure/);
  const token = pair(good).slice(4);
  assert.equal(db.prepare('SELECT COUNT(*) AS n FROM sessions WHERE token_hash = ?').get(token).n, 0);

  const cookie = pair(good);
  assert.equal((await get('/settings', cookie)).status, 200);
  assert.equal((await get('/nothing', cookie)).status, 404);

  const before = count('sessions');
  goesTo(await post('/logout', {}, { cookie }), '/login');
  assert.equal(count('sessions'), before - 1);
  goesTo(await get('/settings', cookie), '/login');
});

test('Secure is set only when the app URL and the request are both https', async (t) => {
  const { post } = await start(t);
  await post('/setup', account({ app_url: 'https://manager.test/path/' }));
  const login = { username: 'admin', password: PASSWORD };
  assert.doesNotMatch(sessionCookie(await post('/login', login)), /Secure/);
  const proxied = await post('/login', login, {
    origin: 'https://manager.test',
    headers: { 'x-forwarded-proto': 'https' },
  });
  assert.match(sessionCookie(proxied), /Secure/);
});

test('CSRF check on writes', async (t) => {
  const { base, post, count } = await start(t);
  await post('/setup', account());
  const login = { username: 'admin', password: PASSWORD };
  for (const options of [
    { origin: null },
    { origin: 'null' },
    { origin: 'https://evil.test' },
    { origin: null, headers: { referer: 'https://evil.test/login' } },
  ]) {
    const before = count('sessions');
    assert.equal((await post('/login', login, options)).status, 403, JSON.stringify(options));
    assert.equal(count('sessions'), before);
  }
  assert.equal((await post('/login', login, { origin: null, headers: { referer: `${base}/login` } })).status, 303);
  assert.equal((await post('/login', login, { origin: 'http://manager.test' })).status, 303);
});

test('login is rate limited after 10 failures', async (t) => {
  const { post } = await start(t);
  await post('/setup', account());
  const wrong = { username: 'admin', password: 'wrong password' };
  // In parallel: a burst must not get past the limit.
  const statuses = (await Promise.all(Array.from({ length: 14 }, () => post('/login', wrong)))).map((r) => r.status);
  assert.equal(statuses.filter((s) => s === 401).length, 10);
  assert.equal(statuses.filter((s) => s === 429).length, 4);
  assert.equal((await post('/login', { username: 'admin', password: PASSWORD })).status, 429);
});

test('settings change the app URL and the password', async (t) => {
  const { get, post, db } = await start(t);
  const cookie = pair(await post('/setup', account()));
  const other = pair(await post('/login', { username: 'admin', password: PASSWORD }));
  const appUrl = () => db.prepare("SELECT value FROM settings WHERE key = 'app_url'").get().value;

  assert.equal((await post('/settings', { action: 'app_url', app_url: 'javascript:alert(1)' }, { cookie })).status, 400);
  goesTo(await post('/settings', { action: 'app_url', app_url: 'https://new.test/a/?b=1' }, { cookie }), '/settings');
  assert.equal(appUrl(), 'https://new.test');

  const change = { action: 'password', current: 'nope', password: 'a brand new password', confirm: 'a brand new password' };
  assert.equal((await post('/settings', change, { cookie })).status, 400);
  goesTo(await post('/settings', { ...change, current: PASSWORD }, { cookie }), '/settings');
  assert.equal((await get('/settings', cookie)).status, 200);
  goesTo(await get('/settings', other), '/login');
  assert.equal((await post('/login', { username: 'admin', password: PASSWORD })).status, 401);
  assert.equal((await post('/login', { username: 'admin', password: change.password })).status, 303);
});
