// A running app with a logged-in admin, and the client side of the Google flow.
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { createApp } from '../../src/app.js';
import { CLIENT_ID, CLIENT_SECRET, startFakeGoogle } from './fake-google.js';

const PASSWORD = 'correct horse battery';
// No test asks Wordfence or wordpress.org: nothing answers on this port.
const NO_INTERNET = { feed: 'http://127.0.0.1:9/', core: 'http://127.0.0.1:9/', plugins: 'http://127.0.0.1:9/' };

/** fake: a stand-in for Google that another app already uses; it is left running. */
export async function startApp({ dataDir = mkdtempSync(path.join(tmpdir(), 'sm-backup-')), google = false, fake: shared, scanOptions, scannerUrl, scannerTokenFile, wpEndpoints = NO_INTERNET } = {}) {
  const fake = shared ?? (google ? await startFakeGoogle() : null);
  const { app, db, close } = createApp({
    dataDir,
    googleEndpoints: fake?.endpoints,
    googleOptions: { sleep: async () => {} },
    scanOptions,
    scannerUrl,
    scannerTokenFile,
    wpEndpoints,
  });
  const server = app.listen(0, '127.0.0.1');
  await new Promise((resolve) => server.once('listening', resolve));
  const base = `http://127.0.0.1:${server.address().port}`;
  let cookie = '';
  const request = async (url, form) => {
    const response = await fetch(base + url, {
      method: form ? 'POST' : 'GET',
      redirect: 'manual',
      headers: { cookie, ...(form && { origin: base }) },
      body: form && new URLSearchParams(form),
    });
    return response;
  };
  const account = { username: 'admin', password: PASSWORD };
  let entered = await request('/setup', { ...account, confirm: PASSWORD, app_url: base });
  if (!entered.headers.getSetCookie().some((c) => /^sid=[^;]/.test(c))) entered = await request('/login', account);
  cookie = entered.headers.getSetCookie().find((c) => /^sid=[^;]/.test(c)).split(';')[0];

  const web = {
    app,
    db,
    dataDir,
    fake,
    backups: app.locals.backups,
    restores: app.locals.restores,
    scheduler: app.locals.scheduler,
    crypto: app.locals.crypto,
    get: (url) => request(url),
    post: (url, form = {}) => request(url, form),
    base,
    cookie: () => cookie,
    /** A request with its own headers; the session and the Origin of a browser are the defaults. */
    send: (url, { headers, ...options } = {}) =>
      fetch(base + url, { redirect: 'manual', ...options, headers: { cookie, origin: base, ...headers } }),
    addServer({ name, port = 22, username = 'root', password = 'x' }) {
      const secret = app.locals.crypto.encrypt(JSON.stringify({ password }));
      const { lastInsertRowid } = db
        .prepare(
          `INSERT INTO servers (name, host, port, username, auth_type, secret_enc, created_at)
           VALUES (?, '127.0.0.1', ?, ?, 'password', ?, 0)`,
        )
        .run(name, port, username, secret);
      return Number(lastInsertRowid);
    },
    async connectDrive(serverId) {
      await web.post(`/servers/${serverId}/google/app`, { client_id: CLIENT_ID, client_secret: CLIENT_SECRET });
      await web.post(`/servers/${serverId}/google/link`);
      const page = await (await web.get(`/servers/${serverId}/google`)).text();
      const started = await web.post(/\/connect\/[\w-]{43}/.exec(page)[0]);
      const oauth = started.headers.getSetCookie().find((c) => c.startsWith('oauth=')).split(';')[0];
      const query = new URLSearchParams(fake.consent(started.headers.get('location')));
      const done = await fetch(`${base}/oauth/google/callback?${query}`, { headers: { cookie: oauth } });
      assert.equal(done.status, 200);
      // The search for older backups that a connect starts must not run into the test.
      await app.locals.imports.wait();
    },
    stop({ keepData = false } = {}) {
      server.closeAllConnections();
      server.close();
      close();
      if (!shared) fake?.stop();
      if (!keepData) rmSync(dataDir, { recursive: true, force: true });
    },
  };
  return web;
}
