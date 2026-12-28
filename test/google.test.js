import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, test } from 'node:test';
import { createApp } from '../src/app.js';
import { CHUNK_UNIT } from '../src/google.js';
import { CLIENT_ID, CLIENT_SECRET, SCOPE, startFakeGoogle } from './fixtures/fake-google.js';

const PASSWORD = 'correct horse battery';

describe('Google Drive', () => {
  let fake, dataDir, app, db, close, server, base, session, google;

  const request = (url, { form, cookie, origin = base } = {}) =>
    fetch(base + url, {
      method: form ? 'POST' : 'GET',
      redirect: 'manual',
      headers: { ...(cookie && { cookie }), ...(form && { origin }) },
      body: form && new URLSearchParams(form),
    });
  const admin = (url, form) => request(url, { form, cookie: session });
  const html = async (url) => (await admin(url)).text();
  const row = (serverId = 1) => db.prepare('SELECT * FROM drive_connections WHERE server_id = ?').get(serverId);

  beforeEach(async () => {
    fake = await startFakeGoogle();
    dataDir = mkdtempSync(path.join(tmpdir(), 'sm-google-'));
    ({ app, db, close } = createApp({
      dataDir,
      googleEndpoints: fake.endpoints,
      googleOptions: { sleep: async () => {} },
    }));
    google = app.locals.google;
    // The search for older backups that a connect starts is tested elsewhere; here it would use the token first.
    app.locals.imports.findOlder = () => {};
    server = app.listen(0, '127.0.0.1');
    await new Promise((resolve) => server.once('listening', resolve));
    base = `http://127.0.0.1:${server.address().port}`;
    const setup = await request('/setup', {
      form: { username: 'admin', password: PASSWORD, confirm: PASSWORD, app_url: base },
    });
    session = setup.headers.getSetCookie().find((c) => c.startsWith('sid=')).split(';')[0];
    for (const name of ['web', 'db']) {
      db.prepare(
        `INSERT INTO servers (name, host, port, username, auth_type, secret_enc, created_at)
         VALUES (?, '203.0.113.7', 22, 'root', 'password', 'x', 0)`,
      ).run(name);
    }
  });

  afterEach(() => {
    server.closeAllConnections();
    server.close();
    close();
    fake.stop();
    rmSync(dataDir, { recursive: true, force: true });
  });

  const saveApp = (over = {}) =>
    admin('/servers/1/google/app', { client_id: CLIENT_ID, client_secret: CLIENT_SECRET, ...over });

  async function newLink(serverId = 1) {
    assert.equal((await admin(`/servers/${serverId}/google/link`, {})).status, 303);
    const page = await html(`/servers/${serverId}/google`);
    return /\/connect\/[\w-]{43}/.exec(page)[0];
  }

  /** The client presses the button, then answers on Google's page. */
  async function startFlow(link) {
    const response = await request(link, { form: {} });
    assert.equal(response.status, 303);
    const cookie = response.headers.getSetCookie().find((c) => c.startsWith('oauth='));
    const location = response.headers.get('location');
    return { location, setCookie: cookie, cookie: cookie.split(';')[0], query: fake.consent(location) };
  }

  const callback = (query, cookie) => request(`/oauth/google/callback?${new URLSearchParams(query)}`, { cookie });

  async function connect(serverId = 1) {
    const flow = await startFlow(await newLink(serverId));
    const response = await callback(flow.query, flow.cookie);
    assert.equal(response.status, 200);
  }

  test('the whole flow, one time only, and the secret is never shown', async () => {
    assert.match(await html('/servers/1/google'), /disabled>Generate Google link/);
    assert.equal((await saveApp()).status, 303);
    assert.doesNotMatch(db.prepare("SELECT value FROM settings WHERE key = 'google_client_secret'").get().value, /fake/);
    let page = await html('/servers/1/google');
    assert.match(page, /Saved\. Leave blank to keep it\./);
    assert.ok(page.includes(`${base}/oauth/google/callback`));
    assert.ok(!page.includes(CLIENT_SECRET));
    assert.equal((await saveApp({ client_secret: '' })).status, 303);

    const link = await newLink();
    assert.ok((await html('/servers/1/google')).includes(`${base}${link}`));
    const opened = await request(link, { cookie: session });
    assert.equal(opened.status, 200);
    assert.equal(opened.headers.get('referrer-policy'), 'same-origin');
    assert.equal(opened.headers.get('cache-control'), 'no-store, no-transform');
    page = await opened.text();
    assert.match(page, /Backups of "web"/);
    assert.doesNotMatch(page, /sidebar|203\.0\.113\.7/);
    assert.equal((await request(link)).status, 200, 'a preview does not use up the link');
    assert.equal((await request(link, { form: {}, origin: 'null' })).status, 403);

    const flow = await startFlow(link);
    assert.match(flow.setCookie, /Path=\/oauth\/google\/callback/);
    assert.match(flow.setCookie, /HttpOnly; SameSite=Lax/);
    const auth = new URL(flow.location).searchParams;
    assert.equal(auth.get('scope'), SCOPE);
    assert.equal(auth.get('access_type'), 'offline');
    assert.equal(auth.get('prompt'), 'consent');
    assert.equal(auth.get('include_granted_scopes'), 'false');
    assert.equal(auth.get('code_challenge_method'), 'S256');
    assert.equal(auth.get('redirect_uri'), `${base}/oauth/google/callback`);

    const done = await callback(flow.query, flow.cookie);
    assert.equal(done.status, 200);
    assert.equal(done.headers.get('referrer-policy'), 'no-referrer');
    page = await done.text();
    assert.match(page, /stored in the folder web\./);
    assert.doesNotMatch(page, /Back to the server/);
    assert.equal(row().account_email, 'client@example.com');
    assert.match(row().refresh_token_enc, /^v1:/);
    assert.equal(fake.files.get(row().folder_id).name, 'web');

    assert.equal((await callback(flow.query, flow.cookie)).status, 400, 'the state works once');
    assert.equal((await request(link)).status, 404);
    page = await html('/servers/1/google');
    assert.match(page, /client@example\.com/);
    assert.ok(page.includes(`https://drive.google.com/drive/folders/${row().folder_id}`));
    assert.ok(!page.includes(CLIENT_SECRET));
    assert.match(await html('/servers/1/backups'), /client@example\.com[\s\S]*Manage/);
    assert.match(await html('/servers/2/backups'), /Set up Google Drive/);
  });

  test('another browser is refused, and two sign-ins on one link have one winner', async () => {
    await saveApp();
    const link = await newLink();
    const stolen = await startFlow(link);
    const wrong = await callback(stolen.query, 'oauth=other');
    assert.equal(wrong.status, 400);
    assert.equal(row(), undefined);
    assert.equal((await callback(stolen.query, stolen.cookie)).status, 400, 'the state is gone');

    const first = await startFlow(link);
    const second = await startFlow(link);
    const results = await Promise.all([callback(first.query, first.cookie), callback(second.query, second.cookie)]);
    assert.deepEqual(results.map((r) => r.status === 200).sort(), [false, true]);
  });

  test('expired, unknown and replaced links give the same page', async () => {
    await saveApp();
    const old = await newLink();
    const flow = await startFlow(old);
    const link = await newLink();
    assert.notEqual(link, old);
    assert.equal((await callback(flow.query, flow.cookie)).status, 400);
    const replaced = await request(old);
    const unknown = await request('/connect/nothing');
    assert.equal(replaced.status, 404);
    assert.equal(await replaced.text(), (await unknown.text()).replaceAll('nothing', old.split('/')[2]));
    db.prepare('UPDATE connect_links SET expires_at = 1').run();
    assert.equal((await request(link)).status, 404);
    assert.equal((await request(link, { form: {} })).status, 404);
  });

  test('denied consent, a missing scope and a Google failure keep the link usable', async () => {
    await saveApp();
    const link = await newLink();
    let flow = await startFlow(link);
    let response = await callback({ state: flow.query.state, error: 'access_denied' }, flow.cookie);
    assert.match(await response.text(), new RegExp(`did not allow access[\\s\\S]*href="${link}"`));

    fake.scope = 'openid';
    flow = await startFlow(link);
    response = await callback(flow.query, flow.cookie);
    assert.match(await response.text(), /was not ticked/);

    fake.scope = null;
    fake.faults.push({ match: 'POST /drive/v3/files', status: 403, reason: 'storageQuotaExceeded' });
    flow = await startFlow(link);
    response = await callback(flow.query, flow.cookie);
    assert.match(await response.text(), /Google Drive is full/);
    assert.equal(row(), undefined);
    assert.equal((await request(link)).status, 200);
  });

  test('access tokens: one refresh at a time, and what marks a connection expired', async () => {
    await saveApp();
    await connect();
    const before = fake.refreshes;
    const tokens = await Promise.all([1, 2, 3].map(() => google.accessToken(1)));
    assert.equal(new Set(tokens).size, 1);
    await google.accessToken(1);
    assert.equal(fake.refreshes, before + 1);

    fake.expireAccessTokens();
    await google.ensureFolder(1);
    assert.equal(fake.refreshes, before + 2, 'a 401 refreshes once');

    fake.faults.push({ match: 'GET /drive/v3/files', status: 500, reason: 'backendError', times: 2 });
    fake.faults.push({ match: 'GET /drive/v3/files', status: 403, reason: 'userRateLimitExceeded' });
    await google.ensureFolder(1);
    fake.faults.push({ match: 'GET /drive/v3/files', status: 500, reason: 'backendError', times: 6 });
    await assert.rejects(google.ensureFolder(1), /status 500/);

    const fresh = async (fault) => {
      fake.expireAccessTokens();
      Object.assign(fake, fault);
      // The cached token is refused, so the next call has to refresh.
      await assert.rejects(google.ensureFolder(1), fault.message);
      assert.equal(row().state, fault.state ?? 'connected');
    };
    await fresh({ clientSecret: 'changed', message: /client ID or secret/ });
    fake.clientSecret = CLIENT_SECRET;
    fake.faults.push({ match: 'POST /token', drop: true });
    await fresh({ message: /Could not reach Google/ });
    await fresh({ refreshError: 'invalid_grant', message: /Google access ended/, state: 'expired' });
    assert.equal(row().refresh_token_enc, null);
    assert.match(await html('/servers/1/google'), /Expired[\s\S]*Google access ended/);
    await assert.rejects(google.accessToken(1), /Google access ended/);
  });

  test('the folder is reused for the same account only', async () => {
    await saveApp();
    await connect();
    const first = row().folder_id;
    await connect();
    assert.equal(row().folder_id, first);
    fake.files.get(first).trashed = true;
    assert.notEqual((await google.ensureFolder(1)).id, first);
    const second = row().folder_id;
    fake.account = { permissionId: 'acc-2', emailAddress: 'other@example.com' };
    await connect();
    assert.notEqual(row().folder_id, second);
    assert.equal(fake.files.get(row().folder_id).owner, 'acc-2');
    assert.equal(await google.accessToken(1).then((t) => typeof t), 'string');
  });

  test('disconnect revokes only when no other server uses the account', async () => {
    await saveApp();
    await connect(1);
    await connect(2);
    assert.equal((await admin('/servers/1/google/disconnect', {})).status, 303);
    assert.equal(row(1), undefined);
    assert.deepEqual(fake.revoked, []);
    await admin('/servers/2/google/disconnect', {});
    assert.deepEqual(fake.revoked, ['acc-1']);
    await assert.rejects(google.accessToken(2), /not connected/);
  });

  test('a new client ID needs a tick, then expires the connections', async () => {
    await saveApp();
    await connect();
    assert.equal((await saveApp({ client_id: 'other-id' })).status, 400);
    assert.equal(row().state, 'connected');
    assert.equal((await saveApp({ client_id: 'other-id', client_secret: '', confirm: '1' })).status, 400);
    assert.equal((await saveApp({ client_id: 'other-id', confirm: '1' })).status, 303);
    assert.equal(row().state, 'expired');
  });

  test('a warning for an address that Google refuses', async () => {
    assert.doesNotMatch(await html('/servers/1/google'), /only accepts an https/);
    for (const [url, warns] of [
      ['http://manager.example.com', true],
      ['https://203.0.113.9', true],
      ['https://manager.example.com', false],
    ]) {
      db.prepare("UPDATE settings SET value = ? WHERE key = 'app_url'").run(url);
      assert.equal(/only accepts an https/.test(await html('/servers/1/google')), warns, url);
    }
  });

  const upload = () => google.startUpload(1, { name: 'b.tar.gz', mimeType: 'application/gzip' });

  test('upload in chunks with an unknown total, then download and delete', async () => {
    await saveApp();
    await connect();
    const data = randomBytes(CHUNK_UNIT * 2 + 100);
    const job = await upload();
    assert.equal(await google.uploadChunk(job, data.subarray(0, CHUNK_UNIT), 0), null);
    await assert.rejects(google.uploadChunk(job, data.subarray(0, 10), CHUNK_UNIT), /multiple of 256 KiB/);
    assert.equal(await google.uploadChunk(job, data.subarray(CHUNK_UNIT, CHUNK_UNIT * 2), CHUNK_UNIT), null);
    const file = await google.uploadChunk(job, data.subarray(CHUNK_UNIT * 2), CHUNK_UNIT * 2, data.length);
    assert.equal(file.size, String(data.length));
    assert.deepEqual(fake.files.get(file.id).parents, [row().folder_id]);

    const response = await google.downloadFile(1, file.id);
    assert.ok(Buffer.from(await response.arrayBuffer()).equals(data));
    await google.deleteFile(1, file.id);
    await google.deleteFile(1, file.id);
    await assert.rejects(google.downloadFile(1, file.id), /no longer in Google Drive/);

    const exact = await upload();
    assert.equal(await google.uploadChunk(exact, data.subarray(0, CHUNK_UNIT), 0), null);
    const whole = await google.uploadChunk(exact, Buffer.alloc(0), CHUNK_UNIT, CHUNK_UNIT);
    assert.equal(whole.size, String(CHUNK_UNIT));
  });

  test('upload resumes after a partial chunk, a 500, a lost connection and a 401', async () => {
    await saveApp();
    await connect();
    const data = randomBytes(CHUNK_UNIT * 2);
    for (const fault of [
      { keep: 1000, status: 308 },
      { keep: 5000, status: 500 },
      { keep: 7000, drop: true },
      { status: 503 },
      { status: 401 },
    ]) {
      const job = await upload();
      fake.faults.push({ match: 'PUT /session', ...fault });
      const file = await google.uploadChunk(job, data, 0, data.length);
      assert.ok(fake.files.get(file.id).content.equals(data), JSON.stringify(fault));
    }

    const job = await upload();
    fake.faults.push({ match: 'PUT /session', status: 500, times: 100 });
    await assert.rejects(google.uploadChunk(job, data, 0, data.length), /status 500/);
    fake.faults.length = 0;
    await google.cancelUpload(job);
    assert.equal(fake.sessions.size, 0);
    await assert.rejects(google.uploadChunk(job, data, 0, data.length), /upload session ended/);
  });

  test('deleting a server removes its connection and links, and public pages are limited', async () => {
    await saveApp();
    await connect();
    await newLink();
    await admin('/servers/1/delete', {});
    assert.equal(row(), undefined);
    assert.equal(db.prepare('SELECT COUNT(*) AS n FROM connect_links').get().n, 0);
    let last;
    for (let i = 0; i < 70; i += 1) last = (await request('/connect/x')).status;
    assert.equal(last, 429);
  });
});
