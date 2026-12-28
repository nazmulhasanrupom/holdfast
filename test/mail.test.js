import assert from 'node:assert/strict';
import { afterEach, beforeEach, describe, test } from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { saveSelection } from '../src/backup.js';
import { buildMessage, emailAddress } from '../src/mail.js';
import { startApp } from './fixtures/app.js';
import { CLIENT_ID, CLIENT_SECRET, SCOPE } from './fixtures/fake-google.js';

const ADMIN = { permissionId: 'acc-admin', emailAddress: 'admin@example.com' };
const CLIENT = { permissionId: 'acc-1', emailAddress: 'client@example.com' };
const MAIL_SCOPE = 'openid email https://www.googleapis.com/auth/gmail.send';
const MINUTE = 60_000;

const decode = (raw) => Buffer.from(raw, 'base64url').toString();

async function until(check, what = 'it') {
  for (let i = 0; i < 300; i += 1) {
    if (check()) return;
    await delay(10);
  }
  assert.fail(`Timed out waiting for ${what}`);
}

test('the message text: no header can be added, any language fits', () => {
  for (const bad of ['', 'a', 'a@b', 'a@b.com\r\nBcc: x@y.zz', 'a@b.com,c@d.com', 'a b@c.com', '<a@b.com>', null]) {
    assert.equal(emailAddress(bad), null, String(bad));
  }
  const raw = decode(
    buildMessage({
      from: 'a@example.com',
      to: 'b@example.com',
      subject: `Backup failed: web\r\nBcc: evil@example.com ${'ü€😀'.repeat(30)}`,
      body: 'line\nBcc: in the body\n',
    }),
  );
  const [head, content] = raw.split('\r\n\r\n');
  assert.doesNotMatch(head, /^Bcc:/m);
  assert.doesNotMatch(raw.replace(/\r\n/g, ''), /[\r\n]/);
  for (const line of head.split('\r\n')) assert.ok(line.length <= 90 && /^[\x20-\x7e]*$/.test(line), line);
  assert.match(head, /^Subject: =\?UTF-8\?B\?/m);
  assert.match(head, /^Date: \w{3}, \d\d \w{3} \d{4} [\d:]{8} \+0000$/m);
  assert.match(head, /^Message-ID: <[\w-]+@example\.com>$/m);
  const words = [...head.matchAll(/=\?UTF-8\?B\?([^?]*)\?=/g)].map((m) => Buffer.from(m[1], 'base64').toString());
  assert.equal(words.join(''), `Backup failed: web  Bcc: evil@example.com ${'ü€😀'.repeat(30)}`);
  assert.equal(Buffer.from(content, 'base64').toString(), 'line\r\nBcc: in the body\r\n');
  assert.throws(() => buildMessage({ from: 'a@example.com', to: 'x\r\n', subject: '', body: '' }), /not valid/);
});

describe('messages', () => {
  let web, fake, db, mail;
  const logged = [];
  const real = {};

  beforeEach(async () => {
    logged.length = 0;
    for (const name of ['log', 'warn', 'error']) {
      real[name] = console[name];
      console[name] = (...args) => logged.push(args.join(' '));
    }
    web = await startApp({ google: true });
    ({ fake, db } = web);
    mail = web.app.locals.mail;
  });

  afterEach(() => {
    Object.assign(console, real);
    web.stop();
    assert.doesNotMatch(logged.join('\n'), /access-|refresh-|fake-client-secret/);
  });

  const html = async (url) => (await web.get(url)).text();
  const outbox = () => db.prepare('SELECT * FROM outbox ORDER BY id').all();
  const connection = () => db.prepare('SELECT * FROM mail_connection').get();
  const settings = (form) => web.post('/settings', form);
  const saveApp = (over = {}) => {
    const id = db.prepare('SELECT id FROM servers LIMIT 1').get()?.id ?? web.addServer({ name: 'web', port: 1 });
    return web.post(`/servers/${id}/google/app`, { client_id: CLIENT_ID, client_secret: CLIENT_SECRET, ...over });
  };
  const page = (name) => db.prepare('SELECT id FROM servers WHERE name = ?').get(name).id;

  async function startMail() {
    const started = await web.post('/settings/messages/connect');
    assert.equal(started.status, 303);
    const cookie = started.headers.getSetCookie().find((c) => c.startsWith('oauth_mail='));
    const location = started.headers.get('location');
    fake.account = ADMIN;
    const query = fake.consent(location);
    fake.account = CLIENT;
    return { location, setCookie: cookie, cookie: cookie.split(';')[0], query };
  }

  const callback = (query, cookie) =>
    fetch(`${web.base}/oauth/google/callback?${new URLSearchParams(query)}`, {
      redirect: 'manual',
      headers: { cookie },
    });

  async function connectMail() {
    await saveApp();
    const flow = await startMail();
    const done = await callback(flow.query, `${web.cookie()}; ${flow.cookie}`);
    assert.equal(done.status, 303);
    assert.equal(connection()?.state, 'connected');
  }

  const scheduled = async (id) => {
    web.backups.startBackup(id, 'schedule');
    await web.backups.wait(id);
    await mail.pump();
  };

  function server(name = 'web') {
    const id = db.prepare('SELECT id FROM servers WHERE name = ?').get(name)?.id ?? web.addServer({ name, port: 1 });
    saveSelection(db, id, { folders: ['/etc'], volumes: [], databases: [] });
    return id;
  }

  const ended = (id, state, { trigger = 'schedule', error = null, problems = null, target = 'disk' } = {}) => {
    const { lastInsertRowid } = db
      .prepare(
        `INSERT INTO backups (server_id, "trigger", state, target, file_name, error, problems, created_at, finished_at)
         VALUES (?, ?, ?, ?, 'a.tar.gz', ?, ?, ?, ?)`,
      )
      .run(id, trigger, state, target, error, problems, Date.now(), Date.now());
    mail.backupEnded(Number(lastInsertRowid));
  };

  test('connect: the flow, the sender address, and nothing secret on the page', async () => {
    let text = await html('/settings');
    assert.match(text, /Not connected/);
    assert.match(text, /Save the Google client ID and secret first/);
    assert.match(text, /disabled>Connect Google for messages/);
    assert.equal((await web.post('/settings/messages/connect')).headers.get('location'), '/settings');

    await saveApp();
    const flow = await startMail();
    assert.match(flow.setCookie, /Path=\/oauth\/google\/callback/);
    assert.match(flow.setCookie, /HttpOnly; SameSite=Lax/);
    const auth = new URL(flow.location).searchParams;
    assert.equal(auth.get('scope'), MAIL_SCOPE);
    assert.equal(auth.get('access_type'), 'offline');
    assert.equal(auth.get('prompt'), 'consent');
    assert.equal(auth.get('include_granted_scopes'), 'false');
    assert.equal(auth.get('code_challenge_method'), 'S256');
    assert.equal(auth.get('redirect_uri'), `${web.base}/oauth/google/callback`);
    const done = await callback(flow.query, `${web.cookie()}; ${flow.cookie}`);
    assert.equal(done.headers.get('location'), '/settings');
    assert.equal(connection().email, ADMIN.emailAddress);
    assert.match(connection().refresh_token_enc, /^v1:/);
    assert.equal((await callback(flow.query, `${web.cookie()}; ${flow.cookie}`)).status, 400, 'the state works once');

    text = await html('/settings');
    assert.match(text, /Connected<\/span> as admin@example\.com/);
    assert.match(text, /value="admin@example\.com"/);
    assert.doesNotMatch(text, /access-|refresh-|fake-client-secret/);
  });

  test('connect is refused without a login, the other browser, a missing scope or a wrong id_token', async () => {
    await saveApp();
    const outside = await fetch(`${web.base}/settings/messages/connect`, {
      method: 'POST',
      redirect: 'manual',
      headers: { origin: web.base },
    });
    assert.equal(outside.headers.get('location'), '/login');

    let flow = await startMail();
    assert.equal((await callback(flow.query, flow.cookie)).status, 400, 'no login');
    flow = await startMail();
    assert.equal((await callback(flow.query, `${web.cookie()}; oauth_mail=other`)).status, 400);
    assert.equal(connection(), undefined);

    for (const [set, message] of [
      [{ scope: 'openid email' }, /was not ticked/],
      [{ audience: 'another-app' }, /did not say which address/],
    ]) {
      Object.assign(fake, { scope: null, audience: CLIENT_ID }, set);
      flow = await startMail();
      const done = await callback(flow.query, `${web.cookie()}; ${flow.cookie}`);
      const shown = done.headers.getSetCookie().find((c) => c.startsWith('flash=')).split(';')[0];
      assert.match(await (await web.send('/settings', { headers: { cookie: `${web.cookie()}; ${shown}` } })).text(), message);
      assert.equal(connection(), undefined);
    }
  });

  test('a sign-in for messages and a Drive link cannot be mixed, and a link asks for drive.file only', async () => {
    await connectMail();
    const id = page('web');
    await web.post(`/servers/${id}/google/link`);
    const link = /\/connect\/[\w-]{43}/.exec(await html(`/servers/${id}/google`))[0];
    const started = await web.post(link);
    const drive = started.headers.getSetCookie().find((c) => c.startsWith('oauth=')).split(';')[0];
    const location = new URL(started.headers.get('location'));
    assert.equal(location.searchParams.get('scope'), SCOPE);
    assert.equal(location.searchParams.get('include_granted_scopes'), 'false');
    assert.doesNotMatch(decodeURIComponent(location.search), /gmail|openid|email/);

    const driveQuery = fake.consent(location);
    const mailFlow = await startMail();
    const swapped = drive.replace('oauth=', 'oauth_mail=');
    const mailAsDrive = await callback(mailFlow.query, `${web.cookie()}; ${mailFlow.cookie.replace('oauth_mail=', 'oauth=')}`);
    assert.equal(mailAsDrive.status, 400);
    const driveAsMail = await callback(driveQuery, `${web.cookie()}; ${swapped}`);
    assert.equal(driveAsMail.status, 400);
    assert.equal(db.prepare('SELECT COUNT(*) AS n FROM drive_connections').get().n, 0);
    assert.equal(db.prepare('SELECT COUNT(*) AS n FROM mail_connection').get().n, 1);
  });

  test('the address, on and off, and the test message', async () => {
    await connectMail();
    for (const bad of ['nope', 'a@b.com\r\nBcc: x@y.com', 'a@b.com\n', 'a@b.com,c@d.com']) {
      assert.equal((await settings({ action: 'mail', mail_to: bad, mail_on: 'on' })).status, 400, JSON.stringify(bad));
    }
    assert.equal(mail.recipient(), ADMIN.emailAddress);
    assert.equal((await settings({ action: 'mail', mail_to: 'me@example.org', mail_on: 'on' })).status, 303);
    assert.equal((await settings({ action: 'mail_test' })).status, 303);
    assert.equal(fake.sent.length, 1);
    assert.equal(fake.sent[0].owner, ADMIN.permissionId);
    assert.equal(fake.sent[0].headers.From, ADMIN.emailAddress);
    assert.equal(fake.sent[0].to, 'me@example.org');
    assert.equal(fake.sent[0].subject, 'Test message from Holdfast');

    await settings({ action: 'mail', mail_to: 'me@example.org' });
    assert.equal(mail.enabled(), false);
    await scheduled(server());
    assert.equal(fake.sent.length, 1);
    assert.equal(outbox().length, 1);
  });

  test('a scheduled failure and a partial backup send; manual ones send nothing; once a day', async () => {
    await connectMail();
    const id = server('Büro "1"\r\nBcc: x@y.com');
    web.backups.startBackup(id, 'manual');
    await web.backups.wait(id);
    ended(id, 'partial', { trigger: 'manual', problems: 'x' });
    ended(id, 'failed', { trigger: 'import', error: 'x' });
    ended(id, 'done');
    await mail.pump();
    assert.equal(outbox().length, 0);

    db.prepare('INSERT INTO backup_settings (server_id, selection) VALUES (?, ?) ON CONFLICT DO UPDATE SET schedule = ?').run(
      id,
      '{}',
      JSON.stringify({ enabled: false, timezone: 'Europe/London' }),
    );
    await scheduled(id);
    assert.equal(fake.sent.length, 1);
    const [first] = fake.sent;
    assert.equal(first.subject, 'Backup failed: Büro "1"  Bcc: x@y.com');
    assert.doesNotMatch(first.head, /^Bcc:/m);
    assert.match(first.body, /When: \d+ \w+ \d{4} at \d\d:\d\d \(Europe\/London\)/);
    assert.match(first.body, /Connection refused[\s\S]*What to do:/);
    assert.ok(first.body.includes(`${web.base}/servers/${id}/backups`));

    await scheduled(id);
    assert.equal(fake.sent.length, 1, 'the same problem again');
    ended(id, 'partial', { problems: 'Not found: /srv\nsee /var/tmp/sm.AbC123/err' });
    await mail.pump();
    assert.equal(fake.sent.length, 2);
    assert.match(fake.sent[1].subject, /^Backup partly done: /);
    assert.doesNotMatch(fake.sent[1].body, /sm\.AbC123/);
    db.prepare('UPDATE outbox SET created_at = created_at - ?').run(25 * 60 * MINUTE);
    await scheduled(id);
    assert.equal(fake.sent.length, 3, 'a day later');

    web.backups.startBackup(id, 'manual');
    await scheduled(id);
    assert.equal(fake.sent.length, 4, 'skipped because another one ran');
    assert.match(fake.sent[3].body, /still running/);
  });

  test('temporary errors are tried again, then given up after a day', async () => {
    await connectMail();
    fake.faults.push({ match: 'POST /gmail/send', status: 503, reason: 'backendError' });
    fake.faults.push({ match: 'POST /gmail/send', status: 429, reason: 'rateLimitExceeded' });
    fake.faults.push({ match: 'POST /gmail/send', drop: true });
    ended(server(), 'failed', { error: 'boom' });
    for (const minutes of [1, 5, 30]) {
      await mail.pump();
      const [row] = outbox();
      assert.equal(row.state, 'open');
      assert.ok(Math.abs(row.next_at - Date.now() - minutes * MINUTE) < 5000, `${minutes} minutes`);
      assert.doesNotMatch(await html('/servers'), /Messages cannot be sent/);
      db.prepare('UPDATE outbox SET next_at = 0').run();
    }
    await mail.pump();
    assert.equal(outbox()[0].state, 'sent');
    assert.equal(fake.sent.length, 1);

    fake.faults.push({ match: 'POST /gmail/send', status: 500, reason: 'backendError' });
    ended(server(), 'failed', { error: 'other' });
    await mail.pump();
    db.prepare("UPDATE outbox SET next_at = 0, created_at = created_at - ? WHERE state = 'open'").run(25 * 60 * MINUTE);
    await mail.pump();
    assert.equal(outbox()[1].state, 'failed');
    assert.match(await html('/servers'), /Messages cannot be sent: Given up after 24 hours/);
  });

  test('a permanent error stops at once and is shown until a message goes out', async () => {
    await connectMail();
    fake.faults.push({ match: 'POST /gmail/send', status: 403, reason: 'accessNotConfigured' });
    ended(server(), 'failed', { error: 'boom' });
    await mail.pump();
    assert.equal(outbox()[0].state, 'failed');
    for (const url of ['/settings', '/servers']) {
      assert.match(await html(url), /Messages cannot be sent: The Gmail API is not enabled in your Google project/);
    }
    assert.match(await html('/servers'), /href="\/settings">Settings<\/a>/);
    await settings({ action: 'mail_test' });
    assert.doesNotMatch(await html('/servers'), /Messages cannot be sent/);

    fake.dropTokens(ADMIN.permissionId);
    await mail.checkAccess();
    assert.equal(connection().state, 'expired');
    assert.match(await html('/servers'), /Messages cannot be sent: Google access ended\. Connect Google for messages again\./);
    assert.match(await html('/settings'), /Ended<\/span> admin@example\.com/);
  });

  test('an ended Drive connection is one message, and the daily check finds it', async () => {
    await connectMail();
    const id = server();
    await web.connectDrive(id);
    assert.ok(mail.daily() > new Date());
    fake.faults.push({ match: 'POST /token', drop: true });
    await mail.checkAccess();
    fake.refreshError = 'invalid_client';
    await mail.checkAccess();
    fake.refreshError = null;
    assert.equal(web.app.locals.google.connection(id).state, 'connected');
    assert.equal(outbox().length, 0);

    fake.dropTokens(CLIENT.permissionId);
    await mail.checkAccess();
    await mail.pump();
    assert.equal(web.app.locals.google.connection(id).state, 'expired');
    assert.equal(fake.sent.length, 1);
    assert.equal(fake.sent[0].subject, 'Google Drive access ended: web');
    assert.match(fake.sent[0].body, /Google access ended[\s\S]*connect again/);

    await scheduled(id);
    await mail.checkAccess();
    assert.equal(fake.sent.length, 1);
    assert.equal(outbox().length, 1);
  });

  test('a backup that finds the access ended sends one message', async () => {
    await connectMail();
    const id = server();
    await web.connectDrive(id);
    db.prepare('UPDATE servers SET port = 1').run();
    fake.dropTokens(CLIENT.permissionId);
    // The expiry and the failed backup come from the same run.
    await assert.rejects(web.app.locals.google.renew(id));
    await scheduled(id);
    assert.deepEqual(outbox().map((row) => row.subject), ['Google Drive access ended: web']);
  });

  test('a restart: the cut backup is told, and open messages go on', async () => {
    await connectMail();
    const id = server();
    db.prepare(
      `INSERT INTO backups (server_id, "trigger", state, target, file_name, created_at) VALUES (?, 'schedule', 'running', 'disk', 'a', 0)`,
    ).run(id);
    db.prepare(
      `INSERT INTO outbox (recipient, subject, body, state, next_at, created_at) VALUES ('me@example.org', 'Left over', 'x', 'open', 0, ?)`,
    ).run(Date.now());
    // The stand-in for Google stays up across the restart.
    const { stop } = fake;
    fake.stop = () => {};
    web.stop({ keepData: true });
    web = await startApp({ dataDir: web.dataDir, fake });
    ({ db } = web);
    mail = web.app.locals.mail;
    await until(() => fake.sent.length === 2, 'both messages');
    assert.deepEqual(fake.sent.map((m) => m.subject).sort(), ['Backup failed: web', 'Left over']);
    assert.match(fake.sent.find((m) => m.subject !== 'Left over').body, /app restarted/);
    fake.stop = stop;
    const { stop: stopWeb } = web;
    web.stop = () => (stopWeb(), stop());
  });

  test('revoke only when nothing else uses the same account', async () => {
    await connectMail();
    const id = server();
    // The same account for a Drive, written another way.
    fake.account = { permissionId: ADMIN.permissionId, emailAddress: 'Admin@Example.com' };
    await web.connectDrive(id);
    await settings({ action: 'mail_disconnect' });
    assert.equal(connection(), undefined);
    assert.deepEqual(fake.revoked, []);

    await connectMail();
    await web.post(`/servers/${id}/google/disconnect`);
    assert.deepEqual(fake.revoked, [], 'messages still use it');
    await settings({ action: 'mail_disconnect' });
    assert.deepEqual(fake.revoked, [ADMIN.permissionId]);

    await connectMail();
    fake.account = CLIENT;
    await web.connectDrive(id);
    await web.post(`/servers/${id}/google/disconnect`);
    await settings({ action: 'mail_disconnect' });
    assert.deepEqual(fake.revoked, [ADMIN.permissionId, CLIENT.permissionId, ADMIN.permissionId]);
  });

  test('a new client ID ends the connection for messages', async () => {
    await connectMail();
    assert.equal((await saveApp({ client_id: 'other-id' })).status, 303);
    assert.equal(connection().state, 'expired');
    assert.equal(connection().refresh_token_enc, null);
    assert.match(await html('/settings'), /client ID changed/);
  });
});
