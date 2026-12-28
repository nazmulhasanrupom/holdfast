import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { describe, test, after, before } from 'node:test';
import { createApp } from '../src/app.js';
import { hostProblem, nameProblem, portProblem } from '../src/routes/servers.js';
import { dockerMissing, startSshd } from './fixtures/sshd/container.js';

const PASSWORD = 'correct horse battery';

async function start() {
  const dataDir = mkdtempSync(path.join(tmpdir(), 'sm-servers-'));
  const { app, db, close } = createApp({ dataDir });
  const server = app.listen(0, '127.0.0.1');
  await new Promise((resolve) => server.once('listening', resolve));
  const base = `http://127.0.0.1:${server.address().port}`;
  let cookie = '';
  const request = (url, form) =>
    fetch(base + url, {
      method: form ? 'POST' : 'GET',
      redirect: 'manual',
      headers: { cookie, ...(form && { origin: base }) },
      body: form && new URLSearchParams(form),
    });
  const setup = await request('/setup', { username: 'admin', password: PASSWORD, confirm: PASSWORD, app_url: base });
  cookie = setup.headers.getSetCookie().find((c) => c.startsWith('sid=')).split(';')[0];
  const stop = () => {
    server.closeAllConnections();
    server.close();
    close();
    rmSync(dataDir, { recursive: true, force: true });
  };
  return { app, db, dataDir, get: (url) => request(url), post: (url, form = {}) => request(url, form), stop };
}

const form = (over = {}) => ({
  name: 'web',
  host: '127.0.0.1',
  port: '22',
  username: 'root',
  auth_type: 'password',
  password: 'smtest-typed-secret',
  ...over,
});

test('name, host and port rules', () => {
  for (const name of ['a', 'Web 1 <x>', 'n'.repeat(60)]) assert.equal(nameProblem(name), null, name);
  for (const name of ['', 'n'.repeat(61), 'a/b', 'a\nb', 'a\0b']) assert.ok(nameProblem(name), JSON.stringify(name));
  for (const host of ['example.com', 'web-1', 'db_1.internal.', '203.0.113.7', '::1', '2001:db8::1']) {
    assert.equal(hostProblem(host), null, host);
  }
  for (const host of ['', '-oProxyCommand=x', 'a b', 'a;b', 'http://x', 'x:22', '999.1.1.1', '$(id)', 'a..b', 'a.-b']) {
    assert.ok(hostProblem(host), host);
  }
  for (const port of ['1', '22', '65535']) assert.equal(portProblem(port), null);
  for (const port of ['', '0', '65536', '-1', '22a', '1e3']) assert.ok(portProblem(port), port);
});

describe('server pages', () => {
  let web;
  before(async () => (web = await start()));
  after(() => web.stop());

  test('the form refuses bad input and never sends a secret back', async () => {
    assert.equal((await web.get('/servers/new')).status, 200);
    const cases = [
      [{ name: 'a/b' }, /cannot contain a slash/],
      [{ host: '-x' }, /host name or an IP address/],
      [{ port: '70000' }, /port from 1 to 65535/],
      [{ username: '' }, /user name/],
      [{ password: '' }, /Enter the password/],
      [{ auth_type: 'key' }, /Paste the private key/],
      [{ auth_type: 'key', private_key: 'smtest-typed-secret' }, /could not be read/],
      [{ port: '1' }, /Connection refused/],
    ];
    for (const [over, message] of cases) {
      const response = await web.post('/servers/new', form({ name: 'kept-name', ...over }));
      const html = await response.text();
      assert.equal(response.status, 400);
      assert.match(html, message);
      assert.ok(!html.includes('smtest-typed-secret'));
      if (!over.name) assert.match(html, /value="kept-name"/);
    }
    assert.equal(web.db.prepare('SELECT COUNT(*) AS n FROM servers').get().n, 0);
  });

  test('unknown servers are a 404 page', async () => {
    for (const url of ['/servers/9', '/servers/abc', '/servers/9/state', '/servers/9/edit', '/servers/9/backups']) {
      const response = await web.get(url);
      assert.equal(response.status, 404, url);
      assert.match(await response.text(), /Page not found/);
    }
    for (const url of ['/servers/9/refresh', '/servers/9/edit', '/servers/9/delete']) {
      assert.equal((await web.post(url)).status, 404, url);
    }
  });

  test('text from a server is escaped, and pages work before and after facts exist', async () => {
    const evil = '<script>alert(1)</script>';
    const info = {
      os: { name: evil },
      kernel: evil,
      arch: null,
      uptimeSeconds: 90000,
      cpu: { model: evil, cores: 1 },
      memory: { totalKb: 100, usedKb: 95 },
      swap: null,
      disks: [{ mount: evil, sizeKb: 100, usedKb: 1 }],
      ips: [evil],
      timezone: evil,
      ports: [{ port: 1, address: evil, process: evil }],
      containers: [{ name: evil, image: evil, state: evil, ports: evil }],
      volumes: [{ name: evil, path: evil }],
      sites: [{ server: 'nginx', name: evil }],
      services: [evil],
      candidates: { folders: [], volumes: [], databases: [{ kind: 'mysql', where: 'docker', container: evil }] },
      access: 'none',
    };
    web.db
      .prepare(
        `INSERT INTO servers (id, name, host, port, username, auth_type, secret_enc, info, info_state, info_error, created_at)
         VALUES (50, ?, 'h', 22, 'root', 'password', 'x', ?, 'error', ?, 0)`,
      )
      .run('<b>n', JSON.stringify(info), evil);
    for (const url of ['/servers', '/servers/50', '/servers/50/edit', '/servers/50/backups']) {
      const html = await (await web.get(url)).text();
      assert.ok(!html.includes(evil) && !html.includes('<b>n'), url);
      assert.doesNotMatch(html, /\sstyle=|\son[a-z]+=/);
    }
    const html = await (await web.get('/servers/50')).text();
    assert.match(html, /cannot act as root/);
    assert.match(html, /meter-high/);
    assert.match(html, /1 day 1 hour/);
    assert.match(await (await web.get('/servers/50/backups')).text(), /Set up Google Drive/);

    web.db.prepare("UPDATE servers SET info = NULL, info_state = 'running' WHERE id = 50").run();
    const reading = await (await web.get('/servers/50')).text();
    assert.match(reading, /data-poll="\/servers\/50\/state" data-state="running"/);
    assert.match(reading, /Reading server information…/);
    assert.deepEqual(await (await web.get('/servers/50/state')).json(), { state: 'running' });

    assert.equal((await web.post('/servers/50/delete')).status, 303);
    assert.equal((await web.get('/servers/50')).status, 404);
  });
});

describe('a real server through the pages', { skip: dockerMissing }, () => {
  let web;
  let sshd;
  before(async () => {
    sshd = await startSshd();
    web = await start();
  });
  after(() => {
    web?.stop();
    sshd?.remove();
  });

  const row = (id) => web.db.prepare('SELECT * FROM servers WHERE id = ?').get(id);
  async function settled(url) {
    for (let i = 0; i < 600; i += 1) {
      const { state } = await (await web.get(`${url}/state`)).json();
      if (state === 'ready' || state === 'error') return state;
      await new Promise((resolve) => setTimeout(resolve, 100));
    }
    throw new Error('Discovery did not finish');
  }

  test('add, discover, refresh, edit and delete', async () => {
    const good = form({ port: String(sshd.port), username: 'sudopw', password: 'smtest-sudo-pw' });

    const wrong = await web.post('/servers/new', { ...good, password: 'nope' });
    assert.equal(wrong.status, 400);
    assert.match(await wrong.text(), /refused the login/);

    const added = await web.post('/servers/new', good);
    assert.equal(added.status, 303);
    const url = added.headers.get('location');
    assert.equal(await settled(url), 'ready', row(1).info_error);

    const info = JSON.parse(row(1).info);
    assert.equal(info.access, 'password');
    assert.equal(info.gnuTar, true);
    assert.match(info.os.name, /Debian/);
    assert.ok(info.ports.some((p) => p.port === 22 && p.process === 'sshd'), 'ports are read as root');
    assert.ok(info.candidates.folders.some((f) => f.path === '/etc' && f.sizeKb > 0));
    assert.ok(info.candidates.folders.some((f) => f.path === '/root' && f.sizeKb > 0));
    assert.ok(!row(1).info.includes('smtest-sudo-pw'));
    assert.ok(!row(1).secret_enc.includes('smtest-sudo-pw'));

    const html = await (await web.get(url)).text();
    for (const text of [/Debian/, /Sudo with a password/, /SHA256:/, /Listening ports/, /sshd/, /<progress/]) {
      assert.match(html, text);
    }
    assert.ok(!html.includes('smtest-sudo-pw'));
    assert.match(await (await web.get('/servers')).text(), /status-ok/);
    assert.match(await (await web.post('/servers/new', good)).text(), /Another server has this name/);

    const firstRead = row(1).info_at;
    assert.equal((await web.post(`${url}/refresh`)).status, 303);
    assert.equal(await settled(url), 'ready');
    assert.ok(row(1).info_at > firstRead);

    // A blank password keeps the saved one.
    const edited = await web.post(`${url}/edit`, { ...good, name: 'renamed', password: '' });
    assert.equal(edited.status, 303);
    assert.equal(await settled(url), 'ready', row(1).info_error);
    assert.equal(row(1).name, 'renamed');

    // A saved key that no longer matches is refused until it is accepted.
    const real = row(1).host_key;
    const other = Buffer.from(real, 'base64');
    other[other.length - 1] ^= 1;
    web.db.prepare('UPDATE servers SET host_key = ? WHERE id = 1').run(other.toString('base64'));
    const refused = await web.post(`${url}/edit`, { ...good, password: '' });
    assert.equal(refused.status, 400);
    assert.match(await refused.text(), /identity key changed/);
    await web.post(`${url}/refresh`);
    assert.equal(await settled(url), 'error');
    assert.match(row(1).info_error, /identity key changed/);
    assert.ok(row(1).info, 'the old facts stay');
    assert.equal((await web.post(`${url}/edit`, { ...good, password: '', accept_key: '1' })).status, 303);
    assert.equal(row(1).host_key, real);
    assert.equal(await settled(url), 'ready');

    assert.equal((await web.post(`${url}/delete`)).status, 303);
    assert.equal(row(1), undefined);
  });
});
