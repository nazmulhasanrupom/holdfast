import assert from 'node:assert/strict';
import { after, before, test } from 'node:test';
import { startApp } from './fixtures/app.js';

const EVIL = '<script>alert(1)</script>';
const ADDRESSES = { 'site.test': '93.184.216.34', 'other.test': '93.184.216.35' };
const lookup = async (host) => {
  if (!ADDRESSES[host]) throw new Error('ENOTFOUND');
  return [{ address: ADDRESSES[host], family: 4 }];
};

let hold = false;
const release = [];
const adapter = {
  id: 'fake',
  label: 'Fake checks',
  group: 'web',
  applies: () => true,
  async run({ onFinding, signal }) {
    const finding = { category: 'headers', severity: 'high', title: EVIL, where_at: EVIL, evidence: EVIL, why: EVIL, fix: EVIL };
    onFinding({ ...finding, dedupe_key: 'one' });
    if (hold) {
      await new Promise((resolve, reject) => {
        release.push(resolve);
        signal.addEventListener('abort', () => reject(signal.reason));
      });
    }
    return { summary: EVIL };
  },
};

let web;
before(async () => (web = await startApp({ scanOptions: { adapters: [adapter], lookup } })));
after(() => web.stop());

const typed = { pick: '', url: 'https://site.test', groups: 'web', rate: 'gentle', attested: 'yes' };

/** A page of the app: it must be there, without inline styles or handlers. */
async function page(url, status = 200, response) {
  const got = response ?? (await web.get(url));
  assert.equal(got.status, status, url);
  const html = await got.text();
  assert.doesNotMatch(html, /<[^>]*\s(style|on[a-z]+)=/i, url);
  assert.ok(!html.includes(EVIL), url);
  return html;
}

async function start(form = typed) {
  const response = await web.post('/checks', form);
  assert.equal(response.status, 303);
  const url = response.headers.get('location');
  assert.match(url, /^\/checks\/scans\/\d+$/);
  return { url, id: Number(url.split('/').pop()) };
}

test('the pages need a login', async () => {
  for (const url of ['/checks', '/checks/new', '/checks/scans/1', '/checks/scans/1/state']) {
    const response = await fetch(web.base + url, { redirect: 'manual' });
    assert.equal(response.status, 303, url);
    assert.equal(response.headers.get('location'), '/login', url);
  }
  const posted = await fetch(`${web.base}/checks`, {
    method: 'POST',
    redirect: 'manual',
    headers: { origin: web.base },
    body: new URLSearchParams(typed),
  });
  assert.equal(posted.headers.get('location'), '/login');
  assert.equal(web.db.prepare('SELECT COUNT(*) AS n FROM scan_targets').get().n, 0);
});

test('the sidebar and the server page lead to the check, and the form offers the sites', async () => {
  const serverId = web.addServer({ name: 'box' });
  assert.match(await page(`/servers/${serverId}`), new RegExp(`href="/checks/new\\?server=${serverId}"`));
  // Only the list of sites: the server page needs the whole of the information.
  const info = { sites: [{ name: 'app.example', server: 'nginx' }, { name: '*.example', server: 'nginx' }] };
  web.db.prepare('UPDATE servers SET info = ? WHERE id = ?').run(JSON.stringify(info), serverId);
  assert.match(await page('/checks'), /href="\/checks" aria-current="page">Security check<\/a>[\s\S]*No checks yet/);
  const form = await page(`/checks/new?server=${serverId}`);
  assert.match(form, new RegExp(`<option value="${serverId}" selected>`));
  assert.match(form, new RegExp(`value="${serverId}:app\\.example">Site app\\.example<`));
  assert.ok(!form.includes('*.example'));
  assert.match(form, /name="groups" value="web" checked>Website checks/);
  assert.match(form, /I own this site or have written permission to test it\./);
});

test('a typed address without the permission box is refused', async () => {
  const { attested, ...form } = typed;
  const html = await page('/checks', 400, await web.post('/checks', form));
  assert.match(html, /Tick the box to confirm/);
  assert.match(html, /value="https:\/\/site\.test"/);
  assert.equal(web.db.prepare('SELECT COUNT(*) AS n FROM scans').get().n, 0);
});

test('other bad forms are refused', async () => {
  for (const [change, message] of [
    [{ url: '' }, /Pick a server or type an address\./],
    [{ url: 'http://127.0.0.1' }, /private address/],
    [{ groups: 'nothing' }, /Pick at least one tool group\./],
    [{ pick: '1' }, /not both/],
    [{ pick: 'x', url: '' }, /Pick a server or type an address\./],
  ]) {
    assert.match(await page('/checks', 400, await web.post('/checks', { ...typed, ...change })), message);
  }
});

test('a result shows the grade, and what a tool reported is only text', async () => {
  const { url, id } = await start();
  await web.app.locals.scans.wait(id);
  const html = await page(url);
  assert.match(html, /aria-label="Grade B">B</);
  assert.match(html, /High: 1/);
  assert.match(html, /To reach grade A, fix/);
  assert.match(html, /<summary>&lt;script&gt;alert\(1\)&lt;\/script&gt;<\/summary>/);
  assert.match(html, /<pre>&lt;script&gt;/);
  assert.doesNotMatch(html, /data-poll=/);
  assert.match(await page('/checks'), /B \(\d+\)/);

  const again = await web.post(`/checks/targets/1/start`);
  const next = again.headers.get('location');
  await web.app.locals.scans.wait(Number(next.split('/').pop()));
  assert.match(await page(next), /All checks of this target \(2\)/);
});

test('a running check is shown live and can be cancelled', async () => {
  hold = true;
  const { url, id } = await start({ ...typed, url: 'https://other.test' });
  const live = await page(url);
  const state = await (await web.get(`${url}/state`)).json();
  assert.ok(live.includes(`data-poll="${url}/state" data-state="${state.state}"`));
  assert.match(state.text, /so far, 1 finding$/);
  assert.match(live, /Cancel check/);

  const twice = await web.post('/checks', { ...typed, url: 'https://other.test' });
  assert.equal(twice.headers.get('location'), url);

  assert.equal((await web.post(`${url}/cancel`)).status, 303);
  await web.app.locals.scans.wait(id);
  assert.match(await page(url), />Cancelled</);
  hold = false;
});

test('checks and targets can be deleted', async () => {
  const { url, id } = await start();
  await web.app.locals.scans.wait(id);
  assert.match(await page(url), /data-confirm="Delete this check/);
  assert.equal((await web.post(`${url}/delete`)).status, 303);
  assert.equal((await web.get(url)).status, 404);
  const target = web.db.prepare("SELECT id FROM scan_targets WHERE host = 'site.test'").get().id;
  assert.equal((await web.post(`/checks/targets/${target}/delete`)).status, 303);
  assert.equal(web.db.prepare('SELECT COUNT(*) AS n FROM scans WHERE target_id = ?').get(target).n, 0);
  assert.equal((await web.get('/checks/scans/999999')).status, 404);
});
