import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { existsSync, mkdtempSync, rmSync } from 'node:fs';
import http from 'node:http';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { after, describe, test } from 'node:test';
import { pathToFileURL } from 'node:url';
import { promisify } from 'node:util';
import { loadCrypto } from '../src/crypto.js';
import { openDb, setSetting } from '../src/db.js';
import { createWpFeed, feedRows, splitRecords } from '../src/scan/wp-feed.js';
import { startApp } from './fixtures/app.js';
import { FEED_KEY, feedText, record, startRemote } from './fixtures/wp/remote.js';

const work = mkdtempSync(path.join(tmpdir(), 'smtest-wpfeed-'));
after(() => rmSync(work, { recursive: true, force: true }));
const DAY = 24 * 60 * 60_000;

test('records are cut out of the stream at any place, and a cut off list is seen', () => {
  const records = [record({ id: 'a', slug: 'x', to: '1', title: 'braces } ] { and "quotes" \\ é' }), record({ id: 'b', slug: 'y', to: '2' })];
  const bytes = Buffer.from(feedText(records));
  for (const step of [1, 7, bytes.length]) {
    const found = [];
    const split = splitRecords((json) => found.push(JSON.parse(json)));
    for (let i = 0; i < bytes.length; i += step) split.push(bytes.subarray(i, i + step));
    assert.deepEqual(found, records);
    assert.ok(split.complete());
  }
  const found = [];
  const split = splitRecords((json) => found.push(json), 600);
  split.push(Buffer.from(feedText([record({ id: 'big', slug: 'x', to: '1', title: 'x'.repeat(900) }), { id: 's' }])));
  assert.deepEqual(found, ['{"id":"s"}']);
  const cut = splitRecords(() => {});
  cut.push(bytes.subarray(0, -1));
  assert.ok(!cut.complete());
});

test('a hostile record is capped and cleaned, or left out', () => {
  const [row] = feedRows(
    record({
      id: 'h\u0000' + 'i'.repeat(500),
      slug: 'Bad-Slug',
      to: '9'.repeat(500),
      title: `<img src=x>\u001b\n${'t'.repeat(900)}`,
      cve: 'CVE-2025-1111\nX-Evil: 1',
      references: ['javascript:alert(1)', 'http://x.example/a b', `http://x.example/${'l'.repeat(400)}`],
    }),
  );
  assert.equal(row.slug, 'bad-slug');
  assert.ok(row.id.length <= 80 && row.title.length <= 300 && !/\p{Cc}/u.test(row.id + row.title));
  assert.deepEqual([row.cve, row.link], ['', '']);
  assert.equal(JSON.parse(row.ranges)[0].to.length, 40);
  for (const bad of [null, 5, {}, { software: 'x' }, { software: [null, { type: 'other', slug: 'x' }, { type: 'plugin' }] }]) {
    assert.deepEqual(feedRows(bad), []);
  }
});

describe('the download', () => {
  async function setup(t) {
    const remote = await startRemote();
    const dataDir = mkdtempSync(path.join(work, 'data-'));
    const db = openDb(dataDir);
    let clock = Date.now();
    const options = { db, dataDir, crypto: loadCrypto(dataDir), url: remote.endpoints.feed, now: () => clock };
    const feed = createWpFeed(options);
    t.after(() => {
      feed.close();
      db.close();
      remote.stop();
    });
    const later = (ms) => (clock += ms);
    const titles = () => {
      const list = feed.open();
      const found = list?.find('plugin', 'contact-form').map((r) => r.title);
      list?.close();
      return found;
    };
    return { remote, dataDir, db, feed, later, titles };
  }

  test('the key is tested and saved, the list is kept, and loaded once a day', async (t) => {
    const { remote, dataDir, db, feed, later, titles } = await setup(t);
    assert.equal(feed.open(), null);
    assert.deepEqual(await feed.test(FEED_KEY), { downloading: true });
    await feed.wait();
    assert.deepEqual(titles(), ['contact-form <= 2.0 - hole']);
    assert.deepEqual([feed.status().hasKey, feed.status().count, feed.status().error], [true, 2, '']);
    assert.ok(!db.prepare("SELECT value FROM settings WHERE key = 'wp_feed_key'").get().value.includes(FEED_KEY));
    assert.ok(!existsSync(path.join(dataDir, 'wordfence.db.new')));

    await feed.refresh(5000);
    later(DAY - 1000);
    await feed.refresh(5000);
    assert.equal(remote.state.requests.length, 1);
    // Testing again does not load the list again.
    assert.deepEqual(await feed.test(''), { downloading: false });
    later(2000);
    remote.state.feed = feedText([record({ id: 'new', slug: 'contact-form', to: '3' })]);
    await feed.refresh(5000);
    assert.deepEqual(titles(), ['contact-form <= 3 - hole']);
  });

  test('a refused key, too many requests, a cut off list: the old list stays and there is a wait', async (t) => {
    const { remote, dataDir, feed, later, titles } = await setup(t);
    remote.state.mode = '401';
    assert.match((await feed.test(FEED_KEY)).error, /refused the key/);
    assert.equal(feed.status().hasKey, false);
    assert.match((await feed.test('bad key\r\nx')).error, /Paste the API key/);
    remote.state.mode = 'html';
    assert.match((await feed.test(FEED_KEY)).error, /did not send a list/);
    remote.state.mode = 'ok';
    await feed.test(FEED_KEY);
    await feed.wait();
    const old = titles();

    for (const [mode, message] of [['cut', /not complete/], ['429', /too often/], ['500', /status 500/]]) {
      remote.state.mode = mode;
      later(DAY + 1000);
      const before = remote.state.requests.length;
      await feed.refresh(5000);
      await feed.refresh(5000);
      assert.equal(remote.state.requests.length, before + 1, mode);
      assert.match(feed.status().error, message);
      assert.ok(!feed.status().error.includes(FEED_KEY));
      assert.deepEqual(titles(), old);
      assert.ok(!existsSync(path.join(dataDir, 'wordfence.db.new')));
    }
    remote.state.mode = '429';
    assert.match((await feed.test(FEED_KEY)).error, /too often/);
  });

  test('a redirect to another host gets no key', async (t) => {
    const { remote, feed } = await setup(t);
    const other = await startRemote();
    t.after(() => other.stop());
    Object.assign(remote.state, { mode: 'redirect', to: `${other.base}/feed` });
    assert.match((await feed.test(FEED_KEY)).error, /another address/);
    assert.equal(other.state.requests.length, 0);
  });
});

test('a list of 120 MB is read with less than 200 MB of memory', async (t) => {
  const one = JSON.stringify(record({ id: 'ID', slug: 'slug-ID', to: '1.0', description: 'd'.repeat(2500) }));
  const count = Math.ceil((120 * 1024 * 1024) / one.length);
  const server = http.createServer(async (req, res) => {
    res.write('{');
    for (let i = 0; i < count; i += 100) {
      let part = '';
      for (let j = i; j < Math.min(i + 100, count); j += 1) part += `${j ? ',' : ''}"${j}":${one.replaceAll('ID', j)}`;
      if (!res.write(part)) await new Promise((resolve) => res.once('drain', resolve));
    }
    res.end('}');
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(() => server.close());
  const dataDir = mkdtempSync(path.join(work, 'big-'));
  const source = (name) => pathToFileURL(path.join(import.meta.dirname, '../src', name)).href;
  const script = `
    import { createWpFeed } from '${source('scan/wp-feed.js')}';
    import { openDb } from '${source('db.js')}';
    import { loadCrypto } from '${source('crypto.js')}';
    const dataDir = process.argv[1];
    const feed = createWpFeed({ db: openDb(dataDir), dataDir, crypto: loadCrypto(dataDir), url: process.argv[2] });
    await feed.test('${FEED_KEY}');
    await feed.wait();
    console.log(JSON.stringify({ count: feed.status().count, rss: process.resourceUsage().maxRSS }));
  `;
  const { stdout } = await promisify(execFile)(process.execPath, [
    '--input-type=module', '-e', script, dataDir, `http://127.0.0.1:${server.address().port}/`,
  ]);
  const result = JSON.parse(stdout);
  assert.equal(result.count, count);
  t.diagnostic(`peak ${Math.round(result.rss / 1024)} MB for ${count} records`);
  assert.ok(result.rss < 200 * 1024, `${result.rss} KB`);
});

test('the settings page: test and save, remove, and the key is never shown or logged', async (t) => {
  const remote = await startRemote();
  const web = await startApp({ wpEndpoints: remote.endpoints });
  t.after(() => {
    web.stop();
    remote.stop();
  });
  const logged = [];
  for (const method of ['log', 'error', 'warn']) t.mock.method(console, method, (...args) => logged.push(args.join(' ')));
  const pages = [];
  const page = async (response) => {
    const body = await response.text();
    pages.push(body);
    return body;
  };
  assert.match(await page(await web.get('/settings')), /WordPress holes list \(Wordfence\)[\s\S]*No key/);

  const refused = await web.post('/settings', { action: 'wp_key', wp_key: `${FEED_KEY}-wrong` });
  assert.equal(refused.status, 400);
  assert.match(await page(refused), /Wordfence refused the key/);

  const saved = await web.post('/settings', { action: 'wp_key', wp_key: FEED_KEY });
  assert.equal(saved.status, 303);
  await web.app.locals.wp.feed.wait();
  assert.match(await page(await web.get('/settings')), /Key saved[\s\S]*List from \d{4}-\d\d-\d\d \d\d:\d\d UTC, 2 entries/);

  setSetting(web.db, 'wp_feed_error', 'Wordfence cannot be reached.');
  assert.match(await page(await web.get('/settings')), /cannot be reached/);

  assert.equal((await web.post('/settings', { action: 'wp_key_remove' })).status, 303);
  assert.match(await page(await web.get('/settings')), /No key/);
  assert.equal(web.app.locals.wp.feed.open(), null);
  assert.ok(![...pages, ...logged].join('\n').includes(FEED_KEY));
});
