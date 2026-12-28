import assert from 'node:assert/strict';
import { after, before, test } from 'node:test';
import { startApp } from './fixtures/app.js';

let web;
let url;
let id;

before(async () => {
  web = await startApp();
  // Nothing listens on port 1, so the check fails.
  id = web.addServer({ name: 'gone', port: 1 });
  const { lastInsertRowid } = web.db
    .prepare(`INSERT INTO backups (server_id, "trigger", state, target, file_name, created_at) VALUES (?, 'import', 'done', 'disk', 'x', 0)`)
    .run(id);
  url = `/servers/${id}/backups/${lastInsertRowid}/restore`;
});

after(() => web?.stop());

const open = async () => (await web.get(url)).text();
const button = /<button class="button button-primary" type="submit" disabled[^>]*>Put everything back/;

test('opening the page checks the server once, and a failure does not start it again', async () => {
  const first = await open();
  assert.match(first, /Checking the server…/);
  assert.match(first, button);
  assert.match(first, /Wait for the check\./);
  assert.match(first, /id="smart-confirm"[^>]* disabled/);
  const check = web.restores.checkOf(id);
  await check.done;

  const failed = await open();
  assert.equal(web.restores.checkOf(id), check);
  assert.doesNotMatch(failed, /Checking the server|data-poll/);
  assert.match(failed, />Check again</);
  assert.match(failed, button);
  assert.match(failed, /Not possible until the check works: \S/);

  check.at -= 5 * 60 * 1000;
  assert.match(await open(), /Checking the server…/);
  assert.notEqual(web.restores.checkOf(id), check);
  await web.restores.checkOf(id).done;
});

test('a good check enables the button', async () => {
  Object.assign(web.restores.checkOf(id), { error: null, at: Date.now() });
  const page = await open();
  assert.doesNotMatch(page, /Checking the server|id="blocked"/);
  assert.doesNotMatch(page, button);
});
