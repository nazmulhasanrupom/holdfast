import assert from 'node:assert/strict';
import { test } from 'node:test';
import { BUSY, EMPTY, SKIPPED } from '../src/backup.js';
import { checkSchedule, toCron } from '../src/scheduler.js';
import { startApp } from './fixtures/app.js';

const fields = (over = {}) => ({
  enabled: 'on',
  frequency: 'daily',
  weekday: '1',
  day: '1',
  time: '03:30',
  timezone: 'Europe/London',
  ...over,
});

test('toCron', () => {
  const at = { time: '07:05', weekday: 3, day: 28 };
  assert.equal(toCron({ ...at, frequency: 'daily' }), '5 7 * * *');
  assert.equal(toCron({ ...at, frequency: 'weekly' }), '5 7 * * 3');
  assert.equal(toCron({ ...at, frequency: 'monthly' }), '5 7 28 * *');
  assert.equal(toCron({ frequency: 'daily', time: '00:00' }), '0 0 * * *');
});

test('schedule validation', () => {
  assert.equal(checkSchedule(fields()).schedule.time, '03:30');
  assert.ok(checkSchedule(fields({ frequency: 'weekly', weekday: '0' })).schedule);
  for (const bad of [
    { frequency: 'hourly' },
    { frequency: 'weekly', weekday: '7' },
    { frequency: 'monthly', day: '0' },
    { frequency: 'monthly', day: '29' },
    { time: '24:00' },
    { time: '3:30' },
    { time: '* *' },
    { timezone: 'Mars/Base' },
    { timezone: '' },
  ]) {
    assert.ok(checkSchedule(fields(bad)).error, JSON.stringify(bad));
  }
});

test('save, run, skip, switch off, reload and delete', async () => {
  let web = await startApp();
  const id = web.addServer({ name: 'web', port: 1 });
  const url = `/servers/${id}/backups`;
  const rows = () => web.db.prepare('SELECT * FROM backups ORDER BY id').all();

  const early = await web.post(`${url}/schedule`, fields());
  assert.equal(early.status, 400);
  assert.match(await early.text(), /Save what to back up first/);
  assert.equal((await web.post(`${url}/selection`, { action: 'save' })).status, 303);
  assert.equal(web.backups.startBackup(id).error, EMPTY);
  assert.equal((await web.post(`${url}/schedule`, fields())).status, 400);

  assert.equal((await web.post(`${url}/selection`, { action: 'save', more: ' /srv/x \r\n\r\n/etc' })).status, 303);
  const refused = await web.post(`${url}/selection`, { action: 'save', more: 'relative <path>' });
  assert.equal(refused.status, 400);
  assert.match(await refused.text(), /must start with \/[\s\S]*relative &lt;path&gt;<\/textarea>/);
  assert.equal((await web.post(`${url}/schedule`, fields({ time: 'x' }))).status, 400);
  assert.equal((await web.post(`${url}/schedule`, fields())).status, 303);
  const next = web.scheduler.next(id);
  assert.ok(next > new Date());
  assert.equal(next.toLocaleTimeString('en-GB', { timeZone: 'Europe/London' }), '03:30:00');
  let page = await (await web.get(url)).text();
  assert.ok(page.includes(`Next run: <time datetime="${next.toISOString()}">`));
  assert.match(page, /\/srv\/x\n?/);

  await web.scheduler.job(id).trigger();
  await web.backups.wait(id);
  assert.deepEqual([rows()[0].trigger, rows()[0].state], ['schedule', 'failed']);
  assert.match(rows()[0].error, /Connection refused/);

  assert.equal(web.backups.startBackup(id).error, undefined);
  assert.equal(web.backups.startBackup(id).error, BUSY);
  await web.scheduler.job(id).trigger();
  assert.equal(rows().at(-1).error, SKIPPED);
  await web.backups.wait(id);
  assert.equal(rows().length, 3, 'a refused manual run leaves no row');

  web.stop({ keepData: true });
  web = await startApp({ dataDir: web.dataDir });
  assert.ok(web.scheduler.next(id), 'loaded again at start');
  assert.equal((await web.post(`${url}/schedule`, fields({ enabled: '', time: '' }))).status, 303);
  assert.equal(web.scheduler.next(id), null);
  assert.equal((await web.post(`${url}/schedule`, fields({ frequency: 'monthly', day: '28' }))).status, 303);
  assert.equal(web.scheduler.next(id).toLocaleDateString('en-GB', { timeZone: 'Europe/London', day: 'numeric' }), '28');
  assert.equal((await web.post(`/servers/${id}/delete`)).status, 303);
  assert.equal(web.scheduler.job(id), null);
  assert.equal(web.db.prepare('SELECT COUNT(*) AS n FROM backups').get().n, 0);
  web.stop();
});
