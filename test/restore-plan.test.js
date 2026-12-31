import assert from 'node:assert/strict';
import { test } from 'node:test';
import { isDatabase, planItems, planRestore } from '../src/restore-plan.js';

const ID = 'a'.repeat(64);
const container = (name, image, more = {}) => ({ name, image, running: true, project: null, service: null, ...more });
const composed = (service, image, more = {}) =>
  container(`shop-${service}-1`, image, {
    project: 'shop',
    service,
    workingDir: '/srv/shop',
    configFiles: '/srv/shop/compose.yml,extra.yml',
    ...more,
  });
const manifest = (containers = [], users = []) => ({ server: { machineId: ID }, containers, users });
const live = (more = {}) => ({
  access: 'root',
  machineId: ID,
  docker: true,
  compose: 'v2',
  containers: [],
  users: [],
  ...more,
});
const folder = (path, name = path) => ({ name, path });
const contents = (more = {}) => ({ folders: [], volumes: [], databases: [], ...more });
const kinds = (plan) => plan.steps.map((s) => s.kind);

test('/etc stays beside the running one unless it is the same machine', () => {
  const chosen = contents({ folders: [folder('/srv/a'), folder('/etc'), folder('/etc/nginx', '/srv/link')] });
  const same = planRestore(manifest(), chosen, live());
  assert.equal(same.sameMachine, true);
  assert.deepEqual(kinds(same), ['folders']);
  for (const [was, now] of [
    [manifest(), live({ machineId: 'b'.repeat(64) })],
    [manifest(), live({ machineId: null })],
    [manifest(), null],
    [null, live()],
  ]) {
    const plan = planRestore(was, chosen, now, { side: '/var/restore-1' });
    assert.notEqual(plan.sameMachine, true);
    assert.deepEqual(kinds(plan), ['folders', 'aside']);
    assert.deepEqual(plan.steps[0].folders, [folder('/srv/a')]);
    assert.equal(plan.steps[1].to, '/var/restore-1');
    assert.match(plan.notes.join(' '), /\/var\/restore-1\/etc/);
    assert.equal(planItems(plan).folders.length, 3);
  }
});

test('a compose project: database first, import, then the whole project', () => {
  const was = manifest([
    composed('db', 'postgres:16', { volumes: ['shop_db'] }),
    composed('web', 'registry:5000/nginx:1', { volumes: ['shop_files'] }),
    composed('old', 'mysql:8', { running: false, project: 'stopped', volumes: ['old_db'] }),
  ]);
  const chosen = contents({
    folders: [folder('/srv/shop')],
    volumes: [{ name: 'shop_db', path: '/v/1' }, { name: 'shop_files', path: '/v/2' }, { name: 'old_db', path: '/v/3' }],
    databases: ['postgres:docker:shop-db-1'],
  });
  const plan = planRestore(was, chosen, live());
  assert.deepEqual(kinds(plan), ['folders', 'volume', 'volume', 'compose-db', 'database', 'compose-up', 'check']);
  const [, files, old, up, database, all, check] = plan.steps;
  assert.deepEqual([files.name, files.database, old.name, old.database], ['shop_files', false, 'old_db', true]);
  assert.match(plan.notes.join(' '), /shop_db is not put back: it is covered by the database copy/);
  assert.deepEqual(up.services, ['db']);
  assert.deepEqual(up.files, ['/srv/shop/compose.yml', '/srv/shop/extra.yml']);
  assert.deepEqual([database.project, database.service], ['shop', 'db']);
  assert.equal(all.text, 'Start the project shop.');
  assert.deepEqual(check.containers.map((c) => c.name), ['shop-db-1', 'shop-web-1']);
  assert.deepEqual(plan.problems, []);
  assert.match(
    planRestore(was, contents(), live()).steps.find((s) => s.kind === 'compose-up').text,
    /if its files are on the server/,
  );
});

test('a project with odd names or unknown files is not started', () => {
  for (const more of [{ project: 'a b' }, { service: '-x' }, { workingDir: 'relative' }, { configFiles: null }]) {
    const plan = planRestore(manifest([composed('web', 'nginx', more)]), contents(), live());
    assert.deepEqual(kinds(plan), ['check'], JSON.stringify(more));
    assert.match(plan.notes.join(' '), /cannot be started by the app/);
  }
});

test('containers without compose: by hand, or started again', () => {
  const was = manifest([container('gone', 'redis:7'), container('lost', 'mariadb:11'), container('halt', 'postgres:16')]);
  const chosen = contents({ databases: ['mysql:docker:lost', 'postgres:docker:halt', 'mysql:host'] });
  const plan = planRestore(was, chosen, live({ containers: [{ name: 'halt', running: false }] }));
  assert.match(plan.notes.join(' '), /Start it by hand: gone \(redis:7\)/);
  assert.deepEqual(plan.problems, ['MySQL was not restored. Start the container lost first, then restore the database.']);
  assert.deepEqual(kinds(plan), ['start', 'database', 'database', 'check']);
  assert.equal(plan.steps[0].database, 'postgres');
  assert.deepEqual(planItems(plan).databases, ['postgres:docker:halt', 'mysql:host']);
});

test('without Docker or Compose', () => {
  const was = manifest([composed('db', 'postgres:16')]);
  const chosen = contents({
    folders: [folder('/srv/shop')],
    volumes: [{ name: 'v', path: '/v' }],
    databases: ['postgres:docker:shop-db-1'],
  });
  const none = planRestore(was, chosen, live({ docker: false, compose: null }));
  assert.deepEqual(none.warnings, ['Install Docker first, then check again.']);
  assert.deepEqual(kinds(none), ['folders']);
  assert.equal(none.problems.length, 2);
  const plain = planRestore(was, chosen, live({ compose: null }));
  assert.match(plain.warnings.join(' '), /Docker Compose is not on this server/);
  assert.match(plain.problems.join(' '), /shop was not started/);
  assert.deepEqual(kinds(planRestore(was, chosen, null)), ['folders', 'volume', 'compose-db', 'database', 'compose-up', 'check']);
});

test('users of restored homes that are missing', () => {
  const was = manifest([], [{ name: 'ann', uid: 1001 }, { name: 'bob', uid: 1002 }]);
  const chosen = contents({ folders: [folder('/home/ann/site')] });
  const notes = planRestore(was, chosen, live()).notes.join(' ');
  assert.match(notes, /user ann \(uid 1001\)/);
  assert.doesNotMatch(notes, /bob/);
  const there = live({ users: [{ name: 'ann', uid: 1001 }, { name: 'bob', uid: 1002 }] });
  assert.deepEqual(planRestore(was, contents({ folders: [folder('/home')] }), there).notes, []);
});

test('a backup without a description', () => {
  const chosen = contents({
    folders: [folder('/srv/a')],
    volumes: [{ name: 'v', path: '/v' }],
    databases: ['postgres:docker:pg'],
  });
  const plan = planRestore(null, chosen, live({ containers: [{ name: 'pg', running: true }] }));
  assert.equal(plan.sameMachine, null);
  assert.deepEqual(kinds(plan), ['folders', 'volume', 'database']);
  assert.match(plan.notes[0], /no description/);
});

test('containers that only talk to a database are not one, also in an older backup', () => {
  assert.equal(isDatabase('supabase/postgres:15'), true);
  assert.equal(isDatabase('postgrest/postgrest'), false);
  const was = manifest([composed('db', 'supabase/postgres:15'), composed('meta', 'supabase/postgres-meta:v1'), composed('rest', 'postgrest/postgrest')]);
  const chosen = contents({ databases: ['postgres:docker:shop-db-1', 'postgres:docker:shop-meta-1'] });
  const plan = planRestore(was, chosen, live());
  assert.ok(planItems(plan).databases.includes('postgres:docker:shop-db-1'));
});
