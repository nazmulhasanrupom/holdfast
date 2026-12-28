import assert from 'node:assert/strict';
import { execFile, execFileSync, spawn, spawnSync } from 'node:child_process';
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { Readable } from 'node:stream';
import { after, before, describe, test } from 'node:test';
import { promisify } from 'node:util';
import { gunzipSync, gzipSync } from 'node:zlib';
import { backupScript, newBackupMarker } from '../src/backup-script.js';
import { DAMAGED, NOT_BACKUP, inspectArchive } from '../src/inspect.js';
import { dockerMissing } from './fixtures/sshd/container.js';
import { described, header, tar, tarGz } from './fixtures/tar.js';

const exec = promisify(execFile);
const NAME = 'web-server_2026-03-04_05-06-07.tar.gz';
const inspect = (buffer, options = { fileName: NAME }) => inspectArchive(Readable.from([buffer]), options);

/** The same bytes in small pieces, as a network would give them. */
const inPieces = (buffer) =>
  Readable.from(Array.from({ length: Math.ceil(buffer.length / 37) }, (_, i) => buffer.subarray(i * 37, i * 37 + 37)));

test('an archive without a description is read by its names and its file name', async () => {
  const long = `./srv/long/${'d'.repeat(150)}/`;
  const archive = tarGz([
    'databases/',
    'databases/mysql-host.sql',
    'databases/postgres-host.sql',
    'databases/mysql-docker-shop.db_1.sql',
    'databases/postgres-docker-pg.sql',
    './var/lib/docker/volumes/smtest_data/_data/',
    './var/lib/docker/volumes/smtest_data/_data/a',
    './srv/data/',
    { name: './srv/data/f', data: 'x'.repeat(2000) },
    './srv/data/sub/',
    './srv/linked',
    './etc/',
    // A long name in the GNU way, and in the pax way.
    { name: '././@LongLink', type: 'L', data: `${long}\0` },
    { name: long.slice(0, 100), type: '5' },
    { name: 'pax', type: 'x', data: '23 path=./opt/from-pax\n' },
    { name: './opt/short', type: '5' },
    { name: 'b/', prefix: './home/a', type: '5' },
  ]);
  const result = await inspectArchive(inPieces(archive), { fileName: NAME.replace('.tar', ' (1).tar') });
  assert.equal(result.manifest, null);
  assert.equal(result.complete, true);
  assert.equal(result.serverName, 'web-server');
  assert.equal(new Date(result.createdAt).toISOString(), '2026-03-04T05:06:07.000Z');
  assert.deepEqual(result.contents.databases, ['mysql:host', 'postgres:host', 'mysql:docker:shop.db_1', 'postgres:docker:pg']);
  assert.deepEqual(result.contents.volumes, [{ name: 'smtest_data', path: '/var/lib/docker/volumes/smtest_data/_data' }]);
  const folders = result.contents.folders.map((f) => f.path);
  assert.equal(folders[0], '/etc', 'known folders come first');
  assert.deepEqual(folders.slice(1).sort(), ['/home/a/b', '/opt/from-pax', '/srv/data', '/srv/linked', long.slice(1, -1)].sort());
});

test('a description at the start is enough, and full reads to the end', async () => {
  const archive = described({ head: { server: { name: 'Web 1', host: 'a.example', port: 22, username: 'root' } } });
  const quick = await inspect(archive);
  assert.equal(quick.complete, false);
  assert.equal(quick.serverName, 'Web 1');
  assert.deepEqual(quick.contents.folders, [{ name: '/srv/data', path: '/srv/data' }]);
  assert.equal((await inspect(archive, { full: true })).complete, true);
  // The start of a longer file, as a range of a download gives it.
  const big = described({ files: [{ name: './srv/data/noise', data: randomBytes(600_000) }] });
  assert.equal((await inspect(big.subarray(0, 256 * 1024), { head: true })).manifest.server.hostname, 'box');
  await assert.rejects(inspect(big.subarray(0, 256 * 1024), { full: true }), { message: DAMAGED });
  assert.equal((await inspect(tarGz(['./srv/']), { head: true, fileName: 'x' })).manifest, null);
});

test('damaged, cut off and foreign files are refused', async () => {
  const good = tarGz(['./srv/data/', { name: './srv/data/f', data: randomBytes(5000) }]);
  const flipped = Buffer.from(good);
  flipped[flipped.length - 8] ^= 1;
  const badHeader = tar(['./srv/', './etc/']);
  badHeader[512 + 10] ^= 1;
  for (const [what, buffer, message, options] of [
    ['not gzip', randomBytes(4000), NOT_BACKUP],
    ['empty', Buffer.alloc(0), /Holdfast backup|damaged/],
    ['gzip but not tar', gzipSync(randomBytes(4000)), NOT_BACKUP],
    ['cut off', good.subarray(0, good.length - 100), DAMAGED],
    ['no end mark', gzipSync(tar(['./srv/']).subarray(0, 512)), DAMAGED],
    ['wrong check sum', flipped, DAMAGED],
    ['wrong header', gzipSync(badHeader), DAMAGED],
    ['another name', good, NOT_BACKUP, { fileName: 'holiday.tar.gz' }],
    ['nothing in it', tarGz([]), NOT_BACKUP],
  ]) {
    await assert.rejects(inspect(buffer, options), (error) => {
      assert.match(error.message, message instanceof RegExp ? message : new RegExp(message.replace(/\./g, '\\.')), what);
      return true;
    });
  }
});

test('hostile archives cannot use up memory or slip in wrong values', async () => {
  const before = process.memoryUsage().arrayBuffers;
  const refused = (buffer) => assert.rejects(inspect(buffer), /Holdfast backup|damaged/);
  await refused(tarGz([{ name: '././@LongLink', type: 'L', data: 'a'.repeat(200_000) }, './srv/']));
  await refused(tarGz([{ name: 'pax', type: 'x', data: 'a'.repeat(3 * 1024 * 1024) }, './srv/']));
  await refused(gzipSync(Buffer.concat([header({ name: './srv/x', size: 2 ** 60 }), Buffer.alloc(1024)])));
  await refused(gzipSync(Buffer.concat([header({ name: './srv/x', size: 2 ** 40 }), Buffer.alloc(1024)])));
  await refused(gzipSync(Buffer.concat([header({ name: 'server-manager/manifest.json', size: 2 ** 33 }), Buffer.alloc(1024)])));
  await refused(tarGz([{ name: 'server-manager/manifest.json', data: ' '.repeat(5 * 1024 * 1024) }]));
  assert.ok(process.memoryUsage().arrayBuffers - before < 100 * 1024 * 1024);

  const wrong = described({
    head: { backupId: 'x', createdAt: 1e99, server: { name: ['a'], host: 'h'.repeat(300), port: 'ssh', username: 7 } },
    facts: ['not a hash', 'a\nb', ''],
    items: [
      ['f', '/a/../etc', '/etc'],
      ['f', 'relative', '/x'],
      ['f', '/ok<script>', '/ok<script>'],
      ['v', 'bad"name', '/x'],
      ['d', 'mysql:docker:x;rm', '-'],
      ['d', 'mysql:host', '-'],
      ['z', 'a', 'b'],
    ],
    containers: 'not json\n[1]\n{"name":"/a b"}\n{"name":"/web","image":5,"running":"yes","project":{}}\n',
    users: 'root:0\nok:1000\nbig:70000\nbad line\n',
  });
  const { manifest, createdAt, serverName } = await inspect(wrong);
  assert.equal(manifest.backupId, null);
  assert.deepEqual(manifest.server, { name: null, host: null, port: null, username: null, os: null, hostname: null, machineId: null });
  assert.deepEqual(manifest.contents, { folders: [{ name: '/ok<script>', path: '/ok<script>' }], volumes: [], databases: ['mysql:host'] });
  assert.deepEqual(manifest.containers, [
    { name: 'web', image: null, running: false, project: null, service: null, workingDir: null, configFiles: null },
  ]);
  assert.deepEqual(manifest.users, [{ name: 'ok', uid: 1000 }]);
  // The file name fills in what the description gets wrong.
  assert.equal(serverName, 'web-server');
  assert.equal(new Date(createdAt).getUTCFullYear(), 2026);

  // A description of something else is not ours: the names are read instead.
  const other = await inspect(described({ head: { app: 'other' } }));
  assert.equal(other.manifest, null);
  assert.deepEqual(other.contents.folders.map((f) => f.path), ['/srv/data']);
});

describe('what a backup script writes', { skip: dockerMissing }, () => {
  const tag = randomBytes(4).toString('hex');
  const app = `smtest-described-${tag}`;
  const helper = `smtest-describer-${tag}`;
  let scratch;
  const secret = `smtest-secret-${randomBytes(12).toString('hex')}`;
  const remove = () => spawnSync('docker', ['rm', '-f', '-v', app, helper], { timeout: 60_000 });

  before(async () => {
    scratch = mkdtempSync(path.join(tmpdir(), 'sm-inspect-'));
    process.on('exit', remove);
    const labels = { project: 'smproj', service: 'web', 'project.working_dir': '/srv/sm proj', 'project.config_files': '/srv/sm proj/compose.yml' };
    await exec('docker', [
      'run', '-d', '--name', app, '-e', `SMTEST_PASSWORD=${secret}`,
      ...Object.entries(labels).flatMap(([key, value]) => ['--label', `com.docker.compose.${key}=${value}`]),
      'alpine:3', 'sleep', '600',
    ]);
    await exec('docker', ['run', '-d', '--name', helper, '-v', '/var/run/docker.sock:/var/run/docker.sock', 'docker:cli', 'sleep', '600']);
    await exec('docker', ['exec', helper, 'sh', '-c',
      `echo smtestmachine > /etc/machine-id && adduser -D -u 1234 smuser && mkdir -p '/srv/a\tb' && echo x > '/srv/a\tb/f'`]);
  });

  after(() => {
    remove();
    process.removeListener('exit', remove);
    rmSync(scratch, { recursive: true, force: true });
  });

  function archive(command, selection, manifest) {
    const marker = newBackupMarker();
    return new Promise((resolve, reject) => {
      const child = spawn(command[0], [...command.slice(1), 'sh', '-c', backupScript(selection, marker, { manifest })]);
      const out = [];
      let log = '';
      child.stdout.on('data', (chunk) => out.push(chunk));
      child.stderr.on('data', (chunk) => (log += chunk));
      child.on('error', reject);
      child.on('close', () => (log.includes(`${marker} complete`) ? resolve(Buffer.concat(out)) : reject(new Error(log))));
    });
  }

  async function check(command, folder, machineId) {
    const manifest = { format: 1, app: 'server-manager', backupId: randomUUID(), createdAt: new Date().toISOString(), server: { name: "it's", host: 'h', port: 22, username: 'root' } };
    const made = await archive(command, { folders: [folder] }, manifest);
    const file = path.join(scratch, `${machineId.slice(0, 8)}.tar.gz`);
    writeFileSync(file, made);
    const members = execFileSync('tar', ['--quoting-style=literal', '-tzf', file], { encoding: 'utf8' }).split('\n');
    assert.equal(members[0], 'server-manager/manifest.json');
    assert.deepEqual(members.slice(0, 5).map((m) => m.split('/')[0]), Array(5).fill('server-manager'));
    assert.ok(!members.slice(5).some((m) => m.startsWith('server-manager/')));
    assert.ok(!gunzipSync(made).includes(secret), 'no environment variable');

    const result = (await inspectArchive(Readable.from([made]), { full: true })).manifest;
    assert.equal(result.backupId, manifest.backupId);
    assert.equal(result.server.name, "it's");
    assert.equal(result.server.machineId, machineId);
    assert.ok(result.server.hostname);
    assert.deepEqual(result.contents.folders, [{ name: folder, path: folder }]);
    assert.deepEqual(result.containers.find((c) => c.name === app), {
      name: app,
      image: 'alpine:3',
      running: true,
      project: 'smproj',
      service: 'web',
      workingDir: '/srv/sm proj',
      configFiles: '/srv/sm proj/compose.yml',
    });
    assert.ok(result.users.every((u) => u.uid >= 1000 && u.uid <= 65533));
    return result;
  }

  const hashOf = (id) => createHash('sha256').update(`server-manager:${id}`).digest('hex');

  test('with GNU tar the description is first and holds no secret', async (t) => {
    const version = spawnSync('tar', ['--version'], { encoding: 'utf8' }).stdout;
    if (!/GNU tar/.test(version)) return t.skip('This machine has no GNU tar.');
    const folder = path.join(scratch, 'a\tb');
    mkdirSync(folder);
    writeFileSync(path.join(folder, 'f'), 'x');
    let id = '';
    try {
      id = readFileSync('/etc/machine-id', 'utf8').trim();
    } catch {
      return t.skip('This machine has no machine id.');
    }
    await check(['env'], folder, hashOf(id));
  });

  test('with BusyBox tar the same', async () => {
    const result = await check(['docker', 'exec', '-i', helper], '/srv/a\tb', hashOf('smtestmachine'));
    assert.deepEqual(result.users.find((u) => u.name === 'smuser'), { name: 'smuser', uid: 1234 });
  });
});
