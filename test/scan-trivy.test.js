import assert from 'node:assert/strict';
import { execFile, spawnSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { chmodSync, existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { after, before, describe, test } from 'node:test';
import { setTimeout as sleep } from 'node:timers/promises';
import { promisify } from 'node:util';
import { startScanner } from '../scanner/server.js';
import { FILE_PATH, LOCK_FILES, UPLOAD_LIMITS } from '../scanner/trivy.js';
import { loadCrypto } from '../src/crypto.js';
import { openDb } from '../src/db.js';
import { trivyAdapter } from '../src/scan/adapters.js';
import { createScannerClient } from '../src/scan/client.js';
import { createScans } from '../src/scan/engine.js';
import * as packages from '../src/scan/host-packages.js';
import { compareVersions, parseTrivy, updateCommand } from '../src/scan/parse-trivy.js';
import { score } from '../src/scan/score.js';
import { connect } from '../src/ssh.js';
import { dockerMissing, startSshd } from './fixtures/sshd/container.js';

const exec = promisify(execFile);
const ROOT = path.join(import.meta.dirname, '..');
const work = mkdtempSync(path.join(tmpdir(), 'sm-trivy-'));
after(() => rmSync(work, { recursive: true, force: true }));

// Trivy's own JSON for an old Debian, an old Alpine image and old lock files, cut down to a few holes.
const SAMPLE = readFileSync(path.join(import.meta.dirname, 'fixtures/scan/trivy-old.json'), 'utf8');
const SOURCES = {
  'os/0': { kind: 'host' },
  'os/1': { kind: 'container', names: ['web'], image: 'shop:1' },
  'apps/0': { kind: 'app', folder: '/var/www/shop', names: null },
  'apps/1': { kind: 'app', folder: "/srv/my api's", names: null },
  'apps/2': { kind: 'app', folder: '/opt/x', names: null },
  'apps/3': { kind: 'app', folder: '/app', names: ['web'] },
};

test('the parser: one finding per severity for a system, one per package for apps', () => {
  const { findings, broken, failed, updatedAt } = parseTrivy(SAMPLE, { sources: SOURCES, where: 'box.test' });
  assert.deepEqual([broken, failed], [false, []]);
  assert.match(updatedAt, /^\d{4}-/);
  const by = (key) => findings.find((f) => f.dedupe_key === key);
  const system = by('trivy:host:os:critical');
  assert.equal(system.severity, 'critical');
  assert.equal(system.where_at, 'box.test');
  assert.equal(system.fix.split('\n')[0], 'sudo apt-get update && sudo apt-get install --only-upgrade apache2 libssl1.1 openssl');
  assert.match(system.evidence, /^openssl 1\.1\.1k-1 -> .*: CVE-.* and \d+ more$/m);
  assert.ok(system.cve.length <= 100);
  // Without a fix nothing is more than information.
  assert.equal(by('trivy:host:os:info').severity, 'info');
  assert.equal(by('trivy:host:eol').severity, 'medium');
  const container = by('trivy:ct:web:os:critical');
  assert.equal(container.where_at, 'container web (shop:1)');
  assert.match(container.fix, /rebuild/);
  const next = by('trivy:host:app:/var/www/shop:next');
  assert.equal(next.severity, 'critical');
  assert.match(next.fix, /^cd '\/var\/www\/shop' && npm install next@15\.\d+\.\d+$/m);
  assert.match(by("trivy:host:app:/srv/my api's:django").fix, /^cd '\/srv\/my api'\\''s' && pip install 'django==4\./);
  assert.match(by('trivy:ct:web:app:/app:axios').fix, /rebuild the image/);
  for (const name of ['rack', 'jinja2', 'minimist']) assert.ok(findings.some((f) => f.title.startsWith(`${name} `)), name);
  assert.equal(new Set(findings.map((f) => f.dedupe_key)).size, findings.length);
  assert.ok(findings.length < 25, `${findings.length} findings`);
  // Critical ones with a fix bring the grade down to F.
  assert.equal(score(findings).grade, 'F');
  assert.equal(score([next]).grade, 'D');
  assert.equal(score(findings.filter((f) => f.severity === 'info')).grade, 'A');
});

test('the parser takes broken and hostile input', () => {
  for (const input of ['', '{', 'null', '[]', '{"sources":1}', undefined, ' '.repeat(21 * 1024 * 1024)]) {
    assert.deepEqual(parseTrivy(input, { sources: SOURCES }).findings, []);
  }
  const report = (vulnerabilities, extra = {}) => ({
    Metadata: { OS: { Family: 'debian', Name: '12' } },
    Results: [{ Target: '0/package-lock.json', Class: 'os-pkgs', Type: 'npm', Vulnerabilities: vulnerabilities }],
    ...extra,
  });
  const hole = { VulnerabilityID: 'CVE-1', PkgName: 'a; rm -rf /', InstalledVersion: '1', FixedVersion: '2; id', Severity: 'WORST' };
  const out = parseTrivy(
    JSON.stringify({ sources: [null, { id: '__proto__' }, { id: 'os/7', report: report([hole]) }, { id: 'os/0', report: report([hole, null, 5, {}]) }] }),
    { sources: SOURCES, where: 'x' },
  );
  assert.equal(out.broken, true);
  assert.equal(out.findings.length, 1);
  assert.equal(out.findings[0].severity, 'low');
  assert.doesNotMatch(out.findings[0].fix, /rm -rf|; id/);
  const app = parseTrivy(
    JSON.stringify({ sources: [{ id: 'apps', report: { Results: [{ Target: '0/package-lock.json', Class: 'lang-pkgs', Type: 'npm', Vulnerabilities: [hole] }, { Target: '999/x', Class: 'lang-pkgs' }] } }] }),
    { sources: SOURCES },
  );
  assert.equal(app.findings.length, 1);
  assert.doesNotMatch(app.findings[0].fix, /rm -rf/);
});

test('what was left out is read from the notes of the script', () => {
  const mark = 'holdfast-test';
  const output = ['note big /var/www/a b/yarn.lock', 'note apps 7', 'note containers 64', 'note find', 'done']
    .map((line) => `\n${mark} ${line}`)
    .join('');
  const read = packages.readParts(Buffer.from(`${output}\n`), mark);
  assert.deepEqual([...read.notes].filter((note) => note !== 'system'), ['big', 'apps', 'containers', 'find']);
  assert.deepEqual([...read.left.big], ['/var/www/a b/yarn.lock']);
  assert.deepEqual([read.left.apps, read.left.containers], [7, 64]);
  // The search for lock files has a time limit and leaves out the folders of data.
  assert.match(packages.collectScript({ mark, seconds: 60 }), /T="timeout 60"[\s\S]*-name 'uploads'[\s\S]*-prune/);
});

test('versions and update commands', () => {
  assert.ok(compareVersions('1.10.0', '1.9.0') > 0);
  assert.ok(compareVersions('v0.1.0', '0.17.0') < 0);
  assert.ok(compareVersions('1.1.1w-0+deb11u1', '1.1.1k-1') > 0);
  assert.equal(updateCommand('alpine', ['openssl']), 'sudo apk update && sudo apk add --upgrade openssl');
  assert.equal(updateCommand('rocky', ['openssl', '-y']), 'sudo dnf upgrade openssl');
  assert.equal(updateCommand('debian', Array(900).fill('libsomething')), 'sudo apt-get update && sudo apt-get upgrade');
});

test('the scanner and the app agree on the names and the sizes', () => {
  assert.deepEqual(packages.LOCK_FILES, LOCK_FILES);
  assert.equal(packages.LIMITS.bytes, UPLOAD_LIMITS.bytes);
});

// Stands in for Trivy: it notes how it was called, fails downloads when told to, and lists what it saw.
function fakeTrivy() {
  const log = path.join(work, 'calls.log');
  const offline = path.join(work, 'offline');
  const file = path.join(work, 'trivy.cjs');
  writeFileSync(
    file,
    `#!${process.execPath}
const fs = require('node:fs');
const path = require('node:path');
const args = process.argv.slice(2);
const after = (name) => args[args.indexOf(name) + 1];
fs.appendFileSync(${JSON.stringify(log)}, JSON.stringify(args) + '\\n');
if (args[0] === 'image') {
  if (fs.existsSync(${JSON.stringify(offline)})) { console.error('no network'); process.exit(1); }
  fs.mkdirSync(path.join(after('--cache-dir'), 'db'), { recursive: true });
  const now = new Date().toISOString();
  fs.writeFileSync(path.join(after('--cache-dir'), 'db/metadata.json'), JSON.stringify({ UpdatedAt: now, DownloadedAt: now }));
} else {
  const root = args.at(-1);
  const seen = fs.readdirSync(root, { recursive: true }).filter((f) => fs.statSync(path.join(root, f)).isFile());
  fs.writeFileSync(after('--output'), JSON.stringify({ Results: seen.sort().map((Target) => ({ Target })) }));
}
`,
  );
  chmodSync(file, 0o755);
  return { file, offline, calls: () => readFileSync(log, 'utf8').trim().split('\n').map((l) => JSON.parse(l)) };
}

const frame = (name, content, size = Buffer.byteLength(content)) => `${JSON.stringify({ path: name, size })}\n${content}`;

test('the scanner: only known names are written, the old database is kept, a scan downloads nothing', async (t) => {
  const trivy = fakeTrivy();
  const volume = mkdtempSync(path.join(work, 'volume-'));
  const tmpRoot = mkdtempSync(path.join(work, 'jobs-'));
  const tokenFile = path.join(work, 'token');
  const scanner = await startScanner({
    port: 0,
    host: '127.0.0.1',
    tokenFile,
    tmpRoot,
    trivy: { dir: volume, command: trivy.file },
    uploadLimits: { bytes: 1000 },
  });
  t.after(() => scanner.close());
  const url = `http://127.0.0.1:${scanner.port}`;
  const client = createScannerClient({ url, tokenFile, pollMs: 50 });
  const database = async () => JSON.parse((await client.trivyDatabase({})).output);

  writeFileSync(trivy.offline, '');
  assert.deepEqual(await database(), { present: false, updatedAt: null, error: 'no network' });
  assert.equal(trivy.calls().length, 2, 'the repository and its mirror were tried');
  assert.match(String(trivy.calls()[0]), /ghcr\.io\/aquasecurity/);
  assert.match(String(trivy.calls()[1]), /mirror\.gcr\.io/);
  rmSync(trivy.offline);
  const fresh = await database();
  assert.equal(fresh.present, true);
  // Fresh: nothing is downloaded again.
  const calls = trivy.calls().length;
  assert.deepEqual(await database(), fresh);
  assert.equal(trivy.calls().length, calls);
  // Old, and the download fails: the old copy stays in use.
  const meta = path.join(volume, 'current/db/metadata.json');
  writeFileSync(meta, JSON.stringify({ UpdatedAt: '2020-01-01T00:00:00Z', DownloadedAt: '2020-01-01T00:00:00Z' }));
  writeFileSync(trivy.offline, '');
  assert.deepEqual(await database(), { present: true, updatedAt: '2020-01-01T00:00:00Z', error: 'no network' });
  assert.ok(existsSync(meta));
  assert.equal(readdirSync(volume).length, 2, 'only the database and its link');

  const before = trivy.calls().length;
  const scan = await client.trivyScan(
    ['os/0/etc/os-release', 'os/0/var/lib/dpkg/status', 'apps/2/yarn.lock'].map((p) => ({ path: p, data: Buffer.from('x\n{"a"') })),
    {},
  );
  const out = JSON.parse(scan.output);
  assert.equal(scan.code, 0);
  assert.deepEqual(out.sources.map((s) => [s.id, s.report.Results.map((r) => r.Target)]), [
    ['os/0', ['etc/os-release', 'var/lib/dpkg/status']],
    ['apps', ['2/yarn.lock']],
  ]);
  for (const call of trivy.calls().slice(before)) {
    assert.ok(['rootfs', 'fs'].includes(call[0]), call[0]);
    assert.ok(call.includes('--skip-db-update') && call.includes('--skip-java-db-update') && call.includes('--offline-scan'));
    assert.equal(call[call.indexOf('--scanners') + 1], 'vuln');
  }

  const send = async (body, auth = `Bearer ${readFileSync(tokenFile, 'utf8')}`) =>
    (await fetch(`${url}/trivy/scan`, { method: 'POST', headers: { authorization: auth }, body })).status;
  const bad = [
    '../x', '/etc/os-release', 'os/0/../../x', 'os/0//etc/os-release', 'os/0/etc/shadow', 'os/0/etc/os-release/..',
    'os/x/etc/os-release', 'apps/0/.env', 'apps/0/a/package-lock.json', 'apps/../package-lock.json', 'etc/os-release',
    'os/0/var/lib/dpkg/status.d/..', 'os/0/var/lib/dpkg/status.d/.hidden', 'apps/0/package-lock.json\0',
  ];
  for (const name of bad) assert.equal(await send(frame(name, 'x')), 400, JSON.stringify(name));
  const good = frame('apps/0/go.mod', 'x');
  for (const body of ['', 'no header', '{"path":1}\n', good + good, frame('apps/0/go.mod', 'x', 5), frame('apps/0/go.mod', 'x', -1), frame('apps/0/go.mod', 'xy', 1)]) {
    assert.equal(await send(body), 400, JSON.stringify(body));
  }
  assert.equal(await send(good + frame('apps/1/go.mod', 'x'.repeat(1000))), 413);
  assert.equal(await send(frame('apps/0/go.mod', 'x'.repeat(2_000_000))), 413);
  assert.equal(await send(good, 'Bearer wrong'), 401);
  // The other requests keep their small limit, and cannot start these tools.
  const jobs = await fetch(`${url}/jobs`, {
    method: 'POST',
    headers: { authorization: `Bearer ${readFileSync(tokenFile, 'utf8')}` },
    body: JSON.stringify({ tool: 'trivy', target: { host: 'a.test', ip: '10.0.0.1', port: 1, scheme: null }, rate: 5 }),
  });
  assert.equal(jobs.status, 400);
  assert.ok(FILE_PATH.test('os/30/var/lib/dpkg/status.d/base-files.md5sums'));
  await sleep(100);
  assert.deepEqual(readdirSync(tmpRoot), [], 'a job folder stayed');
});

describe('a real server and the real Trivy', { skip: dockerMissing }, () => {
  const name = `smtest-trivy-${randomBytes(4).toString('hex')}`;
  const scannerName = `${name}-scanner`;
  const PASSWORDS = { root: 'smtest-root-pw', plain: 'smtest-plain-pw' };
  const SECRET = 'smtest-very-secret-value';
  let server;
  let client;
  let database;
  let image;

  const docker = async (...args) => (await exec('docker', args, { cwd: ROOT, timeout: 540_000 })).stdout.trim();
  const cleanup = () => {
    for (const args of [['rm', '-f', scannerName], ['network', 'rm', name], ['volume', 'rm', '-f', name]]) {
      spawnSync('docker', args, { timeout: 60_000 });
    }
  };
  process.on('exit', cleanup);

  const lock = (deps) =>
    JSON.stringify({
      name: 'a',
      lockfileVersion: 3,
      packages: { '': { dependencies: deps }, ...Object.fromEntries(Object.entries(deps).map(([k, version]) => [`node_modules/${k}`, { version }])) },
    });
  const DPKG = ['openssl 1.1.1k-1', 'apache2 2.4.48-3.1']
    .map((p) => p.split(' '))
    .map(([p, v]) => `Package: ${p}\nStatus: install ok installed\nArchitecture: amd64\nVersion: ${v}\n\n`)
    .join('');
  // Answers like the docker command, from a folder that stands for the running containers.
  const FAKE_DOCKER = `#!/bin/sh
case "$1" in
  ps) printf 'c1\\nc2\\n' ;;
  inspect)
    case "$3" in
      *WorkingDir*) echo /code ;;
      *) echo "sha256:one /shop-$4 shop:1" ;;
    esac ;;
  cp)
    [ "$3" = - ] || exit 1
    f="/smtest-container\${2#*:}"
    [ -e "$f" ] || [ -L "$f" ] || exit 1
    tar -C "$(dirname "$f")" -cf - "$(basename "$f")" ;;
esac
`;
  const FILES = {
    '/usr/lib/os-release': 'PRETTY_NAME="Debian GNU/Linux 11 (bullseye)"\nID=debian\nVERSION_ID="11"\n',
    '/etc/debian_version': '11.0\n',
    '/var/lib/dpkg/status': DPKG,
    '/var/www/shop/package-lock.json': lock({ lodash: '4.17.15', next: '14.1.0' }),
    '/var/www/shop/.env': `DB_PASSWORD=${SECRET}\n`,
    '/var/www/shop/node_modules/x/package-lock.json': lock({ x: '1.0.0' }),
    '/srv/my api/requirements.txt': 'django==2.2.0\n',
    '/home/plain/site/composer.lock': '{"packages":[{"name":"guzzlehttp/guzzle","version":"6.5.0"}]}',
    '/usr/local/bin/docker': FAKE_DOCKER,
    '/smtest-container/etc/os-release': 'ID=alpine\nVERSION_ID=3.14.0\n',
    '/smtest-container/etc/alpine-release': '3.14.0\n',
    '/smtest-container/lib/apk/db/installed': 'P:openssl\nV:1.1.1k-r0\nA:x86_64\no:openssl\n\n',
    '/smtest-container/code/package-lock.json': lock({ axios: '0.21.0' }),
    '/smtest-container/code/.env': `API_KEY=${SECRET}\n`,
  };

  before(async () => {
    const build = docker('build', '-q', '-t', 'smtest-scanner', 'scanner');
    const write = Object.entries(FILES).map(
      ([file, content]) => `mkdir -p '${path.dirname(file)}' && echo ${Buffer.from(content).toString('base64')} | base64 -d > '${file}'`,
    );
    write.push(
      'chmod 755 /usr/local/bin/docker',
      // Links that point at the secret file: they must not be followed.
      'mkdir -p /var/www/evil /smtest-container/app',
      'ln -s ../shop/.env /var/www/evil/package-lock.json',
      'ln -s ../code/.env /smtest-container/app/package-lock.json',
    );
    server = await startSshd([], { tag: 'smtest-sshd-old', run: write.join(' && ') });
    await build;

    const compose = JSON.parse(await docker('compose', '-f', 'docker-compose.yml', 'config', '--format', 'json'));
    const s = compose.services.scanner;
    assert.ok(s.volumes.some((v) => v.source === 'server-manager-trivy' && v.target === '/trivy'));
    await docker('network', 'create', name);
    // As compose runs it, with a volume of the test's own.
    await docker(
      'run', '-d', '--name', scannerName, '--network', name, '-p', '127.0.0.1::8090', '-v', `${name}:/trivy`,
      '--read-only', '--init',
      ...s.cap_drop.flatMap((cap) => ['--cap-drop', cap]),
      ...s.security_opt.flatMap((option) => ['--security-opt', option]),
      ...s.tmpfs.flatMap((mount) => ['--tmpfs', mount]),
      '--tmpfs', '/shared:uid=1000,mode=0700',
      '--memory', String(s.mem_limit), '--pids-limit', String(s.pids_limit),
      'smtest-scanner',
    );
    const port = (await docker('port', scannerName, '8090/tcp')).split('\n')[0].split(':').at(-1);
    const tokenFile = path.join(work, 'real-token');
    for (let i = 0; ; i += 1) {
      try {
        writeFileSync(tokenFile, await docker('exec', scannerName, 'cat', '/shared/token'));
        if ((await fetch(`http://127.0.0.1:${port}/healthz`)).ok) break;
      } catch (error) {
        if (i > 100) throw error;
      }
      await sleep(200);
    }
    client = createScannerClient({ url: `http://127.0.0.1:${port}`, tokenFile, pollMs: 500 });
    // The one real download. Without a network this fails here, with the reason.
    const result = await client.trivyDatabase({ limitMs: 9 * 60_000 });
    database = result.output ? JSON.parse(result.output) : { present: false, error: result.stderr || 'timed out' };
    assert.ok(database.present, `The vulnerability database could not be downloaded (this test needs the network): ${database.error}`);
    image = await docker('image', 'inspect', '-f', '{{.Size}}', 'smtest-scanner');
  });

  after(() => {
    server?.remove();
    cleanup();
    process.removeListener('exit', cleanup);
  });

  const open = async (user) => {
    const row = { host: '127.0.0.1', port: server.port, username: user, auth_type: 'password', secret_enc: 'x', host_key: null };
    const conn = await connect(row, { crypto: { decrypt: () => JSON.stringify({ password: PASSWORDS[user] }) } });
    return { conn, server: row };
  };

  async function collect(user, options) {
    const { conn, server: row } = await open(user);
    try {
      return await packages.collectPackages(conn, row, options);
    } finally {
      conn.end();
    }
  }

  const list = async () => {
    await sleep(500);
    const out = await server.inside(
      "find / \\( -path /proc -o -path /sys -o -path /dev -o -path /run -o -path /var/log -o -path /tmp \\) -prune -o -printf '%p|%s %m %T@\\n'",
    );
    return out.split('\n').sort();
  };

  test('only the listed files are read, no secret file, and nothing on the server changes', async () => {
    const secrets = "'/var/www/shop/.env' /smtest-container/code/.env";
    await server.inside(`touch -a -d '2001-01-01' ${secrets} /etc/issue`);
    const atimes = () => server.inside(`stat -c %X ${secrets}`);
    const untouched = await atimes();
    // Reading does move the time of a file here, so an unmoved time means it was not read.
    await server.inside('cat /etc/issue');
    const tells = (await server.inside('stat -c %Y /etc/issue; stat -c %X /etc/issue')).split('\n');
    const before = await list();

    for (const user of ['root', 'plain']) {
      const read = await collect(user);
      assert.deepEqual(
        read.files.map((f) => f.path).sort(),
        [
          'apps/0/package-lock.json',
          'apps/1/requirements.txt',
          'apps/2/composer.lock',
          'apps/3/package-lock.json',
          'os/0/etc/debian_version',
          'os/0/usr/lib/os-release',
          'os/0/var/lib/dpkg/status',
          'os/1/etc/alpine-release',
          'os/1/etc/os-release',
          'os/1/lib/apk/db/installed',
        ],
        user,
      );
      assert.ok(read.files.every((f) => !f.data.includes(SECRET)), user);
      assert.equal(String(read.files.find((f) => f.path === 'os/0/var/lib/dpkg/status').data), DPKG);
      assert.deepEqual(read.sources['os/1'], { kind: 'container', names: ['shop-c1', 'shop-c2'], image: 'shop:1' });
      const folders = Object.values(read.sources).filter((s) => s.kind === 'app').map((s) => s.folder);
      assert.ok(folders.includes('/var/www/shop') && folders.includes('/srv/my api') && folders.includes('/code'), String(folders));
      assert.equal(read.root, user === 'root');
    }
    if (Number(tells[1]) > Number(tells[0]) - 1) assert.equal(await atimes(), untouched, 'a secret file was read');
    assert.deepEqual(await list(), before);

    // Too much, and too slow: what fits is kept, and it says so.
    const small = await collect('root', { limits: { ...packages.LIMITS, bytes: 250 } });
    assert.ok(small.notes.has('cut'));
    assert.ok(small.files.reduce((sum, f) => sum + f.data.length, 0) <= 250);
    const few = await collect('root', { limits: { ...packages.LIMITS, apps: 1, containers: 1 } });
    assert.ok(few.notes.has('apps') && few.notes.has('containers'), String([...few.notes]));
    assert.ok(few.left.apps >= 1 && few.left.containers >= 2);
    const tiny = await collect('root', { limits: { ...packages.LIMITS, appBytes: 1 } });
    assert.ok(tiny.notes.has('big') && [...tiny.left.big].some((file) => file.startsWith('/var/www/shop/')), String([...tiny.left.big]));
    const stopped = new AbortController();
    stopped.abort();
    await assert.rejects(collect('root', { signal: stopped.signal }), { name: 'AbortError' });
  });

  test('through the engine: old system, old image and old lock files are found', async (t) => {
    const dataDir = mkdtempSync(path.join(work, 'data-'));
    const db = openDb(dataDir);
    const crypto = loadCrypto(dataDir);
    const scans = createScans({ db, crypto, scanner: client, scanOptions: { adapters: [trivyAdapter] } });
    t.after(() => {
      scans.close();
      db.close();
    });
    const ip = await docker(
      'inspect', '-f', '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}',
      await docker('ps', '-q', '--filter', `publish=${server.port}`),
    );
    const serverId = Number(
      db
        .prepare(
          `INSERT INTO servers (name, host, port, username, auth_type, secret_enc, created_at)
           VALUES ('box', ?, 22, 'root', 'password', ?, 0)`,
        )
        .run(ip, crypto.encrypt(JSON.stringify({ password: PASSWORDS.root }))).lastInsertRowid,
    );
    const { id } = await scans.startScan(await scans.saveTarget({ serverId, options: { groups: ['cve'] } }));
    await scans.wait(id);
    const tool = db.prepare('SELECT * FROM scan_tools WHERE scan_id = ?').get(id);
    assert.deepEqual([tool.state, tool.error], ['done', null]);
    assert.match(tool.summary, /^\d+ findings\. Checked: the system, 1 container image, 4 app folders\. List of known holes from \d{4}-/);
    const found = db.prepare('SELECT * FROM findings WHERE scan_id = ?').all(id);
    const by = (key) => found.find((f) => f.dedupe_key === key);
    assert.equal(by('trivy:host:os:critical').severity, 'critical');
    assert.match(by('trivy:host:os:critical').fix, /--only-upgrade .*apache2/);
    assert.ok(found.some((f) => f.dedupe_key.startsWith('trivy:ct:shop-c1, shop-c2:os:')));
    assert.match(by('trivy:host:app:/var/www/shop:next').fix, /npm install next@\d/);
    assert.ok(by('trivy:host:app:/var/www/shop:lodash'));
    assert.ok(by('trivy:host:app:/srv/my api:django'));
    assert.ok(found.some((f) => f.where_at === 'container shop-c1, shop-c2: /code'));
    assert.ok(found.length < 30, `${found.length} findings`);
    assert.equal(db.prepare('SELECT score_grade FROM scans WHERE id = ?').get(id).score_grade, 'F');
    assert.equal(await docker('exec', scannerName, 'sh', '-c', 'ls -d /tmp/job-* 2>/dev/null | wc -l'), '0');
  });

  test('without a network the scan works, and the old database stays in use', async () => {
    const alone = (script) =>
      docker(
        'run', '--rm', '--name', `${name}-alone`, '--network', 'none', '--read-only', '--tmpfs', '/tmp',
        '-v', `${name}:/trivy`, 'smtest-scanner', 'sh', '-c', script,
      );
    const scanned = JSON.parse(
      await alone(
        "mkdir -p /tmp/j/apps/0 && printf 'django==2.2.0\\n' > /tmp/j/apps/0/requirements.txt && node /app/trivy-run.js scan /trivy trivy /tmp/j",
      ),
    );
    assert.deepEqual(scanned.failed, []);
    assert.ok(scanned.sources[0].report.Results[0].Vulnerabilities.length > 5);
    // Two days old, and no way to get a new one.
    const old = JSON.parse(
      await alone(
        `node -e "const fs=require('fs'),f='/trivy/current/db/metadata.json',m=JSON.parse(fs.readFileSync(f));m.DownloadedAt=m.NextUpdate='2020-01-01T00:00:00Z';fs.writeFileSync(f,JSON.stringify(m))" && node /app/trivy-run.js db /trivy trivy`,
      ),
    );
    assert.equal(old.present, true);
    assert.equal(old.updatedAt, database.updatedAt);
    assert.ok(old.error);
    assert.equal(await alone('ls /trivy | wc -l && du -sm /trivy | cut -f1').then((out) => out.split('\n')[0]), '2');
    console.log(`scanner image ${Math.round(Number(image) / 1e6)} MB, database ${await alone('du -sm /trivy | cut -f1')} MiB`);
  });
});
