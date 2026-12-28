import assert from 'node:assert/strict';
import { execFile, spawnSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { after, before, describe, test } from 'node:test';
import { setTimeout as sleep } from 'node:timers/promises';
import { promisify } from 'node:util';
import { startScanner } from '../scanner/server.js';
import { loadCrypto } from '../src/crypto.js';
import { openDb } from '../src/db.js';
import { lynisAdapter, sshAuditAdapter } from '../src/scan/adapters.js';
import { createScannerClient } from '../src/scan/client.js';
import { createScans } from '../src/scan/engine.js';
import { LYNIS_SHA256, SKIPPED_TESTS, checkPackage, remoteScript, runLynis } from '../src/scan/host-lynis.js';
import { HOST_KEY_CHANGED, asRoot, connect, detectSudo, run, sudoPassword } from '../src/ssh.js';
import { dockerMissing, startSshd } from './fixtures/sshd/container.js';

const exec = promisify(execFile);
const ROOT = path.join(import.meta.dirname, '..');
const work = mkdtempSync(path.join(tmpdir(), 'sm-host-'));
after(() => rmSync(work, { recursive: true, force: true }));

test('the scanner gives the Lynis package to whoever has the token, and no other file', async (t) => {
  const lynisFile = path.join(work, 'fake.tgz');
  writeFileSync(lynisFile, 'not really lynis');
  const tokenFile = path.join(work, 'local-token');
  const scanner = await startScanner({ port: 0, host: '127.0.0.1', tokenFile, lynisFile, tmpRoot: work });
  t.after(() => scanner.close());
  const url = `http://127.0.0.1:${scanner.port}`;
  const client = createScannerClient({ url, tokenFile });
  assert.equal(String(await client.lynisPackage()), 'not really lynis');
  assert.equal((await fetch(`${url}/assets/lynis.tgz`)).status, 401);
  const status = async (where) => {
    const headers = { authorization: `Bearer ${readFileSync(tokenFile, 'utf8')}` };
    return (await fetch(url + where, { headers })).status;
  };
  for (const where of ['/assets/', '/assets/token', '/assets/lynis.tgz?x=1', '/assets/..%2Ftoken', '/shared/token']) {
    assert.equal(await status(where), 404, where);
  }
});

test('a package with another hash is refused before the server is touched', async () => {
  assert.throws(() => checkPackage(Buffer.from('changed')), /not the expected one/);
  let opened = false;
  const scanner = { available: async () => true, lynisPackage: async () => Buffer.from('changed') };
  await assert.rejects(
    lynisAdapter.run({
      target: { serverId: 1, host: 'a', ip: '10.0.0.1' },
      signal: new AbortController().signal,
      onFinding: () => {},
      scanner,
      openSsh: () => {
        opened = true;
      },
    }),
    /not the expected one/,
  );
  assert.equal(opened, false);
  assert.match(LYNIS_SHA256, /^[0-9a-f]{64}$/);
});

test('every skipped test is named to Lynis, and only the server itself is checked', () => {
  const script = remoteScript({ length: 4, mark: 'm', seconds: 60 });
  for (const [id, reason] of Object.entries(SKIPPED_TESTS)) {
    assert.ok(script.includes(`'skip-test=${id}'`), id);
    assert.ok(reason.length > 10, id);
  }
  for (const adapter of [sshAuditAdapter, lynisAdapter]) {
    assert.equal(adapter.applies({ serverId: 1, site: null }), true);
    assert.equal(adapter.applies({ serverId: 1, site: 'a.test' }), false);
    assert.equal(adapter.applies({ serverId: null, site: null }), false);
  }
});

describe('a real server', { skip: dockerMissing, concurrency: true }, () => {
  const name = `smtest-host-${randomBytes(4).toString('hex')}`;
  const scannerName = `${name}-scanner`;
  const servers = {};
  let client;
  let data;

  const docker = async (...args) => (await exec('docker', args, { cwd: ROOT, timeout: 540_000 })).stdout.trim();
  const cleanup = () => {
    for (const args of [['rm', '-f', scannerName], ['network', 'rm', name]]) {
      spawnSync('docker', args, { timeout: 60_000 });
    }
  };
  process.on('exit', cleanup);

  async function until(check, message, ms = 20_000) {
    const end = Date.now() + ms;
    for (;;) {
      const value = await check();
      if (value) return value;
      assert.ok(Date.now() < end, message);
      await sleep(200);
    }
  }

  before(async () => {
    await docker('build', '-q', '-t', 'smtest-scanner', 'scanner');
    await docker('network', 'create', name);
    await docker('run', '-d', '--name', scannerName, '--network', name, '-p', '127.0.0.1::8090', 'smtest-scanner');
    const port = (await docker('port', scannerName, '8090/tcp')).split('\n')[0].split(':').at(-1);
    const tokenFile = path.join(work, 'token');
    await until(async () => {
      try {
        writeFileSync(tokenFile, await docker('exec', scannerName, 'cat', '/shared/token'));
        return (await fetch(`http://127.0.0.1:${port}/healthz`)).ok;
      } catch {
        return false;
      }
    }, 'the scanner did not start');
    client = createScannerClient({ url: `http://127.0.0.1:${port}`, tokenFile, pollMs: 200 });
    data = await client.lynisPackage();
    // A planted weak cipher for ssh-audit to find.
    const weak = {
      tag: 'smtest-sshd-weak',
      run: "printf 'Ciphers +3des-cbc\\n' > /etc/ssh/sshd_config.d/01-weak.conf",
    };
    await Promise.all(
      ['root', 'sudopw', 'nopass', 'plain'].map(async (user) => {
        servers[user] = await startSshd(['--network', name], user === 'root' ? weak : null);
        servers[user].ip = await docker(
          'ps', '-q', '--filter', `publish=${servers[user].port}`,
        ).then((id) => docker('inspect', '-f', '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}', id));
      }),
    );
  });

  after(() => {
    for (const server of Object.values(servers)) server.remove();
    cleanup();
    process.removeListener('exit', cleanup);
  });

  const PASSWORDS = { root: 'smtest-root-pw', sudopw: 'smtest-sudo-pw', nopass: 'smtest-nopass-pw', plain: 'smtest-plain-pw' };

  const open = async (user) => {
    const server = {
      host: '127.0.0.1',
      port: servers[user].port,
      username: user,
      auth_type: 'password',
      secret_enc: 'x',
      host_key: null,
    };
    const conn = await connect(server, { crypto: { decrypt: () => JSON.stringify({ password: PASSWORDS[user] }) } });
    return { conn, server };
  };

  /** Every file of the server with size, mode and time. The temporary folder is looked at apart. */
  async function files(user) {
    const { inside } = servers[user];
    // The end of a session writes too.
    await until(async () => !(await inside('ps -eo args')).includes('sshd-session'), 'a session stayed open');
    const list = await inside(
      "find / \\( -path /proc -o -path /sys -o -path /dev -o -path /var/tmp \\) -prune -o -printf '%p|%s %m %T@\\n'",
    );
    return new Map(list.split('\n').filter(Boolean).map((line) => line.split('|')));
  }

  const changed = (a, b) => [...new Set([...a.keys(), ...b.keys()])].filter((file) => a.get(file) !== b.get(file)).sort();

  /**
   * What a login and one command change on their own. Returns the files now, and a check that nothing
   * else changed since then and that nothing is left in /var/tmp.
   */
  async function watch(user) {
    const start = await files(user);
    const { conn, server } = await open(user);
    const access = await detectSudo(conn, server);
    await run(conn, asRoot(access, 'true', sudoPassword(conn)));
    conn.end();
    const before = await files(user);
    const login = changed(start, before);
    return async () => {
      const extra = changed(before, await files(user)).filter((file) => !login.includes(file));
      assert.deepEqual(extra, []);
      assert.equal(await servers[user].inside('ls -A /var/tmp; stat -c %a /var/tmp'), '1777\n');
    };
  }

  const check = async (user, signal = new AbortController().signal) => {
    const findings = [];
    const result = await lynisAdapter.run({
      target: { serverId: 1, host: 'box.test', ip: '127.0.0.1' },
      signal,
      onFinding: (finding) => findings.push(finding),
      scanner: { available: async () => true, lynisPackage: async () => data },
      openSsh: () => open(user),
    });
    return { ...result, findings };
  };

  const gone = (user) =>
    until(async () => {
      const left = await servers[user].inside("ls -A /var/tmp; pgrep -f '[l]ynis audit' || true");
      return left === '';
    }, 'the run or its folder stayed', 8000);

  /** Stops a run in the middle with stop(), then looks that it is gone. */
  async function interrupted(user, stop) {
    const unchanged = await watch(user);
    const controller = new AbortController();
    const running = check(user, controller.signal);
    const ended = assert.rejects(running);
    await until(
      async () => (await servers[user].inside('ls /var/tmp/holdfast-check.*/report.dat 2>/dev/null || true')) !== '',
      'Lynis did not start',
    );
    await stop(controller);
    await ended;
    await gone(user);
    await unchanged();
  }

  test('through the engine as root: SSH and system findings, a pinned key, nothing changed', async (t) => {
    const dataDir = mkdtempSync(path.join(work, 'data-'));
    const db = openDb(dataDir);
    const crypto = loadCrypto(dataDir);
    const scans = createScans({ db, crypto, scanner: client, scanOptions: { adapters: [sshAuditAdapter, lynisAdapter] } });
    t.after(() => {
      scans.close();
      db.close();
    });
    const serverId = Number(
      db
        .prepare(
          `INSERT INTO servers (name, host, port, username, auth_type, secret_enc, created_at)
           VALUES ('box', ?, 22, 'root', 'password', ?, 0)`,
        )
        .run(servers.root.ip, crypto.encrypt(JSON.stringify({ password: PASSWORDS.root }))).lastInsertRowid,
    );
    const unchanged = await watch('root');
    const target = await scans.saveTarget({ serverId, options: { groups: ['ssh', 'host'] } });
    const scan = async () => {
      const { id, error } = await scans.startScan(target);
      assert.equal(error, undefined);
      await scans.wait(id);
      const tools = db.prepare('SELECT * FROM scan_tools WHERE scan_id = ? ORDER BY id').all(id);
      return { ...db.prepare('SELECT * FROM scans WHERE id = ?').get(id), tools };
    };
    const first = await scan();
    assert.deepEqual(first.tools.map((r) => [r.tool, r.state, r.error]), [['ssh-audit', 'done', null], ['lynis', 'done', null]]);
    assert.match(first.tools[1].summary, /^Hardening index \d+ of 100\. \d+ findings\.$/);
    const found = db.prepare('SELECT * FROM findings WHERE scan_id = ?').all(first.id);
    const by = (key) => found.find((f) => f.dedupe_key === key);
    assert.equal(by('ssh:cipher').severity, 'medium');
    assert.match(by('ssh:cipher').fix, /^Ciphers -3des-cbc$/m);
    assert.match(by('ssh:cipher').where_at, /:22$/);
    assert.match(by('lynis:SSH-7408').fix, /^MaxAuthTries 3$/m);
    assert.ok(by('lynis:FIRE-4590'));
    assert.ok(['B', 'C'].includes(first.score_grade), `grade ${first.score_grade} (${first.score_number})`);
    assert.ok(db.prepare('SELECT host_key FROM servers').get().host_key, 'the key is pinned');
    await unchanged();

    const other = Buffer.from('\0\0\0\x0bssh-ed25519\0\0\0\x20'.padEnd(51, 'x'), 'latin1').toString('base64');
    db.prepare('UPDATE servers SET host_key = ?').run(other);
    const second = await scan();
    assert.equal(second.state, 'partial');
    assert.equal(second.tools[1].state, 'failed');
    assert.equal(second.tools[1].error, HOST_KEY_CHANGED);
  });

  test('sudo with a password: a whole run, and a cancel in the middle', async () => {
    const unchanged = await watch('sudopw');
    const whole = await check('sudopw');
    assert.match(whole.summary, /^Hardening index/);
    assert.doesNotMatch(whole.summary, /Without root/);
    assert.ok(whole.findings.some((f) => f.dedupe_key === 'lynis:KRNL-6000'));
    await unchanged();
    await interrupted('sudopw', (controller) => controller.abort());
  });

  test('sudo without a password: a whole run, and a killed connection', async () => {
    const unchanged = await watch('nopass');
    assert.doesNotMatch((await check('nopass')).summary, /Without root/);
    // Out of time on the server: stopped there, and what was found by then comes back.
    const { conn, server } = await open('nopass');
    const short = await runLynis(conn, server, data, { seconds: 3 });
    conn.end();
    assert.equal(short.late, true);
    assert.match(short.report, /^report_version_major=/m);
    await gone('nopass');
    await unchanged();
    await interrupted('nopass', () => servers.nopass.inside("pkill -KILL -f '[s]shd-session'"));
  });

  test('a plain user: a whole run without root, a cancel and a killed connection', async () => {
    const unchanged = await watch('plain');
    const whole = await check('plain');
    assert.match(whole.summary, /Without root rights/);
    assert.ok(whole.findings.length > 5);
    await unchanged();
    await interrupted('plain', (controller) => controller.abort());
    await interrupted('plain', () => servers.plain.inside("pkill -KILL -f '[s]shd-session'"));
  });
});
