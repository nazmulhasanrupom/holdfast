import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { after, before, describe, test } from 'node:test';
import ssh2 from 'ssh2';
import { loadCrypto } from '../src/crypto.js';
import {
  HOST_KEY_CHANGED,
  asRoot,
  connect,
  detectSudo,
  fingerprint,
  privateKeyProblem,
  run,
  shellQuote,
  stream,
  sudoPassword,
} from '../src/ssh.js';
import { dockerMissing, startSshd } from './fixtures/sshd/container.js';

const keyPair = (options) => ssh2.utils.generateKeyPairSync('ed25519', options);

test('shellQuote keeps every character as text and refuses NUL', async () => {
  const { execFileSync } = await import('node:child_process');
  const nasty = ["a'b", '$(touch /nope)', '`id`', 'back\\slash\\\\', 'two\nlines', '', "'; echo x; '", '*'];
  for (const value of nasty) {
    assert.equal(execFileSync('sh', ['-c', `printf %s ${shellQuote(value)}`], { encoding: 'utf8' }), value);
  }
  assert.throws(() => shellQuote('a\0b'), /zero byte/);
});

test('asRoot never puts the password in the command', () => {
  const built = asRoot('password', 'true', 's3cret-pw');
  assert.ok(built.command.startsWith("sudo -k -S -p '' sh -c "));
  assert.ok(!built.command.includes('s3cret-pw'));
  assert.equal(built.input, 's3cret-pw\n');
  for (const mode of ['root', 'nopass', 'none']) assert.equal(asRoot(mode, 'true', 's3cret-pw').input, '');
  assert.ok(asRoot('nopass', 'true').command.startsWith('sudo -n sh -c '));
  assert.ok(asRoot('root', 'true').command.startsWith('sh -c '));
  assert.throws(() => asRoot('other', 'true'), /Unknown access mode/);
});

test('private key problems are explained', () => {
  assert.equal(privateKeyProblem(keyPair().private), null);
  const locked = keyPair({ passphrase: 'open sesame', cipher: 'aes256-cbc', rounds: 4 }).private;
  assert.equal(privateKeyProblem(locked, 'open sesame'), null);
  assert.match(privateKeyProblem(locked), /Enter its passphrase/);
  assert.match(privateKeyProblem(locked, 'wrong'), /passphrase for the private key is wrong/);
  assert.match(privateKeyProblem('nonsense'), /could not be read/);
  assert.match(privateKeyProblem(keyPair().public), /public key/);
});

describe('against a real sshd', { skip: dockerMissing }, () => {
  let sshd;
  let dataDir;
  let crypto;
  const keys = keyPair({ passphrase: 'open sesame', cipher: 'aes256-cbc', rounds: 4 });

  const server = (username, secret, extra = {}) => ({
    host: '127.0.0.1',
    port: sshd.port,
    username,
    auth_type: secret.privateKey ? 'key' : 'password',
    secret_enc: crypto.encrypt(JSON.stringify(secret)),
    host_key: null,
    ...extra,
  });
  const keyServer = (extra = {}) =>
    server('keyuser', { privateKey: keys.private, passphrase: 'open sesame', ...extra });

  async function withConn(row, work) {
    const conn = await connect(row, { crypto });
    try {
      return await work(conn);
    } finally {
      conn.end();
    }
  }

  before(async () => {
    dataDir = mkdtempSync(path.join(tmpdir(), 'sm-ssh-'));
    crypto = loadCrypto(dataDir);
    sshd = await startSshd();
    await sshd.inside(
      `install -d -m 700 -o keyuser -g keyuser /home/keyuser/.ssh
       echo ${shellQuote(keys.public)} > /home/keyuser/.ssh/authorized_keys
       chown keyuser /home/keyuser/.ssh/authorized_keys`,
    );
  });

  after(() => {
    sshd?.remove();
    rmSync(dataDir, { recursive: true, force: true });
  });

  test('password and key login', async () => {
    await withConn(server('root', { password: 'smtest-root-pw' }), async (conn) => {
      const result = await run(conn, 'echo hello; echo oops >&2; exit 3');
      assert.deepEqual([result.code, result.stdout, result.stderr], [3, 'hello\n', 'oops\n']);
    });
    await withConn(keyServer(), async (conn) => {
      assert.equal((await run(conn, 'id -un')).stdout, 'keyuser\n');
    });
  });

  test('wrong password, closed port and unknown host give plain messages', async () => {
    await assert.rejects(connect(server('root', { password: 'nope' }), { crypto }), /refused the login.*password/);
    await assert.rejects(
      connect(server('root', { password: 'x' }, { port: 1 }), { crypto }),
      /Connection refused/,
    );
    await assert.rejects(
      connect(server('root', { password: 'x' }, { host: 'nothing.invalid' }), { crypto }),
      /host name was not found/,
    );
  });

  test('all four access modes', async () => {
    const cases = [
      [server('root', { password: 'smtest-root-pw' }), 'root'],
      [server('nopass', { password: 'smtest-nopass-pw' }), 'nopass'],
      [server('sudopw', { password: 'smtest-sudo-pw' }), 'password'],
      [keyServer({ sudoPassword: 'smtest-key-sudo-pw' }), 'password'],
      [keyServer(), 'none'],
      [server('plain', { password: 'smtest-plain-pw' }), 'none'],
    ];
    for (const [row, expected] of cases) {
      await withConn(row, async (conn) => {
        assert.equal(await detectSudo(conn, row), expected, row.username);
        const result = await run(conn, asRoot(expected, 'id -u', sudoPassword(conn)));
        assert.equal(result.stdout.trim() === '0', expected !== 'none', `${row.username}: ${result.stderr}`);
      });
    }
  });

  test('the sudo password is in no process list and in no output', async () => {
    const row = server('sudopw', { password: 'smtest-sudo-pw' });
    await withConn(row, async (conn) => {
      const script = "ps -eo args; cat /proc/[0-9]*/cmdline | tr '\\0' '\\n'; cat; env";
      const result = await run(conn, asRoot('password', script, sudoPassword(conn)));
      assert.equal(result.code, 0, result.stderr);
      assert.match(result.stdout, /sudo -k -S/);
      assert.ok(!result.stdout.includes('smtest-sudo-pw'));
      assert.ok(!result.stderr.includes('smtest-sudo-pw'));
    });
  });

  test('stream reports the exit code, the signal, and a lost connection', async () => {
    await withConn(server('root', { password: 'smtest-root-pw' }), async (conn) => {
      const job = await stream(conn, 'head -c 3000000 /dev/zero; head -c 10000 /dev/zero | tr "\\0" e >&2; exit 7');
      let size = 0;
      for await (const chunk of job.stdout) size += chunk.length;
      assert.equal(size, 3_000_000);
      assert.deepEqual(await job.exit, { code: 7, signal: null });
      assert.equal(job.stderr.length, 4096);
      assert.deepEqual((await run(conn, 'kill -TERM $$')).signal, 'SIGTERM');
      await assert.rejects(run(conn, 'sleep 5', { timeoutMs: 300 }), /took too long/);
      await assert.rejects(run(conn, 'head -c 100000 /dev/zero', { maxBytes: 1000 }), /more output/);
    });
    await withConn(server('root', { password: 'smtest-root-pw' }), async (conn) => {
      const job = await stream(conn, 'echo start; sleep 30');
      job.stdout.on('data', () => conn._sock.destroy());
      await assert.rejects(job.exit, /connection to the server was lost/);
    });
  });

  // Last: it replaces the host key of the container.
  test('the host key is pinned, and a changed key is refused', async () => {
    let saved = null;
    const row = server('root', { password: 'smtest-root-pw' });
    (await connect(row, { crypto, onHostKey: (key) => (saved = key) })).end();
    const published = await sshd.inside('ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub');
    assert.equal(fingerprint(saved), published.split(' ')[1]);

    // A saved key of another type is asked for again, not reported as changed.
    const rsa = (await sshd.inside('cat /etc/ssh/ssh_host_rsa_key.pub')).split(' ')[1];
    (await connect({ ...row, host_key: rsa }, { crypto })).end();
    (await connect({ ...row, host_key: saved }, { crypto })).end();

    await sshd.inside(
      'cd /etc/ssh && ssh-keygen -q -t ed25519 -N "" -f new && mv new ssh_host_ed25519_key && mv new.pub ssh_host_ed25519_key.pub && kill -HUP 1',
    );
    await new Promise((resolve) => setTimeout(resolve, 500));
    await sshd.ready();
    await assert.rejects(connect({ ...row, host_key: saved }, { crypto }), { message: HOST_KEY_CHANGED });
  });
});
