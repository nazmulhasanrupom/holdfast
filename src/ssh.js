import { createHash } from 'node:crypto';
import ssh2 from 'ssh2';

const { Client, utils } = ssh2;

const HOST_KEY_ALGORITHMS = [
  'ssh-ed25519',
  'ecdsa-sha2-nistp256',
  'ecdsa-sha2-nistp384',
  'ecdsa-sha2-nistp521',
  'rsa-sha2-512',
  'rsa-sha2-256',
  'ssh-rsa',
];
const STDERR_TAIL = 4096;

export const HOST_KEY_CHANGED =
  "The server's identity key changed. If you rebuilt this server, open Edit and accept the new key.";

/** An error whose message is safe and plain enough to show to the admin. */
export class SshError extends Error {
  constructor(message, kind = 'ssh') {
    super(message);
    this.name = 'SshError';
    this.kind = kind;
  }
}

// Kept beside the connection, not on it, so that logging a connection shows no secret.
const sudoPasswords = new WeakMap();

/** The password to give sudo on this connection, or '' when there is none. */
export const sudoPassword = (conn) => sudoPasswords.get(conn) ?? '';

/** The OpenSSH form of a host key fingerprint. Takes the key blob or its base64. */
export function fingerprint(hostKey) {
  const blob = Buffer.isBuffer(hostKey) ? hostKey : Buffer.from(hostKey, 'base64');
  return `SHA256:${createHash('sha256').update(blob).digest('base64').replace(/=+$/, '')}`;
}

// The saved key type goes first, so a server with several host keys shows the same one again.
function hostKeyAlgorithms(saved) {
  if (!saved) return HOST_KEY_ALGORITHMS;
  const blob = Buffer.from(saved, 'base64');
  const type = blob.length > 4 ? blob.toString('ascii', 4, 4 + blob.readUInt32BE(0)) : '';
  const first = type === 'ssh-rsa' ? ['rsa-sha2-512', 'rsa-sha2-256'] : HOST_KEY_ALGORITHMS.filter((a) => a === type);
  return [...first, ...HOST_KEY_ALGORITHMS.filter((a) => !first.includes(a))];
}

/** Returns a plain message when the private key cannot be used, else null. */
export function privateKeyProblem(privateKey, passphrase) {
  const parsed = utils.parseKey(privateKey, passphrase || undefined);
  if (parsed instanceof Error) {
    if (/no passphrase given/i.test(parsed.message)) return 'This private key is encrypted. Enter its passphrase.';
    if (/bad passphrase/i.test(parsed.message)) return 'The passphrase for the private key is wrong. Type it again.';
    return 'The private key could not be read. Paste the whole key, including its first and last line.';
  }
  const key = Array.isArray(parsed) ? parsed[0] : parsed;
  return key.isPrivateKey() ? null : 'This is a public key. Paste the private key.';
}

function explain(error, authType) {
  if (error instanceof SshError) return error;
  const code = error.code ?? error.errors?.[0]?.code;
  if (error.level === 'client-authentication') {
    const what = authType === 'key' ? 'private key' : 'password';
    return new SshError(`The server refused the login. Check the username and the ${what}.`, 'auth');
  }
  if (code === 'ECONNREFUSED') {
    return new SshError('Connection refused. Check the port, and that SSH runs on the server.', 'refused');
  }
  if (code === 'ENOTFOUND' || code === 'EAI_AGAIN') {
    return new SshError('The host name was not found. Check the spelling.', 'dns');
  }
  if (code === 'ETIMEDOUT' || error.level === 'client-timeout') {
    return new SshError('The server did not answer in time. Check the address, port and firewall.', 'timeout');
  }
  if (code === 'EHOSTUNREACH' || code === 'ENETUNREACH' || code === 'EADDRNOTAVAIL') {
    return new SshError('The server cannot be reached. Check the address and the network.', 'unreachable');
  }
  if (code === 'ECONNRESET' || code === 'EPIPE') {
    return new SshError('The server closed the connection. Try again in a moment.', 'closed');
  }
  return new SshError(`The SSH connection failed: ${String(error.message).slice(0, 200)}`);
}

/**
 * Opens a connection to a row of the servers table.
 * A row without host_key trusts the key it gets and hands it to onHostKey.
 */
export function connect(server, { crypto, onHostKey } = {}) {
  return new Promise((resolve, reject) => {
    let secret;
    try {
      secret = JSON.parse(crypto.decrypt(server.secret_enc));
    } catch {
      return reject(new SshError('The saved secret could not be read. Open Edit and enter it again.', 'secret'));
    }
    const byKey = server.auth_type === 'key';
    if (byKey) {
      const problem = privateKeyProblem(secret.privateKey, secret.passphrase);
      if (problem) return reject(new SshError(problem, 'key'));
    }

    const conn = new Client();
    let settled = false;
    let changed = false;
    let seenKey = null;
    const fail = (error) => {
      if (settled) return;
      settled = true;
      conn.end();
      reject(changed ? new SshError(HOST_KEY_CHANGED, 'hostkey') : explain(error, server.auth_type));
    };
    // Stays attached: an error after login must not crash the app.
    conn.on('error', fail);
    conn.on('close', () => fail(new SshError('The server closed the connection before login finished.', 'closed')));
    conn.on('ready', () => {
      if (settled) return;
      try {
        if (!server.host_key) onHostKey?.(seenKey);
      } catch (error) {
        return fail(error);
      }
      settled = true;
      sudoPasswords.set(conn, (byKey ? secret.sudoPassword : secret.password) ?? '');
      resolve(conn);
    });
    conn.on('keyboard-interactive', (name, instructions, lang, prompts, finish) => {
      finish(prompts.map((prompt) => (prompt.echo ? '' : secret.password)));
    });

    try {
      conn.connect({
        host: server.host,
        port: server.port,
        username: server.username,
        ...(byKey
          ? { privateKey: secret.privateKey, passphrase: secret.passphrase || undefined }
          : { password: secret.password, tryKeyboard: true }),
        readyTimeout: 15_000,
        keepaliveInterval: 15_000,
        keepaliveCountMax: 4,
        algorithms: { serverHostKey: hostKeyAlgorithms(server.host_key) },
        hostVerifier: (key) => {
          seenKey = key.toString('base64');
          changed = Boolean(server.host_key) && seenKey !== server.host_key;
          return !changed;
        },
      });
    } catch (error) {
      fail(error);
    }
  });
}

/**
 * The one place that puts values into shell text. Quotes and backslashes go
 * outside the quotes, which reads the same in sh, bash, zsh and fish.
 */
export function shellQuote(value) {
  const text = String(value);
  if (text.includes('\0')) throw new SshError('A value holds a zero byte and cannot be sent to the server.');
  return `'${text.replace(/['\\]/g, (c) => `'\\${c}'`)}'`;
}

const PREFIX = {
  root: '',
  nopass: 'sudo -n ',
  password: "sudo -k -S -p '' ",
  none: '',
};

/**
 * Builds { command, input } for a script. mode is a result of detectSudo.
 * The sudo password only ever travels as input, never in the command.
 * data follows it on stdin; the script must read it and then close stdin itself.
 */
export function asRoot(mode, script, password = '', data = '') {
  if (!Object.hasOwn(PREFIX, mode)) throw new Error(`Unknown access mode: ${mode}`);
  // With a password, stdin is closed to the script, so it can never read what sudo left there.
  const setup = `LC_ALL=C; export LC_ALL\n${mode === 'password' && !data ? 'exec </dev/null\n' : ''}`;
  return {
    command: `${PREFIX[mode]}sh -c ${shellQuote(setup + script)}`,
    input: (mode === 'password' ? `${password}\n` : '') + data,
  };
}

// Linux takes at most 128 KiB in one argument, and the server's shell gets a command as one.
const MAX_COMMAND = 131_000;
/** Whether a command from asRoot is too long for a server to run. */
export const tooLong = ({ command }) => Buffer.byteLength(command) > MAX_COMMAND;

const lost = () => new SshError('The connection to the server was lost before the command finished.', 'lost');

/**
 * Starts a script (a string runs as the login user) or a command from asRoot.
 * exit resolves to { code, signal } and rejects if no exit status arrived.
 * keepStdin leaves stdin open for the caller to write data to, never a password.
 */
export function stream(conn, script, { keepStdin = false } = {}) {
  const { command, input } = typeof script === 'string' ? asRoot('none', script) : script;
  if (keepStdin && input) return Promise.reject(new SshError('Data cannot follow a password.'));
  return new Promise((resolve, reject) => {
    const opened = (error, channel) => {
      if (error) return reject(lost());
      let tail = Buffer.alloc(0);
      let abort;
      const exit = new Promise((done, failed) => {
        channel.stderr.on('data', (chunk) => {
          tail = Buffer.concat([tail, chunk]).subarray(-STDERR_TAIL);
        });
        channel.on('close', (code, signal) => {
          if (typeof code === 'number') done({ code, signal: null });
          else if (code === null && signal) done({ code: null, signal });
          else failed(lost());
        });
        channel.on('error', () => failed(lost()));
        abort = (reason = new SshError('The command was stopped.', 'aborted')) => {
          failed(reason);
          channel.close();
          channel.resume();
        };
      });
      // A caller that only reads stdout must not cause an unhandled rejection.
      exit.catch(() => {});
      if (!keepStdin) channel.end(input);
      resolve({
        stdin: channel,
        stdout: channel,
        exit,
        abort,
        get stderr() {
          return tail.toString('utf8');
        },
      });
    };
    try {
      conn.exec(command, opened);
    } catch {
      reject(lost());
    }
  });
}

/** Runs to the end and collects the output. Resolves for any exit code. */
export async function run(conn, script, { timeoutMs = 30_000, maxBytes = 1024 * 1024 } = {}) {
  let job = null;
  let stopped = null;
  let timer;
  const limit = new Promise((resolve, reject) => {
    timer = setTimeout(() => {
      stopped = new SshError('The server took too long to answer and the command was stopped.', 'timeout');
      job?.abort(stopped);
      reject(stopped);
    }, timeoutMs);
  });
  const work = (async () => {
    job = await stream(conn, script);
    if (stopped) job.abort(stopped);
    const chunks = [];
    let size = 0;
    job.stdout.on('data', (chunk) => {
      size += chunk.length;
      if (size > maxBytes) job.abort(new SshError('The server sent more output than expected.', 'size'));
      else chunks.push(chunk);
    });
    const { code, signal } = await job.exit;
    return { code, signal, stdout: Buffer.concat(chunks).toString('utf8'), stderr: job.stderr };
  })();
  try {
    return await Promise.race([work, limit]);
  } finally {
    clearTimeout(timer);
    work.catch(() => {});
  }
}

/** How this login can act as root: 'root', 'nopass', 'password' or 'none'. */
export async function detectSudo(conn, server) {
  const id = await run(conn, 'id -u');
  if (id.stdout.trim().split('\n').at(-1) === '0') return 'root';
  if ((await run(conn, 'command -v sudo >/dev/null 2>&1')).code !== 0) return 'none';
  if ((await run(conn, 'sudo -k -n true >/dev/null 2>&1')).code === 0) return 'nopass';
  const password = sudoPassword(conn);
  if (!password) return 'none';
  const attempt = await run(conn, asRoot('password', 'true', password));
  return attempt.code === 0 ? 'password' : 'none';
}
