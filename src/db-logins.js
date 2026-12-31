// Database logins saved for a server. A password is stored encrypted, and reaches a server only
// over stdin: never in a script, a command line, a log or a message.
import { MYSQL_NEEDS, POSTGRES_NEEDS, newBackupMarker, testScript } from './backup-script.js';
import { SITE_PREFIX, siteSpec } from './sites.js';
import { asRoot, run, sudoPassword } from './ssh.js';

const DATABASE_ID = /^((mysql|postgres):(host|docker:[A-Za-z0-9][A-Za-z0-9_.-]*)|mysql:site:[a-z0-9][a-z0-9-]*)$/;
const MAX_USERNAME = 128;
const MAX_PASSWORD = 512;
const TEST_MS = 5 * 60_000;

/** Checks what a form sent. Returns { login } or { error }. */
export function cleanLogin({ username = '', password = '' } = {}) {
  const name = String(username);
  const secret = String(password);
  if (!name) return { error: 'Enter the user name of the database.' };
  if (name.length > MAX_USERNAME) return { error: `A user name can be at most ${MAX_USERNAME} characters long.` };
  if (/[\p{Cc}\u2028\u2029]/u.test(name)) return { error: 'A user name cannot contain line breaks or control characters.' };
  if (secret.length > MAX_PASSWORD) return { error: `A password can be at most ${MAX_PASSWORD} characters long.` };
  if (/[\0\r\n]/.test(secret)) return { error: 'A password cannot contain a line break or a zero byte.' };
  return { login: { username: name, password: secret } };
}

// Inside double quotes, a MySQL option file reads \\ and \" back, and # is not a comment.
const optionValue = (text) => `"${text.replace(/[\\"]/g, '\\$&')}"`;
const pgpassValue = (text) => text.replace(/[\\:]/g, '\\$&');

/** The files of one login, as [name, lines]. */
function loginFiles({ databaseId, username, password, host, port, socket }) {
  const name = databaseId.replaceAll(':', '-');
  if (databaseId.startsWith('mysql:')) {
    // Only a typed site database has a host, port or socket of its own.
    const at = [
      ...(host ? [`host=${optionValue(host)}`] : []),
      ...(port ? [`port=${Number(port)}`] : []),
      ...(socket ? [`socket=${optionValue(socket)}`] : []),
    ];
    return [[name, ['[client]', `user=${optionValue(username)}`, `password=${optionValue(password)}`, ...at]]];
  }
  if (databaseId !== 'postgres:host') return [[name, [username, password]]];
  return [
    [name, [`*:*:*:${pgpassValue(username)}:${pgpassValue(password)}`]],
    [`${name}.user`, [username]],
  ];
}

/**
 * What a script that was built with logins reads on stdin. logins: [{databaseId, username,
 * password}], as forDatabases returns them. more: further [name, lines] files. Empty without both.
 */
export function loginData(marker, logins, more = []) {
  if (!logins.length && !more.length) return '';
  const lines = [...logins.flatMap(loginFiles), ...more].flatMap(([name, content]) => [`${marker} file ${name}`, ...content]);
  return [...lines, `${marker} end`, ''].join('\n');
}

/**
 * Tries the logins of one database on the server, in the order a backup uses them, with a dump
 * of the structure only. login is the saved one, or null. Returns {ok, needsLogin, source,
 * message}; source is 'saved', 'server', 'container' or the password file that worked. limited is
 * set when the MySQL user that worked may not see all databases. site is the spec of a site
 * database (see sites.js).
 */
export async function testDatabase(conn, access, databaseId, login = null, site = null) {
  const no = (message) => ({ ok: false, needsLogin: false, source: null, message });
  const checked = login && cleanLogin(login);
  if (checked?.error) return no(checked.error);
  const marker = newBackupMarker();
  const script = DATABASE_ID.test(databaseId) && testScript(databaseId, marker, { login: Boolean(login), site });
  if (!script) return no('This database is not known.');
  const data = login ? loginData(marker, [{ databaseId, ...hostOf(site), ...checked.login }]) : '';
  const { stderr } = await run(conn, asRoot(access, script, sudoPassword(conn), data), { timeoutMs: TEST_MS });
  const said = stderr
    .split('\n')
    .filter((line) => line.startsWith(`${marker} `))
    .map((line) => line.slice(marker.length + 1));
  const tested = said.map((line) => /^tested (\d+) (.*)$/.exec(line)).find(Boolean);
  const problem = said.find((line) => line.startsWith('problem '));
  if (tested?.[1] === '0' && !problem) {
    const source = tested[2];
    // No login could list the database users: only this one would be saved.
    const own = said.map((line) => /^own h([0-9A-F]*) h([0-9A-F]*)$/.exec(line)).find(Boolean);
    const text = (hex) => Buffer.from(hex, 'hex').toString('utf8').replace(/\p{Cc}/gu, ' ').slice(0, 128);
    const message = login && source !== 'saved' ? `The saved login did not work. Holdfast used ${source}.` : '';
    return {
      ok: true,
      needsLogin: false,
      source,
      message,
      ...(said.includes('limited') && { limited: true }),
      ...(own && { own: `'${text(own[1])}'@'${text(own[2])}'` }),
    };
  }
  const message = problem
    ? problem.slice(8).replace(/^Database dump failed \([^)]*\): /, '')
    : 'The database could not be tested.';
  const siteNeeds = databaseId.startsWith(SITE_PREFIX) && /Add the database by hand\.$|^The database refused /.test(message);
  return { ...no(message), needsLogin: siteNeeds || message === MYSQL_NEEDS || message === POSTGRES_NEEDS };
}

const hostOf = (site) => ({ host: site?.host, port: site?.port, socket: site?.socket });

export function createDbLogins(context) {
  const { db, crypto } = context;

  /** {username, password}, or null. */
  function get(serverId, databaseId) {
    const row = db
      .prepare('SELECT username, secret_enc FROM database_logins WHERE server_id = ? AND database_id = ?')
      .get(serverId, databaseId);
    return row ? { username: row.username, password: crypto.decrypt(row.secret_enc) } : null;
  }

  return {
    get,
    /** Returns {} or { error }. */
    save(serverId, databaseId, entered) {
      if (!DATABASE_ID.test(databaseId)) return { error: 'This database is not known.' };
      const { login, error } = cleanLogin(entered);
      if (error) return { error };
      db.prepare(
        `INSERT INTO database_logins (server_id, database_id, username, secret_enc, updated_at) VALUES (?, ?, ?, ?, ?)
         ON CONFLICT(server_id, database_id) DO UPDATE SET
           username = excluded.username, secret_enc = excluded.secret_enc, updated_at = excluded.updated_at`,
      ).run(serverId, databaseId, login.username, crypto.encrypt(login.password), Date.now());
      return {};
    },
    remove(serverId, databaseId) {
      db.prepare('DELETE FROM database_logins WHERE server_id = ? AND database_id = ?').run(serverId, databaseId);
    },
    /** Without the passwords. */
    list(serverId) {
      return db
        .prepare(
          `SELECT database_id AS databaseId, username, updated_at AS updatedAt FROM database_logins
           WHERE server_id = ? ORDER BY database_id`,
        )
        .all(serverId);
    },
    /** The saved logins of these databases, for loginData. */
    forDatabases(serverId, databaseIds) {
      return databaseIds.flatMap((databaseId) => {
        const login = get(serverId, databaseId);
        if (!login) return [];
        const at = databaseId.startsWith(SITE_PREFIX) ? hostOf(siteSpec(db, serverId, databaseId)) : {};
        return [{ databaseId, ...login, ...at }];
      });
    },
  };
}
