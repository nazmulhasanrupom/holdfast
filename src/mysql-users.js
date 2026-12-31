// Database users of MySQL and MariaDB. The work on a server is in mysql-users.sh.
import { readFileSync } from 'node:fs';
import { shellQuote } from './ssh.js';

/**
 * Accounts that belong to a server itself: never saved, changed or restored, with any host.
 * healthcheck is made by the MariaDB image, with a password that only its own volume knows.
 * '' are the anonymous users.
 */
export const RESERVED = [
  'root', 'mysql', 'mariadb.sys', 'mysql.sys', 'mysql.session', 'mysql.infoschema', 'debian-sys-maint',
  'healthcheck', 'PUBLIC', '',
];
const MAX_ACCOUNTS = 2000;
const DATABASE = /^mysql:(host|docker:[A-Za-z0-9][A-Za-z0-9_.-]*)$/;
const HEX = /^h((?:[0-9A-F]{2})*)$/;

const hexName = (text) => `h${Buffer.from(text).toString('hex').toUpperCase()}`;

// A script travels as one argument, which Linux limits to 128 KiB: each gets only its own part of
// the shell, without comments and indentation.
const [common, looking, saving, restoring] = readFileSync(new URL('./mysql-users.sh', import.meta.url), 'utf8')
  .split(/^# ---- (?:check|backup|restore) ----$/m)
  .map((part) => part.split('\n').map((line) => line.trimStart()).filter((line) => line && !line.startsWith('#')).join('\n'));
const names = [
  // With the reserved names as the hex that the server writes.
  `U_RESERVED=${shellQuote(` ${RESERVED.map(hexName).join(' ')} `)}`,
  `U_NOT=${shellQuote(RESERVED.map((name) => `'${hexName(name)}'`).join(','))}`,
];
export const USERS_CHECK_SH = [...names, common, looking].join('\n');
export const USERS_BACKUP_SH = [...names, common, saving].join('\n');
export const USERS_RESTORE_SH = [...names, common, restoring].join('\n');

/** Whether a database holds accounts of its own to save and restore: a site database does not. */
export const hasUsers = (id) => /^mysql:(host|docker:)/.test(id);

/**
 * The client of a database container. It runs inside it, so its passwords never appear in a
 * command line. SQL comes on stdin.
 */
export const MYSQL_IMPORT = String.raw`val() {
  eval "v=\${$1:-}; f=\${$1_FILE:-}"
  if [ -z "$v" ] && [ -n "$f" ] && [ -r "$f" ]; then v=$(cat "$f"); fi
}
if command -v mariadb >/dev/null 2>&1; then c=mariadb; else c=mysql; fi
m=$1; shift
# The saved login comes first on stdin, up to #end. The option file goes to the client on fd 3.
if [ "$m" = saved ]; then
  o=''
  while IFS= read -r l && [ "$l" != '#end' ]; do o="$o$l
"; done
  exec 4<&0
  printf '%s' "$o" | "$c" --defaults-extra-file=/dev/fd/3 "$@" 3<&0 0<&4
  exit
fi
if [ "$m" = root ]; then
  val MARIADB_ROOT_PASSWORD; p=$v
  [ -n "$p" ] || { val MYSQL_ROOT_PASSWORD; p=$v; }
  [ -z "$p" ] || { MYSQL_PWD=$p; export MYSQL_PWD; }
  exec "$c" -uroot "$@"
fi
val MARIADB_USER; u=$v
[ -n "$u" ] || { val MYSQL_USER; u=$v; }
val MARIADB_PASSWORD; p=$v
[ -n "$p" ] || { val MYSQL_PASSWORD; p=$v; }
[ -n "$u" ] || exit 9
MYSQL_PWD=$p; export MYSQL_PWD
exec "$c" -u"$u" "$@"`;

/**
 * The names of the saved accounts, from server-manager/dbusers of an archive, for the manifest:
 * {database id: {scope, accounts: [{user, host, kind}]}}. Null when there are none.
 */
export function savedUsers(buffer) {
  const saved = {};
  let count = 0;
  const text = (hex) => {
    const value = Buffer.from(HEX.exec(hex)[1], 'hex').toString('utf8');
    return /\p{Cc}/u.test(value) || value.length > 256 ? null : value;
  };
  for (const line of (buffer?.toString('utf8') ?? '').split('\n')) {
    const [id, what, ...rest] = line.split(' ');
    if (!DATABASE.test(id)) continue;
    if (what === 'scope' && (rest[0] === 'all' || rest[0] === 'own')) saved[id] = { scope: rest[0], accounts: [] };
    const [u, h, kind] = rest;
    if (what !== 'account' || !saved[id] || !HEX.test(u) || !HEX.test(h) || !['user', 'role', 'own'].includes(kind)) continue;
    const user = text(u);
    const host = text(h);
    if (user === null || host === null || RESERVED.includes(user) || count >= MAX_ACCOUNTS) continue;
    count += 1;
    saved[id].accounts.push({ user, host, kind });
  }
  return Object.keys(saved).length ? saved : null;
}

/**
 * The accounts that a restore may replace: each one asked for has to be in the manifest, for a
 * database that is restored. User names count with their case, hosts not. Null when one is not.
 */
export function replaceList(manifest, databases, asked) {
  if (!Array.isArray(asked)) return null;
  const chosen = [];
  for (const { database, user, host } of asked.map((entry) => entry ?? {})) {
    const saved = databases.includes(database) && manifest?.databaseUsers?.[database];
    const account = saved && saved.accounts.find((a) => a.user === user && a.host.toLowerCase() === String(host ?? '').toLowerCase());
    if (!account) return null;
    chosen.push({ database, user: account.user, host: account.host });
  }
  return chosen;
}

/** The lines of a restore script that note which accounts may be replaced. */
export const replaceLines = (replaceUsers) =>
  replaceUsers.map(
    ({ database, user, host }) =>
      `printf '%s\\n' ${shellQuote(`${database.replaceAll(':', '-')} ${hexName(user)} ${hexName(host)}`)} >>"$T/replace"`,
  );
