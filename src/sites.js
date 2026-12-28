// Sites on shared hosting and their databases. A database has the id mysql:site:<name>. Its login is
// read from wp-config.php at each use, or was typed by the admin (database_logins).

export const SITE_PREFIX = 'mysql:site:';
export const SITE_NAME = /^[a-z0-9][a-z0-9-]{0,59}$/;

const MAX_PATH = 1000;

/** The folder in its plain form, or null when it is not one that can be used. */
export function validFolder(text) {
  const value = String(text ?? '');
  if (!value.startsWith('/') || /\p{Cc}/u.test(value)) return null;
  const clean = value.replace(/\/{2,}/g, '/').replace(/(.)\/$/, '$1');
  const bad = clean === '/' || clean.length > MAX_PATH || clean.split('/').some((part) => part === '.' || part === '..');
  return bad ? null : clean;
}

/** A database name that mysqldump takes as a name, never as an option. */
export const validDatabase = (name) =>
  typeof name === 'string' && /^[^-\p{Cc}/\\.][^\p{Cc}/\\.]{0,63}$/u.test(name) && !name.endsWith(' ');

/**
 * The forms of DB_HOST: host, host:port, host:/socket and [ipv6]:port. Returns {host, port, socket}
 * or null. The reader of wp-config.php below does the same on the server.
 */
export function parseDbHost(text) {
  let value = String(text ?? '').trim();
  let socket = null;
  const at = value.indexOf(':/');
  if (at >= 0) {
    socket = value.slice(at + 1);
    value = value.slice(0, at);
    if (!/^\/[^\p{Cc}"\\]{0,199}$/u.test(socket)) return null;
  }
  let host = value;
  let port = null;
  const boxed = /^\[([0-9A-Fa-f:.]+)\](?::(\d+))?$/.exec(value);
  const parts = value.split(':');
  if (boxed) [, host, port = null] = boxed;
  else if (parts.length === 2) [host, port] = parts;
  host ||= 'localhost';
  const allowed = boxed || parts.length > 2 ? /^[0-9A-Fa-f:.]+$/ : /^[A-Za-z0-9._-]{1,253}$/;
  if (!allowed.test(host)) return null;
  if (port === null) return { host, port, socket };
  if (!/^\d{1,5}$/.test(port) || Number(port) < 1 || Number(port) > 65535) return null;
  return { host, port: Number(port), socket };
}

/** Checks the form "Add a database by hand", without the login. Returns { entry } or { error }. */
export function cleanSiteDatabase({ folder = '', database = '', host = '' } = {}) {
  const typed = String(folder).trim();
  const place = typed ? validFolder(typed) : null;
  if (typed && !place) return { error: 'The site folder must be a full path, such as /home/customer/www/example.com/public_html.' };
  const name = String(database).trim();
  if (!name) return { error: 'Enter the name of the database.' };
  if (!validDatabase(name)) {
    return { error: 'A database name can be at most 64 characters, without / \\ or a dot, and cannot start with -.' };
  }
  const at = parseDbHost(host);
  if (!at) return { error: 'The host must look like localhost, host:port or localhost:/path/to/socket.' };
  return { entry: { folder: place, database: name, ...at } };
}

/** What a script may get of one site database, checked again. Null when it cannot be used. */
export function cleanSite(site) {
  if (!site) return null;
  const folder = site.folder ? validFolder(site.folder) : null;
  const database = site.database || null;
  if ((site.folder && !folder) || (database && !validDatabase(database)) || (!folder && !database)) return null;
  return { folder, database };
}

const slug = (text) =>
  text
    .normalize('NFKD')
    .replace(/\p{M}/gu, '')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .slice(0, 50)
    .replace(/^-+|-+$/g, '') || 'site';

/** The name of the domain: the folder above public_html, but not above ~/public_html. */
export function domainOf(folder) {
  const parts = folder.split('/');
  const last = parts.pop();
  if (last !== 'public_html') return last;
  return parts.at(-1).includes('.') || ['www', 'domains'].includes(parts.at(-2)) ? parts.at(-1) : last;
}

/** A name that is not in taken, and is added to it. */
export function siteName(text, taken) {
  const base = slug(text);
  let name = base;
  for (let n = 2; taken.has(name); n += 1) name = `${base}-${n}`;
  taken.add(name);
  return name;
}

/**
 * Gives each found web root its name. rows: the saved rows of the server. A folder keeps the name
 * it had, and a name is never used for two folders.
 */
export function nameSites(found, rows = []) {
  const known = new Map(rows.filter((row) => row.folder).map((row) => [row.folder, row.database_id.slice(SITE_PREFIX.length)]));
  const taken = new Set(rows.map((row) => row.database_id.slice(SITE_PREFIX.length)));
  return found.map((site) => ({ name: known.get(site.root) ?? siteName(domainOf(site.root), taken), ...site }));
}

export const siteRows = (db, serverId) =>
  db.prepare('SELECT * FROM site_databases WHERE server_id = ? ORDER BY database_id').all(serverId);

/** {folder, database, host, port, socket} of one site database, or null. */
export function siteSpec(db, serverId, databaseId) {
  const row = db.prepare('SELECT * FROM site_databases WHERE server_id = ? AND database_id = ?').get(serverId, databaseId);
  if (!row) return null;
  return { folder: row.folder, database: row.db_name, host: row.host, port: row.port, socket: row.socket };
}

/** The specs of the site databases among these ids, for a script. */
export const siteSpecs = (db, serverId, databaseIds) =>
  Object.fromEntries(
    databaseIds.filter((id) => id.startsWith(SITE_PREFIX)).map((id) => [id, siteSpec(db, serverId, id)]),
  );

/** Saves the WordPress sites that discovery found. What the admin typed stays. */
export function saveFoundSites(db, serverId, sites) {
  const save = db.prepare(
    `INSERT INTO site_databases (server_id, database_id, folder) VALUES (?, ?, ?)
     ON CONFLICT(server_id, database_id) DO UPDATE SET folder = excluded.folder WHERE db_name IS NULL`,
  );
  for (const site of sites.filter((s) => s.wordpress)) save.run(serverId, `${SITE_PREFIX}${site.name}`, site.root);
}

/** The id and folder for a typed entry. A folder of a found or saved site keeps its name. */
export function placeSite(db, serverId, found, { folder, database }) {
  const rows = siteRows(db, serverId);
  const site = folder && found.find((s) => s.root === folder || s.root === `${folder}/public_html`);
  if (site) return { databaseId: `${SITE_PREFIX}${site.name}`, folder: site.root };
  const row = rows.find((r) => (folder ? r.folder === folder : !r.folder && r.db_name === database));
  if (row) return { databaseId: row.database_id, folder };
  const taken = new Set([...rows.map((r) => r.database_id.slice(SITE_PREFIX.length)), ...found.map((s) => s.name)]);
  return { databaseId: `${SITE_PREFIX}${siteName(folder ? domainOf(folder) : database, taken)}`, folder };
}

export function saveSiteDatabase(db, serverId, databaseId, { folder, database, host, port, socket }) {
  db.prepare(
    `INSERT INTO site_databases (server_id, database_id, folder, db_name, host, port, socket) VALUES (?, ?, ?, ?, ?, ?, ?)
     ON CONFLICT(server_id, database_id) DO UPDATE SET
       folder = excluded.folder, db_name = excluded.db_name, host = excluded.host, port = excluded.port,
       socket = excluded.socket`,
  ).run(serverId, databaseId, folder, database, host, port, socket);
}

export const removeSiteDatabase = (db, serverId, databaseId) =>
  db.prepare('DELETE FROM site_databases WHERE server_id = ? AND database_id = ?').run(serverId, databaseId);

// The reader of wp-config.php. The file is read as text and never run. It writes the login as an
// option file named by OUT_FILE and prints the database name. It fails when a value is not a plain string.
// As in PHP, the first define of a name counts.
// The tokens of a PHP file, for awk: the strings, words and signs, without the comments. The text is
// only read, never run. An END block says what is printed.
export const PHP_TOKENS_AWK = String.raw`function add(t, v, p) { k++; T[k] = t; V[k] = v; P[k] = p; R[k] = NR; A[k] = start; B[k] = i }
function is(j, c) { return T[j] == "p" && V[j] == c }
function q(v,    i, c, o) {
  for (i = 1; i <= length(v); i++) { c = substr(v, i, 1); if (c == "\\" || c == "\"") o = o "\\"; o = o c }
  return "\"" o "\""
}
{
  n = length($0); i = 1
  while (i <= n) {
    c = substr($0, i, 1); two = substr($0, i, 2)
    if (state == "block") { if (two == "*/") { state = ""; i += 2 } else i++; continue }
    if (state == "line") { if (two == "?>") { state = ""; i += 2 } else i++; continue }
    if (state != "") {
      if (c == "\\" && i < n) {
        e = substr($0, i + 1, 1)
        if (e == state || e == "\\" || (state == "\"" && e == "$")) str = str e
        else { str = str c e; if (state == "\"" && e ~ /[nrtvefxu0-7]/) odd = 1 }
        i += 2; continue
      }
      if (c == state) { add("s", str, !odd && NR == line); state = ""; i++; continue }
      if (state == "\"" && c == "$" && substr($0, i + 1, 1) ~ /[A-Za-z_{]/) odd = 1
      str = str c; i++; continue
    }
    if (two == "/*") { state = "block"; i += 2; continue }
    if (c == "#" || two == "//") { state = "line"; i++; continue }
    if (c == "'" || c == "\"") { state = c; str = ""; odd = 0; start = i; line = NR; i++; continue }
    if (c ~ /[A-Za-z0-9_]/) {
      w = ""
      while (i <= n && substr($0, i, 1) ~ /[A-Za-z0-9_]/) { w = w substr($0, i, 1); i++ }
      add("w", w, 0); continue
    }
    if (c == " " || c == "\t" || c == "\r") { i++; continue }
    if (two == "->" || two == "::") { add("p", two, 0); i += 2; continue }
    add("p", c, 0); i++
  }
  if (state == "line") state = ""
  else if (state != "" && state != "block") { str = str "\n"; odd = 1 }
}
`;
const WP_AWK = `${PHP_TOKENS_AWK}${String.raw`END {
  for (i = 1; i <= k; i++) {
    if (T[i] != "w" || tolower(V[i]) != "define" || is(i - 1, "->") || is(i - 1, "::") || tolower(V[i - 1]) == "function") continue
    if (!is(i + 1, "(") || T[i + 2] != "s" || !is(i + 3, ",")) continue
    key = V[i + 2]
    if (key != "DB_NAME" && key != "DB_USER" && key != "DB_PASSWORD" && key != "DB_HOST") continue
    if (key in val) continue
    if (T[i + 4] != "s" || !P[i + 4] || !(is(i + 5, ")") || is(i + 5, ","))) exit 1
    val[key] = V[i + 4]
    at[i + 4] = key
  }
  if (!("DB_NAME" in val) || !("DB_USER" in val) || !("DB_PASSWORD" in val)) exit 1
  name = val["DB_NAME"]; user = val["DB_USER"]; pw = val["DB_PASSWORD"]
  if (name == "" || length(name) > 192 || name ~ /^-/ || name ~ / $/ || name ~ /[\/\\.]/ || name ~ /[\001-\037\177]/) exit 1
  if (user == "" || length(user) > 128 || user ~ /[\001-\037\177]/) exit 1
  if (length(pw) > 512 || pw ~ /[\r\n]/) exit 1
  h = ("DB_HOST" in val) ? val["DB_HOST"] : "localhost"
  given = h
  sock = ""; port = ""
  i = index(h, ":/")
  if (i) {
    sock = substr(h, i + 1); h = substr(h, 1, i - 1)
    if (length(sock) > 200 || sock ~ /["\\]/ || sock ~ /[\001-\037\177]/) exit 1
  }
  v6 = 0
  if (substr(h, 1, 1) == "[") {
    j = index(h, "]")
    if (!j) exit 1
    rest = substr(h, j + 1); h = substr(h, 2, j - 2); v6 = 1
    if (rest != "") { if (rest !~ /^:[0-9]+$/) exit 1; port = substr(rest, 2) }
  } else {
    parts = split(h, part, ":")
    if (parts == 2) { h = part[1]; port = part[2]; if (port !~ /^[0-9]+$/) exit 1 }
    else if (parts > 2) v6 = 1
  }
  if (h == "") h = "localhost"
  if (v6 ? h !~ /^[0-9A-Fa-f:.]+$/ : h !~ /^[A-Za-z0-9._-]+$/) exit 1
  if (port != "" && (length(port) > 5 || port + 0 < 1 || port + 0 > 65535)) exit 1
  f = ENVIRON["OUT_FILE"]
  print "[client]\nuser=" q(user) "\npassword=" q(pw) "\nhost=" q(h) > f
  if (port != "") print "port=" port > f
  if (sock != "") print "socket=" q(sock) > f
  close(f)
  # For a restore: the values as they are, and where they stand.
  dir = ENVIRON["VAL_DIR"]
  if (dir != "") {
    print name > (dir "/DB_NAME"); print user > (dir "/DB_USER")
    print pw > (dir "/DB_PASSWORD"); print given > (dir "/DB_HOST")
  }
  spans = ENVIRON["SPAN_FILE"]
  if (spans != "") for (j = 1; j <= k; j++) if (j in at) print R[j], A[j], B[j], at[j] > spans
  print name
}`}`;

/**
 * Shell that dumps one site database, for the scripts of backup and check. It needs HEAD and
 * LOGIN_SH of backup-script.js, and shellQuote for the program above.
 */
export const siteShell = (quote) => `WP_AWK=${quote(WP_AWK)}\n${SITE_SH}`;

const SITE_SH = String.raw`
# The login of a WordPress site as an option file <2>, and its database name in SITE_DB. SAID says
# why not. A link is followed only inside the home folder.
wp_login() {
  f=$1/wp-config.php
  [ -e "$f" ] || [ -h "$f" ] || f=$(dirname "$1")/wp-config.php
  if [ ! -e "$f" ] && [ ! -h "$f" ]; then SAID='wp-config.php was not found. Add the database by hand.'; return 1; fi
  real=$(readlink -f "$f" 2>/dev/null)
  if [ "$real" != "$f" ]; then
    h=''
    [ -z "$HOME" ] || h=$(readlink -f "$HOME" 2>/dev/null)
    inside=''
    case $h in ''|/) ;; *) case $real in "$h"/*) inside=1 ;; esac ;; esac
    if [ -z "$inside" ]; then
      SAID='wp-config.php is a link out of the home folder, so it was not read. Add the database by hand.'
      return 1
    fi
  fi
  if [ ! -f "$real" ] || [ ! -r "$real" ]; then SAID='wp-config.php cannot be read. Add the database by hand.'; return 1; fi
  if [ "$(wc -c <"$real")" -gt 262144 ]; then SAID='wp-config.php is too big to read. Add the database by hand.'; return 1; fi
  mkdir -p "$L" || exit 91
  SITE_DB=$(OUT_FILE="$2" LC_ALL=C awk "$WP_AWK" <"$real") && [ -n "$SITE_DB" ] && return 0
  SAID='wp-config.php holds no plain database login. Add the database by hand.'
  return 1
}

# Does the client <1> know the option <2>? Its help is read once.
knows() {
  [ "$HELP_OF" = "$1" ] || { HELP=$("$1" --help </dev/null 2>/dev/null); HELP_OF=$1; }
  case $HELP in *"--$2"*) return 0 ;; esac
  return 1
}

# After a failed try of the client <1>: the option that this connection needs, in NET.
s_net() {
  [ -z "$NET" ] || return 1
  if grep -Eqi 'TLS/SSL error.*certificate' "$T/err"; then
    # A MariaDB client and a MySQL server: encrypted without a check of the certificate, which is
    # what the MySQL client does by itself.
    ! knows "$1" ssl-verify-server-cert || NET=--skip-ssl-verify-server-cert
  elif grep -qi 'SSL is required, but the server does not support' "$T/err"; then
    # A MariaDB client and a server without TLS.
    ! knows "$1" ssl-verify-server-cert || NET=--skip-ssl
  elif grep -qi 'requires secure connection' "$T/err"; then
    # MySQL 8 and no TLS: the password then goes encrypted with the key of the server.
    ! knows "$1" get-server-public-key || NET=--get-server-public-key
  fi
  [ -n "$NET" ]
}

# Plain words for what no other login can mend, or nothing.
s_plain() {
  if grep -qi 'authentication plugin.*cannot be loaded' "$T/err"; then
    printf 'The database client on this server cannot log in to this kind of database server.'
  elif grep -Eqi 'requires secure connection|TLS/SSL error' "$T/err"; then
    printf 'The database client on this server cannot make the secure connection that the database server asks for.'
  elif grep -q 'privilege(s) for this operation' "$T/err"; then
    printf 'The database user lacks a right that is needed: %s' "$(grep 'privilege(s)' "$T/err" | head -n 1 | sed 's/.*Access denied; //' | cut -c 1-160)"
  fi
}

site_dump() {
  "$d" "$@" $NET $OWN --single-transaction --quick --no-tablespaces --triggers $MORE "$SITE_DB" >"$out" 2>"$T/err"
  rc=$?
}

# One database, without --databases, so that it can go into a database of another name.
site_try() {
  src=$1; shift
  # The client of MySQL 8 would ask for the right RELOAD on a server with GTIDs, and for a table
  # that older servers do not have.
  OWN=''
  ! knows "$d" set-gtid-purged || OWN=--set-gtid-purged=OFF
  ! knows "$d" column-statistics || OWN="$OWN --skip-column-statistics"
  NET=''
  site_dump "$@" --routines
  if [ "$rc" != 0 ] && s_net "$d"; then site_dump "$@" --routines; fi
  # Stored routines need a right that a site user may not have: the dump then goes without them.
  if [ "$rc" != 0 ] && grep -Eqi 'show create (procedure|function)|(procedure|function) status|mysql\.proc|routine' "$T/err"; then
    site_dump "$@"
  fi
  tried "$src"
}

# mysql_site <name> <site folder> <database name, when it was typed>
mysql_site() {
  out=$OUT; [ -n "$out" ] || out=$T/databases/mysql-site-$1.sql
  label="MySQL of the site $1"
  d=''
  if command -v mariadb-dump >/dev/null 2>&1; then d=mariadb-dump
  elif command -v mysqldump >/dev/null 2>&1; then d=mysqldump
  fi
  if [ -z "$d" ]; then [ -n "$SAFE" ] || problem "Database dump failed ($label): mysqldump was not found."; return; fi
  reset
  SAID=''
  if [ -n "$3" ]; then
    SITE_DB=$3; from=saved; options=$L/mysql-site-$1
    if [ ! -s "$options" ]; then
      # wp-config.php will do when it names the same database, as after a move.
      from=wp-config.php; options=$L/wp-$1
      { [ -n "$2" ] && wp_login "$2" "$options" && [ "$SITE_DB" = "$3" ]; } ||
        SAID='The saved login is missing. Add the database by hand.'
      SITE_DB=$3
    fi
  elif [ -n "$2" ]; then
    from=wp-config.php; options=$L/wp-$1
    wp_login "$2" "$options"
  else
    SAID='Holdfast no longer knows this database. Press Refresh, or add the database by hand.'
  fi
  if [ -z "$SAID" ]; then
    with_file site_try "$from" "$options"
    if [ "$rc" != 0 ]; then
      SAID=$(s_plain)
      if [ -n "$SAID" ]; then :
      elif [ -z "$needs" ]; then SAID=$(why MySQL)
      elif [ "$from" = saved ]; then SAID='The database refused this login. Add the database by hand.'
      else SAID='The database refused the login of wp-config.php.'
      fi
    fi
  fi
  dumped "$rc" "$out" "$label" "$SAID"
}
`;
