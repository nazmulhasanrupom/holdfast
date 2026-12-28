// The database of each WordPress site: who is an administrator, and which published Elementor forms
// take a file. It only reads, in a read-only session. The login is read from wp-config.php as for a
// backup; it goes into an option file in a temporary folder on the server and nowhere else.
import { createHash } from 'node:crypto';
import { gunzipSync } from 'node:zlib';
import { TEMP_SH, LOGIN_SH } from '../backup-script.js';
import { loginData } from '../db-logins.js';
import { transaction } from '../db.js';
import { PHP_TOKENS_AWK, SITE_PREFIX, siteRows, siteShell } from '../sites.js';
import { shellQuote } from '../ssh.js';
import { clean } from './wp-files.js';
import { KNOWN_HOLES } from './wp-known.js';
import { head, insideScript, records } from './wp-ssh.js';
import { inRange, readable } from './wp-versions.js';

const MAX_ADMINS = 1000;
const MAX_FORM_ROWS = 200;
const MAX_ROW = 5 * 1024 * 1024;
const MAX_BLOGS = 50;
// The answers of one site before they are packed, and all of them packed.
const RAW_USERS = 1024 * 1024;
const RAW_FORMS = 40 * 1024 * 1024;
const PACKED = 10_000_000;

const PREFIX_AWK = `${PHP_TOKENS_AWK}${String.raw`END {
  for (i = 1; i <= k; i++) {
    if (T[i] != "p" || V[i] != "$" || T[i + 1] != "w" || V[i + 1] != "table_prefix" || !is(i + 2, "=")) continue
    if (T[i + 3] == "s" && P[i + 3] && is(i + 4, ";")) print V[i + 3]
    else print "?"
  }
}`}`;

// ---- The queries. @P@ is the table prefix, which is only letters, digits and "_". ---------------

const has = (text) => `INSTR(m.meta_value, '${text}') > 0`;
// The exact element of the PHP-serialized list, not only the word.
const ADMIN_ROLE = [
  's:13:"administrator";b:1;',
  's:13:"administrator";i:1;',
  's:13:"administrator";s:1:"1";',
  's:14:"manage_options";b:1;',
  's:10:"edit_users";b:1;',
].map(has).join(' OR ');

const USER = 'u.ID, u.user_login, u.user_registered';
const siteAdmins = (key) =>
  `SELECT ${USER}, 'site' FROM @P@users u WHERE u.ID IN (SELECT m.user_id FROM @P@usermeta m WHERE (${key}) AND (${ADMIN_ROLE}))`;
const ONE_KEY = "m.meta_key = '@P@capabilities'";
const BLOG_KEYS = `${ONE_KEY} OR m.meta_key REGEXP '^@P@[0-9]+_capabilities$'`;
const NETWORK = `SELECT ${USER}, 'network' FROM @P@users u JOIN @P@sitemeta s ON s.meta_key = 'site_admins' AND INSTR(BINARY s.meta_value, BINARY CONCAT('s:', LENGTH(u.user_login), ':"', u.user_login, '";')) > 0`;
const last = `ORDER BY 1 LIMIT ${MAX_ADMINS + 1};`;

const SQL = {
  ONE: `${siteAdmins(ONE_KEY)} ${last}`,
  BLOGS: `${siteAdmins(BLOG_KEYS)} ${last}`,
  NETWORK: `${siteAdmins(BLOG_KEYS)} UNION ALL ${NETWORK} ${last}`,
  FORMS: `SELECT p.ID, p.post_title, IF(LENGTH(m.meta_value) <= ${MAX_ROW}, m.meta_value, '') FROM @P@posts p JOIN @P@postmeta m ON m.post_id = p.ID WHERE m.meta_key = '_elementor_data' AND p.post_status = 'publish' AND p.post_type <> 'revision' AND m.meta_value LIKE '%"field_type":"upload"%' ORDER BY p.ID LIMIT ${MAX_FORM_ROWS + 1};`,
};

// It needs head(), inside(), TEMP_SH, LOGIN_SH and siteShell().
const DB_SH = String.raw`
L=$T/server-manager-login
mkdir -p "$L" || exit 91
d=''
if command -v mariadb >/dev/null 2>&1; then d=mariadb; elif command -v mysql >/dev/null 2>&1; then d=mysql; fi
HELP_OF=''
LOCAL=''
# A server that the site points to may not ask the client for files.
[ -z "$d" ] || ! knows "$d" local-infile || LOCAL=--local-infile=0
LEFT=${PACKED}

# client <SQL>: one read-only session. The last line is "hf-end" when every statement ran.
client() {
  printf '%s\n' 'SET SESSION TRANSACTION READ ONLY;' '/*M!100101 SET SESSION max_statement_time=20 */;' \
    '/*!50708 SET SESSION max_execution_time=20000 */;' 'START TRANSACTION READ ONLY;' "$1" "SELECT 'hf-end';" |
    HOME=/nonexistent $(limit 40) "$d" "$OPT" $NET $LOCAL --batch --skip-column-names --connect-timeout=10 \
      --default-character-set=utf8mb4 "$DB" 2>"$T/err"
}
db_ok() { case $(client 'SELECT 1;') in *hf-end) return 0 ;; esac; return 1; }
db_try() {
  OPT=$2
  NET=''
  db_ok && return 0
  s_net "$d" && db_ok
}
query() { printf '%s' "$1" | sed "s/@P@/$2/g"; }
# send <site> <kind> <blog> <SQL> <most bytes>
send() {
  data=$(client "$4" | head -c "$5" | gzip -c 2>/dev/null | base64 | tr -d '\n')
  if [ "${'$'}{#data}" -gt "$LEFT" ]; then rec dberr "$1" big; return 0; fi
  LEFT=$((LEFT - ${'$'}{#data}))
  rec "$2" "$1" "$3" "$data"
}

# dbsite <site> <folder> <name of its saved login> <saved database> <1: forms too>
dbsite() {
  late && { rec dberr "$1" late; return 0; }
  [ -n "$d" ] || { rec dberr "$1" client; return 0; }
  c=$2/wp-config.php
  [ -e "$c" ] || [ -h "$c" ] || c=${'$'}{2%/*}/wp-config.php
  real=$(readlink -f "$c" 2>/dev/null)
  if [ -z "$real" ] || { [ "$real" != "$c" ] && ! inside "$real"; } || [ ! -f "$real" ] || [ ! -r "$real" ] ||
    [ "$(($(wc -c <"$real") + 0))" -gt 262144 ]; then rec dberr "$1" config; return 0; fi
  p=$(LC_ALL=C awk "$HF_PREFIX" <"$real" | sort -u)
  case $p in ''|*[!A-Za-z0-9_]*) rec dberr "$1" prefix; return 0 ;; esac
  [ "${'$'}{#p}" -le 40 ] || { rec dberr "$1" prefix; return 0; }
  wpdb=$(OUT_FILE="$L/wp-$1" LC_ALL=C awk "$WP_AWK" <"$real") || wpdb=''
  ok=''
  why=login
  saved=$L/mysql-site-$3
  if [ -n "$3" ] && [ -s "$saved" ]; then
    DB=${'$'}{4:-$wpdb}
    if [ -n "$DB" ]; then why=refused; with_file db_try saved "$saved" && ok=1; fi
  fi
  if [ -z "$ok" ] && [ -n "$wpdb" ]; then
    DB=$wpdb
    why=refused
    with_file db_try wp "$L/wp-$1" && ok=1
  fi
  if [ -z "$ok" ]; then
    said=''
    [ "$why" != refused ] || said=$(s_plain)
    rec dberr "$1" "$why" "$said"
    return 0
  fi
  tables=$(client "$(query "SELECT table_name FROM information_schema.tables WHERE table_schema = DATABASE() AND table_name IN ('@P@blogs', '@P@sitemeta');" "$p")")
  case $tables in *hf-end) ;; *) rec dberr "$1" admins; return 0 ;; esac
  multi=''
  sql=$HF_ONE_SITE
  case "$NL$tables$NL" in *"$NL${'$'}{p}blogs$NL"*) multi=1; sql=$HF_BLOGS ;; esac
  if [ -n "$multi" ]; then
    case "$NL$tables$NL" in *"$NL${'$'}{p}sitemeta$NL"*) sql=$HF_NETWORK ;; esac
  fi
  send "$1" admins 1 "$(query "$sql" "$p")" ${RAW_USERS}
  [ "$5" = 1 ] || return 0
  send "$1" forms 1 "$(query "$HF_FORMS" "$p")" ${RAW_FORMS}
  [ -n "$multi" ] || return 0
  k=0
  for id in $(client "$(query "SELECT blog_id FROM @P@blogs WHERE blog_id > 1 ORDER BY blog_id LIMIT ${MAX_BLOGS};" "$p")"); do
    case $id in ''|*[!0-9]*) continue ;; esac
    k=$((k + 1))
    [ "$k" -lt ${MAX_BLOGS} ] || { rec dberr "$1" blogs; break; }
    late && { rec dberr "$1" late; return 0; }
    send "$1" forms "$id" "$(query "$HF_FORMS" "$p$id"_)" ${RAW_FORMS}
  done
}
`;

/** The script. sites: [{ folder, name, database, forms }]; name is set when a login was saved. */
function databaseScript({ mark, seconds, allowed, sites, logins }) {
  const sql = [['HF_ONE_SITE', SQL.ONE], ['HF_BLOGS', SQL.BLOGS], ['HF_NETWORK', SQL.NETWORK], ['HF_FORMS', SQL.FORMS]];
  return `${head(mark, seconds)}PATH="$PATH:/usr/local/sbin:/usr/local/bin:/usr/sbin:/sbin"; export PATH
cd / || exit 90
umask 077
${TEMP_SH}
${LOGIN_SH}
${siteShell(shellQuote)}
${logins ? 'read_logins\nexec </dev/null' : ''}
set -f
${insideScript(allowed)}HF_PREFIX=${shellQuote(PREFIX_AWK)}
${sql.map(([name, text]) => `${name}=${shellQuote(text)}`).join('\n')}
${DB_SH}
${sites.map((s, i) => `dbsite ${i} ${shellQuote(s.folder)} ${shellQuote(s.name ?? '')} ${shellQuote(s.database ?? '')} ${s.forms ? 1 : 0}`).join('\n')}
rec done
`;
}

// ---- The answers --------------------------------------------------------------------------------

const ESCAPES = { 0: '\0', n: '\n', t: '\t', '\\': '\\' };
const unescape = (text) => text.replace(/\\([0nt\\])/g, (_, c) => ESCAPES[c]);

/** The rows of one answer, or null when it is not whole. */
function rowsOf(data) {
  let text;
  try {
    text = gunzipSync(Buffer.from(data ?? '', 'base64'), { maxOutputLength: RAW_FORMS + 1024 }).toString('utf8');
  } catch {
    return null;
  }
  const lines = text.split('\n').filter(Boolean);
  if (lines.pop() !== 'hf-end') return null;
  return lines.map((line) => line.split('\t').map(unescape));
}

const MAIL = /[^\s@"'<>()]+@[^\s@"'<>()]+\.[^\s@"'<>()]+/g;
const noMail = (text) => text.replace(MAIL, '[address]');
/** A login name. Of one that is a mail address only the first two letters are shown. */
export function shownName(login) {
  const name = clean(login).trim();
  return name.includes('@') ? `${name.split('@')[0].slice(0, 2)}...` : name.slice(0, 60) || '(no name)';
}

const short = (text) => createHash('sha256').update(text).digest('hex').slice(0, 16);

function readAdmins(rows) {
  const accounts = new Map();
  for (const [id, login, registered = '', from] of rows) {
    if (!/^\d{1,19}$/.test(id) || login === undefined) continue;
    const account = accounts.get(Number(id)) ?? {
      id: Number(id),
      name: shownName(login),
      hash: createHash('sha256').update(login).digest('hex'),
      registered: /^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d$/.test(registered) ? registered : '',
      network: false,
    };
    account.network ||= from === 'network';
    accounts.set(account.id, account);
  }
  return [...accounts.values()];
}

/** When the account was made, in ms, or null when the date cannot be right. */
function madeAt({ registered }, now) {
  const at = Date.parse(`${registered.replace(' ', 'T')}Z`);
  return at > 0 && at <= now + 86_400_000 ? at : null;
}
const day = (account) => account.registered.slice(0, 10) || 'not known';
const ODD_DATE = 'The date of this account is not possible (0000-00-00 or in the future). It may have been put into the database by hand.';

// ---- Administrators -----------------------------------------------------------------------------

const ADMIN_FIX = [
  'If you made this account, press "I know this account" on the result page.',
  'If not: make a backup now, remove the account in WordPress under Users, change all passwords and the keys in wp-config.php, and look for more signs such as new files and plugins.',
].join('\n');

const finding = (severity, category, title, folder, evidence, why, fix, key) => ({
  category,
  severity,
  title: title.slice(0, 300),
  where_at: folder,
  evidence,
  why,
  fix,
  dedupe_key: key,
});

const adminKey = (folder, id, hash) => `wp:admin:new:${short(folder)}:${id}:${hash.slice(0, 16)}`;

/** Compares with the last complete list of this folder, saves the new one and says what changed. */
export function compareAdmins(db, serverId, folder, accounts, now = Date.now()) {
  const at = [serverId, folder];
  const list = db.prepare('SELECT checked_at FROM wp_admin_lists WHERE server_id = ? AND folder = ?').get(...at);
  const before = new Map(
    db.prepare('SELECT * FROM wp_admins WHERE server_id = ? AND folder = ?').all(...at).map((row) => [row.user_id, row]),
  );
  const rows = accounts.map((account) => {
    const old = before.get(account.id);
    if (old?.login_hash === account.hash) {
      before.delete(account.id);
      return { account, known: old.known, since: old.since, firstSeen: old.first_seen };
    }
    const made = madeAt(account, now);
    const since = !list ? null : made === null || made > list.checked_at ? 'new' : 'promoted';
    return { account, known: list ? 0 : 1, since, firstSeen: now };
  });
  transaction(db, () => {
    db.prepare(
      `INSERT INTO wp_admin_lists (server_id, folder, checked_at) VALUES (?, ?, ?)
       ON CONFLICT(server_id, folder) DO UPDATE SET checked_at = excluded.checked_at`,
    ).run(...at, now);
    db.prepare('DELETE FROM wp_admins WHERE server_id = ? AND folder = ?').run(...at);
    const add = db.prepare(
      `INSERT INTO wp_admins (server_id, folder, user_id, login_hash, name, registered, first_seen, since, known)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    );
    for (const { account, known, since, firstSeen } of rows) {
      add.run(...at, account.id, account.hash, account.name, account.registered, firstSeen, since, known);
    }
  });
  const gone = [...before.values()].map((row) => row.name);
  const hint = (account) => (madeAt(account, now) === null ? ODD_DATE : '');

  const findings = rows
    .filter((row) => !row.known)
    .map(({ account, since }) => {
      const made = madeAt(account, now);
      const fresh = list && made !== null && made > list.checked_at ? 'It was made after the last check.' : '';
      return finding(
        'high',
        'compromise',
        since === 'promoted' ? `${account.name} became an administrator` : `New administrator: ${account.name} (made ${day(account)})`,
        folder,
        [`Name: ${account.name}`, `Account made: ${day(account)}`, account.network ? 'Also an administrator of the whole network.' : '']
          .filter(Boolean)
          .join('\n'),
        [
          'Did you make this account?',
          since === 'promoted' ? 'It is an older account that did not have these rights before.' : fresh,
          hint(account),
          'Attackers add their own administrator to get back in.',
        ]
          .filter(Boolean)
          .join(' '),
        ADMIN_FIX,
        adminKey(folder, account.id, account.hash),
      );
    });
  if (!list) {
    const lines = accounts.slice(0, 50).map((a) => `${a.name}, made ${day(a)}${a.network ? ', network administrator' : ''}${hint(a) ? `. ${hint(a)}` : ''}`);
    if (accounts.length > 50) lines.push(`and ${accounts.length - 50} more`);
    findings.push(
      finding(
        'info',
        'wordpress',
        `Administrators of this site: ${accounts.length}`,
        folder,
        lines.join('\n'),
        'This is the first list of this site. Later checks report administrators that are new.',
        'Look at the list. Remove the accounts that you do not know, in WordPress under Users.',
        `wp:admins:${folder}`,
      ),
    );
  }
  if (gone.length) {
    findings.push(
      finding(
        'info',
        'wordpress',
        'No longer an administrator',
        folder,
        gone.slice(0, 50).join('\n'),
        'These accounts were administrators at the last check.',
        'Nothing to do when you removed them yourself.',
        `wp:admin:gone:${folder}:${short(gone.join('\n'))}`,
      ),
    );
  }
  return findings;
}

/** The account that the finding with this dedupe_key is about, or null. */
export function findAccount(db, serverId, key) {
  const [, folder, id, hash] = /^wp:admin:new:([0-9a-f]{16}):(\d{1,19}):([0-9a-f]{16})$/.exec(key ?? '') ?? [];
  if (!folder || !serverId) return null;
  const rows = db.prepare('SELECT * FROM wp_admins WHERE server_id = ? AND user_id = ?').all(serverId, Number(id));
  return rows.find((row) => short(row.folder) === folder && row.login_hash.startsWith(hash)) ?? null;
}

export function markKnown(db, account) {
  db.prepare('UPDATE wp_admins SET known = 1 WHERE server_id = ? AND folder = ? AND user_id = ?').run(
    account.server_id,
    account.folder,
    account.user_id,
  );
}

// ---- Elementor forms ----------------------------------------------------------------------------

const yes = (value) => value === true || value === 'true' || value === 'yes';

/** The upload fields of the form widgets in one _elementor_data, or null when it cannot be read. */
export function uploadFields(json) {
  let data;
  try {
    data = JSON.parse(json);
  } catch {
    return null;
  }
  const fields = [];
  const todo = [data];
  for (let seen = 0; todo.length && seen < 100_000; seen += 1) {
    const node = todo.pop();
    if (!node || typeof node !== 'object') continue;
    if (Array.isArray(node)) {
      for (const child of node) todo.push(child);
      continue;
    }
    if (node.widgetType === 'form' && Array.isArray(node.settings?.form_fields)) {
      for (const field of node.settings.form_fields) {
        if (field?.field_type !== 'upload') continue;
        const types = typeof field.file_types === 'string' ? field.file_types.replace(/[^a-z0-9.,+ /_-]/gi, '').slice(0, 100) : '';
        const size = Number(field.file_sizes);
        fields.push({ required: yes(field.required), types, size: size > 0 && size < 1e6 ? size : null });
      }
    }
    todo.push(node.elements);
  }
  return fields;
}

const PRO = KNOWN_HOLES.find((hole) => hole.slug === 'elementor-pro');
const isPro = (item) => item.type === 'plugin' && (item.dir.toLowerCase() === 'elementor-pro' || item.name === 'Elementor Pro');
const holed = (items) => items.some((i) => isPro(i) && readable(i.version) && PRO.ranges.some((range) => inRange(i.version, range)));
/** Elementor may be there: it is in the list, or no plugin could be read. */
const mayHaveForms = (items) => !items.length || items.some((i) => isPro(i) || i.dir.toLowerCase() === 'elementor');
const OTHER_FORMS = ['contact-form-7', 'wpforms', 'wpforms-lite', 'gravityforms'];

function formFinding(folder, pages, dangerous) {
  const lines = pages.slice(0, 40).map(({ id, blog, title, fields }) => {
    const described = fields.slice(0, 5).map((f) =>
      [
        `upload field, ${f.required ? 'required' : 'optional'}`,
        f.types ? `allowed types: ${f.types}` : '',
        f.size ? `largest file: ${f.size} MB` : '',
      ]
        .filter(Boolean)
        .join(', '),
    );
    return `Page "${title}" (post ${id}${blog > 1 ? `, blog ${blog}` : ''}): ${described.join('; ')}`;
  });
  if (pages.length > 40) lines.push(`and ${pages.length - 40} more`);
  return finding(
    dangerous ? 'high' : 'medium',
    'wordpress',
    'A published form lets visitors upload files',
    folder,
    lines.join('\n'),
    dangerous
      ? 'The installed Elementor Pro has the hole CVE-2026-32475: a stranger can upload a program through such a form and run it. The optional upload fields are the dangerous ones.'
      : 'Anyone who can open such a page can send files to your server. A hole in the form plugin then lets them run a program.',
    [
      'Update Elementor Pro.',
      'Make the form need a login, or remove the upload field when you do not use it.',
      'Do not let the web server run PHP in the uploads folder.',
    ].join('\n'),
    `wp:forms:${folder}`,
  );
}

// ---- One run ------------------------------------------------------------------------------------

const REASONS = {
  config: 'wp-config.php cannot be read',
  prefix: 'wp-config.php holds no plain table prefix',
  login: 'wp-config.php holds no plain database login. Add the database by hand',
  client: 'the server has no mysql or mariadb program',
  refused: 'the database could not be reached or refused the login',
  admins: 'the database could not be read',
  late: 'there was not enough time',
  big: 'the answers of the database are too big',
  blogs: `only the first ${MAX_BLOGS} sites of the network were looked at`,
};

/** The saved login of each site folder, when there is one: [{ name, database, login }]. */
function savedLogins(wp, serverId, folders) {
  const rows = siteRows(wp.db, serverId);
  return folders.map((folder) => {
    const row = rows.find((r) => r.folder === folder);
    let logins = [];
    try {
      if (row) logins = wp.logins.forDatabases(serverId, [row.database_id]);
    } catch {
      // A login that cannot be decrypted: the one of wp-config.php is used.
    }
    if (!logins.length) return {};
    return { name: row.database_id.slice(SITE_PREFIX.length), database: row.db_name, login: logins[0] };
  });
}

/**
 * Looks into the database of each site. sites have folder and items (the plugins that were read).
 */
export async function checkDatabase(conn, access, { sites, allowed, wp, serverId, signal, seconds, emit, miss }) {
  if (!wp?.db || !wp.logins) return miss('the administrators and forms of the sites were not checked.');
  const saved = savedLogins(wp, serverId, sites.map((s) => s.folder));
  const wanted = sites.map((site, i) => ({ folder: site.folder, ...saved[i], forms: mayHaveForms(site.items ?? []) }));
  const logins = wanted.filter((w) => w.login).map((w) => w.login);
  const output = await records(
    conn,
    access,
    (mark) => databaseScript({ mark, seconds, allowed, sites: wanted, logins: logins.length > 0 }),
    { signal, seconds, data: logins.length ? (mark) => loginData(mark, logins) : null },
  );
  const answers = sites.map(() => ({ errors: [], admins: null, forms: [] }));
  for (const { kind, take } of output) {
    if (kind === 'dberr') {
      const [n, reason, said] = take(3);
      answers[n]?.errors.push({ reason, said });
    } else if (kind === 'admins' || kind === 'forms') {
      const [n, blog, data] = take(3);
      if (!answers[n]) continue;
      if (kind === 'admins') answers[n].admins = { rows: rowsOf(data) };
      else answers[n].forms.push({ blog: Number(blog), rows: rowsOf(data) });
    }
  }
  signal?.throwIfAborted();
  if (!output.some((r) => r.kind === 'done')) miss('reading the databases took too long, so not all of them were read.');
  for (const [i, site] of sites.entries()) {
    const { errors, admins, forms } = answers[i];
    const items = site.items ?? [];
    for (const { reason, said } of errors) {
      const what = admins ? 'not all of its database was looked at' : 'the administrators and forms were not checked';
      miss(`${site.folder}: ${what}: ${clean(said || REASONS[reason] || REASONS.admins).slice(0, 300).replace(/\.$/, '')}.`);
    }
    if (!admins && !errors.length) miss(`${site.folder}: the administrators and forms were not checked: ${REASONS.late}.`);
    if (items.some((item) => item.type === 'plugin' && OTHER_FORMS.includes(item.dir.toLowerCase()))) {
      miss(`${site.folder}: upload fields of other form plugins (Contact Form 7, WPForms, Gravity Forms) were not looked at.`);
    }
    if (!admins) continue;
    if (!admins.rows) miss(`${site.folder}: the list of administrators could not be read.`);
    else if (admins.rows.length > MAX_ADMINS) miss(`${site.folder}: there are over ${MAX_ADMINS} administrators, so they were not compared.`);
    else {
      try {
        compareAdmins(wp.db, serverId, site.folder, readAdmins(admins.rows)).forEach(emit);
      } catch (error) {
        console.error(`The list of administrators was not saved (${error.code ?? error.name}).`);
        miss(`${site.folder}: the administrators were not compared.`);
      }
    }

    const pages = [];
    for (const { blog, rows } of forms) {
      const where = blog > 1 ? `${site.folder} (blog ${blog})` : site.folder;
      if (!rows) {
        miss(`${where}: the published forms could not be read.`);
        continue;
      }
      if (rows.length > MAX_FORM_ROWS) miss(`${where}: only the first ${MAX_FORM_ROWS} pages with an upload field were looked at.`);
      for (const [id, title = '', json = ''] of rows.slice(0, MAX_FORM_ROWS)) {
        if (!/^\d{1,19}$/.test(id)) continue;
        const fields = json ? uploadFields(json) : null;
        if (!fields) miss(`${where}: the form settings of post ${id} could not be read (broken or over 5 MB), so it was not checked.`);
        else if (fields.length) pages.push({ id, blog, fields, title: noMail(clean(title)).slice(0, 80) });
      }
    }
    if (pages.length) emit(formFinding(site.folder, pages, holed(items)));
  }
}
