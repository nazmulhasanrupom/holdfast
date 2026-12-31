// The remote half of a restore: POSIX sh scripts that receive, check and apply an archive.
// Every value goes through shellQuote. Reports go to stderr behind a random marker.
import { CONTAINER_FACTS, LOGIN_SH, MYSQL_NEEDS, POSTGRES_NEEDS, TEMP_SH } from './backup-script.js';
import { DB_KIND_SH } from './db-image.js';
import { MYSQL_IMPORT, USERS_CHECK_SH, USERS_RESTORE_SH, hasUsers, replaceLines } from './mysql-users.js';
import { LINKS, LIST } from './restore-links.js';
import { moveReady, siteRestoreShell } from './restore-sites.js';
import { SITE_NAME, siteShell } from './sites.js';
import { shellQuote } from './ssh.js';

const CONTAINER = /^[A-Za-z0-9][A-Za-z0-9_.-]*$/;
const BQ = '`';

/** A restore may not be unpacked into these folders themselves. */
export const SYSTEM_FOLDERS = [
  '/', '/bin', '/boot', '/dev', '/etc', '/home', '/lib', '/lib32', '/lib64', '/libx32', '/media', '/mnt', '/opt',
  '/proc', '/root', '/run', '/sbin', '/srv', '/sys', '/tmp', '/usr', '/var', '/var/lib', '/var/log', '/var/tmp',
];
/** Nothing below these either. */
export const SYSTEM_TREES = [
  '/bin', '/boot', '/dev', '/etc', '/lib', '/lib32', '/lib64', '/libx32', '/proc', '/run', '/sbin', '/sys',
  '/usr/bin', '/usr/lib', '/usr/sbin',
];

export const isSystemFolder = (path) =>
  SYSTEM_FOLDERS.includes(path) || SYSTEM_TREES.some((tree) => path.startsWith(`${tree}/`));

const PATH = 'PATH="$PATH:/usr/local/sbin:/usr/local/bin:/usr/sbin:/sbin"; export PATH';
const TEMP = '/var/tmp/server-manager.????????';
const SIZE = '$(wc -c <"$A" 2>/dev/null | tr -d \' \')';

/** Makes the temporary folder and says how much room there is: two lines, path and KiB. */
export const PREPARE = `${PATH}
umask 077
T=$(mktemp -d /var/tmp/server-manager.XXXXXXXX) || T=''
# A login without root may not write there: then a folder in its home, outside every web root.
if [ -z "$T" ] && [ "$(id -u)" != 0 ] && [ -n "$HOME" ]; then
  h=$(cd -P "$HOME" 2>/dev/null && pwd -P)
  case $h/ in
    /|//|*/public_html/*|*/htdocs/*) ;;
    *) T=$(mktemp -d "$h/.server-manager.XXXXXXXX") ;;
  esac
fi
[ -n "$T" ] || exit 91
printf '%s\\n' "$T"
df -Pk "$T" | awk 'NR == 2 { print $4 }'`;

// The folder is one that PREPARE made: in /var/tmp, or straight in the home folder of a login
// without root. Anything else is never written to or removed.
const head = (dir) => `${PATH}
cd / || exit 90
T=${shellQuote(dir)}
case $T in
  ${TEMP}) case \${T#/var/tmp/} in */*) exit 92 ;; esac ;;
  /?*/.server-manager.????????)
    h=$(cd -P "$HOME" 2>/dev/null && pwd -P)
    { [ "$(id -u)" != 0 ] && [ -n "$h" ] && [ "$h" != / ] && [ "$T" = "$h/\${T##*/}" ]; } || exit 92 ;;
  *) exit 92 ;;
esac
A=$T/a.tar.gz`;

/**
 * The names of the database users of the server, in a shell of its own: when it fails, the rest
 * of the look goes on. With logins, loginData comes on stdin.
 */
const usersLook = (databases, logins) =>
  [
    '(',
    'umask 077',
    's dbusers',
    TEMP_SH,
    LOGIN_SH,
    ...(logins ? ['read_logins'] : []),
    'exec </dev/null',
    `MYSQL_IMPORT=${shellQuote(MYSQL_IMPORT)}`,
    USERS_CHECK_SH,
    "dc=''",
    'if command -v mariadb >/dev/null 2>&1; then dc=mariadb; elif command -v mysql >/dev/null 2>&1; then dc=mysql; fi',
    ...databases.map((id, i) => `users_names ${i} ${shellQuote(id.split(':').slice(2).join(':'))}`),
    ')',
  ].join('\n');

/**
 * Reads what the server is like now. It changes nothing. databases: MySQL ids whose user names
 * are read too.
 */
export const liveScript = (marker, { databases = [], logins = false } = {}) => `M=${shellQuote(marker)}
${PATH}
FACTS=${shellQuote(CONTAINER_FACTS)}
s() { printf '\\n%s %s\\n' "$M" "$1"; }
${databases.length ? usersLook(databases, logins) : ''}
limit=''
if command -v timeout >/dev/null 2>&1 && timeout 5 true >/dev/null 2>&1; then limit='timeout 30'; fi
s machine; id=$(cat /etc/machine-id 2>/dev/null); [ -z "$id" ] || printf '%s' "server-manager:$id" | sha256sum 2>/dev/null | cut -c 1-64
s hostname; hostname 2>/dev/null || cat /proc/sys/kernel/hostname 2>/dev/null
s os; sed -n 's/^PRETTY_NAME=//p' /etc/os-release 2>/dev/null | head -n 1 | tr -d "\\"'"
s free; df -Pk /var/tmp 2>/dev/null | awk 'NR == 2 { print $4 }'
s users; awk -F: '$3 >= 1000 && $3 <= 65533 { print $1 ":" $3 }' /etc/passwd 2>/dev/null
if command -v docker >/dev/null 2>&1 && $limit docker version --format '{{.Server.Version}}' >/dev/null 2>&1; then
  s docker; echo yes
  s compose
  if docker compose version >/dev/null 2>&1; then echo v2; elif docker-compose version >/dev/null 2>&1; then echo v1; fi
  s containers; ids=$($limit docker ps -a -q 2>/dev/null); [ -z "$ids" ] || $limit docker inspect -f "$FACTS" $ids 2>/dev/null
  s volumes; $limit docker volume ls -q 2>/dev/null
fi
s end
exit 0`;

/** The names that usersLook read: {database id: [{user, host}]}. A database not read is left out. */
function readUsers(lines, databases) {
  const read = {};
  const text = (hex) => Buffer.from(hex.slice(1), 'hex').toString('utf8');
  for (const line of lines) {
    const [at, user, host] = line.split(' ');
    const id = databases[at];
    if (id && user === 'read') read[id] = [];
    else if (read[id] && host) read[id].push({ user: text(user), host: text(host) });
  }
  return read;
}

/** The facts of liveScript, or null when its answer is not complete. */
export function parseLive(output, marker, access, databases = []) {
  const sections = new Map();
  let lines = null;
  for (const line of output.split('\n')) {
    if (line.startsWith(`${marker} `)) sections.set(line.slice(marker.length + 1), (lines = []));
    else if (line.trim()) lines?.push(line.trim());
  }
  if (!sections.has('end')) return null;
  const all = (key) => sections.get(key) ?? [];
  const one = (key) => all(key)[0] ?? null;
  const containers = all('containers').flatMap((line) => {
    try {
      const found = JSON.parse(line);
      const name = String(found.name ?? '').replace(/^\//, '');
      const { image, project, service } = found;
      const volumes = (found.mounts ?? []).filter((mount) => mount?.Type === 'volume').map((mount) => mount.Name);
      return [{ name, running: found.running === true, image, project, service, volumes }];
    } catch {
      return [];
    }
  });
  return {
    access,
    machineId: one('machine'),
    hostname: one('hostname'),
    os: one('os'),
    freeKb: Number(one('free')) || null,
    users: all('users').map((line) => ({ name: line.split(':')[0], uid: Number(line.split(':')[1]) })),
    docker: one('docker') === 'yes',
    compose: one('compose'),
    containers,
    volumes: all('volumes'),
    ...(databases.length && { dbUsers: readUsers(all('dbusers'), databases) }),
  };
}

export const removeScript = (dir) => `${head(dir)}
rm -rf -- "$T"`;

/** Writes stdin to the archive file. A file that did not arrive whole removes itself. */
export const receiveScript = (dir, size) => `${head(dir)}
trap '' HUP PIPE
umask 077
cat >"$A"
[ "${SIZE}" = ${Number(size)} ] || { rm -rf -- "$T"; exit 6; }`;

const COMMON = String.raw`
problem() { printf '%s problem %s\n' "$M" "$1" >&2; }
# finished <f|v|d> <number>: this item of the order came back whole.
finished() { printf '%s done %s %s\n' "$M" "$1" "$2" >&2; }
refused() { printf '%s refused %s\n' "$M" "$1" >&2; exit 5; }
gnu=''
if tar --version 2>/dev/null | grep -q 'GNU tar'; then gnu=1; fi

# Prints a path as the archive spells it, or fails.
member() {
  P=$(printf '%s' "$1" | sed 's|^/*||') LC_ALL=C awk 'BEGIN { p = ENVIRON["P"] }
    { l = $0; s = ""; if (substr(l, 1, 2) == "./") { s = "./"; l = substr(l, 3) }
      if (l == p || index(l, p "/") == 1) { print s p; found = 1; exit } }
    END { exit !found }' "$T/list"
}

# For a backup that did not record where a volume was.
volume_member() {
  N=$1 LC_ALL=C awk 'BEGIN { n = "volumes/" ENVIRON["N"] "/_data" }
    { l = $0; s = ""; if (substr(l, 1, 2) == "./") { s = "./"; l = substr(l, 3) }
      i = index("/" l "/", "/" n "/")
      if (i) { print s substr(l, 1, i - 1 + length(n)); found = 1; exit } }
    END { exit !found }' "$T/list"
}

volume_path() {
  if [ -n "$2" ]; then member "$2"; else volume_member "$1"; fi
}
`;

const dumpMember = (id) => {
  const [kind, where, ...rest] = id.split(':');
  const container = rest.join(':');
  if (!['mysql', 'postgres'].includes(kind)) return null;
  if (where === 'host') return { kind, where, container: '', file: `databases/${kind}-host.sql` };
  if (where === 'site') {
    return kind === 'mysql' && SITE_NAME.test(container) ? { kind, where, container, file: `databases/mysql-site-${container}.sql` } : null;
  }
  if (where !== 'docker' || !CONTAINER.test(container)) return null;
  return { kind, where, container, file: `databases/${kind}-docker-${container}.sql` };
};

const placeOf = (where, container) => {
  if (where === 'site') return `of the site ${container}`;
  return where === 'host' ? 'on the server' : `in container ${container}`;
};

export const databaseName = ({ kind, where, container }) =>
  `${kind === 'mysql' ? 'MySQL' : 'PostgreSQL'} ${placeOf(where, container)}`;

const system = `system_folder() {
  case $1 in ${[...SYSTEM_FOLDERS, ...SYSTEM_TREES.map((tree) => `${tree}/*`)].join('|')}) return 0 ;; esac
  return 1
}`;

/** The checks of a move before the safety backup. loginData must be sent on stdin when logins. */
export function moveCheckScript(dir, move, marker, { logins = false } = {}) {
  return [
    `M=${shellQuote(marker)}`,
    head(dir),
    'umask 077',
    'trap \'rm -rf -- "$T"\' EXIT',
    "trap 'exit 130' HUP INT TERM",
    LOGIN_SH,
    siteShell(shellQuote),
    COMMON,
    DATABASES,
    system,
    siteRestoreShell(),
    ...(logins ? ['read_logins'] : []),
    'exec </dev/null',
    `s_target ${shellQuote(move.folder)} ${shellQuote(move.shared ? '1' : '')}`,
    `s_target_login ${shellQuote(move.name)} ${shellQuote(move.database ?? '')}`,
    `printf '%s complete\\n' "$M" >&2`,
  ].join('\n');
}

/** site_ready or site_import for one site database of the order. */
function siteCall(command, { name, folder, database }, last) {
  return [command, ...[name, folder ?? '', database ?? '', last].map(shellQuote)].join(' ');
}

/** Checks the received file before anything is changed. */
export function verifyScript(dir, size, { folders = [], volumes = [], databases = [] }, marker) {
  const lines = [
    `M=${shellQuote(marker)}`,
    head(dir),
    COMMON,
    LIST,
    String.raw`
[ "` + SIZE + String.raw`" = ` + Number(size) + String.raw` ] || refused 'The backup did not arrive whole on the server.'
gzip -t "$A" >/dev/null 2>&1 || refused 'The backup file is damaged.'
list_archive || refused 'The backup file could not be read.'
# The description of the backup is not part of the data: it is never unpacked.
if [ "$(head -n 1 "$T/list")" = server-manager/manifest.json ]; then
  LC_ALL=C awk 'index($0, "server-manager/") != 1' "$T/list" >"$T/data" && mv "$T/data" "$T/list" ||
    refused 'The backup file could not be read.'
fi
found=''
there() { if [ "$1" = 0 ]; then found=1; else problem "Not in this backup: $2"; fi; }`,
  ];
  for (const { name, path } of folders) {
    lines.push(`member ${shellQuote(path)} >/dev/null; there $? ${shellQuote(name)}`);
  }
  for (const { name, path } of volumes) {
    lines.push(`volume_path ${shellQuote(name)} ${shellQuote(path ?? '')} >/dev/null; there $? ${shellQuote(`volume ${name}`)}`);
  }
  for (const db of databases.map(dumpMember).filter(Boolean)) {
    lines.push(`member ${shellQuote(db.file)} >/dev/null; there $? ${shellQuote(databaseName(db))}`);
  }
  lines.push(`[ -n "$found" ] || refused 'None of the chosen items are in this backup.'`);
  lines.push(`printf '%s complete\\n' "$M" >&2`);
  return lines.join('\n');
}

// It runs inside the database container, as MYSQL_IMPORT does.
const POSTGRES_IMPORT = String.raw`if [ "$` + '{1:-}' + String.raw`" = saved ]; then
  shift
  IFS= read -r u; IFS= read -r PGPASSWORD; export PGPASSWORD
  exec psql -w "$@" -X -q -A -t -U "$u" -d postgres
fi
exec psql -X -q -A -t -U "$` + '{POSTGRES_USER:-postgres}' + String.raw`" -d postgres`;

// The app must still be able to log in after files were put back.
const REACHABLE = String.raw`
# Remembers the login keys of the login user and of root, with owners and modes.
keys_remember() {
  n=0
  for u in "$LOGIN" root; do
    [ -n "$u" ] || continue
    h=$(U=$u awk -F: '$1 == ENVIRON["U"] { print $6; exit }' /etc/passwd)
    f=$h/.ssh/authorized_keys
    if [ -z "$h" ] || [ ! -f "$f" ]; then continue; fi
    n=$((n + 1))
    cp -- "$f" "$T/keys.$n" || continue
    printf '%s\n' "$h" >"$T/home.$n"
    stat -c '%u:%g %a' "$h" "$h/.ssh" "$f" >"$T/own.$n" 2>/dev/null
  done
}

# Adds the remembered lines that are missing now.
keys_back() {
  for k in "$T"/keys.*; do
    [ -f "$k" ] || continue
    n=$(printf '%s' "$k" | sed 's/.*\.//')
    IFS= read -r h <"$T/home.$n"
    d=$h/.ssh
    f=$d/authorized_keys
    [ ! -h "$f" ] || rm -f -- "$f"
    mkdir -p -- "$d" 2>/dev/null
    [ ! -s "$f" ] || [ -z "$(tail -c 1 "$f")" ] || echo >>"$f"
    kept=1
    while IFS= read -r line || [ -n "$line" ]; do
      [ -n "$line" ] || continue
      grep -qxF -e "$line" "$f" 2>/dev/null || printf '%s\n' "$line" >>"$f" || kept=''
    done <"$k"
    [ -n "$kept" ] || problem "The SSH login keys could not be kept. Check $f before you close your session."
    i=0
    while read -r owner mode; do
      i=$((i + 1))
      case $i in 1) p=$h ;; 2) p=$d ;; *) p=$f ;; esac
      chown "$owner" "$p" 2>/dev/null
      chmod "$mode" "$p" 2>/dev/null
    done <"$T/own.$n"
    rm -f -- "$k"
  done
}

ssh_old=''
ssh_ok() { s=$(command -v sshd) || s=/usr/sbin/sshd; [ -x "$s" ] && "$s" -t >/dev/null 2>&1; }
ssh_keep() { reverted=''; if ssh_ok && cp -a /etc/ssh "$T/ssh.old" 2>/dev/null; then ssh_old=1; fi; }
ssh_check() {
  [ -n "$ssh_old" ] || return 0
  ssh_old=''
  ssh_ok && return 0
  reverted=1
  aside=/etc/ssh.from-backup-$STAMP
  if mv /etc/ssh "$aside" && cp -a "$T/ssh.old" /etc/ssh; then
    problem "The SSH settings from the backup do not work here, so the old /etc/ssh was put back. The ones from the backup are in $aside."
  else
    problem "The SSH settings from the backup do not work, and the old ones could not be put back. Check /etc/ssh before you close your session."
  fi
}
`;

// Containers and compose projects, for "put everything back as it was".
const SMART = String.raw`
step() { printf '%s step %s\n' "$M" "$1" >&2; }
limited() { if command -v timeout >/dev/null 2>&1; then timeout 900 "$@"; else "$@"; fi; }

# compose_up <project> <arguments of compose>
compose_up() {
  name=$1; shift
  if docker compose version >/dev/null 2>&1; then dc='docker compose'
  elif command -v docker-compose >/dev/null 2>&1; then dc=docker-compose
  else problem "The project $name was not started: Docker Compose was not found."; return 1; fi
  before=''
  for a in "$@"; do
    if [ "$before" = -f ] && [ ! -f "$a" ]; then
      problem "The project $name was not started, this file is not on the server: $a"
      return 1
    fi
    before=$a
  done
  limited $dc "$@" >/dev/null 2>"$T/err" && return 0
  problem "The project $name did not start completely: $(grep -v '^[[:space:]]*$' "$T/err" | tail -n 1 | cut -c 1-200)"
  return 1
}

# The container of a compose service, by its labels: a new one may have another name.
box_of() {
  docker ps -a --filter "label=com.docker.compose.project=$1" --filter "label=com.docker.compose.service=$2" \
    --format '{{.Names}}' 2>/dev/null | head -n 1
}

# up_check <name> <project or empty> <service>
up_check() {
  if [ -n "$2" ]; then
    [ -n "$(docker ps -q --filter "label=com.docker.compose.project=$2" --filter "label=com.docker.compose.service=$3")" ] && return 0
  else
    [ "$(docker inspect -f '{{.State.Running}}' "$1" 2>/dev/null)" = true ] && return 0
  fi
  problem "Not running after the restore: $1"
}
`;

const composeArgs = ({ project, workingDir, files }) =>
  ['-p', project, '--project-directory', workingDir, ...files.flatMap((file) => ['-f', file]), 'up', '-d'];

// <f|v|d><number> says which item of the order a member belongs to, for finished().
const wants = (folders, all) =>
  folders.flatMap(({ name, path }) => {
    const tag = `f${all.findIndex((f) => f.name === name)}`;
    // The chosen item may be a link to the folder: it goes back too.
    return [...new Set([path, name])].map(
      (value) => `want ${tag} ${shellQuote(value)}${value === path ? ` || lost ${tag}` : ''}`,
    );
  });

/** The commands that put folders back to their place, keeping the server reachable. */
function inPlace(folders, all) {
  if (!folders.length) return [];
  const ssh = folders.filter(({ name, path }) => [name, path].some((at) => /^\/etc(\/ssh(\/.*)?)?$/.test(at)));
  // When the old SSH settings were put back, what holds them did not come back whole.
  const undone = ssh.map(({ name }) => `f${all.findIndex((f) => f.name === name)}`).join(' ');
  return [
    'INTO=/',
    ...wants(folders, all),
    'keys_remember',
    ...(ssh.length ? ['ssh_keep'] : []),
    'unpack_list',
    'ssh_check',
    'keys_back',
    ssh.length ? `report_whole \${reverted:+${undone}}` : 'report_whole',
  ];
}

/** The commands of a plan, in its order. */
function smartLines(steps, cold, sites, { folders = [], volumes = [], databases = [] }) {
  const lines = [];
  // Cut short: a long list of names would take the script over the limit of one argument.
  const say = (text) => lines.push(`step ${shellQuote(text.length > 300 ? `${text.slice(0, 300)}...` : text)}`);
  const call = (name, ...args) => lines.push([name, ...args.map(shellQuote)].join(' '));
  for (const step of steps) {
    say(step.text);
    if (step.kind === 'folders') lines.push(...inPlace(step.folders, folders));
    else if (step.kind === 'aside') {
      // Never unpacked over / when the side folder cannot be made.
      lines.push(
        `if mkdir -p ${shellQuote(step.to)} && chmod 700 ${shellQuote(step.to)}; then`,
        `INTO=${shellQuote(step.to)}`,
        ...wants(step.folders, folders),
        'unpack_list',
        'report_whole',
        `else problem ${shellQuote(`The folder could not be made: ${step.to}`)}; fi`,
      );
    } else if (step.kind === 'volume') {
      const at = volumes.findIndex((v) => v.name === step.name);
      call(`each v ${at} volume_back`, step.name, step.path ?? '', step.database ? '1' : '', cold.includes(step.name) ? '1' : '');
    }
    else if (step.kind === 'start') {
      lines.push(
        `docker start ${shellQuote(step.name)} >/dev/null 2>"$T/err" || problem ${shellQuote(`The container could not be started: ${step.name}`)}`,
      );
      if (step.database) call('db_wait', step.database, step.name);
    } else if (step.kind === 'compose-db') {
      call('compose_up', step.project, ...composeArgs(step), ...step.services);
      for (const { kind, service, name } of step.wait) {
        lines.push(`box=$(box_of ${shellQuote(step.project)} ${shellQuote(service)})`);
        lines.push(`[ -z "$box" ] || db_wait ${shellQuote(kind)} "$box" || problem ${shellQuote(`The database did not get ready: ${name}`)}`);
      }
    } else if (step.kind === 'database') {
      const db = dumpMember(step.id);
      if (!db) continue;
      const each = `each d ${databases.indexOf(step.id)}`;
      if (db.where === 'site') {
        const site = sites.find((s) => s.name === db.container);
        if (site) lines.push(`${each} ${siteCall('site_import', site, databaseName(db))}`);
        continue;
      }
      let box = shellQuote(db.container);
      if (step.project) {
        lines.push(`found=$(box_of ${shellQuote(step.project)} ${shellQuote(step.service)})`);
        lines.push(`[ -n "$found" ] || found=${box}`);
        box = '"$found"';
      }
      lines.push(`${each} ${db.kind}_back ${box} ${shellQuote(db.file)} ${shellQuote(databaseName(db))}`);
    } else if (step.kind === 'compose-up') call('compose_up', step.project, ...composeArgs(step));
    else if (step.kind === 'check') {
      lines.push('sleep 3');
      for (const c of step.containers) call('up_check', c.name, c.project ?? '', c.service ?? '');
    }
  }
  return lines;
}

// Folder mode: everything goes below a new or empty folder. Nothing else is touched.
const INTO_FOLDER = String.raw`
if [ -e "$G" ] || [ -h "$G" ]; then
  if [ ! -d "$G" ] || [ -n "$(ls -A "$G" 2>&1)" ]; then refused "This folder is not empty: $G. Choose another one."; fi
  made=''
else
  mkdir -p "$(dirname "$G")" 2>/dev/null && mkdir "$G" 2>/dev/null || refused "The folder could not be made: $G"
  made=1
fi
real=$(cd -P "$G" && pwd -P) || refused "The folder cannot be opened: $G"
if system_folder "$real"; then
  [ -z "$made" ] || rmdir "$G"
  refused "Choose a folder that is not a system folder."
fi
chmod 700 "$G" || refused "The folder could not be closed to other users: $G"
`;

const APPLY = String.raw`
[ -f "$A" ] && [ -f "$T/list" ] || refused 'The backup is no longer in the temporary folder.'
did=''
keep=--keep-directory-symlink
reverted=''
: >"$T/members"
: >"$T/tags"
: >"$T/whole"

# want <item> <path>, want_volume <item> <name> <path>: what the next unpack_list takes.
taken() { printf '%s\n' "$2" >>"$T/members"; printf '%s %s\n' "$1" "$2" >>"$T/tags"; }
want() { m=$(member "$2") && taken "$1" "$m"; }
want_volume() { m=$(volume_path "$2" "$3") && taken "$1" "$m"; }
lost() { printf '%s \n' "$1" >>"$T/tags"; }

# each <f|v|d> <number> <command>...: the command sets whole when its item came back whole.
each() {
  kind=$1; at=$2; shift 2
  whole=''
  "$@"
  [ -z "$whole" ] || finished "$kind" "$at"
}

# report_whole [item]...: says which items of the last unpack_list are whole, except these.
report_whole() {
  while IFS= read -r t; do
    case " $* " in *" $t "*) continue ;; esac
    finished "$` + '{t%"${t#?}"}' + String.raw`" "$` + '{t#?}' + String.raw`"
  done <"$T/whole"
  : >"$T/whole"
}

# Which items of $T/tags are whole after a call of unpack. A tar that was cut off finishes nothing,
# and neither does an error that cannot be matched to an item for sure.
# whole_items <1: unpack failed>
whole_items() {
  all=''
  : >"$T/why"
  : >"$T/unsure"
  if [ -n "$1" ]; then
    # GNU tar goes on after an error about one file and ends with 2. BusyBox may stop at it.
    [ "$rc" = 0 ] || { [ -n "$gnu" ] && [ "$rc" = 2 ] && [ -s "$T/shown" ]; } || all=1
    [ ! -e "$T/shown" ] || cp -- "$T/shown" "$T/why"
    [ "$unknown" = 0 ] || grep "$SEP$" "$T/outside" >"$T/unsure"
  fi
  ALL=$all B=$base LC_ALL=C awk '
    BEGIN { for (i = 128; i < 256; i++) code[sprintf("%c", i)] = i; all = ENVIRON["ALL"] != "" }
    # A name as GNU tar writes it in a message; octal as in the C locale.
    function shown(s, octal,  i, c, out) {
      for (i = 1; i <= length(s); i++) {
        c = substr(s, i, 1)
        if (c == "\\" || c == ":") out = out "\\"
        if (octal && (c in code)) out = out sprintf("\\%03o", code[c])
        else out = out c
      }
      return out
    }
    function under(name, m) { return name == m || index(name, m "/") == 1 }
    function about(line, s) { return index(line, "tar: " s ": ") == 1 || index(line, "tar: " s "/") == 1 }
    FILENAME == ARGV[1] {
      i = index($0, " ")
      n++
      tag[n] = substr($0, 1, i - 1)
      path[n] = substr($0, i + 1)
      if (path[n] == "") bad[tag[n]] = 1
      next
    }
    FILENAME == ARGV[2] {
      found = 0
      linked = "could not be linked or copied: " ENVIRON["B"] "/"
      for (i = 1; i <= n; i++) {
        if (path[i] == "") continue
        if (index($0, linked) == 1) { m = path[i]; sub(/^\.\//, "", m); hit = under(substr($0, length(linked) + 1), m) }
        else hit = about($0, shown(path[i], 0)) || about($0, shown(path[i], 1))
        if (hit) { bad[tag[i]] = 1; found = 1 }
      }
      if (!found || /No space left|Quota exceeded|Wrote only/) all = 1
      next
    }
    {
      name = substr($0, 1, index($0, "\002") - 1)
      for (i = 1; i <= n; i++) if (path[i] != "" && under(name, path[i])) bad[tag[i]] = 1
    }
    END {
      if (all) exit
      for (i = 1; i <= n; i++) if (!(tag[i] in bad) && !said[tag[i]]++) print tag[i]
    }' "$T/tags" "$T/why" "$T/unsure" >"$T/whole"
}

# unpack <folder> <leading parts to drop> <member>...
unpack() {
  into=$1; strip=$2; shift 2
  base=$` + '{into%/}' + String.raw`
  far=''
  unknown=0
  : >"$T/unlinked"
  if links_outside "$@"; then
    far=1
    k=$(cat "$T/first")
    if ! link_folder "$(shift $((k - 1)); below "$1")"; then
      problem "Not everything could be put back: no folder could be made for files with more than one name."
      rc=1
      rm -f -- "$T/shown"
      return 1
    fi
  fi
  if [ -n "$far" ] && [ -n "$gnu" ]; then
    unpack_far "$@"
  elif [ -n "$far" ]; then
    unpack_far_busybox "$@"
  elif [ -n "$gnu" ]; then
    tar -xzf "$A" --no-unquote -C "$into" -p --numeric-owner $keep \
      --strip-components="$strip" -- "$@" >/dev/null 2>"$T/tarerr"
  else
    # BusyBox reads names as patterns.
    count=$#
    for name in "$@"; do set -- "$@" "$(printf '%s' "$name" | sed 's/[][\\*?]/\\&/g')"; done
    shift "$count"
    tar -xzf "$A" -C "$into" --numeric-owner --strip-components "$strip" -- "$@" >/dev/null 2>"$T/tarerr"
  fi
  rc=$?
  if [ -n "$far" ]; then
    # A link from the helper folder fails across file systems: then it is copied below.
    helped='Cannot hard link to .*\.server-manager-links\.'
    if [ -z "$gnu" ] || grep -q "$helped" "$T/tarerr"; then link_outside; fi
    if grep -q "$helped" "$T/tarerr"; then
      grep -v "$helped" "$T/tarerr" >"$T/shown"; mv "$T/shown" "$T/tarerr"
      grep -q -v -e 'previous errors' -e 'emoving leading' -e 'in the future' "$T/tarerr" || rc=0
    fi
    drop_links
    unknown=$(grep -c "$SEP$" "$T/outside")
    if [ "$unknown" != 0 ]; then
      first=$(grep "$SEP$" "$T/outside" | head -n 1 | cut -d "$SEP" -f 1)
      problem "Files with more than one name not restored, as this tar cannot tell where their content is: $unknown, for example $first"
    fi
  fi
  [ "$rc" != 0 ] || [ -s "$T/unlinked" ] || [ "$unknown" != 0 ] || return 0
  : >"$T/shown"
  [ "$rc" = 0 ] || grep -v -e 'previous errors' -e 'emoving leading' -e 'in the future' "$T/tarerr" >"$T/shown"
  sed 's/^/could not be linked or copied: /' "$T/unlinked" >>"$T/shown"
  total=$(wc -l <"$T/shown" | tr -d ' ')
  head -n 10 "$T/shown" >"$T/first-lines"
  while IFS= read -r line; do problem "Not everything could be put back: $line"; done <"$T/first-lines"
  [ "$total" -le 10 ] || problem "Not everything could be put back: and $((total - 10)) more errors."
  [ "$total" != 0 ] || [ "$rc" = 0 ] || problem "Some files could not be put back."
  return 1
}

# Unpacks the listed members, leaving out those inside another listed one.
unpack_list() {
  : >"$T/whole"
  sort -u "$T/members" >"$T/sorted"
  set --
  while IFS= read -r p; do
    inside=''
    while IFS= read -r q; do
      [ "$q" = "$p" ] && continue
      case $p in "$q"/*) inside=1 ;; esac
    done <"$T/sorted"
    [ -n "$inside" ] || set -- "$@" "$p"
  done <"$T/sorted"
  : >"$T/members"
  if [ $# != 0 ]; then
    did=1
    if unpack "$INTO" 0 "$@"; then whole_items ''; else whole_items 1; fi
  fi
  : >"$T/tags"
}
`;

const VOLUMES = String.raw`
# Waits for the network port: while a new database sets itself up, it does not listen there.
db_wait() {
  i=0
  down=0
  while [ "$i" -lt 300 ] && [ "$down" -lt 15 ]; do
    case $1 in
      postgres) docker exec "$2" pg_isready -q -h 127.0.0.1 >/dev/null 2>&1 && return 0 ;;
      mysql) docker exec "$2" sh -c 'a=mysqladmin; command -v mariadb-admin >/dev/null 2>&1 && a=mariadb-admin; exec "$a" -h127.0.0.1 ping' >/dev/null 2>&1 && return 0 ;;
    esac
    if [ "$(docker inspect -f '{{.State.Running}}' "$2" 2>/dev/null)" = true ]; then down=0; else down=$((down + 1)); fi
    sleep 1
    i=$((i + 1))
  done
  return 1
}

start_stopped() {
  for c in $stopped; do
    docker start "$c" >/dev/null 2>"$T/err" || problem "A container could not be started again. Start it by hand: $c"
  done
  stopped=''
}

move_all() {
  find "$1" -mindepth 1 -maxdepth 1 -exec sh -c 'exec mv -- "$@" "$0"' "$2" {} +
}

${DB_KIND_SH}

# Whether a database or another container serves again after it was started.
serves() {
  image=$(docker inspect -f '{{.Config.Image}}' "$1" 2>/dev/null | tr '[:upper:]' '[:lower:]' | sed 's/@.*$//; s/:[^/]*$//')
  case $(db_kind "$image") in
    postgres) db_wait postgres "$1" ;;
    mysql) db_wait mysql "$1" ;;
    *) sleep 3; [ "$(docker inspect -f '{{.State.Running}} {{.State.Restarting}}' "$1" 2>/dev/null)" = 'true false' ] ;;
  esac
}

# The undo of a database volume. Its files must not mix with newer ones, so the present ones move
# into a folder beside it. They are deleted only when the database serves again.
# volume_swap <name> <volume folder> <unpack into> <leading parts to drop> <member>
volume_swap() {
  started=$stopped
  owner=$(stat -c '%u:%g' "$2"); mode=$(stat -c '%a' "$2")
  if ! aside=$(mktemp -d "$2.before-XXXXXXXX" 2>"$T/err"); then
    problem "$1: No folder could be made beside the volume, so it was left as it is."
    start_stopped
    return
  fi
  if ! move_all "$2" "$aside" 2>"$T/err"; then
    if move_all "$aside" "$2" 2>"$T/err" && rmdir "$aside"; then
      problem "$1: The files could not be moved aside, so the volume was left as it is."
    else
      problem "$1: The files could not be moved aside. Some of them are on the server in $aside"
    fi
    start_stopped
    return
  fi
  did=1
  if ! unpack "$3" "$4" "$5"; then
    if find "$2" -mindepth 1 -maxdepth 1 -exec rm -rf -- {} + && move_all "$aside" "$2" && rmdir "$aside"; then
      chown "$owner" "$2"; chmod "$mode" "$2"
      problem "$1: The volume was left with the data it had before."
    else
      problem "$1: The data that was there before is on the server in $aside"
    fi
    start_stopped
    return
  fi
  start_stopped
  good=''
  for c in $started; do
    if serves "$c"; then good=1; else good=''; break; fi
  done
  if [ -n "$good" ]; then
    if rm -rf -- "$aside"; then whole=1
    else problem "$1: The old data could not be deleted. It is on the server in $aside"; fi
  else
    problem "$1: No container was seen running on it, so the data that was there before is kept on the server in $aside"
  fi
}

# volume_back <name> <path> <1: of a database> <1: a whole copy from a safety backup>
volume_back() {
  m=$(volume_path "$1" "$2") || return 0
  command -v docker >/dev/null 2>&1 || { problem "Docker was not found, so this volume was not restored: $1"; return; }
  docker volume inspect "$1" >/dev/null 2>&1 || docker volume create "$1" >/dev/null 2>"$T/err" ||
    { problem "The volume could not be made: $1"; return; }
  mp=$(docker volume inspect -f '{{.Mountpoint}}' "$1" 2>/dev/null)
  if [ -z "$mp" ] || [ ! -d "$mp" ]; then problem "The volume folder was not found or cannot be opened: $1"; return; fi
  if [ -f "$mp/app.db" ] && [ -f "$mp/secret.key" ]; then
    problem "$1: This volume belongs to Holdfast itself."
    return
  fi
  users=$(docker ps -a -q --filter "volume=$1") || { problem "Docker cannot be used, so this volume was not restored: $1"; return; }
  swap=''
  if [ -n "$3" ] && [ -n "$users" ]; then
    if [ -z "$4" ]; then
      problem "$1: A container uses this database volume now, so it was left as it is."
      return
    fi
    swap=1
  fi
  for c in $users; do
    image=$(docker inspect -f '{{.Config.Image}}' "$c" | tr '[:upper:]' '[:lower:]' | sed 's/@.*$//; s/:[^/]*$//')
    mounted=$(docker inspect -f "{{range .Mounts}}{{if eq .Name \"$1\"}}{{.Destination}} {{end}}{{end}}" "$c")
    case "$(db_kind "$image") $mounted" in
      *mysql*|*mariadb*|*percona*|*postgres*|*postgis*|*timescale*|*pgvector*)
        if [ -n "$4" ]; then swap=1; continue; fi
        problem "$1: Database files cannot be put back while mixed with newer ones. Restore the database itself, or restore this volume into a new folder."
        return ;;
    esac
  done
  running=$(docker ps -q --filter "volume=$1")
  for c in $running; do
    if [ "$(docker inspect -f '{{.HostConfig.AutoRemove}}' "$c")" = true ]; then
      problem "$1: a container using it would be deleted if it were stopped, so the volume was left as it is."
      return
    fi
  done
  for c in $running; do
    stopped="$stopped $c"
    if ! docker stop "$c" >/dev/null 2>"$T/err"; then
      problem "A container could not be stopped, so the volume was left as it is: $1"
      start_stopped
      return
    fi
  done
  strip=$(printf '%s' "$m" | awk -F/ '{ print NF }')
  into=$mp
  # Unpacking the folder itself, not only what is in it, brings back its owner and mode.
  if [ "$(basename "$mp")" = "$(basename "$m")" ]; then into=$(dirname "$mp"); strip=$((strip - 1)); fi
  if [ -n "$swap" ]; then volume_swap "$1" "$mp" "$into" "$strip" "$m"; return; fi
  did=1
  if unpack "$into" "$strip" "$m"; then whole=1; fi
  start_stopped
}
`;

const DATABASES = String.raw`
# Error lines only, with quoted text removed: it can hold data or passwords.
QUOTED="s/[\"'].*[\"']/.../; s/[\"'].*/.../"

report() {
  count=$(wc -l <"$T/errors" | tr -d ' ')
  head -n 5 "$T/errors" | cut -c 1-160 >"$T/shown"
  while IFS= read -r line; do problem "Database import, $1: $line"; done <"$T/shown"
  [ "$count" -le 5 ] || problem "Database import, $1: and $((count - 5)) more errors."
  if [ "$2" != 0 ] && [ "$count" = 0 ]; then problem "Database import failed: $1"; fi
}

running() {
  state=$(docker inspect -f '{{.State.Running}}' "$1" 2>/dev/null)
  [ "$state" = true ] && return 0
  if [ -z "$state" ]; then problem "Database not restored, the container was not found: $1"
  else problem "Database not restored, the container is not running: $1"; fi
  return 1
}

# $T/cut says that a dump was not read to its end.
sql() { tar -xzOf "$A" -- "$1" 2>/dev/null || : >"$T/cut"; }

# A login inside a container: saved, root or user. On the server, opt holds the option to use.
my_run() {
  by=$1; shift
  if [ -z "$box" ]; then "$client" $opt "$@"
  elif [ "$by" = saved ]; then
    { cat "$login"; echo '#end'; cat; } | docker exec -i "$box" sh -c "$MYSQL_IMPORT" sh saved "$@"
  else docker exec -i "$box" sh -c "$MYSQL_IMPORT" sh "$by" "$@"
  fi
}

# Tries one login of the server's own MySQL.
my_probe() {
  src=$1; shift
  if "$client" "$@" -e 'SELECT 1' </dev/null >/dev/null 2>"$T/err"; then as=$src; opt=$` + '{1:-}' + String.raw`; return 0; fi
  if denied; then needs=1; fi
  return 1
}

# mysql_back <container or empty> <member> <label>
mysql_back() {
  box=$1
  dump=$(member "$2") || return 0
  if [ -n "$box" ]; then
    running "$box" || return 0
  else
    if command -v mariadb >/dev/null 2>&1; then client=mariadb
    elif command -v mysql >/dev/null 2>&1; then client=mysql
    else problem "Database not restored, the mysql client was not found: $3"; return 0; fi
  fi
  # A backtick in a name is written twice.
  sql "$dump" | sed -n 's/^CREATE DATABASE .*IF NOT EXISTS\*\/ \(` + BQ + String.raw`\([^` + BQ + String.raw`]\|` + BQ + BQ + String.raw`\)*` + BQ + String.raw`\) .*/\1/p' >"$T/names"
  full=''
  : >"$T/drops"
  while IFS= read -r n; do
    case $n in
      '` + BQ + String.raw`mysql` + BQ + String.raw`') full=1 ;;
      '` + BQ + String.raw`information_schema` + BQ + String.raw`'|'` + BQ + String.raw`performance_schema` + BQ + String.raw`'|'` + BQ + String.raw`sys` + BQ + String.raw`') ;;
      *) printf 'DROP DATABASE IF EXISTS %s;\n' "$n" >>"$T/drops" ;;
    esac
  done <"$T/names"
  # A backup made for a login that saw nothing holds no database: that is never a good restore.
  if [ ! -s "$T/names" ]; then problem "Database not restored, no database was found in the backup: $3"; return 0; fi
  # A dump of one database was made with the database's own user, and goes back the same way.
  # That user may not write into others, so a dump of several goes back as root first.
  tries='user root'
  [ "$(grep -c . "$T/names")" -le 1 ] || tries='root user'
  [ -z "$full" ] || tries=root
  as=''
  opt=''
  needs=''
  login=$L/mysql-host
  [ -z "$box" ] || login=$L/mysql-docker-$box
  [ ! -s "$login" ] || tries="saved $tries"
  i=0
  while [ -z "$as" ] && [ "$i" -lt 60 ]; do
    if [ -z "$box" ]; then
      mysql_sources my_probe "$login"
      [ -z "$needs" ] || break
    else
      for t in $tries; do
        if my_run "$t" -e 'SELECT 1' </dev/null >/dev/null 2>"$T/err"; then as=$t; break; fi
        if denied; then needs=1; fi
      done
    fi
    [ -n "$as" ] || { sleep 1; i=$((i + 1)); }
  done
  if [ -z "$as" ]; then
    if [ -n "$needs" ]; then problem "Database not restored ($3): ` + MYSQL_NEEDS + String.raw`"
    else problem "Database not restored, could not log in: $3"; fi
    return 0
  fi
  did=1
  rm -f -- "$T/cut"
  { cat "$T/drops"; sql "$dump" | u_no_system; } |
    my_run "$as" --force >/dev/null 2>"$T/err"
  rc=$?
  grep '^ERROR' "$T/err" | sed -e 's/\( at line [0-9]*\):.*/\1/' -e "$QUOTED" >"$T/errors"
  report "$3" "$rc"
  [ "$rc$count" != 00 ] || [ -e "$T/cut" ] || whole=1
  # The data is back, whatever happens to the users: whole stays as it is.
  users_back "$2" "$3"
}

# way is empty for the login as before, or tcp or socket for the saved one.
pg_run() {
  if [ -n "$way" ]; then
    h=''
    [ "$way" != tcp ] || h='-h 127.0.0.1'
    if [ -n "$box" ]; then { cat "$login"; cat; } | docker exec -i "$box" sh -c "$POSTGRES_IMPORT" sh saved $h
    else PGPASSFILE="$login" psql $h -w -X -q -A -t -U "$pguser" -d postgres
    fi
  elif [ -n "$box" ]; then docker exec -i "$box" sh -c "$POSTGRES_IMPORT"
  elif [ "$(id -u)" = 0 ]; then su postgres -s /bin/sh -c 'psql -X -q -A -t -d postgres'
  else psql -w -X -q -A -t -d postgres
  fi
}

pg_ask() { printf '%s\n' "$1" | pg_run 2>"$T/err"; }

# postgres_back <container or empty> <member> <label>
postgres_back() {
  box=$1
  dump=$(member "$2") || return 0
  if [ -n "$box" ]; then
    running "$box" || return 0
  elif ! command -v psql >/dev/null 2>&1; then
    problem "Database not restored, psql was not found: $3"
    return 0
  fi
  version=''
  ways=now
  needs=''
  login=$L/postgres-host
  [ -z "$box" ] || login=$L/postgres-docker-$box
  if [ -s "$login" ]; then
    ways='tcp socket now'
    [ -n "$box" ] || IFS= read -r pguser <"$login.user"
  fi
  i=0
  while [ "$i" -lt 60 ]; do
    for way in $ways; do
      [ "$way" != now ] || way=''
      version=$(pg_ask 'SHOW server_version_num;')
      [ -n "$version" ] && break
      if denied; then needs=1; fi
    done
    [ -n "$version" ] && break
    [ -z "$needs" ] || [ -n "$box" ] || break
    sleep 1
    i=$((i + 1))
  done
  case $version in
    ''|*[!0-9]*)
      if [ -n "$needs" ]; then problem "Database not restored ($3): ` + POSTGRES_NEEDS + String.raw`"
      else problem "Database not restored, could not log in: $3"; fi
      return 0 ;;
  esac
  if ! sql "$dump" | grep '^DROP DATABASE ' >/dev/null; then
    others=$(pg_ask "SELECT count(*) FROM pg_database WHERE NOT datistemplate AND datname <> 'postgres';")
    if [ "$others" != 0 ]; then
      problem "$3: This backup is too old to put this database back in place. Restore it into a new folder."
      return 0
    fi
  fi
  did=1
  rm -f -- "$T/cut"
  # FORCE ends the open connections of a database and lets none in while it is dropped.
  if [ "$version" -ge 130000 ]; then
    sql "$dump" | LC_ALL=C awk '/^COPY .* FROM stdin;$/ { copy = 1 }
      copy { print; if ($0 == "\\.") copy = 0; next }
      /^DROP DATABASE IF EXISTS .*;$/ { sub(/;$/, " WITH (FORCE);") }
      { print }' | pg_run >/dev/null 2>"$T/err"
  else
    pg_ask 'SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname IS NOT NULL AND pid <> pg_backend_pid();' >/dev/null
    sql "$dump" | pg_run >/dev/null 2>"$T/err"
  fi
  rc=$?
  grep -E '(ERROR|FATAL|PANIC):|^psql: error' "$T/err" |
    grep -v -E 'ERROR:  current (user|role) cannot be dropped|ERROR:  role .* already exists$|ERROR:  cannot drop role .* required by the database system$' |
    sed -e 's/^psql:[^ ]*:[0-9][0-9]*: //' -e "$QUOTED" >"$T/errors"
  report "$3" "$rc"
  [ "$rc$count" != 00 ] || [ -e "$T/cut" ] || whole=1
}
`;

/**
 * Changes the server. It ignores a lost connection, so that it never stops halfway
 * or leaves containers stopped, and it always removes the temporary folder.
 */
export function applyScript(dir, order, marker) {
  const { mode, target, folders = [], volumes = [], databases = [], login = '', stamp = 'restore' } = order;
  const { sites = [], move = null, safety = false } = order;
  // Volumes of a safety backup that no container was running on.
  const cold = order.cold ?? [];
  const replaceUsers = order.replaceUsers ?? [];
  const inplace = mode !== 'folder';
  const users = inplace && databases.some(hasUsers);
  // With logins, loginData must be sent on stdin, and is read before stdin is closed.
  const logins = inplace && Boolean(order.logins);
  const lines = [
    `M=${shellQuote(marker)}`,
    head(dir),
    `trap '' HUP PIPE`,
    ...(logins ? [] : ['exec </dev/null']),
    'umask 022',
    "stopped=''",
    inplace
      ? 'cleanup() { start_stopped; ssh_check; keys_back; [ -z "${TMPCFG:-}" ] || rm -f -- "$TMPCFG"; drop_links; rm -rf -- "$T"; }'
      : 'cleanup() { drop_links; rm -rf -- "$T"; }',
    'trap cleanup EXIT',
    "trap 'exit 130' INT TERM",
    ...(inplace ? [LOGIN_SH] : []),
    ...(logins ? ['umask 077', 'read_logins', 'exec </dev/null', 'umask 022'] : []),
    COMMON,
    LINKS,
    APPLY,
  ];
  const dumps = databases.map(dumpMember).filter(Boolean);
  if (inplace) {
    lines.push(`MYSQL_IMPORT=${shellQuote(MYSQL_IMPORT)}`, `POSTGRES_IMPORT=${shellQuote(POSTGRES_IMPORT)}`);
    lines.push(`LOGIN=${shellQuote(login)}`, `STAMP=${shellQuote(stamp)}`, VOLUMES, DATABASES, REACHABLE);
    if (users) lines.push(USERS_RESTORE_SH, ...replaceLines(replaceUsers));
    if (move || sites.length) lines.push(siteShell(shellQuote), system, siteRestoreShell());
    if (sites.length) {
      // Every site database is checked before the first change.
      const back = mode === 'smart' ? order.plan.steps.filter((s) => s.kind === 'folders').flatMap((s) => s.folders) : folders;
      lines.push(': >"$T/chosen"');
      for (const at of new Set(back.flatMap(({ name, path }) => [name, path]))) {
        lines.push(`printf '%s\\n' ${shellQuote(at)} >>"$T/chosen"`);
      }
      for (const site of sites) lines.push(siteCall('site_ready', site, safety ? '1' : ''));
    }
    if (move) {
      const name = databaseName({ kind: 'mysql', where: 'site', container: move.name });
      lines.push(
        moveReady(move),
        ...(safety ? ['echo 1 >"$D/safety"'] : []),
        ['move_apply', ...[move.name, move.hasDatabase ? '1' : '', name].map(shellQuote)].join(' '),
      );
    } else if (mode === 'smart') lines.push(SMART, ...(users ? ['u_had'] : []), ...smartLines(order.plan.steps, cold, sites, order));
    else {
      lines.push(...inPlace(folders, folders));
      volumes.forEach(({ name, path }, i) => {
        lines.push(`each v ${i} volume_back ${shellQuote(name)} ${shellQuote(path ?? '')} '' ${cold.includes(name) ? 1 : "''"}`);
      });
      databases.forEach((id, i) => {
        const db = dumpMember(id);
        if (!db) return;
        const site = db.where === 'site' && sites.find((s) => s.name === db.container);
        if (site) lines.push(`each d ${i} ${siteCall('site_import', site, databaseName(db))}`);
        else if (db.where !== 'site') lines.push(`each d ${i} ${db.kind}_back ${shellQuote(db.container)} ${shellQuote(db.file)} ${shellQuote(databaseName(db))}`);
      });
    }
  } else {
    lines.push(
      `G=${shellQuote(target)}`,
      system,
      INTO_FOLDER,
      ...wants(folders, folders),
    );
    volumes.forEach(({ name, path }, i) => {
      lines.push(`want_volume v${i} ${shellQuote(name)} ${shellQuote(path ?? '')} || lost v${i}`);
    });
    databases.forEach((id, i) => {
      const db = dumpMember(id);
      if (db) lines.push(`want d${i} ${shellQuote(db.file)} || lost d${i}`);
    });
    lines.push('INTO=$G', 'unpack_list', 'report_whole');
  }
  lines.push(`[ -n "$did" ] || printf '%s nothing\\n' "$M" >&2`, `printf '%s complete\\n' "$M" >&2`, 'exit 0');
  return lines.join('\n');
}
