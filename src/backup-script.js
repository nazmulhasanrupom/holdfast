// The remote half of a backup: one POSIX sh script. It writes a tar.gz to stdout.
// Every value goes through shellQuote. Problems are reported on stderr behind a random marker.
import { randomBytes } from 'node:crypto';
import { shellQuote } from './ssh.js';

const CONTAINER = /^[A-Za-z0-9][A-Za-z0-9_.-]*$/;

export const newBackupMarker = () => `@@SMB-${randomBytes(12).toString('hex')}`;

// Runs inside the container, so its passwords never appear in a command line on the host.
const MYSQL_INNER = String.raw`val() {
  eval "v=\${$1:-}; f=\${$1_FILE:-}"
  if [ -z "$v" ] && [ -n "$f" ] && [ -r "$f" ]; then v=$(cat "$f"); fi
}
if command -v mariadb-dump >/dev/null 2>&1; then d=mariadb-dump; else d=mysqldump; fi
if [ "$1" = root ]; then
  val MARIADB_ROOT_PASSWORD; p=$v
  [ -n "$p" ] || { val MYSQL_ROOT_PASSWORD; p=$v; }
  [ -z "$p" ] || { MYSQL_PWD=$p; export MYSQL_PWD; }
  exec "$d" -uroot --all-databases --single-transaction --quick --routines --events
fi
val MARIADB_USER; u=$v
[ -n "$u" ] || { val MYSQL_USER; u=$v; }
val MARIADB_PASSWORD; p=$v
[ -n "$p" ] || { val MYSQL_PASSWORD; p=$v; }
val MARIADB_DATABASE; b=$v
[ -n "$b" ] || { val MYSQL_DATABASE; b=$v; }
[ -n "$u" ] && [ -n "$b" ] || exit 9
MYSQL_PWD=$p; export MYSQL_PWD
exec "$d" -u"$u" --single-transaction --quick --no-tablespaces --databases "$b"`;

// --clean, because a dump without it cannot be put over existing data.
const POSTGRES_INNER = 'exec pg_dumpall -w --clean --if-exists -U "${POSTGRES_USER:-postgres}"';

const HEAD = String.raw`PATH="$PATH:/usr/local/sbin:/usr/local/bin:/usr/sbin:/sbin"; export PATH
cd / || exit 90
umask 077
P=''
problem() { P=1; printf '%s problem %s\n' "$M" "$1" >&2; }
# In a safety backup, what is not on the server yet is left out without a word.
absent() {
  [ -n "$SAFE" ] || return 1
  p=$1
  while p=$(dirname "$p"); [ ! -e "$p" ]; do :; done
  [ ! -d "$p" ] || [ -x "$p" ]
}
no_container() {
  [ -n "$SAFE" ] || return 1
  command -v docker >/dev/null 2>&1 || return 0
  all=$(docker ps -a --format '{{.Names}}' 2>/dev/null) || return 1
  ! printf '%s\n' "$all" | grep -Fxq -- "$1"
}
no_volume() {
  [ -n "$SAFE" ] || return 1
  command -v docker >/dev/null 2>&1 || return 0
  all=$(docker volume ls -q 2>/dev/null) || return 1
  ! printf '%s\n' "$all" | grep -Fxq -- "$1"
}
T=$(mktemp -d /var/tmp/server-manager.XXXXXXXX) || exit 91
cleanup() { case $T in /var/tmp/server-manager.?*) rm -rf -- "$T" ;; esac; }
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 141' PIPE
trap 'exit 143' TERM
mkdir "$T/databases" "$T/server-manager" || exit 91
for f in facts items containers users; do : >"$T/server-manager/$f"; done
: >"$T/want"
: >"$T/items"
dumps=''
got=''

# The canonical path goes on the list, plus the link itself when the chosen item is one.
folder() {
  got=''
  name=$1
  if [ ! -e "$1" ]; then absent "$1" || problem "Not found or not readable: $1"; return; fi
  real=$(readlink -f "$1" 2>/dev/null)
  [ -n "$real" ] || real=$1
  case $real in
    /|/proc|/proc/*|/sys|/sys/*|/dev|/dev/*|/run|/run/*) problem "Skipped a system folder: $1"; return ;;
  esac
  case $real in
    /server-manager|/server-manager/*) problem "Skipped, backups use the name /server-manager themselves: $1"; return ;;
  esac
  if [ ! -r "$real" ] || { [ -d "$real" ] && [ ! -x "$real" ]; }; then problem "Not readable: $1"; return; fi
  if [ -h "$1" ] && [ "$real" != "$1" ]; then printf '%s\n' "$1" >>"$T/want"; fi
  printf '%s\n' "$real" >>"$T/want"
  case $real in */server-manager-backups|*/server-manager-backups/*) return ;; esac
  got=$real
}

# What went in, by its place in the selection. Reported once the archive is whole.
item() {
  if [ -n "$got" ]; then
    printf '%s %s %s\n' "$1" "$2" "$got" >>"$T/items"
    # Zero bytes between the fields: a name may hold a tab or a line break.
    printf '%s\0%s\0%s\0' "$1" "$name" "$got" >>"$T/server-manager/items"
  fi
  got=''
}

volume() {
  got=''
  ! no_volume "$1" || return 0
  p=$(docker volume inspect -f '{{.Mountpoint}}' "$1" 2>/dev/null) || p=''
  if [ -n "$p" ]; then folder "$p"; name=$1; else problem "Docker volume not found, or Docker cannot be used: $1"; fi
}

dumped() {
  if [ "$1" = 0 ]; then dumps=1; got=-; return; fi
  rm -f -- "$2"
  problem "Database dump failed ($3): $(grep -v '^[[:space:]]*$' "$T/err" 2>/dev/null | tail -n 1)"
}

mysql_host() {
  out="$T/databases/mysql-host.sql"
  d=''
  if command -v mariadb-dump >/dev/null 2>&1; then d=mariadb-dump
  elif command -v mysqldump >/dev/null 2>&1; then d=mysqldump
  fi
  if [ -z "$d" ]; then [ -n "$SAFE" ] || problem "Database dump failed (MySQL on the server): mysqldump was not found."; return; fi
  "$d" --all-databases --single-transaction --quick --routines --events >"$out" 2>"$T/err"
  rc=$?
  if [ "$rc" != 0 ] && [ -f /etc/mysql/debian.cnf ]; then
    "$d" --defaults-file=/etc/mysql/debian.cnf --all-databases --single-transaction --quick --routines --events >"$out" 2>"$T/err"
    rc=$?
  fi
  dumped "$rc" "$out" "MySQL on the server"
}

postgres_host() {
  out="$T/databases/postgres-host.sql"
  bin=$(command -v pg_dumpall 2>/dev/null)
  if [ -z "$bin" ]; then
    for f in /usr/lib/postgresql/*/bin/pg_dumpall /usr/pgsql-*/bin/pg_dumpall; do
      [ -x "$f" ] && bin=$f
    done
  fi
  if [ -z "$bin" ]; then [ -n "$SAFE" ] || problem "Database dump failed (PostgreSQL on the server): pg_dumpall was not found."; return; fi
  if [ "$(id -u)" = 0 ]; then
    su postgres -s /bin/sh -c "$bin -w --clean --if-exists" </dev/null >"$out" 2>"$T/err"
  else
    "$bin" -w --clean --if-exists </dev/null >"$out" 2>"$T/err"
  fi
  dumped $? "$out" "PostgreSQL on the server"
}

mysql_docker() {
  ! no_container "$1" || return 0
  out="$T/databases/mysql-docker-$1.sql"
  docker exec "$1" sh -c "$MYSQL_INNER" sh root </dev/null >"$out" 2>"$T/err"
  rc=$?
  if [ "$rc" != 0 ]; then
    cp "$T/err" "$T/err.root"
    docker exec "$1" sh -c "$MYSQL_INNER" sh user </dev/null >"$out" 2>"$T/err"
    rc=$?
    [ "$rc" != 9 ] || cp "$T/err.root" "$T/err"
  fi
  dumped "$rc" "$out" "MySQL in container $1"
}

postgres_docker() {
  ! no_container "$1" || return 0
  out="$T/databases/postgres-docker-$1.sql"
  docker exec "$1" sh -c "$POSTGRES_INNER" </dev/null >"$out" 2>"$T/err"
  dumped $? "$out" "PostgreSQL in container $1"
}
`;

// One JSON object per container, written by Docker itself. No environment variables.
export const CONTAINER_FACTS = `{${[
  ['name', '.Name'],
  ['image', '.Config.Image'],
  ['running', '.State.Running'],
  ['mounts', '.Mounts'],
  ...[
    ['project', 'project'],
    ['service', 'service'],
    ['workingDir', 'project.working_dir'],
    ['configFiles', 'project.config_files'],
  ].map(([key, label]) => [key, `(index .Config.Labels "com.docker.compose.${label}")`]),
]
  .map(([key, value]) => `"${key}":{{json ${value}}}`)
  .join(',')}}`;

// What a restore on another machine needs to know. Nothing secret.
const DESCRIBE = String.raw`
id=$(cat /etc/machine-id 2>/dev/null)
machine=''
[ -z "$id" ] || machine=$(printf '%s' "server-manager:$id" | sha256sum 2>/dev/null | cut -c 1-64)
os=$(sed -n 's/^PRETTY_NAME=//p' /etc/os-release 2>/dev/null | head -n 1 | tr -d "\"'")
printf '%s\0%s\0%s\0' "$machine" "$(hostname 2>/dev/null || cat /proc/sys/kernel/hostname 2>/dev/null)" "$os" >"$T/server-manager/facts"
awk -F: '$3 >= 1000 && $3 <= 65533 { print $1 ":" $3 }' /etc/passwd >"$T/server-manager/users" 2>/dev/null
if command -v docker >/dev/null 2>&1; then
  limit=''
  if command -v timeout >/dev/null 2>&1 && timeout 5 true >/dev/null 2>&1; then limit='timeout 60'; fi
  ids=$($limit docker ps -a -q 2>/dev/null)
  [ -z "$ids" ] || $limit docker inspect -f "$CONTAINER_FACTS" $ids >"$T/server-manager/containers" 2>/dev/null
fi
`;

const ARCHIVE = String.raw`
sort -u "$T/want" >"$T/list"
gnu=''
if tar --version 2>/dev/null | grep -q 'GNU tar'; then gnu=1; fi
tb=$(basename "$T")
# GNU tar takes names from / . BusyBox tar allows one folder only, so it climbs from $T to / .
up='./'
if [ -z "$gnu" ]; then
  cd -P "$T" || exit 91
  rest=$(pwd -P)
  rest=$(printf '%s' "$rest" | sed 's|^/||')
  up=''
  while [ -n "$rest" ]; do
    up="../$up"
    case $rest in */*) rest=$(printf '%s' "$rest" | sed 's|^[^/]*/||') ;; *) rest='' ;; esac
  done
fi

# A path inside another chosen folder is already part of it.
set --
while IFS= read -r p; do
  inside=''
  while IFS= read -r q; do
    [ "$q" = "$p" ] && continue
    case $p in "$q"/*) inside=1 ;; esac
  done <"$T/list"
  [ -n "$inside" ] || set -- "$@" "$up$(printf '%s' "$p" | sed 's|^/||')"
done <"$T/list"

if [ $# = 0 ] && [ -z "$dumps" ]; then
  if [ -n "$SAFE" ] && [ -z "$P" ]; then printf '%s nothing\n' "$M" >&2; exit 0; fi
  problem "Nothing could be backed up."
  exit 3
fi

# The description goes first, so that it can be read from the start of the file.
meta='server-manager/manifest.json server-manager/facts server-manager/items server-manager/containers server-manager/users'
if [ -n "$gnu" ]; then
  # A -C with no name after it makes GNU tar fail.
  if [ -z "$dumps" ]; then set -- -C / "$@"
  elif [ $# = 0 ]; then set -- -C "$T" databases
  else set -- -C "$T" databases -C / "$@"
  fi
  set -- -C "$T" $meta "$@"
  { tar -cf - --no-unquote --exclude="$tb" --exclude=server-manager-backups \
      --exclude=./proc --exclude=./sys --exclude=./dev --exclude=./run "$@" 2>"$T/tarerr"
    echo $? >"$T/tarrc"; } | gzip -c
else
  printf '%s\n' "$tb" server-manager-backups >"$T/exclude"
  [ -z "$dumps" ] || set -- databases "$@"
  set -- $meta "$@"
  { tar -cf - -X "$T/exclude" "$@" 2>"$T/tarerr"
    echo $? >"$T/tarrc"; } | gzip -c
fi
gz=$?
rc=$(cat "$T/tarrc" 2>/dev/null)
rc=$((0 + ` + '${rc:-99}' + String.raw`))

# The archive is whole when tar ran to its end, even if it had to leave some files out.
whole=''
case $rc in
  0) whole=1 ;;
  1) [ -z "$gnu" ] || whole=1; grep -q 'previous errors' "$T/tarerr" && whole=1 ;;
  2) grep -q 'previous errors' "$T/tarerr" && whole=1 ;;
esac
[ "$gz" = 0 ] || whole=''

if [ "$rc" != 0 ] && { [ -z "$gnu" ] || [ "$rc" != 1 ]; }; then
  grep -v -e 'previous errors' -e 'emoving leading' -e 'file changed as we read it' \
    -e 'file removed before we read it' -e 'socket ignored' "$T/tarerr" >"$T/shown"
  head -n 15 "$T/shown" | while IFS= read -r line; do problem "Not everything could be read: $line"; done
  [ -s "$T/shown" ] || problem "Some files could not be read."
fi

if [ -z "$whole" ]; then
  problem "The archive could not be written completely."
  exit 4
fi
while IFS= read -r line; do printf '%s item %s\n' "$M" "$line" >&2; done <"$T/items"
printf '%s complete\n' "$M" >&2
exit 0
`;

/**
 * Builds the script for one selection: {folders, volumes, databases}.
 * manifest holds what the app knows already; the script adds the rest beside it.
 */
export function backupScript(
  { folders = [], volumes = [], databases = [] },
  marker,
  { manifest = { format: 1, app: 'server-manager' }, safety = false } = {},
) {
  const lines = [
    `M=${shellQuote(marker)}`,
    `SAFE=${safety ? 1 : "''"}`,
    `MYSQL_INNER=${shellQuote(MYSQL_INNER)}`,
    `POSTGRES_INNER=${shellQuote(POSTGRES_INNER)}`,
    `CONTAINER_FACTS=${shellQuote(CONTAINER_FACTS)}`,
    HEAD,
    `printf '%s' ${shellQuote(JSON.stringify(manifest))} >"$T/server-manager/manifest.json"`,
  ];
  databases.forEach((id, i) => {
    const [kind, where, ...rest] = id.split(':');
    const container = rest.join(':');
    if (!['mysql', 'postgres'].includes(kind)) return;
    if (where === 'host') lines.push(`${kind}_host; name=${shellQuote(id)}; item d ${i}`);
    else if (where === 'docker' && CONTAINER.test(container)) {
      lines.push(`${kind}_docker ${shellQuote(container)}; name=${shellQuote(id)}; item d ${i}`);
    }
  });
  folders.forEach((path, i) => lines.push(`folder ${shellQuote(path)}; item f ${i}`));
  volumes.forEach((name, i) => lines.push(`volume ${shellQuote(name)}; item v ${i}`));
  lines.push(DESCRIBE, ARCHIVE);
  return lines.join('\n');
}
