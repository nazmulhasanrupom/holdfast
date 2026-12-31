// The remote half of a backup: one POSIX sh script. It writes a tar.gz to stdout.
// Every value goes through shellQuote. Problems are reported on stderr behind a random marker.
import { randomBytes } from 'node:crypto';
import { MYSQL_IMPORT, USERS_BACKUP_SH, USERS_CHECK_SH, hasUsers } from './mysql-users.js';
import { SITE_NAME, cleanSite, siteShell } from './sites.js';
import { shellQuote } from './ssh.js';

const CONTAINER = /^[A-Za-z0-9][A-Za-z0-9_.-]*$/;

export const newBackupMarker = () => `@@SMB-${randomBytes(12).toString('hex')}`;

export const MYSQL_NEEDS = 'MySQL needs a password. Add the database login.';
export const POSTGRES_NEEDS = 'PostgreSQL needs a password. Add the database login.';

// Runs inside the container, so its passwords never appear in a command line on the host.
const MYSQL_INNER = String.raw`val() {
  eval "v=\${$1:-}; f=\${$1_FILE:-}"
  if [ -z "$v" ] && [ -n "$f" ] && [ -r "$f" ]; then v=$(cat "$f"); fi
}
if command -v mariadb-dump >/dev/null 2>&1; then d=mariadb-dump; else d=mysqldump; fi
w=$1; shift
# The databases that the dump left out are asked for by name: the names end the options.
all=--all-databases
case " $* " in *' --databases '*) all='' ;; esac
# The saved login arrives on stdin as an option file.
if [ "$w" = saved ]; then
  cat | "$d" --defaults-extra-file=/dev/stdin $all --single-transaction --quick --routines --events "$@"
  exit
fi
if [ "$w" = root ]; then
  val MARIADB_ROOT_PASSWORD; p=$v
  [ -n "$p" ] || { val MYSQL_ROOT_PASSWORD; p=$v; }
  [ -z "$p" ] || { MYSQL_PWD=$p; export MYSQL_PWD; }
  exec "$d" -uroot $all --single-transaction --quick --routines --events "$@"
fi
val MARIADB_USER; u=$v
[ -n "$u" ] || { val MYSQL_USER; u=$v; }
val MARIADB_PASSWORD; p=$v
[ -n "$p" ] || { val MYSQL_PASSWORD; p=$v; }
val MARIADB_DATABASE; b=$v
[ -n "$b" ] || { val MYSQL_DATABASE; b=$v; }
[ -n "$u" ] && [ -n "$b" ] || exit 9
MYSQL_PWD=$p; export MYSQL_PWD
[ -n "$all" ] || exec "$d" -u"$u" --single-transaction --quick "$@"
exec "$d" -u"$u" --single-transaction --quick --no-tablespaces "$@" --databases "$b"`;

// --clean, because a dump without it cannot be put over existing data.
const POSTGRES_INNER = String.raw`w=$1; shift
if [ "$w" = saved ]; then
  IFS= read -r u; IFS= read -r PGPASSWORD; export PGPASSWORD
  exec pg_dumpall -w --clean --if-exists -U "$u" "$@"
fi
exec pg_dumpall -w --clean --if-exists -U "$` + '{POSTGRES_USER:-postgres}' + String.raw`" "$@"`;

/**
 * Shell for the logins, used by backup, check and restore. It needs $M, $T and $T/err.
 * A password only ever goes from stdin or a password file into a file in the temporary folder.
 */
export const LOGIN_SH = String.raw`
L=$T/server-manager-login

# The logins arrive on stdin (see loginData). Whatever comes before the first file is dropped.
read_logins() {
  mkdir -p "$L" || exit 91
  f=''
  while IFS= read -r line; do
    case $line in
      "$M end") break ;;
      "$M file "*) f=$L/$` + '{line#"$M file "}' + String.raw` ;;
      *) [ -z "$f" ] || printf '%s\n' "$line" >>"$f" ;;
    esac
  done
}

denied() { grep -Eq 'using password:|(error:?|ERROR) 1698|authentication failed|no password supplied' "$T/err"; }

# A file of a hosting panel counts only when nobody but root or the panel could have written it.
trusted() {
  [ -f "$1" ] && [ ! -h "$1" ] && [ -r "$1" ] || return 1
  set -- "$2" $(stat -c '%U %a' "$1" 2>/dev/null)
  case " $1 " in *" $2 "*) ;; *) return 1 ;; esac
  case $3 in ''|*[2367]?|*[2367]) return 1 ;; esac
}

# The first line of stdin as the password line of an option file.
quoted() { sed -n '1{s/\r$//;s/\\/\\\\/g;s/"/\\"/g;s/.*/password="&"/;p;q;}'; }

# Writes what a panel file says as an option file. The file is read as text, never run.
panel_file() {
  mkdir -p "$L" || return 1
  (
    umask 077
    {
    printf '[client]\n'
    case $2 in
      plesk) printf 'user="admin"\n'; quoted <"$1" ;;
      root) printf 'user="root"\n'; quoted <"$1" ;;
      directadmin) grep -E '^[[:space:]]*(user|password)[[:space:]]*=' "$1" ;;
      hestia)
        printf 'user="root"\n'
        sed -n "s/.*USER='\([^']*\)'.*/user=\"\1\"/p" "$1" | head -n 1
        sed -n "s/.*PASSWORD='\([^']*\)'.*/\1/p" "$1" | quoted ;;
      digitalocean) printf 'user="root"\n'; sed -n 's/^root_mysql_pass="\(.*\)".*/\1/p' "$1" | quoted ;;
    esac
    } >"$L/panel"
  )
  grep -q '^[[:space:]]*password' "$L/panel"
}

# with_file <command> <where from> <option file>: the file alone, or with the server's own
# settings when the file alone does not find the server.
with_file() {
  "$1" "$2" "--defaults-file=$3" && return 0
  grep -q "Can't connect" "$T/err" || return 1
  "$1" "$2" "--defaults-extra-file=$3"
}

panel() { trusted "$2" "root $4" && panel_file "$2" "$3" && with_file "$1" "$2" "$L/panel"; }

# The logins of MySQL on the server, in order, until <command> succeeds. It is called with where
# the login came from and the option for the client. $2 is the file of the saved login.
mysql_sources() {
  if [ -s "$2" ]; then with_file "$1" saved "$2" && return 0; fi
  "$1" server && return 0
  if [ "$(id -u)" = 0 ] && [ -f /root/.my.cnf ]; then "$1" /root/.my.cnf --defaults-extra-file=/root/.my.cnf && return 0; fi
  if [ -f /etc/mysql/debian.cnf ]; then "$1" /etc/mysql/debian.cnf --defaults-file=/etc/mysql/debian.cnf && return 0; fi
  [ "$(id -u)" = 0 ] || return 1
  panel "$1" /etc/psa/.psa.shadow plesk psaadm ||
    panel "$1" /usr/local/directadmin/conf/my.cnf directadmin diradmin ||
    panel "$1" /etc/cyberpanel/mysqlPassword root cyberpanel ||
    panel "$1" /usr/local/hestia/conf/mysql.conf hestia hestiaweb ||
    panel "$1" /usr/local/vesta/conf/mysql.conf hestia '' ||
    panel "$1" /root/.digitalocean_password digitalocean ''
}
`;

// A temporary folder T that only this login can read, removed however the script ends.
export const TEMP_SH = String.raw`T=$(mktemp -d /var/tmp/server-manager.XXXXXXXX) || T=''
TH=/var/tmp
# A login without root may not write there: then a folder in its home, outside every web root.
if [ -z "$T" ] && [ "$(id -u)" != 0 ] && [ -n "$HOME" ]; then
  h=$(cd -P "$HOME" 2>/dev/null && pwd -P)
  case $h/ in
    /|//|*/public_html/*|*/htdocs/*) ;;
    *) T=$(mktemp -d "$h/.server-manager.XXXXXXXX") && TH=$h ;;
  esac
fi
[ -n "$T" ] || exit 91
cleanup() { case $T in /var/tmp/server-manager.?*|"$TH"/.server-manager.?*) rm -rf -- "$T" ;; esac; }
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 141' PIPE
trap 'exit 143' TERM
`;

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
${TEMP_SH}mkdir "$T/databases" "$T/server-manager" || exit 91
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

said() { grep -v '^[[:space:]]*$' "$T/err" 2>/dev/null | tail -n 1; }

dumped() {
  if [ "$1" = 0 ]; then dumps=1; got=-; return; fi
  case $2 in "$T"/*) rm -f -- "$2" ;; esac
  problem "Database dump failed ($3): $4"
}

# What the tries with the logins of one database found out.
reset() { rc=1; used=''; fatal=''; kept=''; first=''; needs=''; }

# Call after a try. Fails when another login may do better.
tried() {
  if [ "$rc" = 0 ]; then used=$1; return 0; fi
  if ! grep -Eqi "access denied|permission denied for|authentication failed|no password supplied|using password:|can't connect|could not connect|connection to server .*failed|unknown (variable|option)|defaults handling" "$T/err"; then
    fatal=$(said); return 0
  fi
  if denied; then needs=1; return 1; fi
  [ -n "$first" ] || first=$(said)
  [ "$1" != saved ] || kept=$(said)
  return 1
}

why() {
  if [ -n "$fatal$kept" ]; then printf '%s' "$fatal$kept"
  elif [ -n "$needs" ]; then printf '%s needs a password. Add the database login.' "$1"
  elif [ -n "$first" ]; then printf '%s' "$first"
  else said
  fi
}

# A dump can leave databases out without an error: MySQL 8 writes none for a login without rights
# on everything. So what the dump holds is compared with what its login sees. A name in a dump
# stands between backticks, which awk writes as \140.
dump_lacks() {
  LC_ALL=C awk 'FILENAME == ARGV[1] {
      if (/^USE \140.*\140;\r?$/) { n = substr($0, 6); sub(/\140;\r?$/, "", n); gsub(/\140\140/, "\140", n); held[n] = 1 }
      next
    }
    !($0 in held)' "$out" "$T/dbs.want" >"$T/dbs.lack"
}
dump_none() { ! LC_ALL=C awk '/^USE \140/ { found = 1; exit } END { exit !found }' "$out"; }

# dump_whole <seen> <again>, after a good dump, with the login of that dump: seen runs the SQL on
# stdin, again dumps the databases of $T/dbs.want. A dump that is not whole has failed.
dump_whole() {
  [ "$rc" = 0 ] || return 0
  kept=''
  # A login can be meant for the dump tool alone, as in [mysqldump] of an option file. Then only a
  # dump without any database has failed.
  printf 'SET NAMES utf8mb4; SHOW DATABASES;\n' | "$1" >"$T/dbs.all" 2>"$T/err" || : >"$T/dbs.all"
  LC_ALL=C awk '$0 != "information_schema" && $0 != "performance_schema" && $0 != "mysql" && $0 != "sys"' "$T/dbs.all" >"$T/dbs.want"
  if [ -s "$T/dbs.want" ]; then
    dump_lacks
    [ -s "$T/dbs.lack" ] || return 0
    "$2"
    if [ "$rc" != 0 ]; then fatal=$(said); return 0; fi
    dump_lacks
    [ -s "$T/dbs.lack" ] || return 0
    fatal="The dump left out these databases: $(awk '{ printf "%s%s", sep, $0; sep = ", " }' "$T/dbs.lack")."
  elif dump_none; then
    fatal='This login sees no database. Add a database login that may read them.'
  else return 0
  fi
  rc=1
}

# The two for MySQL on the server. $dc is its client, $dopt the login.
host_seen() {
  if [ -n "$dc" ]; then "$dc" $` + '{dopt:+"$dopt"}' + String.raw` -N -B -r; else cat >/dev/null; fi
}
host_again() {
  set -- $` + '{dopt:+"$dopt"}' + String.raw` --single-transaction --quick --routines --events $MORE --no-tablespaces --databases --
  while IFS= read -r n; do set -- "$@" "$n"; done <"$T/dbs.want"
  "$d" "$@" >"$out" 2>"$T/err"
  rc=$?
}

# The two for MySQL in the container $box. $dby is the login.
box_seen() {
  if [ "$dby" = saved ]; then
    { cat "$L/mysql-docker-$box"; echo '#end'; cat; } | docker exec -i "$box" sh -c "$MYSQL_IMPORT" sh saved -N -B -r
  else docker exec -i "$box" sh -c "$MYSQL_IMPORT" sh "$dby" -N -B -r
  fi
}
box_again() {
  set -- $MORE --no-tablespaces --databases --
  while IFS= read -r n; do set -- "$@" "$n"; done <"$T/dbs.want"
  if [ "$dby" = saved ]; then
    docker exec -i "$box" sh -c "$MYSQL_INNER" sh saved "$@" <"$L/mysql-docker-$box" >"$out" 2>"$T/err"
  else docker exec "$box" sh -c "$MYSQL_INNER" sh "$dby" "$@" </dev/null >"$out" 2>"$T/err"
  fi
  rc=$?
}

mysql_dump() {
  src=$1; shift
  "$d" "$@" --all-databases --single-transaction --quick --routines --events $MORE >"$out" 2>"$T/err"
  rc=$?
  [ "$rc" != 0 ] || dopt=$` + '{1:-}' + String.raw`
  tried "$src"
}

mysql_host() {
  out=$OUT; [ -n "$out" ] || out=$T/databases/mysql-host.sql
  d=''
  if command -v mariadb-dump >/dev/null 2>&1; then d=mariadb-dump
  elif command -v mysqldump >/dev/null 2>&1; then d=mysqldump
  fi
  if [ -z "$d" ]; then [ -n "$SAFE" ] || problem "Database dump failed (MySQL on the server): mysqldump was not found."; return; fi
  reset
  dopt=''
  dby=''
  dc=''
  if command -v mariadb >/dev/null 2>&1; then dc=mariadb; elif command -v mysql >/dev/null 2>&1; then dc=mysql; fi
  mysql_sources mysql_dump "$L/mysql-host"
  dump_whole host_seen host_again
  dumped "$rc" "$out" "MySQL on the server" "$(why MySQL)"
  # The database users go beside a real dump. A test of the login saves none.
  [ -n "$OUT" ] || users_save mysql-host mysql:host "MySQL on the server" ''
}

pg_saved() {
  PGPASSFILE="$L/postgres-host" "$bin" -w "$@" -U "$u" --clean --if-exists $MORE </dev/null >"$out" 2>"$T/err"
  rc=$?
  tried saved
}

pg_server() {
  if [ "$(id -u)" = 0 ]; then
    su postgres -s /bin/sh -c "$bin -w --clean --if-exists $MORE" </dev/null >"$out" 2>"$T/err"
  else
    "$bin" -w --clean --if-exists $MORE </dev/null >"$out" 2>"$T/err"
  fi
  rc=$?
  tried server
}

postgres_host() {
  out=$OUT; [ -n "$out" ] || out=$T/databases/postgres-host.sql
  bin=$(command -v pg_dumpall 2>/dev/null)
  if [ -z "$bin" ]; then
    for f in /usr/lib/postgresql/*/bin/pg_dumpall /usr/pgsql-*/bin/pg_dumpall; do
      [ -x "$f" ] && bin=$f
    done
  fi
  if [ -z "$bin" ]; then [ -n "$SAFE" ] || problem "Database dump failed (PostgreSQL on the server): pg_dumpall was not found."; return; fi
  reset
  if [ -s "$L/postgres-host" ]; then
    IFS= read -r u <"$L/postgres-host.user"
    pg_saved -h 127.0.0.1 || pg_saved || pg_server
  else
    pg_server
  fi
  dumped "$rc" "$out" "PostgreSQL on the server" "$(why PostgreSQL)"
}

mysql_docker() {
  ! no_container "$1" || return 0
  out=$OUT; [ -n "$out" ] || out=$T/databases/mysql-docker-$1.sql
  reset
  dopt=''
  box=$1
  if [ -s "$L/mysql-docker-$1" ]; then
    dby=saved
    docker exec -i "$1" sh -c "$MYSQL_INNER" sh saved $MORE <"$L/mysql-docker-$1" >"$out" 2>"$T/err"
    rc=$?
    if tried saved; then
      dump_whole box_seen box_again
      dumped "$rc" "$out" "MySQL in container $1" "$(why MySQL)"
      [ -n "$OUT" ] || users_save "mysql-docker-$1" "mysql:docker:$1" "MySQL in container $1" "$1"
      return
    fi
  fi
  dby=root
  docker exec "$1" sh -c "$MYSQL_INNER" sh root $MORE </dev/null >"$out" 2>"$T/err"
  rc=$?
  if [ "$rc" != 0 ]; then
    cp "$T/err" "$T/err.root"
    dby=user
    docker exec "$1" sh -c "$MYSQL_INNER" sh user $MORE </dev/null >"$out" 2>"$T/err"
    rc=$?
    [ "$rc" != 9 ] || cp "$T/err.root" "$T/err"
  fi
  tried container
  dump_whole box_seen box_again
  dumped "$rc" "$out" "MySQL in container $1" "$(why MySQL)"
  [ -n "$OUT" ] || users_save "mysql-docker-$1" "mysql:docker:$1" "MySQL in container $1" "$1"
}

pg_box() {
  docker exec -i "$1" sh -c "$POSTGRES_INNER" sh saved $2 $3 $MORE <"$L/postgres-docker-$1" >"$out" 2>"$T/err"
  rc=$?
  tried saved
}

postgres_docker() {
  ! no_container "$1" || return 0
  out=$OUT; [ -n "$out" ] || out=$T/databases/postgres-docker-$1.sql
  reset
  if [ -s "$L/postgres-docker-$1" ]; then
    if pg_box "$1" -h 127.0.0.1 || pg_box "$1"; then
      dumped "$rc" "$out" "PostgreSQL in container $1" "$(why PostgreSQL)"
      return
    fi
  fi
  docker exec "$1" sh -c "$POSTGRES_INNER" sh container $MORE </dev/null >"$out" 2>"$T/err"
  rc=$?
  tried container
  dumped "$rc" "$out" "PostgreSQL in container $1" "$(why PostgreSQL)"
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
# Only a backup with database users has their names.
[ ! -s "$T/server-manager/dbusers" ] || meta="$meta server-manager/dbusers"
if [ -n "$gnu" ]; then
  # A -C with no name after it makes GNU tar fail.
  if [ -z "$dumps" ]; then set -- -C / "$@"
  elif [ $# = 0 ]; then set -- -C "$T" databases
  else set -- -C "$T" databases -C / "$@"
  fi
  set -- -C "$T" $meta "$@"
  { tar -cf - --no-unquote --exclude="$tb" --exclude=server-manager-backups --exclude=server-manager-login \
      --exclude=./proc --exclude=./sys --exclude=./dev --exclude=./run "$@" 2>"$T/tarerr"
    echo $? >"$T/tarrc"; } | gzip -c
else
  printf '%s\n' "$tb" server-manager-backups server-manager-login >"$T/exclude"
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
  { manifest = { format: 1, app: 'server-manager' }, safety = false, logins = false, sites = {} } = {},
) {
  const lines = [
    `M=${shellQuote(marker)}`,
    `SAFE=${safety ? 1 : "''"}`,
    `MYSQL_INNER=${shellQuote(MYSQL_INNER)}`,
    `POSTGRES_INNER=${shellQuote(POSTGRES_INNER)}`,
    `CONTAINER_FACTS=${shellQuote(CONTAINER_FACTS)}`,
    HEAD,
    LOGIN_SH,
    ...(databases.some(hasUsers) ? [`MYSQL_IMPORT=${shellQuote(MYSQL_IMPORT)}`, USERS_BACKUP_SH] : []),
    ...siteLines(databases),
    // loginData must then be sent on stdin.
    ...(logins ? ['read_logins', 'exec </dev/null'] : []),
    "MORE=''",
    "OUT=''",
    `printf '%s' ${shellQuote(JSON.stringify(manifest))} >"$T/server-manager/manifest.json"`,
  ];
  databases.forEach((id, i) => {
    const call = dumpCall(id, sites);
    if (call) lines.push(`${call}; name=${shellQuote(id)}; item d ${i}`);
  });
  folders.forEach((path, i) => lines.push(`folder ${shellQuote(path)}; item f ${i}`));
  volumes.forEach((name, i) => lines.push(`volume ${shellQuote(name)}; item v ${i}`));
  // The login files are gone before anything is archived.
  lines.push('rm -rf -- "$L"', DESCRIBE, ARCHIVE);
  return lines.join('\n');
}

const isSite = (id) => String(id).split(':')[1] === 'site';

/** The functions for site databases, only in a script that needs them. */
const siteLines = (databases) => (databases.some(isSite) ? [siteShell(shellQuote)] : []);

/**
 * The shell call that dumps one database, or null for an id that is not one. sites holds
 * {folder, database} for each site database (see sites.js).
 */
function dumpCall(id, sites = {}) {
  const [kind, where, ...rest] = String(id).split(':');
  const container = rest.join(':');
  if (!['mysql', 'postgres'].includes(kind)) return null;
  if (where === 'site') {
    if (kind !== 'mysql' || !SITE_NAME.test(container)) return null;
    const site = cleanSite(sites[id]);
    return `mysql_site ${shellQuote(container)} ${shellQuote(site?.folder ?? '')} ${shellQuote(site?.database ?? '')}`;
  }
  if (where === 'host' && !rest.length) return `${kind}_host`;
  return where === 'docker' && CONTAINER.test(container) ? `${kind}_docker ${shellQuote(container)}` : null;
}

/**
 * Tries the logins of one database with a dump of the structure only, thrown away. With a
 * saved login, loginData must be sent on stdin. Returns null for an id that is not a database.
 */
export function testScript(id, marker, { login = false, site = null } = {}) {
  const call = dumpCall(id, { [id]: site });
  if (!call) return null;
  const mysql = id.startsWith('mysql:');
  // Whether the dump holds what the login sees, and whether that login can list the users.
  const users = hasUsers(id);
  return [
    `M=${shellQuote(marker)}`,
    "SAFE=''",
    `MYSQL_INNER=${shellQuote(MYSQL_INNER)}`,
    `POSTGRES_INNER=${shellQuote(POSTGRES_INNER)}`,
    HEAD,
    LOGIN_SH,
    ...(users ? [`MYSQL_IMPORT=${shellQuote(MYSQL_IMPORT)}`, USERS_CHECK_SH] : []),
    ...siteLines([id]),
    ...(login ? ['read_logins'] : []),
    'exec </dev/null',
    `MORE=${mysql ? '--no-data' : '--schema-only'}`,
    mysql ? 'OUT=$T/test.sql' : 'OUT=/dev/null',
    'reset',
    call,
    ...(users ? [`users_look ${shellQuote(id.split(':').slice(2).join(':'))}`] : []),
    // A MySQL user that may not read everything still dumps what it sees. It does not see "mysql".
    ...(mysql && !isSite(id) ? [`[ "$rc" != 0 ] || grep -q '^-- Current Database: .mysql.' "$OUT" || printf '%s limited\\n' "$M" >&2`] : []),
    `printf '%s tested %s %s\\n' "$M" "$rc" "$used" >&2`,
  ].join('\n');
}

// What the check asks the server before it tries the database logins. Answers go to stdout.
const LOOK = String.raw`
say() { printf '%s %s\n' "$M" "$1"; }
problem() { say "problem $1"; }
start=$(date +%s)
to=''
if command -v timeout >/dev/null 2>&1 && timeout 5 true >/dev/null 2>&1; then to=1; fi
limit() { s=$1; shift; if [ -n "$to" ]; then timeout "$s" "$@"; else "$@"; fi; }
# Size in KiB of a chosen folder. Left out when it cannot be measured quickly.
size() {
  [ -n "$to" ] && [ $(($(date +%s) - start)) -lt 60 ] || return 0
  out=$(timeout 10 du -skx "$1" 2>/dev/null) && say "size $` + '{out%%[!0-9]*}' + String.raw`"
}
# Root reads everything. Anyone else may find files in a folder that stay closed.
closed() {
  [ "$(id -u)" != 0 ] || return 0
  f=$(limit 20 find "$1" ! -type l ! -readable -print 2>/dev/null | head -n 1)
  [ -z "$f" ] || problem "Not everything can be read, for example: $f"
}
looked() {
  [ -n "$got" ] || return 0
  say got
  closed "$got"
  size "$got"
}
# The size of a database, from the folders that hold its files.
dumpsize() {
  out=$("$@" 2>/dev/null | awk '{ n += $1 } END { if (NR) printf "%.0f", n }')
  [ -z "$out" ] || say "dump $out"
}
for c in tar gzip; do command -v "$c" >/dev/null 2>&1 || say "tool $c"; done
[ "$TH" = /var/tmp ] || say 'temp home'
say "free $(df -Pk "$T" 2>/dev/null | awk 'NR == 2 { print $4 }')"
`;

const DOCKER = String.raw`
if ! command -v docker >/dev/null 2>&1; then say 'docker missing'
elif limit 30 docker version --format '{{.Server.Version}}' >/dev/null 2>&1; then say 'docker ok'
else say 'docker refused'
fi
`;

/**
 * Builds the read-only script of the backup check for one selection. It follows the folder and
 * volume rules of backupScript, and makes nothing but the temporary folder.
 */
export function preflightScript({ folders = [], volumes = [], databases = [] }, marker) {
  const lines = [`M=${shellQuote(marker)}`, "SAFE=''", HEAD, LOOK];
  if (volumes.length || databases.some((id) => id.split(':')[1] === 'docker')) lines.push(DOCKER);
  databases.forEach((id, i) => {
    const [kind, where, ...rest] = id.split(':');
    const box = shellQuote(rest.join(':'));
    lines.push(`say 'item d ${i}'`);
    // The files of a site database cannot be measured without root.
    if (where === 'site') return;
    if (where === 'docker') {
      const files = kind === 'mysql' ? '/var/lib/mysql' : '"${PGDATA:-/var/lib/postgresql/data}"';
      lines.push(
        `r=$(limit 30 docker inspect --type container -f '{{.State.Running}}' ${box} 2>/dev/null) || r=missing`,
        'say "running $r"',
        `[ "$r" != true ] || dumpsize limit 20 docker exec ${box} sh -c ${shellQuote(`du -sk ${files}`)}`,
      );
    } else {
      const files = kind === 'mysql' ? '/var/lib/mysql' : '/var/lib/postgresql /var/lib/pgsql';
      lines.push(`dumpsize limit 20 du -sk ${files}`);
    }
  });
  folders.forEach((path, i) => lines.push(`say 'item f ${i}'; folder ${shellQuote(path)}; looked`));
  volumes.forEach((name, i) => lines.push(`say 'item v ${i}'; volume ${shellQuote(name)}; looked`));
  lines.push('say end', 'exit 0');
  return lines.join('\n');
}
