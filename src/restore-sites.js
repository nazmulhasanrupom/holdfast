// Restore of sites on shared hosting: what a backup holds of them, and the remote half for their
// databases and for a move. The shell needs COMMON, APPLY and DATABASES of restore-script.js,
// LOGIN_SH, and siteShell of sites.js. Everything that can stop it is checked before a change.
// A password reaches the server only over stdin, into the temporary folder.
import { SITE_NAME, SITE_PREFIX, siteRows, validDatabase, validFolder } from './sites.js';
import { shellQuote } from './ssh.js';

const BQ = '`';
const under = (at, folder) => at === folder || at.startsWith(`${folder}/`);

/** The sites a manifest names, checked like typed values: {name, folder, database when typed}. */
export function manifestSites(manifest) {
  const sites = Array.isArray(manifest?.sites) ? manifest.sites : [];
  return sites.flatMap((site) => {
    if (typeof site?.name !== 'string' || !SITE_NAME.test(site.name)) return [];
    const folder = site.folder ? validFolder(site.folder) : null;
    return [{ name: site.name, folder, database: validDatabase(site.database) ? site.database : null }];
  });
}

/**
 * The sites of a backup that can be moved: {name, folder, at, database}. at is where the files
 * are in the archive, or null when this backup does not hold them.
 */
export function movableSites(manifest, contents) {
  return manifestSites(manifest).flatMap(({ name, folder }) => {
    const item = folder && contents.folders.find((f) => under(folder, f.name) || under(folder, f.path));
    let at = null;
    if (item) at = under(folder, item.name) ? item.path + folder.slice(item.name.length) : folder;
    const database = contents.databases.includes(`${SITE_PREFIX}${name}`);
    return at || database ? [{ name, folder, at, database }] : [];
  });
}

/**
 * Where the database of each site id goes on this server, for a restore to the original place.
 * Returns {sites: [{id, name, folder, database, login}]} or {error}. database and login are set
 * for a typed one only; else the login is read from wp-config.php on the server.
 */
export function placeSites(db, logins, serverId, manifest, ids) {
  const known = manifestSites(manifest);
  const rows = siteRows(db, serverId);
  const sites = [];
  for (const id of ids.filter((value) => value.startsWith(SITE_PREFIX))) {
    const name = id.slice(SITE_PREFIX.length);
    const told = known.find((site) => site.name === name);
    const row =
      rows.find((r) => r.database_id === id && (!told?.folder || !r.folder || r.folder === told.folder)) ??
      (told?.folder ? rows.find((r) => r.folder === told.folder) : undefined);
    const folder = told?.folder ?? row?.folder ?? null;
    const database = row?.db_name ?? told?.database ?? null;
    if (!SITE_NAME.test(name) || (!folder && !database)) {
      return { error: `Holdfast does not know where the database of the site ${name} belongs on this server. Add it by hand on the Backups page, or move the site.` };
    }
    const saved = row?.db_name ? logins.get(serverId, row.database_id) : null;
    const login = saved && { databaseId: id, ...saved, host: row.host, port: row.port, socket: row.socket };
    sites.push({ id, name, folder, database, login: login ?? null });
  }
  return { sites };
}

// Takes the DEFINER of another user out of the forms that mysqldump writes itself, at the start of
// a line, and the lines that only an administrator may run. Row data is never at the start of a
// line, because its line breaks are written as \n. The body of a routine stands between the
// DELIMITER lines and is not touched.
export const DEFINER_AWK = String.raw`BEGIN {
  me = ENVIRON["ME"]; at = 0
  for (i = 1; i <= length(me); i++) if (substr(me, i, 1) == "@") at = i
  u = substr(me, 1, at - 1); h = substr(me, at + 1); gsub(/` + '`/, "``", u); gsub(/`/, "``", h)' + String.raw`
  me = "` + '`" u "`@`" h "`"' + String.raw`
  id = "` + '`([^`]|``)*`(@`([^`]|``)*`)?"' + String.raw`
}
function other(   d) {
  if (!match($0, "DEFINER=" id)) return 0
  d = substr($0, RSTART + 8, RLENGTH - 8)
  return d != me
}
function cut(before, after,   a, b) {
  a = RSTART - before; b = RSTART + RLENGTH + after
  $0 = substr($0, 1, a - 1) substr($0, b)
  print "x" >ENVIRON["CHANGED"]
}
NR == 1 && /^\/\*M?!999999\\- enable the sandbox mode \*\/ *$/ { next }
/^DELIMITER ;;$/ { body = 1 }
/^DELIMITER ;$/ { body = 0 }
# The GTID and binary log lines of the MySQL mysqldump. The list of GTIDs may take several lines.
gtid { if (/;$/) gtid = 0; next }
!body && /^SET @@GLOBAL\.GTID_PURGED=/ { if (!/;$/) gtid = 1; next }
!body && /^SET (@MYSQLDUMP_TEMP_LOG_BIN = @@SESSION\.SQL_LOG_BIN|@@SESSION\.SQL_LOG_BIN ?= ?(0|@MYSQLDUMP_TEMP_LOG_BIN));$/ { next }
# A mode of MariaDB that MySQL 8 does not have.
/^\/\*!50003 SET sql_mode +=/ && sub(/NO_AUTO_CREATE_USER,?/, "") { sub(/,'/, "'") }
# Only there to make the import faster, and they need rights that the user of a site may not have.
/^(UNLOCK TABLES|LOCK TABLES ` + '`.*`' + String.raw` WRITE);$/ { next }
/^\/\*!40000 ALTER TABLE ` + '`.*`' + String.raw` (DIS|EN)ABLE KEYS \*\/;$/ { next }
{
  if (prev == "DELIMITER ;;" && $0 ~ ("^/[*]!50003 CREATE[*]/ /[*]!500(17|20) DEFINER=" id "[*]/ ")) { if (other()) cut(10, 2) }
  else if (prev == "DELIMITER ;;" && $0 ~ ("^CREATE DEFINER=" id " (PROCEDURE|FUNCTION) ")) { if (other()) cut(0, 1) }
  else if (prev ~ /^\/\*!50001 CREATE ALGORITHM=/ && $0 ~ ("^/[*]!50013 DEFINER=" id " SQL SECURITY (DEFINER|INVOKER) [*]/$")) { if (other()) cut(0, 1) }
  print
  prev = $0
}`;

// Puts the values of the target into wp-config.php. SPAN_FILE says where the old ones are, as
// "line start end name" in their order. Everything else stays byte for byte.
const SPLICE_AWK = String.raw`BEGIN {
  while ((getline s < ENVIRON["SPAN_FILE"]) > 0) {
    split(s, f, " "); n = ++count[f[1]]
    from[f[1], n] = f[2]; to[f[1], n] = f[3]
    file = ENVIRON["VAL_DIR"] "/" f[4]
    v = ""; getline v < file; close(file)
    o = ""
    for (i = 1; i <= length(v); i++) { c = substr(v, i, 1); if (c == "\\" || c == "'") o = o "\\"; o = o c }
    value[f[1], n] = "'" o "'"
  }
}
{
  out = ""; pos = 1
  for (i = 1; i <= count[NR]; i++) {
    out = out substr($0, pos, from[NR, i] - pos) value[NR, i]
    pos = to[NR, i] + 1
  }
  if (NR > 1) printf "\n"
  printf "%s", out substr($0, pos)
}
END { if (ENVIRON["NL"] != "") printf "\n" }`;

const SITE_RESTORE = String.raw`
NO='Nothing was changed on the server.'
TMPCFG=''
step() { printf '%s step %s\n' "$M" "$1" >&2; }
note() { printf '%s note %s\n' "$M" "$1" >&2; }

s_client() {
  if command -v mariadb >/dev/null 2>&1; then client=mariadb
  elif command -v mysql >/dev/null 2>&1; then client=mysql
  else refused "The mysql client was not found on the server, so the database cannot be restored. $NO"; fi
}

# A login is a folder with opt (option file), db (database name) and v/DB_* (for wp-config.php).
s_probe() { "$client" "$2" $NET --database="$PDB" -N -B -e 'SELECT 1' </dev/null >/dev/null 2>"$T/err" && used=$2; }
s_test() {
  rm -f -- "$1/use"
  [ -s "$1/opt" ] && [ -s "$1/db" ] || return 1
  IFS= read -r PDB <"$1/db"
  used=''
  NET=''
  with_file s_probe login "$1/opt" || { s_net "$client" && with_file s_probe login "$1/opt"; } || return 1
  printf '%s\n' "$used" >"$1/use"
  printf '%s\n' "$NET" >"$1/net"
}

# s_may <login folder> <name>: with a binary log, MySQL lets only an administrator make triggers
# and functions. An import would stop halfway, so this is said before anything is changed.
s_may() {
  sql "$(member "databases/mysql-site-$2.sql")" |
    grep -Eq '^(/\*!50003 CREATE\*/ |CREATE DEFINER=.* FUNCTION )' || return 0
  IFS= read -r use <"$1/use"
  IFS= read -r NET <"$1/net"
  IFS= read -r db <"$1/db"
  v=$("$client" "$use" $NET --database="$db" -N -B -e 'SELECT CONCAT(@@log_bin, @@log_bin_trust_function_creators)' </dev/null 2>/dev/null)
  [ "$v" = 10 ] || return 0
  ! "$client" "$use" $NET --database="$db" -N -B -e 'SHOW GRANTS' </dev/null 2>/dev/null |
    grep -Eq '^GRANT (ALL PRIVILEGES|.*SUPER.*) ON \*\.\*' || return 0
  refused "The database of the site $2 holds triggers or functions, and this database server lets only its administrator make them. $NO Ask the host to turn on log_bin_trust_function_creators, or untick the database to restore only the files."
}

# Reads wp-config.php of the site folder <2> into <1>.
s_wp() {
  rm -rf -- "$1"; mkdir -p "$1/v"
  VAL_DIR=$1/v; export VAL_DIR
  wp_login "$2" "$1/opt"; got_wp=$?
  unset VAL_DIR
  [ "$got_wp" != 0 ] || printf '%s\n' "$SITE_DB" >"$1/db"
  return "$got_wp"
}

# Which database a login leads to, without who logs in.
s_id() { cat "$1/db"; grep -v -e '^user=' -e '^password=' -e '^\[client\]' "$1/opt" | LC_ALL=C sort; }

s_said() {
  [ -s "$1/opt" ] || { printf '%s' "$SAID" | sed 's/ Add the database by hand\.$//'; return; }
  p=$(s_plain)
  [ -z "$p" ] || { printf '%s' "$p"; return; }
  e=$(grep '^ERROR' "$T/err" 2>/dev/null | head -n 1 | sed "$QUOTED" | cut -c 1-160)
  printf 'The database refused the login. %s' "$e"
}

# s_need <name>: the client is there, and the dump is whole.
s_need() {
  s_client
  d=$(member "databases/mysql-site-$1.sql") || refused "The database of the site $1 is not in this backup. $NO"
  sql "$d" | tail -n 1 | grep -q '^-- Dump completed' ||
    refused "The database copy of the site $1 is not complete, so it cannot be used. $NO Untick the database to restore only the files."
}

# Is this path among the files that are put back?
s_restored() {
  while IFS= read -r c; do
    case $1 in "$c"|"$c"/*) member "$1" >/dev/null && return 0 ;; esac
  done <"$T/chosen"
  return 1
}

# Takes one file of the archive into the folder <2>. TAKEN is the file.
s_take() {
  m=$(member "$1") || return 1
  mkdir -p "$2/x" || return 1
  unpack "$2/x" 0 "$m" || return 1
  TAKEN=$2/x/$m
  [ -f "$TAKEN" ] && [ ! -h "$TAKEN" ]
}

# The wp-config.php of the folder that the files of the backup replace, or nothing.
s_next() {
  NEXT=''
  real=$(cd -P "$1" 2>/dev/null && pwd -P)
  for base in "$1" "$real"; do
    [ -n "$base" ] || continue
    for f in "$base" "$(dirname "$base")"; do
      if s_restored "$f/wp-config.php"; then NEXT=$f/wp-config.php; return; fi
      [ ! -e "$f/wp-config.php" ] || break
    done
  done
}

# site_ready <name> <site folder> <database, when typed> <safety>: before anything is changed.
site_ready() {
  D=$T/site-$1
  mkdir -p "$D/a/v" "$D/b/v"
  s_need "$1"
  SAID='wp-config.php was not found.'
  saved=''
  if [ -n "$3" ] && [ -s "$L/mysql-site-$1" ]; then
    saved=1
    cp -- "$L/mysql-site-$1" "$D/a/opt"
    printf '%s\n' "$3" >"$D/a/db"
  elif [ -n "$2" ]; then
    s_wp "$D/a" "$2" || :
  fi
  if [ -n "$3" ] && [ -z "$saved" ] && { [ ! -s "$D/a/db" ] || [ "$(cat "$D/a/db")" != "$3" ]; }; then
    rm -f -- "$D/a/opt"
    SAID="The login of the database $3 is not saved. Add the database by hand on the Backups page."
  fi
  aok=''; s_test "$D/a" && aok=1
  why=$(s_said "$D/a")
  pick=''
  NEXT=''
  [ -n "$saved" ] || [ -z "$2" ] || s_next "$2"
  if [ -n "$NEXT" ] && s_take "$NEXT" "$D/b"; then
    if SITE_DB=$(OUT_FILE="$D/b/opt" VAL_DIR="$D/b/v" LC_ALL=C awk "$WP_AWK" <"$TAKEN") && [ -n "$SITE_DB" ]; then
      if [ -z "$3" ] || [ "$SITE_DB" = "$3" ]; then
        printf '%s\n' "$SITE_DB" >"$D/b/db"
        ! s_test "$D/b" || pick=$D/b
      fi
    fi
  fi
  [ -n "$pick" ] || [ -z "$aok" ] || pick=$D/a
  [ -n "$pick" ] || refused "The database of the site $1 cannot be restored: $why $NO"
  s_may "$pick" "$1"
  : >"$D/safety"
  if [ -n "$4" ]; then
    echo 1 >"$D/safety"
    { [ -s "$D/a/opt" ] && [ "$(s_id "$D/a")" = "$(s_id "$pick")" ]; } ||
      refused "After the files are back, wp-config.php of the site $1 names another database than the safety backup would hold. Restore the files first without the database, then the database. $NO"
  fi
}

# s_load <login folder> <name> <label>: imports the dump, and stops at the first error.
s_load() {
  IFS= read -r use <"$1/use"
  IFS= read -r db <"$1/db"
  IFS= read -r NET <"$1/net"
  step "Importing the database of the site $2."
  dump=$(member "databases/mysql-site-$2.sql") || return
  me=$("$client" "$use" $NET --database="$db" -N -B -e 'SELECT CURRENT_USER()' </dev/null 2>/dev/null)
  rm -f -- "$T/definers" "$T/cut"
  did=1
  sql "$dump" | ME="$me" CHANGED="$T/definers" LC_ALL=C awk "$DEFINER_AWK" |
    "$client" "$use" $NET --binary-mode --database="$db" >/dev/null 2>"$T/err"
  if [ $? != 0 ]; then
    if grep -Eq 'Unknown (collation|character set)' "$T/err"; then
      e=$(grep -E 'Unknown (collation|character set)' "$T/err" | head -n 1 | cut -c 1-200)
      e="$e. The database server here is older than the one of the backup, or of another kind."
    else
      e=$(grep '^ERROR' "$T/err" | head -n 1 | sed -e 's/\( at line [0-9]*\):/\1/' -e "$QUOTED" | cut -c 1-200)
    fi
    problem "Database import, $3: $e"
    if [ -s "$D/safety" ]; then problem "The import stopped at the first error, so this database may be only partly restored. The safety backup can undo it."
    else problem "The import stopped at the first error, so this database may be only partly restored. No safety backup was made."; fi
    return
  fi
  [ -e "$T/cut" ] || whole=1
  [ ! -s "$T/definers" ] || note "Triggers, views or routines of the site $2 belonged to another database user. They now belong to the user of this login."
  sql "$dump" | sed -n -e 's/^DROP TABLE IF EXISTS ` + BQ + String.raw`\(.*\)` + BQ + String.raw`;$/\1/p' -e 's/^\/\*!50001 DROP VIEW IF EXISTS ` + BQ + String.raw`\(.*\)` + BQ + String.raw`\*\/;$/\1/p' >"$T/tables"
  "$client" "$use" $NET --database="$db" -N -B -e 'SHOW TABLES' </dev/null 2>/dev/null | grep -Fxv -f "$T/tables" >"$T/others"
  n=$(wc -l <"$T/others" | tr -d ' ')
  [ "$n" = 0 ] || note "Tables in the database $db that are not in the backup stayed: $n ($(head -n 10 "$T/others" | tr '\n' ' ' | sed 's/ $//'))."
}

# site_import <name> <site folder> <database, when typed> <label>: after the files are back.
site_import() {
  D=$T/site-$1
  step "Reading the database login of the site $1."
  pick=''
  fell=''
  if [ -n "$2" ] && { [ -z "$3" ] || [ ! -s "$L/mysql-site-$1" ]; }; then
    if s_wp "$D/c" "$2" && { [ -z "$3" ] || [ "$SITE_DB" = "$3" ]; } && s_test "$D/c" &&
      { [ ! -s "$D/safety" ] || [ "$(s_id "$D/c")" = "$(s_id "$D/a")" ]; }; then pick=$D/c
    else fell=1
    fi
  fi
  [ -n "$pick" ] || { s_test "$D/a" && pick=$D/a; }
  if [ -z "$pick" ]; then
    # The login that was in the backup, when nothing else is left.
    if s_test "$D/b" && [ ! -s "$D/safety" ]; then pick=$D/b
    else problem "Database not restored ($4): no login works after the files were put back."; return; fi
  fi
  if [ -n "$fell" ] && [ "$pick" = "$D/a" ] && [ -s "$D/a/v/DB_NAME" ]; then
    note "wp-config.php of the site $1 holds a login that does not work now, so the login from before was used."
    note "Set these lines in that wp-config.php: define('DB_NAME', '$(cat "$D/a/v/DB_NAME")'); define('DB_USER', '$(cat "$D/a/v/DB_USER")'); define('DB_HOST', '$(cat "$D/a/v/DB_HOST")'); and DB_PASSWORD with the password of that user."
  fi
  s_load "$pick" "$1" "$4"
}

# Move. s_target <folder> <shared>: FOLDER is its real path.
s_target() {
  [ ! -h "$1" ] || refused "The target folder is a link: $1. Give the folder itself. $NO"
  [ -d "$1" ] || refused "The target folder does not exist: $1. $NO"
  FOLDER=$(cd -P "$1" && pwd -P) || refused "The target folder cannot be opened: $1. $NO"
  if [ -n "$2" ]; then
    h=$(cd -P "$HOME" 2>/dev/null && pwd -P)
    case $h in ''|/) refused "The home folder was not found. $NO" ;; esac
    case $FOLDER/ in "$h"/?*/) ;; *) refused "The target folder is not inside the home folder: $1. $NO" ;; esac
  fi
  ! system_folder "$FOLDER" || refused "The target folder is a system folder. $NO"
  { [ -w "$FOLDER" ] && [ -x "$FOLDER" ]; } || refused "This login cannot write into the target folder: $1. $NO"
}

# The login of the target: the typed one, or from wp-config.php that is there. <name> <typed database>
s_target_login() {
  D=$T/site-$1
  mkdir -p "$D/a/v"
  s_client
  if [ -n "$2" ]; then
    cp -- "$L/mysql-site-$1" "$D/a/opt"
    for k in DB_NAME DB_USER DB_PASSWORD DB_HOST; do cp -- "$L/value-$k" "$D/a/v/$k"; done
    printf '%s\n' "$2" >"$D/a/db"
  elif ! s_wp "$D/a" "$FOLDER"; then
    refused "The target database is not known: $(s_said "$D/a") Type the login of the target database instead. $NO"
  fi
  s_test "$D/a" || refused "The target database cannot be used: $(s_said "$D/a") $NO"
}

# s_config <wp-config.php>: writes it with the login of the target to config.new, and reads it back.
s_config() {
  { [ "$(wc -c <"$1")" -le 262144 ] && [ "$(tr -d '\000' <"$1" | wc -c)" = "$(wc -c <"$1")" ]; } ||
    refused "wp-config.php of this site cannot be changed safely. $NO"
  mkdir -p "$D/old" "$D/back"
  : >"$D/spans"
  OUT_FILE="$D/old.opt" VAL_DIR="$D/old" SPAN_FILE="$D/spans" LC_ALL=C awk "$WP_AWK" <"$1" >/dev/null ||
    refused "wp-config.php of this site holds no plain database login, so it cannot be set for the new place. $NO Restore into a new folder and set it up by hand."
  grep -q ' DB_HOST$' "$D/spans" || [ "$(cat "$D/a/v/DB_HOST")" = localhost ] ||
    refused "wp-config.php of this site has no DB_HOST line, and the target database is not on localhost. $NO"
  nl=''
  [ -n "$(tail -c 1 "$1")" ] || nl=1
  NL=$nl SPAN_FILE="$D/spans" VAL_DIR="$D/a/v" LC_ALL=C awk "$SPLICE_AWK" <"$1" >"$D/config.new" ||
    refused "The new wp-config.php could not be made. $NO"
  OUT_FILE="$D/back.opt" VAL_DIR="$D/back" LC_ALL=C awk "$WP_AWK" <"$D/config.new" >/dev/null ||
    refused "The new wp-config.php could not be made. $NO"
  for k in DB_NAME DB_USER DB_PASSWORD DB_HOST; do
    cmp -s "$D/back/$k" "$D/a/v/$k" || refused "The new wp-config.php could not be made. $NO"
  done
}

# move_ready <name> <folder in the archive> <target folder> <typed database> <shared> <has database>
move_ready() {
  s_target "$3" "$5"
  s_target_login "$1" "$4"
  [ -z "$6" ] || { s_need "$1"; s_may "$D/a" "$1"; }
  : >"$D/safety"
  SRC=''
  [ -n "$2" ] || return 0
  SRC=$(member "$2") || refused "The files of the site are not in this backup. $NO"
  # A link or a file where the backup has a folder would send files elsewhere.
  while IFS= read -r p; do
    case $p in "$SRC"/?*/) ;; *) continue ;; esac
    rel=$` + String.raw`{p#"$SRC"/}
    rel=$` + String.raw`{rel%/}
    if [ -h "$FOLDER/$rel" ] || { [ -e "$FOLDER/$rel" ] && [ ! -d "$FOLDER/$rel" ]; }; then
      refused "The target folder has a link or a file where the backup has a folder: $rel. $NO"
    fi
  done <"$T/list"
  CFG=''
  for f in "$2" "$(dirname "$2")"; do
    if member "$f/wp-config.php" >/dev/null; then CFG=$f/wp-config.php; break; fi
  done
  inside=''
  [ "$CFG" != "$2/wp-config.php" ] || inside=1
  if [ -z "$CFG" ]; then
    note "This backup holds no wp-config.php for the site. Check which database the copy uses before you open it."
    return 0
  fi
  [ ! -d "$FOLDER/wp-config.php" ] && [ ! -h "$FOLDER/wp-config.php" ] ||
    refused "wp-config.php in the target folder is a link or a folder. $NO"
  [ -n "$inside" ] || note "wp-config.php was above the site folder in the backup. It goes into the target folder."
  s_take "$CFG" "$D/src" || refused "wp-config.php in the backup is a link or cannot be read. $NO"
  MODEFILE=$TAKEN
  s_config "$TAKEN"
}

s_install() {
  dst=$FOLDER/wp-config.php
  from=$MODEFILE
  [ -z "$inside" ] || [ ! -f "$dst" ] || from=$dst
  mode=$(stat -c %a "$from") || return 1
  TMPCFG=$(mktemp "$FOLDER/.wp-config.XXXXXXXX") || return 1
  cat "$D/config.new" >"$TMPCFG" || return 1
  [ "$(id -u)" != 0 ] || chown "$own" "$TMPCFG" || return 1
  chmod "$mode" "$TMPCFG" && mv -f -- "$TMPCFG" "$dst" && cmp -s "$D/config.new" "$dst"
}

# move_apply <name> <has database> <label>
move_apply() {
  D=$T/site-$1
  own=$(stat -c %u:%g "$FOLDER")
  if [ -n "$SRC" ]; then
    step "Copying the files into $FOLDER."
    did=1
    strip=$(printf '%s' "$SRC" | awk -F/ '{ print NF }')
    keep=''
    spoiled=''
    unpack "$FOLDER" "$strip" "$SRC" || { spoiled=1; problem "Check the files in $FOLDER."; }
    keep=--keep-directory-symlink
    # Root puts the files in for the owner of the folder.
    if [ "$(id -u)" = 0 ]; then
      while IFS= read -r p; do
        case $p in "$SRC"/?*) ;; *) continue ;; esac
        rel=$` + String.raw`{p#"$SRC"/}
        case /$rel/ in */../*) continue ;; esac
        chown -h "$own" "$FOLDER/$` + String.raw`{rel%/}" 2>/dev/null
      done <"$T/list"
    fi
    if [ -s "$D/config.new" ]; then
      step "Setting the database login in $FOLDER/wp-config.php."
      if ! s_install; then
        problem "wp-config.php in $FOLDER could not be changed. It may hold the login of the old site, so change it before you open the site. The database was not imported."
        return
      fi
    fi
    [ -n "$spoiled" ] || finished f 0
  fi
  if [ -n "$2" ]; then
    whole=''
    s_load "$D/a" "$1" "$3"
    [ -z "$whole" ] || finished d 0
  fi
}
`;

/** The functions, for a script of apply or of the check before a move. */
export const siteRestoreShell = () =>
  [`DEFINER_AWK=${shellQuote(DEFINER_AWK)}`, `SPLICE_AWK=${shellQuote(SPLICE_AWK)}`, SITE_RESTORE].join('\n');

/** The call that checks a move. move: {name, at, folder, database, shared, hasDatabase}. */
export const moveReady = ({ name, at, folder, database, shared, hasDatabase }) =>
  ['move_ready', ...[name, at ?? '', folder, database ?? '', shared ? '1' : '', hasDatabase ? '1' : ''].map(shellQuote)].join(' ');

/** What a typed target needs on stdin beside its option file, for wp-config.php. */
export const valueFiles = ({ database, username, password, dbHost }) =>
  Object.entries({ DB_NAME: database, DB_USER: username, DB_PASSWORD: password, DB_HOST: dbHost }).map(([key, value]) => [
    `value-${key}`,
    [value],
  ]);
