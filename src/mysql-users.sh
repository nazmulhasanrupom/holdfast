# Database users of MySQL and MariaDB: saved by a backup, put back by a restore.
# mysql-users.js adds this to both scripts. It needs $L, $T, $M, $MYSQL_IMPORT and LOGIN_SH.
# A password hash only ever goes through files in $T and pipes: never through the argument of a
# program or a line of the report. Every variable and function here starts with u.

# ubox: the container or empty. uby: the login in it. uc, uopt: the client on the server.
u_client() {
  if [ -z "$ubox" ]; then "$uc" ${uopt:+"$uopt"} -N -B -r "$@"
  elif [ "$uby" = saved ]; then
    { cat "$L/mysql-docker-$ubox"; echo '#end'; cat; } | docker exec -i "$ubox" sh -c "$MYSQL_IMPORT" sh saved -N -B -r "$@"
  else docker exec -i "$ubox" sh -c "$MYSQL_IMPORT" sh "$uby" -N -B -r "$@"
  fi
}

# One session with the settings that the quoting relies on. SQL on stdin.
u_session() { { printf '%s\n' "SET NAMES utf8mb4; SET SESSION sql_mode='';"; cat; } | u_client "$@" 2>"$T/err"; }
u_ask() { printf '%s\n' "$1" | u_session; }
u_can() { u_ask 'SELECT 1 FROM mysql.user LIMIT 1;' >/dev/null; }
# Only the number of an error is ever shown: its text can quote a statement.
u_errno() { sed -n 's/^ERROR \([0-9][0-9]*\).*/\1/p' "$T/err" | head -n 1; }
u_with() { [ -z "$1" ] || printf ' (error %s)' "$1"; }
u_probe() { shift; uopt=${1:-}; u_can; }

# Stays with the login when it can read the accounts, else takes another one that can.
u_way() {
  u_can && return 0
  uopt0=$uopt; uby0=$uby
  if [ -z "$ubox" ]; then
    mysql_sources u_probe "$L/mysql-host" && return 0
  else
    for uby in saved root user; do
      [ "$uby" != saved ] || [ -s "$L/mysql-docker-$ubox" ] || continue
      u_can && return 0
    done
  fi
  uopt=$uopt0; uby=$uby0
  return 1
}

# The text of h<hex>. Names travel as hex, so that no character of them means anything.
u_text() {
  H=${1#h} LC_ALL=C awk 'BEGIN { h = ENVIRON["H"]; d = "123456789ABCDEF"
    for (i = 1; i < length(h); i += 2) printf "%c", index(d, substr(h, i, 1)) * 16 + index(d, substr(h, i + 1, 1)) }'
}
# u_name <h user> <h host> <kind>
u_name() {
  if [ "$3" = role ]; then printf "'%s'" "$(u_text "$1")"
  else printf "'%s'@'%s'" "$(u_text "$1")" "$(u_text "$2")"; fi
}
U_HEX='function hex(s,  i, out) { for (i = 1; i <= length(s); i++) out = out ord[substr(s, i, 1)]; return out }
BEGIN { for (i = 1; i < 256; i++) ord[sprintf("%c", i)] = sprintf("%02X", i) }
'
# The user of the login that runs.
U_SELF="LEFT(CURRENT_USER(), CHAR_LENGTH(CURRENT_USER()) - CHAR_LENGTH(SUBSTRING_INDEX(CURRENT_USER(), '@', -1)) - 1)"

# ---- check ----

# After a good dump of the backup check: says which account alone would be saved, when no login
# can read the list of accounts. No hash is read.
users_look() {
  [ "$rc" = 0 ] || return 0
  ubox=$1; uby=$dby; uopt=$dopt; uc=${dc:-}
  [ -n "$ubox$uc" ] || return 0
  u_way && return 0
  u_ask "SELECT CONCAT('h', HEX($U_SELF)), CONCAT('h', HEX(SUBSTRING_INDEX(CURRENT_USER(), '@', -1)));" >"$T/u.own" || return 0
  read -r hu hh <"$T/u.own" && printf '%s own %s %s\n' "$M" "$hu" "$hh" >&2
}

# The names of the accounts on this server, for the restore page: nothing else is read.
# users_names <number> <container or empty>. $dc is the client on the server.
users_names() {
  ubox=$2; uby=root; uopt=''; uc=${dc:-}
  [ -n "$ubox$uc" ] || return 0
  [ -z "$ubox" ] || [ "$(docker inspect -f '{{.State.Running}}' "$ubox" 2>/dev/null)" = true ] || return 0
  u_way || return 0
  u_ask "SELECT CONCAT('h', HEX(User)), CONCAT('h', HEX(Host)) FROM mysql.user;" >"$T/u.names" || return 0
  printf '%s read\n' "$1"
  U=$1 awk 'NF == 2 { print ENVIRON["U"] " " $1 " " $2 }' "$T/u.names"
}

# ---- backup ----

u_trouble() { [ -n "$SAFE" ] || problem "$1"; }

# A database name as a pattern that means only itself.
u_literal() {
  printf '%s' "HEX(REPLACE(REPLACE(REPLACE($1, CHAR(92), CONCAT(CHAR(92), CHAR(92))), '_', CONCAT(CHAR(92), '_')), '%', CONCAT(CHAR(92), '%')))"
}

# What one account is, as the server itself says it.
u_read_sql() {
  printf '%s\n' '/*!80017 SET SESSION print_identified_with_as_hex = 1 */;'
  [ "$ukind" = role ] || [ -n "$uplain" ] || printf '%s\n' "SELECT '@create';" "SHOW CREATE USER $uacct;"
  printf '%s\n' "SELECT '@grants';" "SHOW GRANTS FOR $uacct;"
  if [ "$uscope" = own ]; then
    printf '%s\n' "SELECT '@lit';" "SELECT $(u_literal SCHEMA_NAME) FROM information_schema.SCHEMATA WHERE SCHEMA_NAME NOT IN ('information_schema', 'performance_schema', 'mysql', 'sys');"
  else
    uwhere="HEX(User) = '${hu#h}' AND HEX(Host) = '${hh#h}'"
    printf '%s\n' "SELECT '@db';" "SELECT HEX(Db) FROM mysql.db WHERE $uwhere;" \
      "SELECT '@lit';" "SELECT $(u_literal Db) FROM (SELECT Db FROM mysql.tables_priv WHERE $uwhere UNION SELECT Db FROM mysql.columns_priv WHERE $uwhere UNION SELECT Db FROM mysql.procs_priv WHERE $uwhere) p;" \
      "SELECT '@role';"
    if [ "$userver" = mariadb ]; then
      printf '%s\n' "SELECT CONCAT('h', HEX(Role), ' h') FROM mysql.roles_mapping WHERE $uwhere;"
    else
      printf '%s\n' "SELECT CONCAT('h', HEX(FROM_USER), ' h', HEX(FROM_HOST)) FROM mysql.role_edges WHERE HEX(TO_USER) = '${hu#h}' AND HEX(TO_HOST) = '${hh#h}';"
    fi
  fi
  printf '%s\n' "SELECT '@end';"
}

# Writes the entry of one account: every statement as hex on its own line.
u_account() {
  uacct=$qu@$qh
  [ "$ukind" != role ] || uacct=$qu
  uplain=''
  u_read_sql | u_session >"$T/u.out"
  if ! grep -qx '@end' "$T/u.out"; then
    # A server without SHOW CREATE USER: the password is in its grants.
    { [ "$ukind" != role ] && [ "$(u_errno)" = 1064 ]; } || return 1
    uplain=1
    u_read_sql | u_session >"$T/u.out"
    grep -qx '@end' "$T/u.out" || return 1
  fi
  HU=$hu HH=$hh KIND=$ukind ACCT=$uacct GRANTEE=$bq PLAIN=$uplain LC_ALL=C awk "$U_HEX"'
    BEGIN {
      print "account " ENVIRON["HU"] " " ENVIRON["HH"] " " ENVIRON["KIND"]
      if (ENVIRON["KIND"] == "role") print "create " hex("CREATE ROLE " ENVIRON["ACCT"])
    }
    /^@/ { sec = $0; next }
    sec == "@create" {
      if (index($0, "<secret>")) { print "nohash"; next }
      if (match($0, / DEFAULT ROLE `([^`]|``)*`@`([^`]|``)*`(,`([^`]|``)*`@`([^`]|``)*`)*/)) {
        print "default " hex("SET DEFAULT ROLE " substr($0, RSTART + 14, RLENGTH - 14) " TO " ENVIRON["ACCT"])
        $0 = substr($0, 1, RSTART - 1) substr($0, RSTART + RLENGTH)
      }
      print "create " hex($0)
      next
    }
    sec == "@grants" && /^SET DEFAULT ROLE / { print "default " hex($0); next }
    sec == "@grants" && /^(GRANT|REVOKE) / {
      # A role also shows what the roles in it were granted.
      if (ENVIRON["KIND"] == "role" && !index($0, " TO " ENVIRON["GRANTEE"])) next
      if ($0 ~ /^GRANT [^`]* ON \*\.\* TO / && $0 !~ /^GRANT USAGE ON /) print "on *"
      if (ENVIRON["PLAIN"] != "" && match($0, / IDENTIFIED BY PASSWORD \047[^\047]*\047/)) {
        if (!made) { made = 1; print "create " hex("CREATE USER " ENVIRON["ACCT"] substr($0, RSTART, RLENGTH)) }
        $0 = substr($0, 1, RSTART - 1) substr($0, RSTART + RLENGTH)
      }
      print "grant " hex($0)
      next
    }
    (sec == "@db" || sec == "@lit") && $0 != "" { print "on " $0; next }
    sec == "@role" { print "role " $0 }
    END { if (ENVIRON["PLAIN"] != "" && !made) print "create " hex("CREATE USER " ENVIRON["ACCT"]) }
  ' "$T/u.out" >>"$ufile"
}

# users_save <dump name> <database id> <label> <container or empty>, after a good dump. It uses
# dopt or dby, the login of that dump.
users_save() {
  [ "$rc" = 0 ] || return 0
  ubox=$4; uby=$dby; uopt=$dopt; uc=''
  if [ -z "$ubox" ]; then
    if command -v mariadb >/dev/null 2>&1; then uc=mariadb; elif command -v mysql >/dev/null 2>&1; then uc=mysql; fi
    [ -n "$uc" ] || { u_trouble "Database users not saved ($3): the mysql client was not found."; return 0; }
  fi
  uscope=all
  u_way || uscope=own
  uversion=$(u_ask 'SELECT VERSION();') || { u_trouble "Database users not saved ($3)$(u_with "$(u_errno)")."; return 0; }
  case $uversion in *MariaDB*) userver=mariadb ;; *) userver=mysql ;; esac
  if [ "$uscope" = own ]; then
    ufrom="(SELECT $U_SELF AS User, SUBSTRING_INDEX(CURRENT_USER(), '@', -1) AS Host) c"
    urole="'own'"
  else
    ufrom=mysql.user
    urole="'user'"
    [ "$userver" != mariadb ] || urole="IF(is_role = 'Y', 'role', 'user')"
  fi
  ubad="CONCAT(User, Host) REGEXP '[[:cntrl:]]'"
  u_ask "SELECT CONCAT('h', HEX(User)), CONCAT('h', HEX(Host)), $urole, IF($ubad, '-', QUOTE(User)), IF($ubad, '-', QUOTE(Host)), IF($ubad, '-', CONCAT(CHAR(96), REPLACE(User, CHAR(96), CONCAT(CHAR(96), CHAR(96))), CHAR(96))) FROM $ufrom WHERE CONCAT('h', HEX(User)) NOT IN ($U_NOT) ORDER BY 1, 2;" >"$T/u.list" ||
    { u_trouble "Database users not saved ($3)$(u_with "$(u_errno)")."; return 0; }
  ufile=$T/databases/$1.users
  printf '%s\n' "holdfast-users 1 $userver $uscope" >"$ufile"
  printf '%s scope %s\n' "$2" "$uscope" >>"$T/server-manager/dbusers"
  utab=$(printf '\t')
  ucontrol=''
  while IFS="$utab" read -r hu hh ukind qu qh bq; do
    case $hu in h*) ;; *) continue ;; esac
    if [ "$qu" = - ]; then ucontrol=1; continue; fi
    if u_account; then printf '%s account %s %s %s\n' "$2" "$hu" "$hh" "$ukind" >>"$T/server-manager/dbusers"
    else u_trouble "Database user not saved ($3): $(u_name "$hu" "$hh" "$ukind")$(u_with "$(u_errno)")."
    fi
  done <"$T/u.list"
  [ -z "$ucontrol" ] || u_trouble "A database user with a control character in its name was not saved ($3)."
  rm -f -- "$T/u.out" "$T/u.list"
}

# ---- restore ----

u_note() { printf '%s note %s\n' "$M" "$1" >&2; }

# The system database of a dump is never imported: it holds the accounts of the other server.
u_no_system() {
  LC_ALL=C awk '/^DELIMITER ;;/ { block = 1 } /^DELIMITER ;\r?$/ { block = 0 }
    !block && /^-- Current Database: `/ { skip = ($0 ~ /^-- Current Database: `mysql`/) }
    !block && /^USE `.*`;/ { skip = ($0 ~ /^USE `mysql`;/) }
    !block && /^CREATE DATABASE .*`/ { skip = ($0 ~ /^CREATE DATABASE (\/\*![0-9]+ IF NOT EXISTS\*\/ )?`mysql`[ ;]/) }
    !skip { print }'
}

# Which containers and volumes were there before a smart restore changed anything.
u_had() {
  { docker ps -a --format '{{.Names}}' >"$T/had.boxes" && docker volume ls -q >"$T/had.volumes"; } 2>/dev/null ||
    rm -f -- "$T/had.boxes" "$T/had.volumes"
}

# A container that this restore made, with no data from before: its accounts are its image's.
u_new_box() {
  [ -n "$ubox" ] && [ -f "$T/had.boxes" ] || return 1
  grep -Fxq -- "$ubox" "$T/had.boxes" && return 1
  docker inspect -f '{{range .Mounts}}{{.Type}}|{{.Name}}|{{.Destination}}{{println}}{{end}}' "$ubox" >"$T/u/mounts" 2>/dev/null || return 1
  while IFS='|' read -r utype uvolume uat; do
    case $utype in
      volume) ! grep -Fxq -- "$uvolume" "$T/had.volumes" || return 1 ;;
      bind) case $uat in /var/lib|/var/lib/mysql|/var/lib/mysql/*) return 1 ;; esac ;;
    esac
  done <"$T/u/mounts"
}

# Database names of a file of hex lines, joined with commas.
u_names() {
  usep=''
  while IFS= read -r uline; do printf '%s%s' "$usep" "$(u_text "h$uline")"; usep=', '; done <"$1"
}

# Sets uq and uticks: the account here, quoted. The user name counts with its case, the host not.
u_exists() {
  ucols="CONCAT(QUOTE(User), '@', QUOTE(Host))"
  [ "$ukind" != role ] || ucols='QUOTE(User)'
  ufound=$(u_ask "SELECT $ucols, CONCAT(CHAR(96), REPLACE(User, CHAR(96), CONCAT(CHAR(96), CHAR(96))), CHAR(96)) FROM mysql.user WHERE HEX(User) = '${hu#h}' AND LOWER(Host) = LOWER(CONVERT(X'${hh#h}' USING utf8mb4)) LIMIT 1;") || ufound=''
  uq=${ufound%"$utab"*}
  uticks=${ufound##*"$utab"}
  [ -n "$ufound" ]
}

u_statements() {
  LC_ALL=C awk 'BEGIN { q = "\047" } { print "SET @s = CONVERT(X" q $1 q " USING utf8mb4); PREPARE h FROM @s; EXECUTE h; DEALLOCATE PREPARE h;" }' "$@"
}
# u_do <--force or empty> <file of hex statements>: fails when a statement did.
u_do() {
  uforce=$1; shift
  u_statements "$@" | u_session $uforce >/dev/null
  uran=$?
  [ "$uran" = 0 ] && [ -z "$(u_errno)" ]
}

# Takes off what CREATE USER leaves out when it is not set.
u_reset() {
  [ "$ukind" != role ] || return 0
  printf '%s\n' "ALTER USER $uq REQUIRE NONE;" \
    "ALTER USER $uq WITH MAX_QUERIES_PER_HOUR 0 MAX_UPDATES_PER_HOUR 0 MAX_CONNECTIONS_PER_HOUR 0 MAX_USER_CONNECTIONS 0;" \
    "ALTER USER $uq ACCOUNT UNLOCK;" "ALTER USER $uq PASSWORD EXPIRE DEFAULT;" | u_session --force >/dev/null
}

# u_alter <file of hex CREATE USER statements>: the same, for the account that is here. It never
# drops the account, so that a failure does not leave it gone.
u_alter() {
  [ "$ukind" != role ] || return 0
  # Without a password in the statement, the one here would stay.
  grep -q 204944454E54494649454420 "$1" || u_ask "ALTER USER $uq IDENTIFIED BY '';" >/dev/null || return 1
  LC_ALL=C awk 'BEGIN { q = "\047" } {
    print "SET @s = CONVERT(X" q $1 q " USING utf8mb4); SET @s = IF(LEFT(@s, 12) = " q "CREATE USER " q ", CONCAT(" q "ALTER USER " q ", SUBSTRING(@s, 13)), @s); SET @s = IF(LOCATE(" q " IDENTIFIED " q ", @s) + LOCATE(" q " REQUIRE " q ", @s) + LOCATE(" q " WITH " q ", @s) + LOCATE(" q " ACCOUNT " q ", @s) + LOCATE(" q " PASSWORD " q ", @s) = 0, " q "DO 0" q ", @s); PREPARE h FROM @s; EXECUTE h; DEALLOCATE PREPARE h;"
  }' "$1" | u_session >/dev/null
  uran=$?
  [ "$uran" = 0 ] && [ -z "$(u_errno)" ]
}

# Keeps what the account here is now in the temporary folder, to put it back on a failure.
u_keep_old() {
  { printf '%s\n' '/*!80017 SET SESSION print_identified_with_as_hex = 1 */;'
    [ "$ukind" = role ] || printf '%s\n' "SHOW CREATE USER $uq;"
    printf '%s\n' "SELECT '@grants';" "SHOW GRANTS FOR $uq;"
  } | u_session >"$T/u/$ui.old" || return 1
  : >"$T/u/$ui.ocreate"; : >"$T/u/$ui.ogrant"; : >"$T/u/$ui.odefault"; : >"$T/u/$ui.orevoke"
  F=$T/u/$ui KIND=$ukind ACCT=$uq GRANTEE=$uticks LC_ALL=C awk "$U_HEX"'
    /^@grants$/ { grants = 1; next }
    !grants {
      if (match($0, / DEFAULT ROLE `([^`]|``)*`@`([^`]|``)*`(,`([^`]|``)*`@`([^`]|``)*`)*/)) {
        print hex("SET DEFAULT ROLE " substr($0, RSTART + 14, RLENGTH - 14) " TO " ENVIRON["ACCT"]) > (ENVIRON["F"] ".odefault")
        $0 = substr($0, 1, RSTART - 1) substr($0, RSTART + RLENGTH)
      }
      print hex($0) > (ENVIRON["F"] ".ocreate")
      next
    }
    /^SET DEFAULT ROLE / { print hex($0) > (ENVIRON["F"] ".odefault"); next }
    /^GRANT / {
      if (ENVIRON["KIND"] == "role" && !index($0, " TO " ENVIRON["GRANTEE"])) next
      print hex($0) > (ENVIRON["F"] ".ogrant")
      if (/^GRANT `/ && match($0, / TO `([^`]|``)*`(@`([^`]|``)*`)?( WITH ADMIN OPTION)?$/))
        print "REVOKE " substr($0, 7, RSTART - 7) " FROM " ENVIRON["ACCT"] ";" > (ENVIRON["F"] ".orevoke")
    }' "$T/u/$ui.old"
}

u_revoke() {
  { printf '%s\n' "REVOKE ALL PRIVILEGES, GRANT OPTION FROM $uq;"; cat "$T/u/$ui.orevoke"; } | u_session >/dev/null
}

# u_give_up <error number>: puts the account back as it was before this restore.
u_give_up() {
  uundone=''
  u_reset
  u_alter "$T/u/$ui.ocreate" || uundone=1
  u_ask "REVOKE ALL PRIVILEGES, GRANT OPTION FROM $uq;" >/dev/null || uundone=1
  u_do --force "$T/u/$ui.ogrant" || uundone=1
  u_do --force "$T/u/$ui.odefault" || uundone=1
  if [ -z "$uundone" ]; then
    problem "$ulabel: The database user $(u_name "$hu" "$hh" "$ukind") was not replaced$(u_with "$1"). The one on the server was kept."
  else
    problem "$ulabel: The database user $(u_name "$hu" "$hh" "$ukind") could not be replaced and may have changed$(u_with "$1"). Check it by hand."
  fi
  rm -f -- "$T/u/$ui.mode"
}

# No list of users in the backup: says so, with the databases that may need one.
u_old() {
  # The database's own user of a container that cannot make users: it is there, it logged in.
  { [ -z "$uway" ] && [ -n "$ubox" ] && [ "$as" = user ]; } && return 0
  [ -s "$T/u/dbs" ] || return 0
  if [ -n "$full" ]; then
    problem "$ulabel: The database users in this old backup cannot be put back safely. Create them by hand. Databases: $(u_names "$T/u/dbs")."
  else
    problem "$ulabel: This backup has no database users. Create them by hand. Databases: $(u_names "$T/u/dbs")."
  fi
}

# The list of the backup into one set of files per account. Names of the server's own are left out.
u_parse() {
  D=$T/u NOT=$U_RESERVED LC_ALL=C awk '
    function ok(x) { return x ~ /^h([0-9A-F][0-9A-F])*$/ }
    function add(kind, text,  f) { f = ENVIRON["D"] "/" n "." kind; print text >> f; close(f) }
    $1 == "account" {
      skip = !(ok($2) && ok($3) && ($4 == "user" || $4 == "role" || $4 == "own")) || index(ENVIRON["NOT"], " " $2 " ")
      if (!skip) { n++; add("who", $2 " " $3 " " $4) }
      next
    }
    skip || !n { next }
    $1 == "nohash" { add("nohash", "1") }
    ($1 == "create" || $1 == "grant" || $1 == "default") && $2 ~ /^[0-9A-F]+$/ { add($1, $2) }
    $1 == "on" && ($2 == "*" || $2 ~ /^[0-9A-F]+$/) { add("on", $2) }
    $1 == "role" && ok($2) && ok($3) { add("role", $2 " " $3) }
    END { print n + 0 > (ENVIRON["D"] "/count") }' "$T/u/list"
}

# The accounts that have rights on the databases of the dump, matched by this server itself, and
# the roles they need. A dump of the whole server takes every account.
u_pick() {
  : >"$T/u/cover"
  D=$T/u N=$ucount LC_ALL=C awk 'BEGIN {
    q = "\047"; d = ENVIRON["D"]
    while ((getline x < (d "/dbs")) > 0) db[++k] = x
    for (j = 1; j <= k; j++) list = list (j > 1 ? " UNION ALL " : "") "SELECT " j " AS n, X" q db[j] q " AS v"
    for (i = 1; i <= ENVIRON["N"] + 0; i++) {
      f = d "/" i ".on"
      while ((getline p < f) > 0) {
        if (p == "*") for (j = 1; j <= k; j++) print i, j > (d "/cover")
        else if (k) print "SELECT CONCAT(" q i " " q ", n) FROM (" list ") d WHERE CONVERT(v USING utf8mb4) COLLATE utf8mb4_bin LIKE CONVERT(X" q p q " USING utf8mb4);"
      }
      close(f)
    }
  }' >"$T/u/match"
  [ ! -s "$T/u/match" ] || u_session <"$T/u/match" >>"$T/u/cover"
  D=$T/u N=$ucount FULL=$1 LC_ALL=C awk 'BEGIN {
    d = ENVIRON["D"]; n = ENVIRON["N"] + 0
    while ((getline x < (d "/dbs")) > 0) db[++k] = x
    for (i = 1; i <= n; i++) { f = d "/" i ".who"; getline x < f; close(f); split(x, w, " "); at[w[1] " " w[2]] = i }
    for (i = 1; i <= n; i++) { f = d "/" i ".role"; while ((getline x < f) > 0) if (x in at) role[i, ++roles[i]] = at[x]; close(f) }
    while ((getline x < (d "/cover")) > 0) { split(x, w, " "); has[w[1], w[2]] = 1 }
    do {
      more = 0
      for (i = 1; i <= n; i++) for (r = 1; r <= roles[i]; r++) for (j = 1; j <= k; j++)
        if (has[role[i, r], j] && !has[i, j]) { has[i, j] = 1; more = 1 }
    } while (more)
    for (i = 1; i <= n; i++) {
      if (ENVIRON["FULL"] != "") pick[i] = 1
      for (j = 1; j <= k; j++) if (has[i, j]) pick[i] = 1
    }
    do {
      more = 0
      for (i = 1; i <= n; i++) if (pick[i]) for (r = 1; r <= roles[i]; r++) if (!pick[role[i, r]]) { pick[role[i, r]] = 1; more = 1 }
    } while (more)
    for (i = 1; i <= n; i++) if (pick[i]) print i > (d "/picked")
    for (j = 1; j <= k; j++) {
      found = 0
      for (i = 1; i <= n; i++) if (pick[i] && has[i, j]) found = 1
      if (!found) print db[j] > (d "/uncovered")
    }
  }'
}

# Creates one account, or changes the one that is here when that was asked for.
u_make() {
  uwho=$(u_name "$hu" "$hh" "$ukind")
  # An account with the name of the saved login, or of a login that runs, is never changed: it is
  # only checked, like every one that is kept.
  case "$uself$usaid" in
    *" $hu "*)
      if u_exists; then printf 'kept\n' >"$T/u/$ui.mode"; return; fi ;;
  esac
  # A missing one is not made under the name that runs now: it could take over that login.
  case $uself in
    *" $hu "*)
      [ -z "$uway" ] ||
        problem "$ulabel: The database user $uwho was not restored: the restore logs in with this user name."
      return ;;
  esac
  [ -n "$uway" ] || { problem "$ulabel: The database user $uwho was not restored, this login cannot manage users."; return; }
  umode=new
  if u_exists; then
    umode=kept
    if u_new_box || grep -qx -- "$ustem $hu $hh" "$T/replace" 2>/dev/null; then umode=replace; fi
  fi
  if [ -f "$T/u/$ui.nohash" ] && [ "$umode" != kept ]; then
    problem "$ulabel: The database user $uwho is in this backup without its password. Create it by hand."
    return
  fi
  printf '%s\n' "$umode" >"$T/u/$ui.mode"
  case $umode in
    new) u_do '' "$T/u/$ui.create" || u_errno >"$T/u/$ui.err" ;;
    replace)
      if ! u_keep_old; then
        problem "$ulabel: The database user $uwho was not replaced$(u_with "$(u_errno)"). The one on the server was kept."
        rm -f -- "$T/u/$ui.mode"
        return
      fi
      u_reset
      u_alter "$T/u/$ui.create" || u_give_up "$(u_errno)" ;;
  esac
}

# The rights, when every account is there.
u_rights() {
  case $umode in
    new)
      [ ! -f "$T/u/$ui.err" ] && [ -f "$T/u/$ui.grant" ] || return 0
      u_do --force "$T/u/$ui.grant" || u_errno >"$T/u/$ui.err" ;;
    replace)
      u_exists || return 0
      if u_revoke && u_do --force "$T/u/$ui.grant"; then :; else u_give_up "$(u_errno)"; fi ;;
  esac
}

# Whether a saved right is missing in what the server says now. The order, the password and the
# limits of a line do not count.
u_lacks() {
  LC_ALL=C awk '
    function unhex(h,  i, out, d) {
      d = "123456789ABCDEF"
      for (i = 1; i < length(h); i += 2) out = out sprintf("%c", index(d, substr(h, i, 1)) * 16 + index(d, substr(h, i + 1, 1)))
      return out
    }
    # The first place of word outside quotes and brackets, or 0.
    function top(s, word,  i, c, q, depth) {
      for (i = 1; i <= length(s); i++) {
        c = substr(s, i, 1)
        if (q != "") { if (c == q) q = "" }
        else if (c == "`" || c == "\047") q = c
        else if (!depth && substr(s, i, length(word)) == word) return i
        else if (c == "(") depth++
        else if (c == ")") depth--
      }
      return 0
    }
    function commas(s, list,  n, at) {
      split("", list)
      while ((at = top(s, ","))) { list[++n] = substr(s, 1, at - 1); s = substr(s, at + 1) }
      list[++n] = s
      for (at = 1; at <= n; at++) gsub(/^ +| +$/, "", list[at])
      return n
    }
    function atoms(line, set,  s, on, to, privs, obj, tail, n, m, i, j, items, cols, head) {
      if (line !~ /^GRANT /) return
      s = substr(line, 7)
      on = top(s, " ON ")
      if (on) { privs = substr(s, 1, on - 1); s = substr(s, on + 4) }
      to = top(s, " TO ")
      if (on) obj = substr(s, 1, to - 1)
      else { privs = substr(s, 1, to - 1); obj = "role" }
      tail = substr(s, to + 4)
      n = commas(privs, items)
      for (i = 1; i <= n; i++) {
        if (on && match(items[i], /^[A-Z_ ]+ \(.*\)$/)) {
          head = substr(items[i], 1, index(items[i], " (") - 1)
          m = commas(substr(items[i], length(head) + 3, length(items[i]) - length(head) - 3), cols)
          for (j = 1; j <= m; j++) set[obj SUBSEP head " (" cols[j] ")"] = 1
        } else if (items[i] != "USAGE") set[obj SUBSEP items[i]] = 1
        if (!on && tail ~ /WITH ADMIN OPTION/) set[obj SUBSEP items[i] " ADMIN"] = 1
      }
      if (on && tail ~ /GRANT OPTION/) set[obj SUBSEP "GRANT OPTION"] = 1
    }
    FILENAME == ARGV[1] { atoms(unhex($1), want); next }
    { atoms($0, have) }
    END {
      for (a in want) {
        if (a in have) continue
        split(a, part, SUBSEP)
        if (part[2] != "GRANT OPTION" && (part[1] SUBSEP "ALL PRIVILEGES") in have) continue
        exit 0
      }
      exit 1
    }' "$T/u/$ui.grant" "$T/u/$ui.now"
}

# Asks the server what is there now, and says what is missing.
u_check() {
  uwho=$(u_name "$hu" "$hh" "$ukind")
  uthing=user
  [ "$ukind" != role ] || uthing=role
  uerr=''
  [ ! -f "$T/u/$ui.err" ] || IFS= read -r uerr <"$T/u/$ui.err"
  if ! u_exists; then
    problem "$ulabel: The database $uthing $uwho was not restored$(u_with "$uerr")."
    return
  fi
  if ! u_ask "SHOW GRANTS FOR $uq;" >"$T/u/$ui.now"; then
    problem "$ulabel: The database $uthing $uwho could not be checked$(u_with "$(u_errno)")."
  elif [ -f "$T/u/$ui.grant" ] && u_lacks; then
    if [ "$umode" = kept ]; then problem "$ulabel: The database $uthing $uwho was already on the server, was kept and lacks rights that the backup has."
    else problem "$ulabel: The database $uthing $uwho lacks rights that the backup has$(u_with "$uerr")."; fi
  elif [ -f "$T/u/$ui.err" ]; then
    problem "$ulabel: The database $uthing $uwho was not restored completely$(u_with "$uerr")."
  elif [ "$umode" = kept ]; then
    u_note "$ulabel: The database $uthing $uwho was already on the server and was kept."
  fi
}

# u_each <function>: calls it for every picked account. u_mode_each leaves out those not restored.
u_each() {
  while read -r ui <&7; do
    read -r hu hh ukind <"$T/u/$ui.who"
    "$1"
  done 7<"$T/u/picked"
}
u_mode_each() {
  while read -r ui <&7; do
    [ -f "$T/u/$ui.mode" ] || continue
    IFS= read -r umode <"$T/u/$ui.mode"
    read -r hu hh ukind <"$T/u/$ui.who"
    "$1"
  done 7<"$T/u/picked"
}

u_defaults() {
  [ "$umode" != kept ] && [ -f "$T/u/$ui.default" ] && [ ! -f "$T/u/$ui.err" ] || return 0
  u_do --force "$T/u/$ui.default" || u_errno >"$T/u/$ui.err"
}

# Making a role gives it to its maker. That goes away again, when all grants are done.
u_unown() {
  [ "$umode" = new ] && [ "$ukind" = role ] && u_exists || return 0
  u_ask "REVOKE $uq FROM CURRENT_USER;" >/dev/null || true
}

u_self() {
  uone=$(u_ask "SELECT CONCAT('h', HEX($U_SELF));") && uself="$uself$uone "
}

u_back() {
  ulabel=$2
  ustem=${1##*/}
  ustem=${ustem%.sql}
  utab=$(printf '\t')
  # The databases of the dump, without those of the server itself.
  LC_ALL=C awk "$U_HEX"'
    { n = substr($0, 2, length($0) - 2); gsub(/``/, "`", n) }
    n != "mysql" && n != "information_schema" && n != "performance_schema" && n != "sys" { print hex(n) }' "$T/names" >"$T/u/dbs"
  uself=' '
  u_self
  uway=''
  u_way && uway=1
  ulist=$(member "${1%.sql}.users") || ulist=''
  if [ -z "$ulist" ]; then u_old; return; fi
  uhead=''
  uscope=''
  tar -xzOf "$A" -- "$ulist" >"$T/u/list" 2>/dev/null && read -r uhead uversion userver uscope <"$T/u/list"
  case "$uhead $uversion $uscope" in
    'holdfast-users 1 all'|'holdfast-users 1 own') ;;
    *) problem "$ulabel: The database users in this backup cannot be read. Create them by hand."; return ;;
  esac
  u_parse
  ucount=0
  IFS= read -r ucount <"$T/u/count"
  : >"$T/u/picked"
  : >"$T/u/uncovered"
  ufull=''
  [ "$uscope" != all ] || ufull=$full
  u_pick "$ufull"
  if [ "$uscope" = own ] && [ -s "$T/u/uncovered" ]; then
    problem "$ulabel: This backup has no database users. Create them by hand. Databases: $(u_names "$T/u/uncovered")."
  fi
  [ -s "$T/u/picked" ] || return 0
  [ -z "$uway" ] || u_self
  # The user name of Holdfast's saved login.
  usaid=' '
  usaved=$L/mysql-host
  [ -z "$ubox" ] || usaved=$L/mysql-docker-$ubox
  if [ -s "$usaved" ]; then
    uone=$(sed -n 's/^user="\(.*\)"$/\1/p' "$usaved" | sed 's/\\\(.\)/\1/g' | tr -d '\n' | od -An -v -tx1 | tr -d ' \n' | tr a-f A-F)
    usaid=" h$uone "
  fi
  [ "$uscope" != own ] || u_each u_say_own
  u_each u_make
  u_mode_each u_rights
  u_mode_each u_defaults
  u_mode_each u_unown
  [ -n "$uway" ] || return 0
  # CREATE USER and GRANT count at once, so a login that may not flush loses nothing.
  u_ask 'FLUSH PRIVILEGES;' >/dev/null || :
  u_mode_each u_check
}

u_say_own() {
  u_note "$ulabel: This backup holds only the database user that made it, $(u_name "$hu" "$hh" "$ukind"). Other users are not in it."
}

# users_back <dump member> <label>, after the data. It uses box, as, opt, full and client of
# mysql_back. Its files hold password hashes: nobody else may read them.
users_back() {
  uumask=$(umask)
  umask 077
  ubox=$box; uby=$as; uopt=$opt; uc=${client:-}
  if mkdir "$T/u" 2>/dev/null; then
    u_back "$1" "$2"
    rm -rf -- "$T/u"
  else
    problem "$2: The database users were not restored."
  fi
  umask "$uumask"
}
