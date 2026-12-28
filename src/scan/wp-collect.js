// The WordPress break-in check over SSH. A first run finds the WordPress folders and the settings of
// the web server, a second one looks at the uploads folders and counts in the web logs. It only reads:
// no PHP and no other code of a site is run, and nothing is written on the server.
import path from 'node:path';
import { PHP_TOKENS_AWK, domainOf, validFolder } from '../sites.js';
import { detectSudo, run, shellQuote } from '../ssh.js';
import { FILE_NAMES, clean, fileFindings, filesSetup } from './wp-files.js';
import { APACHE_LINES, judge, logsOf, nginxFinding, parseApache, parseDump, regexTester, rootsOf, serversOf, serving, within } from './wp-nginx.js';
import { checkDatabase } from './wp-database.js';
import { checkSoftware } from './wp-software.js';
import { head, insideScript, readRecords, records } from './wp-ssh.js';
import { LOG_AWK, LOG_BYTES, LOG_DAYS, cutoffDay, logBase, logFindings, parseCounts } from './wp-logs.js';

export { readRecords };

export const SEARCH_ROOTS = ['/var/www', '/srv', '/opt', '/home', '/usr/share/nginx'];
export const LOG_FOLDERS = ['/var/log/nginx', '/var/log/apache2', '/var/log/httpd'];
export const MAX_SITES = 40;
export const SECONDS = { discover: 140, find: 60, look: 280, uploads: 150, logs: 110, versions: 60, feed: 120, database: 150, lists: 90, sums: 120, allSums: 240, total: 660 };
const NGINX_BYTES = 4 * 1024 * 1024;

const failed = (message) => Object.assign(new Error(message), { expose: true });

// The folders that wp-config.php may move. Only these settings are printed, and only when they are
// plain strings. The file is never run.
const CONST_AWK = `${PHP_TOKENS_AWK}${String.raw`END {
  for (i = 1; i <= k; i++) {
    if (T[i] != "w" || tolower(V[i]) != "define" || is(i - 1, "->") || is(i - 1, "::") || tolower(V[i - 1]) == "function") continue
    if (!is(i + 1, "(") || T[i + 2] != "s" || !is(i + 3, ",")) continue
    key = V[i + 2]
    if ((key != "WP_CONTENT_DIR" && key != "UPLOADS" && key != "WP_PLUGIN_DIR" && key != "WPMU_PLUGIN_DIR") || key in done) continue
    done[key] = 1
    v = V[i + 4]
    if (T[i + 4] == "s" && P[i + 4] && (is(i + 5, ")") || is(i + 5, ",")) && length(v) < 500 && v !~ /[\001-\037\177]/) print key "\t" v
    else print key
  }
}`}`;

/** The script of the first run. roots: where to look. shared: only the folders of this account. */
export function discoverScript({ mark, roots, shared = false, logFolders = LOG_FOLDERS, seconds = SECONDS }) {
  return `${head(mark, seconds.discover)}HF_CONST=${shellQuote(CONST_AWK)}
H=$(readlink -f "\${HOME:-/nonexistent}" 2>/dev/null)
[ -z "$H" ] || rec home "$H"
set --
for r in ${roots.map(shellQuote).join(' ')}; do
  [ -d "$r" ] || continue
  p=$(readlink -f "$r" 2>/dev/null)
  case $p in ''|/) continue ;; esac
  set -- "$@" "$p"
  rec root "$p"
done
ROOTS=$(for p do printf '%s\\n' "$p"; done)
inside() {
  old=$IFS; IFS=$NL; ok=1
  for a in $ROOTS${shared ? ' $H' : ''}; do case $1 in "$a"/*) ok=0 ;; esac; done
  IFS=$old; return $ok
}
FOUND=
if [ "$#" -gt 0 ]; then
  T=$(limit ${Number(seconds.find)})
  FOUND=$({ $T find "$@" -maxdepth 8 \\( -name node_modules -o -name '*[[:cntrl:]]*' -o -path '*/wp-content/uploads' \\) -prune -o -type f -path '*/wp-includes/version.php' -print 2>/dev/null; [ "$?" -lt 124 ] || echo /late; } | sort -u | head -n ${MAX_SITES + 2})
fi
n=0
set -f
old=$IFS; IFS=$NL
for f in $FOUND; do
  IFS=$old
  if [ "$f" = /late ]; then rec note findlate; continue; fi
  if [ "$n" -ge ${MAX_SITES} ]; then rec note manysites; break; fi
  d=\${f%/wp-includes/version.php}
  rec site "$n" "$d"
  c=$d/wp-config.php
  if [ ! -e "$c" ] && [ ! -e "\${d%/*}/wp-includes/version.php" ]; then c=\${d%/*}/wp-config.php; fi
  if [ -e "$c" ]; then
    real=$(readlink -f "$c" 2>/dev/null)
    if { [ "$real" = "$c" ] || inside "$real"; } && [ -f "$real" ] && [ -r "$real" ] && [ "$(($(wc -c <"$real") + 0))" -le 262144 ]; then
      LC_ALL=C awk "$HF_CONST" <"$real" | while IFS= read -r line; do rec const "$n" "$line"; done
    else
      rec note config "$n"
    fi
  fi
  n=$((n + 1))
done
IFS=$old
set +f
${shared ? '' : webServerScript(logFolders)}
${shared ? SITE_LOGS : ''}
rec done
`;
}

// On shared hosting: the logs folders beside the web roots of the account.
const SITE_LOGS = `for d do
  case $d in */public_html|*/htdocs) ;; *) continue ;; esac
  for l in "\${d%/*}/logs" "\${d%/*}/access-logs"; do
    [ -d "$l" ] || continue
    find "$l/" -maxdepth 1 -type f -mtime -${LOG_DAYS + 1} ! -name '*error*' ! -name '*[[:cntrl:]]*' 2>/dev/null | head -n 200 |
      while IFS= read -r f; do rec sitelog "$d" "$l/\${f##*/}"; done
  done
done`;

// The settings of nginx and Apache, when they run here and not only in a container.
const webServerScript = (logFolders) => `self=$(readlink /proc/self/ns/pid 2>/dev/null)
running() {
  for p in /proc/[0-9]*; do
    name=
    read -r name 2>/dev/null <"$p/comm"
    [ "$name" = "$1" ] || continue
    ns=$(readlink "$p/ns/pid" 2>/dev/null)
    if [ -n "$ns" ]; then [ "$ns" = "$self" ] || continue
    elif grep -qE 'docker|containerd|kubepods|libpod' "$p/cgroup" 2>/dev/null; then continue
    fi
    return 0
  done
  return 1
}
if running nginx; then
  N=
  for n in /usr/sbin/nginx /usr/local/sbin/nginx /usr/local/nginx/sbin/nginx /usr/local/openresty/nginx/sbin/nginx /usr/bin/nginx /usr/local/bin/nginx; do
    [ -x "$n" ] && { N=$n; break; }
  done
  if [ -n "$N" ] && conf=$("$N" -T 2>/dev/null); then
    rec nginx ok
    [ "\${#conf}" -le ${NGINX_BYTES} ] || rec note nginxbig
    printf '%s nginxconf\\t' "$M"; printf '%s\\n' "$conf" | head -c ${NGINX_BYTES} | base64 | tr -d '\\n'; printf '\\0'
    # Where the folders of the settings really are, when they are links.
    printf '%s\\n' "$conf" | awk '{ for (i = 1; i < NF; i++) if ($i == "root" || $i == "alias") { v = $(i + 1); gsub(/[;"\\047]/, "", v); if (v ~ /^\\//) print v } }' |
      sort -u | head -n 200 | while IFS= read -r p; do
        r=$(readlink -f "$p" 2>/dev/null)
        [ -z "$r" ] || [ "$r" = "\${p%/}" ] || rec real "$p" "$r"
      done
  else
    rec nginx denied
  fi
fi
if running apache2 || running httpd; then
  rec apache
  printf '%s vhosts\\t' "$M"
  for f in /etc/apache2/apache2.conf /etc/apache2/conf-enabled/* /etc/apache2/sites-enabled/* /etc/httpd/conf/httpd.conf /etc/httpd/conf.d/*.conf /etc/apache2/conf.d/*.conf; do
    [ -f "$f" ] && [ -r "$f" ] && grep -hiE ${shellQuote(APACHE_LINES)} "$f"
  done | head -c 262144 | base64 | tr -d '\\n'
  printf '\\0'
fi
for l in ${logFolders.map(shellQuote).join(' ')}; do
  [ -d "$l" ] || continue
  find "$l" -maxdepth 2 -type f -name '*access*' -mtime -${LOG_DAYS + 1} ! -name '*[[:cntrl:]]*' 2>/dev/null | head -n 500 |
    while IFS= read -r f; do rec log "$f"; done
done`;

/**
 * The script of the second run. uploads: [{ path }] folders to look at. logs: [{ file, dirs }] with
 * the name of a log without what rotation adds, and the addresses of the uploads folders.
 */
export function lookScript({ mark, uploads, logs, allowed, cutoff, seconds = SECONDS }) {
  const folders = uploads
    .map(({ path: folder }, u) => `look ${u} ${shellQuote(folder)}\n`)
    .join('');
  const counts = logs
    .map(({ file, dirs }, j) => `count ${j} ${shellQuote(file)} ${shellQuote(dirs.join('\n'))}\n`)
    .join('');
  return `${head(mark, seconds.look)}${filesSetup(shellQuote)}HF_LOG=${shellQuote(LOG_AWK)}
UPLOADS_END=$(($(date +%s) + ${Number(seconds.uploads)}))
${insideScript(allowed)}SEEN=$NL
look() {
  [ -d "$2" ] || return 0
  r=$(readlink -f "$2" 2>/dev/null)
  if [ -z "$r" ] || ! inside "$r"; then rec note outside "$1"; return 0; fi
  case $SEEN in *"$NL$r$NL"*) return 0 ;; esac
  SEEN="$SEEN$r$NL"
  rec folder "$1" "$r"
  [ -r "$r" ] && [ -x "$r" ] || { rec note denied "$1"; return 0; }
  left=$((UPLOADS_END - $(date +%s)))
  [ "$left" -gt 0 ] || { rec note uploadslate "$1"; return 0; }
  if [ -f "$r/.htaccess" ] && [ ! -L "$r/.htaccess" ]; then
    [ "$(tr '\\r' '\\n' <"$r/.htaccess" 2>/dev/null | head -c 65536 | awk "$HF_OFF")" != off ] || rec off "$1"
  fi
  T=$(limit "$left")
  rec dirlinks "$1" "$(($($T find "$r" -type l -exec test -d {} \\; -print 2>/dev/null | head -n 20 | wc -l) + 0))"
  $T find "$r" \\( -type f -o -type l \\) \\( ${FILE_NAMES} \\) -exec sh -c "$HF_ONE" sh "$1" {} + 2>/dev/null
  rc=$?
  if [ "$rc" -ge 124 ]; then rec note uploadslate "$1"; elif [ "$rc" -ne 0 ]; then rec note denied "$1"; fi
}
${folders}LEFT=${LOG_BYTES}
LOG_END=$(($(date +%s) + ${Number(seconds.logs)}))
[ "$LOG_END" -le "$END" ] || LOG_END=$END
export HF_CUTOFF=${Number(cutoff)}
# count <number> <log> <addresses of uploads>: the log and its rotated copies of the last days.
count() {
  j=$1 b=$2
  export HF_DIRS="$3"
  set --
  for f in "$b" "$b".[0-9]* "$b".gz "$b"-[0-9]*; do
    [ -f "$f" ] && [ ! -L "$f" ] || continue
    [ -n "$(find "$f" -prune -mtime -${LOG_DAYS + 1} 2>/dev/null)" ] || continue
    case $f in *.bz2|*.xz|*.zip) rec note logpacked "$j"; continue ;; esac
    [ -r "$f" ] || { rec note logread "$j"; continue; }
    set -- "$@" "$f"
  done
  [ "$#" -gt 0 ] || return 0
  [ "$LEFT" -gt 0 ] || { rec note logcut "$j"; return 0; }
  left=$((LOG_END - $(date +%s)))
  [ "$left" -gt 0 ] || { rec note loglate "$j"; return 0; }
  T=$(limit "$left")
  out=$(for f do
    case $f in *.gz) $T gzip -cd "$f" ;; *) $T cat "$f" ;; esac
    echo
  done 2>/dev/null | head -c "$LEFT" | LC_ALL=C awk "$HF_LOG")
  [ "$(date +%s)" -lt "$LOG_END" ] || rec note loglate "$j"
  used=$(printf '%s\\n' "$out" | awk '$1 == "N" { print $4 }')
  LEFT=$((LEFT - \${used:-0}))
  printf '%s counts\\t%s\\t' "$M" "$j"; printf '%s\\n' "$out" | head -c 262144 | base64 | tr -d '\\n'; printf '\\0'
}
${counts}rec done
`;
}

const unpack = (text) => Buffer.from(text ?? '', 'base64').toString('utf8');

export function readDiscovery(records) {
  const found = { sites: [], roots: [], home: null, nginx: null, conf: '', real: {}, apache: false, vhosts: '', logs: [], siteLogs: [], notes: new Set(), config: new Set(), done: false };
  const byNumber = new Map();
  for (const { kind, take } of records) {
    if (kind === 'home') found.home = validFolder(take(1)[0]);
    else if (kind === 'root') found.roots.push(take(1)[0]);
    else if (kind === 'site') {
      const [n, folder] = take(2);
      if (!validFolder(folder)) continue;
      const site = { folder: validFolder(folder), consts: {} };
      byNumber.set(n, site);
      found.sites.push(site);
    } else if (kind === 'const') {
      const [n, key, ...value] = take(3);
      const site = byNumber.get(n);
      if (site) site.consts[key] = value.length ? value[0] : null;
    } else if (kind === 'note') {
      const [note, n] = take(2);
      if (note === 'config') found.config.add(byNumber.get(n)?.folder);
      else found.notes.add(note);
    } else if (kind === 'nginx') found.nginx = take(1)[0];
    else if (kind === 'nginxconf') found.conf = unpack(take(1)[0]);
    else if (kind === 'real') {
      const [from, to] = take(2);
      found.real[from] = to;
    } else if (kind === 'apache') found.apache = true;
    else if (kind === 'vhosts') found.vhosts = unpack(take(1)[0]);
    else if (kind === 'log') found.logs.push(take(1)[0]);
    else if (kind === 'sitelog') {
      const [root, file] = take(2);
      found.siteLogs.push({ root, file });
    } else if (kind === 'done') found.done = true;
  }
  return found;
}

export function readLook(records) {
  const found = { folders: new Map(), files: [], confs: [], harmless: [], off: new Set(), dirlinks: new Set(), counts: new Map(), notes: [], done: false };
  for (const { kind, take } of records) {
    if (kind === 'folder') {
      const [u, folder] = take(2);
      found.folders.set(Number(u), folder);
    } else if (kind === 'php') {
      const [u, size, when, sha, file] = take(5);
      if (file) found.files.push({ u: Number(u), type: 'php', size: Number(size), when: Number(when), sha, path: file });
    } else if (kind === 'link') {
      const [u, size, when, file] = take(4);
      // A link to a settings file is not followed either.
      if (file) found.files.push({ u: Number(u), type: 'link', size: Number(size), when: Number(when), path: file });
    } else if (kind === 'conf') {
      const [u, directive, file] = take(3);
      if (file) found.confs.push({ u: Number(u), directive, path: file });
    } else if (kind === 'harmless') {
      const [u, file] = take(2);
      found.harmless.push({ u: Number(u), path: file });
    } else if (kind === 'off') found.off.add(Number(take(1)[0]));
    else if (kind === 'dirlinks') {
      const [u, count] = take(2);
      if (Number(count) > 0) found.dirlinks.add(Number(u));
    } else if (kind === 'counts') {
      const [j, data] = take(2);
      found.counts.set(Number(j), parseCounts(unpack(data)));
    } else if (kind === 'note') {
      const [note, n] = take(2);
      found.notes.push({ note, n: Number(n) });
    } else if (kind === 'done') found.done = true;
  }
  return found;
}

/** The folders of one site where uploads may be: the usual one, and what wp-config.php says. */
export function uploadFolders({ folder, consts = {} }) {
  const content = validFolder(consts.WP_CONTENT_DIR) ?? `${folder}/wp-content`;
  const list = [`${content}/uploads`, `${folder}/wp-content/uploads`];
  if (consts.UPLOADS) list.push(path.posix.join(folder, consts.UPLOADS));
  return [...new Set(list.map(validFolder).filter(Boolean))];
}

const NO_WORDPRESS = 'No WordPress was found.';
const UNKNOWN_SITE = 'The folder of this website is not known.';
const plural = (n, word) => `${n} ${word}${n === 1 ? '' : 's'}`;

/** The logs to read: each with the sites that may write to it. */
function logList(found, sites, servers, apache, onlySite) {
  const logs = new Map();
  const add = (file, site) => {
    const base = logBase(file);
    if (!validFolder(base)) return;
    if (!logs.has(base)) logs.set(base, new Set());
    logs.get(base).add(site);
  };
  for (const site of sites) {
    for (const { server } of site.served) for (const file of logsOf(server)) add(file, site);
    for (const host of apache.hosts) {
      const file = host.log?.replace('${APACHE_LOG_DIR}', '/var/log/apache2');
      if (host.root && file?.startsWith('/') && within(site.folder, host.root)) add(file, site);
    }
    for (const { root, file } of found.siteLogs) if (within(site.folder, root)) add(file, site);
  }
  // The usual folders. For one website only when its settings name no log.
  if (!onlySite || !logs.size) {
    const named = new Set(logs.keys());
    for (const file of found.logs) {
      if (named.has(logBase(file))) continue;
      for (const site of sites) add(file, site);
    }
  }
  return [...logs].slice(0, 100).map(([file, set]) => {
    const own = [...set];
    const dirs = [...new Set(own.flatMap((site) => site.addresses))].sort((a, b) => b.length - a.length);
    return { file, sites: own, dirs };
  });
}

/**
 * Looks for signs of a break-in in the WordPress sites of a server. target.site: only that website.
 * Returns { summary, missed } or { skipped, missed }.
 */
export async function checkWordPress(conn, server, { target = {}, signal, onFinding, wp, seconds = SECONDS, roots: given }) {
  const info = server.info ? JSON.parse(server.info) : {};
  const shared = Boolean(info.shared);
  const onlySite = target.site?.toLowerCase() ?? null;
  // All parts share this time, below the limit of the adapter.
  const until = Date.now() + seconds.total * 1000;
  const missed = [];
  const miss = (text) => missed.push(`WordPress: ${clean(text)}`);
  // On shared hosting there is no root, so sudo is not tried.
  const access = shared ? 'none' : await detectSudo(conn, server);
  signal?.throwIfAborted();
  // Before sudo, which takes this setting away.
  const own = (await run(conn, 'printf %s "${SSH_CONNECTION:-$SSH_CLIENT}"')).stdout.trim().split(' ')[0];
  let roots = given ?? SEARCH_ROOTS;
  if (shared) {
    roots = (info.siteFolders ?? []).map((s) => validFolder(s.root)).filter(Boolean);
    if (onlySite) roots = roots.filter((root) => domainOf(root).toLowerCase() === onlySite);
    if (!roots.length) return { skipped: UNKNOWN_SITE, missed: [`WordPress: the folder of ${clean(onlySite ?? 'no website')} was not found.`] };
  }
  const found = readDiscovery(
    await records(conn, access, (mark) => discoverScript({ mark, roots, shared, seconds }), { signal, seconds: seconds.discover }),
  );
  if (!found.done && !found.sites.length) throw failed('The server could not be searched for WordPress in time.');
  if (found.notes.has('findlate')) miss('the search for WordPress took too long, so some sites may be missing.');
  if (found.notes.has('manysites')) miss(`only the first ${MAX_SITES} WordPress sites were looked at.`);
  if (!found.done) miss('reading the server took too long, so some web settings and logs were not looked at.');
  if (found.notes.has('nginxbig')) miss('the nginx settings are over 4 MB, so their end was not read.');

  const servers = serversOf(parseDump(found.conf));
  const apache = parseApache(found.vhosts);
  let sites = found.sites;
  if (onlySite && !shared) {
    const folders = [
      ...servers.filter((s) => s.names.some((n) => n.toLowerCase() === onlySite)).flatMap((s) => rootsOf(s, found.real)),
      ...apache.hosts.filter((h) => h.names.includes(onlySite) && h.root).map((h) => h.root),
    ].filter((folder) => folder !== '/');
    if (!folders.length) {
      miss(`no nginx or Apache setting that could be read names ${onlySite}, so no folder was looked at.`);
      return { skipped: UNKNOWN_SITE, missed };
    }
    sites = sites.filter((site) => folders.some((folder) => within(site.folder, folder) || within(folder, site.folder)));
  }
  if (access === 'none' && !shared) miss('folders, settings and logs that need root rights.');
  if (!sites.length) return { skipped: NO_WORDPRESS, missed };

  const uploads = [];
  for (const site of sites) {
    site.uploads = uploadFolders(site);
    for (const folder of site.uploads) uploads.push({ path: folder, site });
    site.served = site.uploads.flatMap((folder) => serving(servers, { folder: site.folder, uploads: folder }, found.real));
    // The addresses of the uploads folders, to find them in the logs.
    site.addresses = [
      ...new Set([
        ...site.served.map(({ uri }) => `${uri}/`),
        ...site.uploads.filter((f) => within(f, site.folder)).map((f) => `${f.slice(site.folder.length)}/`),
        '/wp-content/uploads/',
      ]),
    ];
    if (found.config.has(site.folder)) miss(`wp-config.php of ${site.folder} could not be read; only the usual folders were looked at.`);
    if (Object.entries(site.consts).some(([, value]) => value === null)) {
      miss(`wp-config.php of ${site.folder} moves a folder in a way that is not read; only the usual folders were looked at.`);
    }
  }
  const logs = logList(found, sites, servers, apache, onlySite);
  const allowed = [...found.roots, ...(shared && found.home ? [found.home] : [])];
  const look = readLook(
    await records(
      conn,
      access,
      (mark) => lookScript({ mark, uploads, logs, allowed, cutoff: cutoffDay(), seconds }),
      { signal, seconds: seconds.look },
    ),
  );
  if (!look.done) miss('looking took too long, so not all uploads folders and logs were read.');

  const findings = [];
  const test = regexTester();
  for (const site of sites) {
    const mine = uploads.flatMap((folder, u) => (folder.site === site ? [u] : []));
    const has = (u) => mine.includes(u);
    const late = look.notes.filter((n) => has(n.n));
    const relative = (file) => path.posix.relative(look.folders.get(file.u) ?? uploads[file.u].path, file.path);
    site.files = new Set(look.files.filter((f) => has(f.u)).map(relative));
    site.harmless = new Set(look.harmless.filter((f) => has(f.u)).map(relative));
    site.complete = look.done && !late.some((n) => ['uploadslate', 'denied', 'outside'].includes(n.note));
    if (late.some((n) => n.note === 'uploadslate')) miss(`the uploads folder of ${site.folder} is very big: not all of it was looked at.`);
    if (late.some((n) => n.note === 'denied')) miss(`some of the uploads folder of ${site.folder} cannot be read with this login.`);
    if (late.some((n) => n.note === 'unread')) miss(`a settings file in the uploads folder of ${site.folder} is too big or cannot be read.`);
    if (late.some((n) => n.note === 'outside')) miss(`the uploads folder of ${site.folder} is a link out of the website folders, so it was not looked at.`);
    if (mine.some((u) => look.dirlinks.has(u))) miss(`links to folders inside the uploads folder of ${site.folder} were not followed.`);
    findings.push(
      ...fileFindings({
        folder: site.folder,
        files: look.files.filter((f) => has(f.u)),
        confs: look.confs.filter((f) => has(f.u)),
      }),
    );

    // Does the web server run PHP there?
    const results = site.served.map((match) => ({ match, result: judge(match.server, match.uri, test) }));
    for (const { match, result } of results) {
      if (result.verdict === 'runs') findings.push(nginxFinding(site.folder, match, result));
    }
    if (results.some(({ result }) => result.verdict === 'runs')) continue;
    if (results.length && results.every(({ result }) => result.verdict !== 'unknown')) continue;
    const apacheHere = shared || found.apache;
    const htaccess = mine.some((u) => look.off.has(u)) || site.uploads.some((f) => apache.off.some((dir) => within(f, dir)));
    if (apacheHere && htaccess) continue;
    const unknown = results.find(({ result }) => result.verdict === 'unknown');
    let why = 'no nginx or Apache that runs here is known to serve it';
    if (unknown) why = `nginx: ${unknown.result.reason}`;
    else if (apacheHere) why = 'nothing there clearly switches PHP off';
    else if (found.nginx === 'denied') why = 'the nginx settings cannot be read with this login';
    miss(`whether the web server runs PHP in the uploads folder of ${site.folder}: not checked, ${why}.`);
  }

  const read = [];
  for (const [j, log] of logs.entries()) {
    const counts = look.counts.get(j);
    for (const { note } of look.notes.filter((n) => n.n === j)) {
      if (note === 'logread') miss(`the log ${log.file} cannot be read with this login.`);
      if (note === 'loglate') miss(`the log ${log.file}: not all of it was read in time.`);
      if (note === 'logcut') miss(`the log ${log.file}: only 1 GB of logs is read in one check.`);
      if (note === 'logpacked') miss(`older copies of ${log.file} are packed in a way that is not read.`);
    }
    if (!counts) continue;
    if (counts.lines && counts.parsed < counts.lines / 2) {
      miss(`the log ${log.file}: ${counts.parsed ? 'many lines are in an unknown log format' : 'unknown log format'}.`);
    }
    if (counts.parsed) read.push({ ...log, counts });
  }
  for (const site of sites) {
    if (!read.some((log) => log.sites.includes(site))) miss(`no web log of the last ${LOG_DAYS} days could be checked for ${site.folder}.`);
  }
  findings.push(...logFindings(read, own));

  findings.forEach(onFinding);
  // Versions, known holes, the database and changed files. What was found before is kept when one fails.
  const emit = (finding) => {
    findings.push(finding);
    onFinding(finding);
  };
  let looked = false;
  const database = async () => {
    if (looked) return;
    looked = true;
    const time = Math.min(seconds.database, Math.floor((until - Date.now()) / 1000));
    if (time < 10) return miss('there was no time left, so the administrators and forms were not checked.');
    try {
      await checkDatabase(conn, access, { sites, allowed, wp, serverId: server.id, signal, seconds: time, emit, miss });
    } catch (error) {
      signal?.throwIfAborted();
      miss('the administrators and forms of the sites could not be checked.');
      console.error(`The WordPress database check failed (${error.code ?? error.name}).`);
    }
  };
  try {
    const notCompared = (text) => missed.unshift(`WordPress: ${text}`);
    await checkSoftware(conn, access, { sites, allowed, wp, signal, seconds, until, between: database, emit, miss, notCompared });
  } catch (error) {
    signal?.throwIfAborted();
    miss('versions and changed files could not be checked.');
    console.error(`The WordPress version check failed (${error.code ?? error.name}).`);
  }
  await database();
  const problems = new Set(findings.filter((f) => f.severity !== 'info').map((f) => f.dedupe_key)).size;
  const none = missed.length ? 'no problems found in what was checked' : 'no problems found';
  return { summary: `${plural(sites.length, 'site')}, ${problems ? plural(problems, 'problem') : none}.`, missed };
}
