// The versions of WordPress, its plugins and its themes, and which of them have a known hole. The
// versions are read from the files as text, the way WordPress reads them. No PHP is run, and only the
// header lines of a plugin or theme leave the server.
import { KNOWN_HOLES } from './wp-known.js';
import { clean } from './wp-files.js';

export const MAX_SOFTWARE = 300;
const MAX_CVES = 10;

// The header lines of a file, like get_file_data of WordPress. want: 1 for a plugin, 2 for a theme.
// Prints name, version, Update URI and text domain, or nothing when the name line is not there.
const HEADER_AWK = String.raw`BEGIN { split("plugin name|theme name|version|update uri|text domain", K, "|") }
{
  line = $0
  sub(/^[ \t]*<\?php/, "", line)
  sub(/^[ \t\/*#@]*/, "", line)
  low = tolower(line)
  for (i = 1; i <= 5; i++) {
    k = K[i] ":"
    if (i in V || substr(low, 1, length(k)) != k) continue
    v = substr(line, length(k) + 1)
    sub(/[ \t]*(\*\/|\?>).*/, "", v)
    gsub(/[\001-\037\177]/, " ", v)
    sub(/^ +/, "", v); sub(/ +$/, "", v)
    V[i] = substr(v, 1, 200)
  }
}
END { if (V[want] != "") printf "%s\t%s\t%s\t%s", V[want], V[3], substr(V[4], 1, 200), substr(V[5], 1, 100) }`;

// software <site> <folder> <plugins> <mu-plugins> <themes>: one record for the core and one for each
// plugin and theme. It needs head() and inside().
const SOFTWARE_SH = String.raw`headers() { head -c 8192 "$2" 2>/dev/null | tr '\r\000' '\n ' | awk -v want="$1" "$HF_HEADER"; }
value() { sed -n "s/^[[:space:]]*\\\$$1[[:space:]]*=[[:space:]]*'\([0-9A-Za-z._+-]\{1,30\}\)'[[:space:]]*;.*/\1/p" "$2" 2>/dev/null | head -n 1; }
full() { if [ "$COUNT" -ge ${MAX_SOFTWARE} ]; then LEFT=$((LEFT + 1)); return 0; fi; COUNT=$((COUNT + 1)); return 1; }
# reachable <site> <folder>: its real place in R, when it can be read and is in the websites.
reachable() {
  [ -d "$2" ] || return 1
  R=$(readlink -f "$2" 2>/dev/null)
  if [ -z "$R" ] || ! inside "$R"; then rec note swoutside "$1"; return 1; fi
  [ -r "$R" ] && [ -x "$R" ] || { rec note swdenied "$1"; return 1; }
}
plugins() {
  reachable "$1" "$3" || return 0
  dir=$R
  for e in "$dir"/*; do
    [ -e "$e" ] || continue
    late && { rec note swlate "$1"; return 0; }
    name=${'$'}{e##*/}
    case $name in *[[:cntrl:]]*) rec note swname "$1"; continue ;; esac
    if [ -d "$e" ]; then
      reachable "$1" "$e" || continue
      own=$R
      main= k=0 h=
      for f in "$e"/*.php; do
        [ -f "$f" ] && [ ! -L "$f" ] || continue
        k=$((k + 1))
        [ "$k" -le 60 ] || break
        h=$(headers 1 "$f")
        [ -z "$h" ] || { main=${'$'}{f##*/}; break; }
      done
      [ "$k" -gt 0 ] || continue
      full && continue
      case $main in *[[:cntrl:]]*) main= ;; esac
      rec item "$1" "$2" "$own" "$name" "$main" "$h"
    else
      case $name in *.php) ;; *) continue ;; esac
      [ -f "$e" ] && [ ! -L "$e" ] || continue
      h=$(headers 1 "$e")
      [ -n "$h" ] || continue
      full && continue
      rec item "$1" "$2" "" "" "$name" "$h"
    fi
  done
}
themes() {
  reachable "$1" "$2" || return 0
  for e in "$R"/*; do
    [ -d "$e" ] && [ -f "$e/style.css" ] && [ ! -L "$e/style.css" ] || continue
    late && { rec note swlate "$1"; return 0; }
    name=${'$'}{e##*/}
    case $name in *[[:cntrl:]]*) rec note swname "$1"; continue ;; esac
    full && continue
    rec item "$1" theme "" "$name" style.css "$(headers 2 "$e/style.css")"
  done
}
software() {
  COUNT=0 LEFT=0
  v="$2/wp-includes/version.php"
  if [ -f "$v" ] && [ ! -L "$v" ]; then rec core "$1" "$(value wp_version "$v")" "$(value wp_local_package "$v")"; fi
  plugins "$1" plugin "$3"
  plugins "$1" mu "$4"
  themes "$1" "$5"
  [ "$LEFT" -eq 0 ] || rec note swmany "$1" "$LEFT"
}`;

/** The part of a script that reads versions. sites: [{ folder, plugins, mu, themes }]. */
export const versionsScript = (quote, sites) =>
  `HF_HEADER=${quote(HEADER_AWK)}\n${SOFTWARE_SH}\n${sites
    .map((s, i) => `software ${i} ${quote(s.folder)} ${quote(s.plugins)} ${quote(s.mu)} ${quote(s.themes)}\n`)
    .join('')}`;

const field = (text, max) => clean(text ?? '').trim().slice(0, max);

/** For each site { core: { version, locale }, items, notes }. */
export function readVersions(records, count) {
  const sites = Array.from({ length: count }, () => ({ core: null, items: [], notes: new Map() }));
  for (const { kind, take } of records) {
    if (kind === 'core') {
      const [i, version, locale] = take(3);
      if (sites[i]) sites[i].core = { version: field(version, 30), locale: field(locale, 20) };
    } else if (kind === 'item') {
      const [i, type, real, dir, main, name, version, uri, domain] = take(9);
      if (!sites[i] || sites[i].items.length >= MAX_SOFTWARE) continue;
      sites[i].items.push({
        type: type === 'theme' ? 'theme' : 'plugin',
        mu: type === 'mu',
        // The folder on the server, only for the plugins whose files can be compared.
        real: type === 'plugin' ? (real ?? '') : '',
        dir: field(dir, 200),
        main: field(main, 200),
        name: field(name, 200) || field(dir, 200) || field(main, 200),
        version: field(version, 50),
        uri: field(uri, 200),
        domain: field(domain, 100),
      });
    } else if (kind === 'note') {
      const [note, i, extra] = take(3);
      sites[i]?.notes.set(note, Number(extra) || 0);
    }
  }
  return sites;
}

// ---- version_compare of PHP ------------------------------------------------------------------

const FORMS = [['dev', 0], ['alpha', 1], ['a', 1], ['beta', 2], ['b', 2], ['RC', 3], ['rc', 3], ['#', 4], ['pl', 5], ['p', 5]];
const form = (part) => FORMS.find(([name]) => part.startsWith(name))?.[1] ?? -1;
const digit = (text) => /^[0-9]/.test(text);

const parts = (version) =>
  String(version)
    .replace(/[^0-9A-Za-z]+/g, '.')
    .replace(/([0-9])(?=[A-Za-z])|([A-Za-z])(?=[0-9])/g, '$&.')
    .split('.')
    .filter(Boolean);

function compareParts(a, b) {
  if (digit(a) && digit(b)) return Math.sign(Number(a) - Number(b));
  return Math.sign(form(digit(a) ? '#' : a) - form(digit(b) ? '#' : b));
}

/** -1, 0 or 1, as version_compare of PHP gives it. */
export function compareVersions(a, b) {
  const [x, y] = [parts(a), parts(b)];
  for (let i = 0; i < Math.min(x.length, y.length); i += 1) {
    const difference = compareParts(x[i], y[i]);
    if (difference) return difference;
  }
  if (x.length === y.length) return 0;
  const longer = x.length > y.length ? x : y;
  const next = longer[Math.min(x.length, y.length)];
  // A number more is newer. A word more is compared with "a number".
  const result = digit(next) ? 1 : Math.sign(form(next) - form('#')) || 0;
  return x.length > y.length ? result : -result || 0;
}

export function inRange(version, { from, fromInclusive, to, toInclusive }) {
  if (from !== '*') {
    const low = compareVersions(version, from);
    if (low < 0 || (low === 0 && !fromInclusive)) return false;
  }
  if (to === '*') return true;
  const high = compareVersions(version, to);
  return high < 0 || (high === 0 && Boolean(toInclusive));
}

export const readable = (version) => /[0-9]/.test(version ?? '');

// ---- Known holes -----------------------------------------------------------------------------

const LEVELS = ['critical', 'high', 'medium', 'low'];
const levelOf = ({ rating, score }) => {
  const named = String(rating ?? '').toLowerCase();
  if (LEVELS.includes(named)) return named;
  if (!(score > 0)) return 'medium';
  return score >= 9 ? 'critical' : score >= 7 ? 'high' : score >= 4 ? 'medium' : 'low';
};

const plain = (text) => String(text ?? '').toLowerCase().replace(/[^a-z0-9]+/g, '');

/**
 * The records of one plugin or theme. find(type, slug) gives those of the feed. The folder name is
 * the slug. A paid plugin whose folder was renamed is found by its main file or text domain.
 */
function recordsOf(item, find) {
  const lists = (slug) => [...KNOWN_HOLES.filter((h) => h.type === item.type && h.slug === slug), ...find(item.type, slug)];
  const own = lists((item.dir || item.main.replace(/\.php$/i, '')).toLowerCase());
  if (own.length || item.type !== 'plugin') return own;
  const main = item.main.replace(/\.php$/i, '').toLowerCase();
  const domain = item.domain.toLowerCase();
  for (const slug of new Set([main, domain].filter(Boolean))) {
    // Many add-ons use the text domain of another plugin, so the name has to agree too.
    const found = lists(slug).filter((r) => (main === slug && domain === slug) || plain(r.name) === plain(item.name));
    if (found.length) return found;
  }
  return [];
}

/** The holes this version has. A hole in the list of the app and in the feed counts once. */
function affecting(version, list) {
  const found = new Map();
  for (const record of list) {
    if (record.informational || !record.ranges.some((range) => inRange(version, range))) continue;
    const key = record.cve || record.id || record.title;
    // The feed comes after the list of the app, and knows more.
    found.set(key, record);
  }
  return [...found.values()].sort((a, b) => LEVELS.indexOf(levelOf(a)) - LEVELS.indexOf(levelOf(b)) || (b.score ?? 0) - (a.score ?? 0));
}

/** The first version that has the fix, or null. */
const fixedIn = (version, record) =>
  (record.fixed ?? []).filter((v) => compareVersions(v, version) > 0).sort(compareVersions)[0] ?? null;

const WHY = 'Attackers look for sites with old versions and use known holes on them, often within hours.';
const LEFT_BEHIND = 'Updating does not remove files that were put there before: look at the finding about PHP files in uploads.';

function holeFinding(folder, item, holes) {
  const core = item.type === 'core';
  const what = core ? 'WordPress' : `${item.type} ${item.name}`;
  const fixes = holes.map((h) => fixedIn(item.version, h));
  const newest = fixes.filter(Boolean).sort(compareVersions).at(-1);
  const open = fixes.includes(null);
  const cves = [...new Set(holes.map((h) => h.cve).filter(Boolean))];
  const worst = holes[0];
  const update = newest && `Update ${core ? 'WordPress' : item.name} to version ${newest} or newer (Dashboard > ${core ? 'Updates' : item.type === 'theme' ? 'Appearance > Themes' : 'Plugins'}).`;
  const remove = core
    ? 'There is no fixed version yet for every hole. Look at the record and limit who can reach the site.'
    : `${newest ? 'Not every hole has a fixed version: ' : 'There is no fixed version: '}remove it or turn it off until there is one.`;
  const credit = [...new Set(holes.map((h) => h.copyright).filter(Boolean))].join(' ');
  return {
    category: 'wordpress',
    severity: levelOf(worst),
    title: `Known hole in ${what} ${item.version}`.slice(0, 300),
    where_at: folder,
    evidence: [
      core ? '' : `Folder or file: ${item.dir || item.main}`,
      `Installed version: ${item.version}`,
      `Fixed version: ${newest ? `${newest}${open ? ' (not for every hole)' : ''}` : 'none yet'}`,
      `Holes: ${cves.slice(0, MAX_CVES).join(', ') || 'no CVE number'}${cves.length > MAX_CVES ? ` and ${cves.length - MAX_CVES} more` : ''}`,
      `Worst: ${clean(worst.title)}`,
      worst.link ? `Record: ${worst.link}` : '',
      credit ? `Source: Wordfence Intelligence. ${clean(credit)}` : '',
    ]
      .filter(Boolean)
      .join('\n'),
    why: WHY,
    fix: [update, open ? remove : '', cves.includes('CVE-2026-32475') ? LEFT_BEHIND : ''].filter(Boolean).join('\n'),
    cve: cves[0] ?? null,
    dedupe_key: `wp:hole:${folder}:${item.type}:${item.dir || item.main || 'wordpress'}`,
  };
}

/** The findings of one site, and the names whose version could not be read. */
export function holeFindings(folder, { core, items }, find = () => []) {
  const findings = [];
  const unread = [];
  const all = [{ type: 'core', name: 'WordPress', dir: '', main: '', version: core?.version ?? '' }, ...items];
  for (const item of all) {
    if (!readable(item.version)) {
      unread.push(item.name);
      continue;
    }
    const list = item.type === 'core' ? find('core', 'wordpress') : recordsOf(item, find);
    const holes = affecting(item.version, list);
    if (holes.length) findings.push(holeFinding(folder, item, holes));
  }
  return { findings, unread };
}
