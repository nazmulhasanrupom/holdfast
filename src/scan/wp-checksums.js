// The official checksums of WordPress and of the plugins of wordpress.org, and what on a server does
// not fit them. Only the version, the language and the folder name of a plugin are sent there.
import { mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { clean } from './wp-files.js';

export const CORE_URL = 'https://api.wordpress.org/core/checksums/1.0/';
export const PLUGIN_URL = 'https://downloads.wordpress.org/plugin-checksums/';
const DAY = 24 * 60 * 60_000;
const MAX_ANSWER = 8 * 1024 * 1024;
const MAX_ENTRIES = 30_000;
const MAX_PATHS = 20;

const VERSION = /^[0-9][0-9A-Za-z._+-]{0,30}$/;
const SLUG = /^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$/;
const LOCALE = /^[a-z]{2,3}(_[A-Z]{2})?(_[a-z]{1,10})?$/;
const safe = (pattern, text) => pattern.test(text ?? '') && !text.includes('..');

export const validVersion = (text) => safe(VERSION, text);
export const validSlug = (text) => safe(SLUG, text);

const unreachable = () => Object.assign(new Error('wordpress.org cannot be reached'), { unreachable: true });

/** { algo, files: { path: [hashes] } } out of an answer, or null when it holds no list. */
export function parseList(entries) {
  if (!entries || typeof entries !== 'object') return null;
  const list = Object.entries(entries).slice(0, MAX_ENTRIES);
  // A value is a hash, a list of allowed hashes, or for a plugin { md5, sha256 }.
  const algo = list.every(([, value]) => typeof value === 'string' || Array.isArray(value) || value?.md5) ? 'md5' : 'sha256';
  const files = list.flatMap(([file, value]) => {
    if (file.length > 400 || file.startsWith('/') || file.split('/').includes('..') || /\p{Cc}/u.test(file)) return [];
    const given = typeof value === 'string' || Array.isArray(value) ? value : value?.[algo];
    const hashes = [given].flat().filter((h) => typeof h === 'string' && /^[0-9a-fA-F]{32,64}$/.test(h));
    return hashes.length ? [[file, hashes.map((h) => h.toLowerCase())]] : [];
  });
  return files.length ? { algo, files: Object.fromEntries(files) } : null;
}

export function createChecksumLists({ dataDir, core = CORE_URL, plugins = PLUGIN_URL, gapMs = 200, timeMs = 20_000 }) {
  const folder = path.join(dataDir, 'wp-checksums');
  let next = 0;

  // At most 5 requests a second.
  async function turn() {
    const at = Math.max(Date.now(), next);
    next = at + gapMs;
    if (at > Date.now()) await new Promise((resolve) => setTimeout(resolve, at - Date.now()));
  }

  /** The JSON of an address, or null for 404. */
  async function get(address, signal) {
    let url = address;
    for (let hop = 0; hop < 4; hop += 1) {
      await turn();
      const limit = AbortSignal.timeout(timeMs);
      const response = await fetch(url, { redirect: 'manual', signal: signal ? AbortSignal.any([signal, limit]) : limit });
      if (response.status >= 300 && response.status < 400) {
        await response.body?.cancel();
        const to = new URL(response.headers.get('location') ?? '', url);
        if (to.origin !== url.origin) throw unreachable();
        url = to;
        continue;
      }
      if (!response.ok) {
        await response.body?.cancel();
        if (response.status === 404) return null;
        throw unreachable();
      }
      const chunks = [];
      let size = 0;
      for await (const chunk of response.body) {
        size += chunk.length;
        if (size > MAX_ANSWER) throw unreachable();
        chunks.push(chunk);
      }
      return JSON.parse(Buffer.concat(chunks).toString('utf8'));
    }
    throw unreachable();
  }

  /** A list does not change for a version, so it is kept. That there is none is kept for a day. */
  async function cached(name, url, pick, signal) {
    const file = path.join(folder, `${name}.json`);
    try {
      const saved = JSON.parse(readFileSync(file, 'utf8'));
      if (saved.files) return saved;
      if (Date.now() - saved.none < DAY) return null;
    } catch {
      // Not kept yet.
    }
    let found;
    try {
      found = parseList(pick(await get(url, signal)));
    } catch {
      signal?.throwIfAborted();
      throw unreachable();
    }
    mkdirSync(folder, { recursive: true, mode: 0o700 });
    writeFileSync(`${file}.new`, JSON.stringify(found ?? { none: Date.now() }), { mode: 0o600 });
    renameSync(`${file}.new`, file);
    return found;
  }

  return {
    /** The list of a WordPress version, in the language of the site or else in English. */
    async core(version, locale, signal) {
      if (!validVersion(version)) return null;
      const own = safe(LOCALE, locale) ? locale : 'en_US';
      for (const language of new Set([own, 'en_US'])) {
        const url = new URL(core);
        url.search = String(new URLSearchParams({ version, locale: language }));
        const found = await cached(`core-${version}-${language}`, url, (body) => body?.checksums, signal);
        if (found) return found;
      }
      return null;
    },
    async plugin(slug, version, signal) {
      if (!validSlug(slug) || !validVersion(version)) return null;
      const url = new URL(`${encodeURIComponent(slug)}/${encodeURIComponent(version)}.json`, plugins);
      return cached(`plugin-${slug}-${version}`, url, (body) => body?.files, signal);
    },
  };
}

// ---- On the server -----------------------------------------------------------------------------

// sums <number> <folder> <program> core|plugin: the checksums of the files, and what is not a plain
// file. It needs head() and inside(). Only reading.
const SUMS_SH = String.raw`sums() {
  cd "$2" 2>/dev/null || return 0
  r=$(pwd -P)
  inside "$r/x" || return 0
  left=$((END - $(date +%s)))
  [ "$left" -gt 0 ] || return 0
  T=$(limit "$left")
  printf '%s sums\t%s\t' "$M" "$1"
  {
    if [ "$4" = core ]; then
      $T find wp-admin wp-includes -type f ! -path '*[[:cntrl:]]*' -exec "$3" {} +; echo "#rc $?"
      $T find . -maxdepth 1 -type f \( -iname '*.php' -o -iname '*.php[3-8]' -o -iname '*.phtml' -o -iname '*.phar' -o -name readme.html -o -name license.txt \) \
        ! -name wp-config.php ! -name '*[[:cntrl:]]*' -exec "$3" {} +; echo "#rc $?"
      set -- wp-admin wp-includes
      [ ! -e .maintenance ] || echo '#maintenance'
    else
      $T find . -type f ! -path '*[[:cntrl:]]*' -exec "$3" {} +; echo "#rc $?"
      set -- .
    fi
    $T find "$@" -type l ! -path '*[[:cntrl:]]*' -exec printf '#link %s\n' {} +
    $T find "$@" ! -type d -path '*[[:cntrl:]]*' -exec sh -c 'echo "#odd $#"' sh {} +
    echo '#end'
  } 2>/dev/null | head -c 6000000
  printf '\0'
}`;

/** The part of a script that reads checksums. jobs: [{ folder, algo, kind }]. */
export const sumsScript = (quote, jobs) =>
  `${SUMS_SH}\n${jobs
    .map((job, i) => `sums ${i} ${quote(job.folder)} ${job.algo === 'sha256' ? 'sha256sum' : 'md5sum'} ${job.kind}\n`)
    .join('')}`;

const relative = (file) => file.replace(/^\.\//, '');

export function readSums(output) {
  const found = { files: new Map(), links: [], odd: 0, maintenance: false, ended: false, failed: false };
  for (const line of String(output).split('\n')) {
    const sum = /^(\\?)([0-9a-f]{32}|[0-9a-f]{64}) [ *](.+)$/.exec(line);
    if (sum) {
      // A backslash in a name is written twice, and then the line starts with one.
      const name = sum[1] ? sum[3].replaceAll('\\\\', '\\') : sum[3];
      found.files.set(relative(name), sum[2]);
    } else if (line.startsWith('#link ')) found.links.push(relative(line.slice(6)));
    else if (line.startsWith('#odd ')) found.odd += Number(line.slice(5)) || 0;
    else if (line === '#maintenance') found.maintenance = true;
    else if (line === '#end') found.ended = true;
    else if (line.startsWith('#rc ') && line !== '#rc 0') found.failed = true;
  }
  return found;
}

// ---- What does not fit -------------------------------------------------------------------------

const RUNNABLE = /\.(php[3-8]?|phtml|phar|pht)$/i;
const HARMLESS = [
  /(^|\/)(readme|license|licence|changelog)(\.(txt|md|html))?$/i,
  /(^|\/)languages\/.*(\.(mo|po|pot|json)|\.l10n\.php)$/i,
  /(^|\/)(wp-config\.php|wp-config-sample\.php|\.htaccess|error_log)$/,
];
const harmless = (file) => HARMLESS.some((pattern) => pattern.test(file));

/** The listed files that differ or are not there, and the files that are not listed. */
function compare(files, found, complete) {
  const listed = new Map(Object.entries(files));
  const result = { listed: 0, matched: 0, changed: [], missing: [], extra: [] };
  for (const [file, hashes] of listed) {
    if (file.startsWith('wp-content/')) continue;
    result.listed += 1;
    const sum = found.files.get(file);
    if (sum !== undefined && hashes.includes(sum)) result.matched += 1;
    else if (harmless(file)) result.matched += sum === undefined ? 0 : 1;
    else if (sum !== undefined) result.changed.push(file);
    else if (found.links.includes(file)) result.changed.push(file);
    else if (complete) result.missing.push(file);
  }
  for (const file of [...found.files.keys(), ...found.links]) {
    if (!listed.has(file) && !harmless(file)) result.extra.push(file);
  }
  return result;
}

const phpFirst = (a, b) => RUNNABLE.test(b.file) - RUNNABLE.test(a.file) || a.file.localeCompare(b.file);

function pathLines(entries) {
  const sorted = [...entries].sort(phpFirst);
  const lines = sorted.slice(0, MAX_PATHS).map(({ file, what }) => `${what}: ${clean(file).slice(0, 150)}`);
  if (sorted.length > MAX_PATHS) lines.push(`and ${sorted.length - MAX_PATHS} more`);
  return lines;
}

const finding = (severity, category, title, where, evidence, why, fix, key) => ({
  category,
  severity,
  title,
  where_at: where,
  evidence,
  why,
  fix,
  dedupe_key: key,
});

const CHANGED_WHY = 'A file of WordPress or of a plugin is never edited in normal use. A changed or added file is how a back door hides.';

/** The findings of the core of one site, and the listed files that are missing. */
export function coreFindings({ folder, version, list, found }) {
  const complete = found.ended && !found.failed;
  const { listed, changed, missing, extra } = compare(list.files, found, complete);
  const top = extra.filter((file) => !file.includes('/') && RUNNABLE.test(file));
  const inside = extra.filter((file) => /^wp-(admin|includes)\//.test(file));
  const bad = [...changed.map((file) => ({ file, what: 'changed' })), ...inside.map((file) => ({ file, what: 'not part of WordPress' }))];
  const findings = [];
  if (bad.length || found.odd) {
    const evidence = [
      `Version: ${version}`,
      `${changed.length} changed, ${inside.length + found.odd} that do not belong there.`,
      changed.length + missing.length > listed / 2
        ? `Most files do not match version ${version}. An update may have stopped in the middle, or the version file is wrong.`
        : '',
      found.maintenance ? 'A .maintenance file is there: an update is running or stopped in the middle.' : '',
      ...pathLines(bad),
      found.odd ? `${found.odd} files with control characters in their name` : '',
    ];
    findings.push(
      finding(
        'high',
        'compromise',
        'WordPress core files were changed',
        folder,
        evidence.filter(Boolean).join('\n'),
        CHANGED_WHY,
        [
          'First keep a copy of the whole website and of the database: it shows what happened.',
          `Then Dashboard > Updates > Reinstall version ${version}, or replace the folders wp-admin and wp-includes with those of the official download of ${version}.`,
          'A reinstall does not remove files that were added: delete the ones listed here after you looked at them.',
        ].join('\n'),
        `wp:core:${folder}`,
      ),
    );
  }
  if (top.length) {
    findings.push(
      finding(
        'medium',
        'wordpress',
        'PHP files at the top of the website that are not part of WordPress',
        folder,
        pathLines(top.map((file) => ({ file, what: 'file' }))).join('\n'),
        'Some are put there by the owner or a host. A back door can look the same.',
        'Look whether you know each file. If not, copy it aside, keep its date, and remove it.',
        `wp:core-top:${folder}`,
      ),
    );
  }
  return { findings, missing };
}

/** { verify: false } when this is not the plugin of wordpress.org, else its finding or none. */
export function pluginFindings({ folder, item, list, found }) {
  const complete = found.ended && !found.failed;
  const { listed, matched, changed, missing, extra } = compare(list.files, found, complete);
  const differ = listed - matched;
  // A paid plugin can have the name of a free one. Then most of the files differ.
  if (complete && differ >= 3 && differ > listed / 2) return { verify: false, findings: [], missing: [] };
  const added = extra.filter((file) => RUNNABLE.test(file));
  const bad = [...changed.map((file) => ({ file, what: 'changed' })), ...added.map((file) => ({ file, what: 'added' }))];
  const findings = [];
  if (bad.length || found.odd) {
    const evidence = [
      `Folder: ${item.dir}`,
      `Version: ${item.version}`,
      `${changed.length} changed, ${added.length + found.odd} added.`,
      ...pathLines(bad),
      found.odd ? `${found.odd} files with control characters in their name` : '',
    ];
    findings.push(
      finding(
        'high',
        'compromise',
        `Plugin files differ from wordpress.org: ${item.name}`.slice(0, 300),
        folder,
        evidence.filter(Boolean).join('\n'),
        CHANGED_WHY,
        `First keep a copy of the plugin folder. Then delete the plugin and install it again from the official place (Dashboard > Plugins > Add New). Its settings are kept in the database. If you changed the files yourself, keep that change somewhere else.`,
        `wp:changed:${folder}:${item.dir}`,
      ),
    );
  }
  return { verify: true, findings, missing };
}
