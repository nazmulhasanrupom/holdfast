// Turns the JSON lines nuclei wrote into findings. The text holds what the target sent, so it is not
// trusted, secrets are hidden, and nothing is ever thrown.
import { keyNames, maskSecrets } from './mask.js';

const MAX_TEXT = 20 * 1024 * 1024;
const MAX_LINES = 2000;
const MAX_LINE = 512 * 1024;
const MAX_PIECE = 600;
const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];
const DUMPS = /^\/(backup|dump|database|db)\.(sql|zip|tar\.gz)$/;

// What a template is about, from the folder it came from.
const KINDS = [
  ['exposures', 'exposure', 'Anyone can read it, and it can hold passwords, keys or details that help an attacker.',
    'Delete the file from the web root or block it in the web server. Change every secret that was in it.'],
  ['misconfiguration', 'misconfiguration', 'The server or an app on it is set up in a way that helps an attacker.',
    'Turn the feature off, or allow it only for yourself (login, or a firewall rule).'],
  ['takeovers', 'takeover', 'Someone else may be able to claim this name and show their own page on it.',
    'Remove the DNS record that points to the unused service, or claim the service again.'],
  ['exposed-panels', 'panel', 'A login page that anyone can reach can be attacked.',
    'Allow this page only from your own addresses or behind a VPN, and use a strong password with two steps.'],
  ['cves', 'cve', 'This is a published weakness that attackers know how to use.',
    'Update the software to a fixed version, or remove it.'],
  ['technologies', 'outdated', 'Old plugins and themes are the usual way into a WordPress site.',
    'Update the plugin or theme in the WordPress admin, or remove it.'],
];
const OTHER = ['', 'other', 'It may help an attacker.', 'Look at the address and close what should not be open.'];

// Headers our own web checks also report, by nuclei's name for them.
const HEADERS = {
  'strict-transport-security': 'hsts',
  'content-security-policy': 'content-security-policy',
  'x-content-type-options': 'x-content-type-options',
  'x-frame-options': 'x-frame-options',
  'referrer-policy': 'referrer-policy',
};

const line = (value, max) => (typeof value === 'string' ? value.slice(0, max).replace(/\p{Cc}+/gu, ' ').trim() : '');
const block = (value, max) => (typeof value === 'string' ? value.replace(/\r\n/g, '\n').replace(/[^\P{Cc}\n\t]/gu, ' ').slice(0, max).trim() : '');
const list = (value) => (Array.isArray(value) ? value : value ? [value] : []);

/** The address without its query, which can carry secrets. */
export function address(value) {
  const text = line(value, 500);
  return text.replace(/\?.*$/, '?*****').replace(/\/\/[^/@]+@/, '//*****@');
}

const pathOf = (value) => {
  try {
    return new URL(value).pathname;
  } catch {
    return '';
  }
};

/**
 * The key our own web checks give the same thing, so that it counts once. null when they do not
 * report it. Also used for Nikto.
 */
export function ownKey(path, body = '') {
  if (path.startsWith('/.git/')) return 'exposure:git';
  if (path === '/.env') return 'exposure:env';
  if (path.startsWith('/.svn/')) return 'exposure:svn';
  if (path === '/server-status') return 'exposure:server-status';
  if (path === '/phpinfo.php' || path === '/info.php') return 'exposure:phpinfo';
  if (DUMPS.test(path)) return `exposure:dump:${path}`;
  const listing = /<title>Index of (\/[^<]{0,200})<\/title>/i.exec(body);
  return listing ? `exposure:listing:${listing[1]}` : null;
}

/** The parts of a raw response: its first headers that are safe to repeat, and its body. */
function split(response) {
  const text = block(response, 8192);
  const at = text.indexOf('\n\n');
  const head = at < 0 ? text : text.slice(0, at);
  const shown = head.split('\n').filter((h, i) => i === 0 || /^(server|content-type|content-length|x-powered-by|set-cookie):/i.test(h));
  return { head: shown.join('\n'), body: at < 0 ? '' : text.slice(at + 2) };
}

const VERSION = /^v?\d{1,6}(\.\d{1,6}){0,4}([.-]?[A-Za-z]{1,10}\d{0,4})?$/;

function evidence(entry, category, where) {
  const { head, body } = split(entry.response);
  const secret = category === 'exposure';
  const values = list(entry['extracted-results']).slice(0, 10).map((value) => {
    const text = line(String(value), 200);
    if (VERSION.test(text)) return text;
    // What was pulled out of an exposed file is the secret itself.
    return secret ? `${'*****'} (${text.length} characters)` : maskSecrets(text);
  });
  const latest = line(String(entry.meta?.last_version ?? ''), 40);
  return [
    `Address: ${where}`,
    values.length ? `Found: ${values.join(', ')}` : '',
    latest ? `Newest version: ${latest}` : '',
    head ? maskSecrets(head) : '',
    body ? (secret ? keyNames(body) : maskSecrets(body).slice(0, MAX_PIECE)) : '',
  ].filter(Boolean).join('\n').slice(0, 4096);
}

function finding(entry) {
  const info = entry.info;
  const id = line(entry['template-id'], 120);
  if (!id || !info || typeof info !== 'object') return null;
  const file = line(entry['template-path'], 400) || line(entry.template, 400);
  const [, kind, why, fix] = KINDS.find(([folder]) => new RegExp(`(^|/)http/${folder}/`).test(file)) ?? OTHER;
  const where = address(entry['matched-at'] ?? entry.url ?? entry.host);
  const path = pathOf(entry['matched-at']);
  const matcher = line(entry['matcher-name'], 80);
  let key = ownKey(path, typeof entry.response === 'string' ? entry.response : '');
  let title = line(info.name, 200) || id;
  if (id === 'http-missing-security-headers') {
    // The other headers of this template are noise.
    if (!Object.hasOwn(HEADERS, matcher)) return null;
    key = `headers:${HEADERS[matcher]}`;
    title = `Missing header: ${matcher}`;
  } else if (matcher === 'outdated_version') {
    title = `Outdated: ${title}`;
  }
  const severity = String(info.severity).toLowerCase();
  const cve = list(info.classification?.['cve-id']).map((c) => line(String(c), 30).toUpperCase()).filter((c) => /^CVE-\d{4}-\d+$/.test(c));
  return {
    category: key ? key.split(':')[0] : kind,
    severity: SEVERITIES.includes(severity) ? severity : 'info',
    title,
    where_at: where,
    evidence: evidence(entry, key?.startsWith('exposure:') ? 'exposure' : kind, where),
    why: block(info.description, 1000) || why,
    fix: block(info.remediation, 2000) || fix,
    cve: cve.join(', ').slice(0, 100) || null,
    dedupe_key: key ?? `nuclei:${id}:${matcher}:${path}`.slice(0, 500),
  };
}

/** Returns { findings, entries, broken }. A line that cannot be read is left out. */
export function parseNuclei(input) {
  const all = typeof input === 'string' ? input : '';
  let broken = all.length > MAX_TEXT;
  let entries = 0;
  const found = new Map();
  for (const text of all.slice(0, MAX_TEXT).split('\n')) {
    if (entries >= MAX_LINES) {
      broken = true;
      break;
    }
    if (!text.trim()) continue;
    try {
      if (text.length > MAX_LINE) throw new Error('too long');
      const one = finding(JSON.parse(text));
      if (!one) continue;
      entries += 1;
      // One finding for each thing, however many templates or extractors saw it.
      const same = `${one.dedupe_key}\n${one.title}\n${one.where_at}`;
      if (!found.has(same)) found.set(same, one);
    } catch {
      broken = true;
    }
  }
  return { findings: [...found.values()], entries, broken };
}
