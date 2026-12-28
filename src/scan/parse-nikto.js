// Turns the JSON Nikto wrote into findings. The text holds what the target sent, so it is not
// trusted, secrets are hidden, and nothing is ever thrown. Nikto guesses often: what it finds is low
// or info, unless it is clearly a file that should not be readable.
import { maskSecrets } from './mask.js';
import { ownKey } from './parse-nuclei.js';

const MAX_TEXT = 5 * 1024 * 1024;
const MAX_ITEMS = 500;
// Its own limit (-maxtime in scanner/tools.js): a run this long was cut off.
const MAX_SECONDS = 300;

// Well-known noise, and what our own checks already report: headers, cookies, the server's version,
// robots.txt, the certificate.
const NOISE = [
  /security header|x-frame-options|x-content-type|strict-transport|content-security-policy|referrer-policy|permissions-policy|x-xss/i,
  /cookie/i,
  /^server:|retrieved x-powered-by|retrieved x-aspnet|server banner/i,
  /uncommon header|header .{0,80}(found|detected)|inode|etag|BREACH|Allowed HTTP Methods|wildcard certificate|Hostname .{0,200}does not match/i,
  /robots\.txt|entry .{0,300}returned a non-forbidden/i,
];
const EXPOSED_FILE =
  /(^|\/)(\.env|\.git\/(HEAD|config)|\.svn\/entries|\.htpasswd|wp-config\.php\.(bak|old|save|txt)|[\w.-]{1,80}\.(sql|bak|dump|tar\.gz|tgz|zip))$/i;

const line = (value, max) => (typeof value === 'string' ? value.slice(0, max).replace(/\p{Cc}+/gu, ' ').trim() : '');

function finding(item, origin) {
  const message = line(item.msg, 600).replace(/\s*See:\s*\S+$/, '');
  if (!message || NOISE.some((pattern) => pattern.test(message))) return null;
  const path = line(item.url, 300).replace(/\?.*$/, '?*****') || '/';
  const exposed = EXPOSED_FILE.test(path);
  const listing = /directory indexing/i.test(message);
  const outdated = /appears to be outdated/i.test(message);
  const key = listing ? `exposure:listing:${path}` : ownKey(path);
  const category = key ? key.split(':')[0] : outdated ? 'outdated' : 'web-server';
  const where = `${origin}${path.startsWith('/') ? path : `/${path}`}`.slice(0, 500);
  const reference = /^https?:\/\/\S{1,300}$/.exec(line(item.references, 301))?.[0];
  const cve = /CVE-\d{4}-\d{4,7}/i.exec(`${item.references} ${message}`)?.[0];
  return {
    category,
    severity: exposed || listing ? 'medium' : outdated ? 'low' : 'info',
    title: maskSecrets(message).slice(0, 200),
    where_at: where,
    evidence: [`${line(item.method, 10)} ${where}`, maskSecrets(message), reference ?? ''].filter(Boolean).join('\n'),
    why: exposed
      ? 'Anyone can download it, and it can hold passwords or data.'
      : 'Nikto saw something that may help an attacker. It can be wrong: open the address and look.',
    fix: exposed
      ? 'Delete the file from the web root or block it in the web server. Close it first, then change every password and key in it.'
      : outdated
        ? 'Update the software, or check that your system applies its security updates.'
        : listing
          ? 'nginx: autoindex off;\nApache: Options -Indexes'
          : 'If the page or setting is not needed, remove it or allow it only for yourself.',
    cve: cve?.toUpperCase() ?? null,
    dedupe_key: key ?? `nikto:${line(String(item.id), 20)}:${path}`,
  };
}

const time = (value) => Date.parse(line(value, 40).replace(/^(\d{4}-\d\d-\d\d) (\d\d:\d\d:\d\d) ([+-]\d\d)(\d\d)$/, '$1T$2$3:$4'));

/** origin is the site as it was asked. Returns { findings, entries, broken, stoppedEarly }. */
export function parseNikto(input, { origin = '' } = {}) {
  const all = typeof input === 'string' ? input : '';
  let hosts = null;
  try {
    if (all.length <= MAX_TEXT) hosts = JSON.parse(all);
  } catch {
    // Not finished or not JSON.
  }
  if (!Array.isArray(hosts)) return { findings: [], entries: 0, broken: true, stoppedEarly: false };
  const found = new Map();
  let entries = 0;
  let stoppedEarly = false;
  for (const host of hosts.slice(0, 4)) {
    stoppedEarly ||= time(host?.end_time) - time(host?.start_time) >= MAX_SECONDS * 1000;
    const items = Array.isArray(host?.vulnerabilities) ? host.vulnerabilities : [];
    entries += 1;
    for (const item of items.slice(0, MAX_ITEMS)) {
      const one = item && typeof item === 'object' ? finding(item, origin) : null;
      if (one && !found.has(`${one.dedupe_key}\n${one.title}`)) found.set(`${one.dedupe_key}\n${one.title}`, one);
    }
  }
  return { findings: [...found.values()], entries, broken: false, stoppedEarly };
}
