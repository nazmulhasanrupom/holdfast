// Turns ZAP's JSON report into findings, one for each kind of alert. The text holds what the target
// sent, so it is not trusted, secrets are hidden, and nothing is ever thrown.
import { maskSecrets } from './mask.js';
import { address } from './parse-nuclei.js';

const MAX_TEXT = 20 * 1024 * 1024;
const MAX_ALERTS = 1000;
const ADDRESSES = 5;
const LEVELS = ['info', 'low', 'medium', 'high'];
// ZAP's confidence: it was wrong, and it is not sure.
const FALSE_POSITIVE = 0;
const LOW_CONFIDENCE = 1;

// Alerts our own web checks also report, with the same key, so that they count once.
const OWN = {
  '10035-1': 'headers:hsts',
  '10038-1': 'headers:content-security-policy',
  '10020-1': 'headers:x-frame-options',
  10021: 'headers:x-content-type-options',
  '10036-2': 'version:server',
  10037: 'version:x-powered-by',
  10061: 'version:x-aspnet-version',
};
// No HttpOnly, no Secure, no SameSite: one finding for each cookie.
const COOKIES = new Set(['10010', '10011', '10054']);
const MIXED = '10040';
// What these find can itself be the secret.
const SECRET = /disclos|sensitive|personal|\bpii\b|session|token|password|hash|\bkey\b/i;
const VERSION = /^[\w .-]{0,30}\/?v?\d{1,6}(\.\d{1,6}){1,4}$/;
const ENTITIES = { lt: '<', gt: '>', quot: '"', apos: "'", '#39': "'", nbsp: ' ', amp: '&' };

const line = (value, max) => (typeof value === 'string' ? value.slice(0, max).replace(/\p{Cc}+/gu, ' ').trim() : '');
const list = (value) => (Array.isArray(value) ? value : []);

/** The HTML of the report as plain text. */
function plain(value, max) {
  if (typeof value !== 'string') return '';
  return value
    .slice(0, max * 2)
    .replace(/<\/(p|li|ul|ol)>|<br\s*\/?>/gi, '\n')
    .replace(/<[^<>]*>/g, '')
    .replace(/&(lt|gt|quot|apos|#39|nbsp|amp);/g, (all, name) => ENTITIES[name])
    .replace(/[^\P{Cc}\n]/gu, ' ')
    .replace(/\n\s*\n+/g, '\n')
    .trim()
    .slice(0, max);
}

/** One alert as { key, finding, places, seen }, or null when ZAP itself says it is wrong. */
function read(alert, instances) {
  const id = line(alert.pluginid, 10);
  const ref = line(alert.alertRef, 20) || id;
  const name = line(alert.name ?? alert.alert, 200);
  const confidence = Number(alert.confidence);
  if (!/^\d+$/.test(id) || !name || confidence === FALSE_POSITIVE) return null;
  const risk = Math.min(Math.max(Math.trunc(Number(alert.riskcode)) || 0, 0), LEVELS.length - 1);
  const severity = LEVELS[Math.max(risk - (confidence === LOW_CONFIDENCE ? 1 : 0), 0)];
  const cookie = COOKIES.has(id) ? line(instances[0]?.param, 100) : '';
  let key = OWN[ref] ?? OWN[id] ?? `zap:${ref}`;
  if (cookie) key = `cookies:${cookie}`;
  if (id === MIXED) key = `mixed:${risk >= 2 ? 'medium' : 'low'}`;
  const category = key.startsWith('mixed:') ? 'content' : key.startsWith('zap:') ? 'web' : key.split(':')[0];
  const cwe = /^[1-9]\d{0,5}$/.test(String(alert.cweid)) ? `CWE-${alert.cweid}` : '';
  return {
    // One finding for each kind of alert, and one for each cookie.
    id: `${ref}\n${key}`,
    finding: {
      category,
      severity,
      title: cookie ? `${name}: ${cookie}` : name,
      why: [plain(alert.desc, 1000), cwe].filter(Boolean).join('\n'),
      fix: plain(alert.solution, 2000),
      cve: null,
      dedupe_key: key.slice(0, 500),
    },
  };
}

function evidence(one) {
  const values = [...one.seen].map((value) => {
    if (VERSION.test(value)) return value;
    return SECRET.test(one.finding.title) ? `***** (${value.length} characters)` : maskSecrets(value);
  });
  return [
    ...[...one.places].map((place) => `Address: ${place}`),
    // The name of a cookie is in the title, and it is all ZAP shows of it.
    values.length && !one.finding.dedupe_key.startsWith('cookies:') ? `Found: ${values.join(', ')}` : '',
  ].filter(Boolean).join('\n').slice(0, 4096);
}

/** Returns { findings, sites, broken }. */
export function parseZap(input) {
  const found = new Map();
  let sites = 0;
  let broken = false;
  try {
    if (typeof input !== 'string' || input.length > MAX_TEXT) throw new Error('not a report');
    const report = JSON.parse(input);
    if (!Array.isArray(report.site)) throw new Error('not a report');
    let alerts = 0;
    for (const site of report.site) {
      sites += 1;
      for (const alert of list(site?.alerts)) {
        if ((alerts += 1) > MAX_ALERTS) throw new Error('too long');
        if (!alert || typeof alert !== 'object') continue;
        // A cookie alert covers several cookies: each is read on its own.
        const all = list(alert.instances).filter((entry) => entry && typeof entry === 'object');
        const groups = COOKIES.has(String(alert.pluginid)) ? Map.groupBy(all, (entry) => entry.param).values() : [all];
        for (const instances of groups) {
          const given = read(alert, instances);
          if (!given) continue;
          if (!found.has(given.id)) found.set(given.id, { finding: given.finding, places: new Set(), seen: new Set() });
          const one = found.get(given.id);
          for (const entry of instances) {
            const place = address(entry.uri);
            const value = line(entry.evidence, 200);
            if (place && one.places.size < ADDRESSES) one.places.add(place);
            if (value && one.seen.size < 3) one.seen.add(value);
          }
        }
      }
    }
  } catch {
    broken = true;
  }
  const findings = [...found.values()].map((one) => ({
    ...one.finding,
    where_at: [...one.places][0] ?? '',
    evidence: evidence(one),
  }));
  return { findings, sites, broken };
}
