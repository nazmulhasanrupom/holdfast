// Turns the JSON testssl.sh wrote into findings, one for each real problem. The text holds what the
// target sent, so it is not trusted, and nothing is ever thrown.
import { forIp } from './ip-cert.js';

const MAX_TEXT = 5 * 1024 * 1024;
const MAX_ENTRIES = 5000;
const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];
const PROTOCOLS = ['SSLv2', 'SSLv3', 'TLS1', 'TLS1_1', 'TLS1_2', 'TLS1_3'];

/** The complete {...} objects in a text that is not valid JSON, for example a cut off file. */
function salvage(text) {
  const found = [];
  let depth = 0;
  let start = 0;
  let quoted = false;
  for (let i = 0; i < text.length && found.length < MAX_ENTRIES; i += 1) {
    const c = text[i];
    if (quoted) {
      if (c === '\\') i += 1;
      else if (c === '"') quoted = false;
    } else if (c === '"') quoted = true;
    else if (c === '{') {
      if (depth === 0) start = i;
      depth += 1;
    } else if (c === '}' && depth > 0) {
      depth -= 1;
      if (depth > 0) continue;
      try {
        found.push(JSON.parse(text.slice(start, i + 1)));
      } catch {
        // Not readable: left out.
      }
    }
  }
  return found;
}

function read(input) {
  const all = typeof input === 'string' ? input : '';
  const text = all.slice(0, MAX_TEXT);
  let list = null;
  try {
    list = JSON.parse(text);
  } catch {
    // Read below, piece by piece.
  }
  const broken = !Array.isArray(list) || all.length > MAX_TEXT;
  const entries = (Array.isArray(list) ? list : salvage(text))
    .slice(0, MAX_ENTRIES)
    .filter((e) => typeof e?.id === 'string' && typeof e.finding === 'string')
    .map((e) => ({
      // With more than one certificate the id ends in " <cert#2>".
      id: e.id.replace(/ <.*>$/, '').slice(0, 100),
      severity: String(e.severity),
      finding: e.finding.slice(0, 500),
    }));
  return { entries, broken };
}

const both = (nginx, apache) => `nginx: ${nginx}\nApache: ${apache}\nThen reload the web server.`;
const RENEW = "Renew the certificate and reload the web server. With Let's Encrypt: certbot renew, and check that its timer runs.";
const TRUST = "Use a certificate from a public authority such as Let's Encrypt, and serve the full chain (fullchain.pem).";
const NAMES = 'Get a certificate that names the site, for example: certbot --nginx -d your.domain';

const bad = (e) => ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'].includes(e.severity);
const offered = (e) => /^offered/.test(e.finding);
const CIPHER_LISTS = {
  cipherlist_NULL: 'high',
  cipherlist_aNULL: 'high',
  cipherlist_EXPORT: 'high',
  cipherlist_LOW: 'medium',
  cipherlist_3DES_IDEA: 'medium',
  cipherlist_OBSOLETED: 'low',
};

// The same keys as the web checks use where the problem is the same, so the score counts it once.
const RULES = [
  {
    key: 'tls:ssl', category: 'tls', severity: 'high', title: 'The server still accepts SSL 2 or SSL 3',
    match: (e) => ['SSLv2', 'SSLv3'].includes(e.id) && offered(e),
    why: 'These are broken: what is sent can be read or changed.',
    fix: both('ssl_protocols TLSv1.2 TLSv1.3;', 'SSLProtocol -all +TLSv1.2 +TLSv1.3'),
  },
  {
    key: 'tls:old-versions', category: 'tls', severity: 'medium', title: 'Old TLS versions are accepted (TLS 1.0 or 1.1)',
    match: (e) => ['TLS1', 'TLS1_1'].includes(e.id) && offered(e),
    why: 'They are out of use and have known weaknesses.',
    fix: both('ssl_protocols TLSv1.2 TLSv1.3;', 'SSLProtocol -all +TLSv1.2 +TLSv1.3'),
  },
  {
    key: 'tls:weak-ciphers', category: 'tls', severity: (e) => CIPHER_LISTS[e.id], title: 'Weak ciphers are accepted',
    match: (e) => Object.hasOwn(CIPHER_LISTS, e.id) && offered(e),
    why: 'A connection that uses one of them can be read or faked more easily.',
    fix: both('ssl_ciphers HIGH:!aNULL:!eNULL:!MD5:!3DES:!SHA1;', 'SSLCipherSuite HIGH:!aNULL:!eNULL:!MD5:!3DES:!SHA1'),
  },
  {
    key: 'tls:cipher-order', category: 'tls', severity: 'low', title: 'The server does not choose the cipher order',
    match: (e) => e.id.startsWith('cipher_order') && bad(e),
    why: 'The visitor can end up with a weaker cipher than needed.',
    fix: both('ssl_prefer_server_ciphers on;', 'SSLHonorCipherOrder on'),
  },
  {
    key: 'tls:forward-secrecy', category: 'tls', severity: 'medium', title: 'No forward secrecy',
    match: (e) => e.id === 'FS' && bad(e),
    why: 'Whoever gets the private key later can read recorded traffic.',
    fix: both('ssl_ciphers ECDHE+AESGCM:ECDHE+CHACHA20;', 'SSLCipherSuite ECDHE+AESGCM:ECDHE+CHACHA20'),
  },
  {
    key: 'certificate:expired', category: 'certificate', severity: 'high', title: 'The certificate has expired',
    match: (e) => e.id === 'cert_expirationStatus' && /^expired/.test(e.finding),
    why: 'Browsers block the site with a warning.', fix: RENEW,
  },
  {
    key: 'certificate:soon', category: 'certificate', severity: 'medium', title: 'The certificate expires soon',
    match: (e) => e.id === 'cert_expirationStatus' && bad(e) && !/^expired/.test(e.finding),
    why: 'It stops working soon.', fix: RENEW,
  },
  {
    key: 'certificate:name', category: 'certificate', severity: 'high', title: 'The certificate is for another name',
    match: (e) => e.id === 'cert_trust' && bad(e) && /does not match/i.test(e.finding),
    why: 'Browsers block the site, and visitors cannot tell it apart from an impostor.', fix: NAMES,
  },
  {
    key: 'certificate:san', category: 'certificate', severity: 'medium', title: 'The certificate lists no names (no SAN)',
    match: (e) => e.id === 'cert_subjectAltName' && bad(e),
    why: 'Browsers only read that list, so they warn about the certificate.', fix: NAMES,
  },
  {
    key: 'certificate:trust', category: 'certificate', severity: 'medium', title: 'The certificate is not trusted',
    // An expired chain is already told as expired.
    match: (e) => e.id === 'cert_chain_of_trust' && bad(e) && !/expired/i.test(e.finding),
    why: 'It is self-signed or its chain is incomplete, so browsers warn about it.', fix: TRUST,
  },
  {
    key: 'certificate:key', category: 'certificate', severity: 'medium', title: 'The certificate key is too small',
    match: (e) => e.id === 'cert_keySize' && bad(e),
    why: 'A small key can be broken with enough computing power.',
    fix: 'Make a new key and certificate: RSA 2048 bits or more, or an EC P-256 key.',
  },
  {
    key: 'certificate:signature', category: 'certificate', severity: 'medium', title: 'The certificate has a weak signature',
    match: (e) => e.id === 'cert_signatureAlgorithm' && bad(e),
    why: 'Signatures with MD5 or SHA-1 can be forged.', fix: RENEW,
  },
  {
    key: 'certificate:chain', category: 'certificate', severity: 'medium', title: 'A certificate in the chain has expired or expires soon',
    match: (e) => e.id === 'intermediate_cert_notAfter' && bad(e),
    why: 'Some visitors cannot connect.', fix: TRUST,
  },
];

/**
 * where is what is shown as the place. Returns { findings, broken, noHttps, entries }. broken: the
 * text is not complete. noHttps: no version of SSL or TLS was accepted.
 */
export function parseTestssl(json, { where = '', ip = false } = {}) {
  const { entries, broken } = read(json);
  const noHttps = !entries.some((e) => PROTOCOLS.includes(e.id) && offered(e));
  const findings = [];
  const add = (rule, severity, title, hits) =>
    findings.push({
      category: rule.category,
      severity,
      title,
      where_at: where,
      evidence: hits.map((e) => `${e.id}: ${e.finding}`).join('\n').slice(0, 4000),
      why: rule.why,
      fix: rule.fix,
      cve: null,
      dedupe_key: rule.key,
    });
  if (!noHttps) {
    for (const rule of RULES) {
      const hits = entries.filter(rule.match);
      if (!hits.length) continue;
      const severities = hits.map((e) => (typeof rule.severity === 'function' ? rule.severity(e) : rule.severity));
      add(rule, SEVERITIES.find((s) => severities.includes(s)), rule.title, hits);
    }
    const modern = entries.filter((e) => e.id === 'TLS1_2' || e.id === 'TLS1_3');
    if (modern.length === 2 && !modern.some(offered)) {
      const rule = {
        key: 'tls:no-modern', category: 'tls', why: 'Current browsers cannot connect safely.',
        fix: both('ssl_protocols TLSv1.2 TLSv1.3;', 'SSLProtocol -all +TLSv1.2 +TLSv1.3'),
      };
      add(rule, 'high', 'Neither TLS 1.2 nor TLS 1.3 is offered', modern);
    }
  }
  if (ip) {
    const names = entries.filter((e) => e.id === 'cert_subjectAltName' || e.id === 'cert_commonName').flatMap((e) => e.finding.split(/\s+/));
    for (const [i, f] of findings.entries()) if (f.dedupe_key === 'certificate:name') findings[i] = forIp(f, names);
  }
  const end = entries.find((e) => e.id === 'scanTime');
  return { findings, broken: broken || !end || /interrupted/i.test(end.finding), noHttps, entries: entries.length };
}
