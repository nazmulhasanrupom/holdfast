// The built-in web checks. Look only: GET requests, one pinned address, a fixed short list of paths.
import http from 'node:http';
import https from 'node:https';
import { isIP } from 'node:net';
import { setTimeout as sleep } from 'node:timers/promises';
import { checkServerIdentity } from 'node:tls';
import { isBlockedAddress, sameHost } from './scope.js';

const MAX_RATE = 15;
const DEFAULT_RATE = 5;
const MAX_REQUESTS = 30;
const MAX_REDIRECTS = 3;
const TIMEOUT_MS = 10_000;
const MAX_BODY = 512 * 1024;
const MAX_EVIDENCE = 4096;
const MAX_WHERE = 500;
// Enough of a file to know what it is. A dump is never downloaded whole.
const PEEK = 'bytes=0-1023';
const SOON_DAYS = 14;
const USER_AGENT = 'Holdfast security check';
const USUAL_PORTS = { http: 80, https: 443 };

const FOLDERS = ['/uploads/', '/images/', '/static/', '/backup/'];
const DUMPS = ['/backup.sql', '/dump.sql', '/database.sql', '/db.sql', '/backup.zip', '/backup.tar.gz'];

const NGINX = (name, value) => `nginx: add_header ${name} "${value}" always;\nApache: Header always set ${name} "${value}"`;

const HEADERS = [
  {
    name: 'Content-Security-Policy',
    severity: 'medium',
    why: 'Without it, a script slipped into a page runs with full rights.',
    value: "default-src 'self'",
    note: 'Start with Content-Security-Policy-Report-Only, then allow what your pages really load.',
  },
  {
    name: 'X-Content-Type-Options',
    severity: 'low',
    why: 'A browser may guess a file type and run an upload as a script.',
    value: 'nosniff',
    ok: (value) => value?.toLowerCase().includes('nosniff'),
  },
  {
    name: 'X-Frame-Options',
    title: 'The page can be shown inside another site',
    severity: 'medium',
    why: 'Another site can put your page in a hidden frame and trick people into clicking it.',
    value: 'SAMEORIGIN',
    ok: (value, headers) => value || /frame-ancestors/i.test(headers['content-security-policy'] ?? ''),
  },
  {
    name: 'Referrer-Policy',
    severity: 'low',
    why: 'The full address of your pages, with anything secret in it, can be sent to other sites.',
    value: 'strict-origin-when-cross-origin',
  },
];

const bytesCap = (text, max) => {
  let out = text.slice(0, max);
  while (Buffer.byteLength(out) > max) out = out.slice(0, Math.floor(out.length * 0.9));
  return out;
};
const plain = (text, max) => bytesCap(String(text).replace(/[^\P{Cc}\n\t]/gu, ' '), max);

/** name=value becomes name=*****, the attributes stay. */
const maskCookie = (cookie) => {
  const [pair, ...attributes] = cookie.split(';');
  const at = pair.indexOf('=');
  return [at > 0 ? `${pair.slice(0, at)}=*****` : '*****', ...attributes].join(';');
};

/** The response headers as text. Cookie values and query strings are hidden. */
function headerText(response) {
  const lines = [`HTTP ${response.status}`];
  for (const [name, value] of Object.entries(response.headers)) {
    for (const one of [value].flat()) {
      if (name === 'set-cookie') lines.push(`${name}: ${maskCookie(one)}`);
      else if (name === 'location' || name === 'refresh') lines.push(`${name}: ${one.replace(/\?.*$/, '?*****')}`);
      else lines.push(`${name}: ${one}`);
    }
  }
  return lines.join('\n');
}

/** Only the key names of a .env file, never a value. */
function envKeys(body) {
  const keys = [];
  let hidden = 0;
  let quote = null;
  let pem = false;
  for (const line of body.split(/\r?\n/)) {
    if (quote || pem) {
      if (quote && line.includes(quote)) quote = null;
      if (line.includes('-----END')) pem = false;
      continue;
    }
    if (!line.trim() || line.trimStart().startsWith('#')) continue;
    const match = /^\s*(?:export\s+)?([A-Z][A-Z0-9_]{0,63})\s*=(.*)$/.exec(line);
    if (!match) {
      hidden += 1;
      if (line.includes('-----BEGIN')) pem = true;
      continue;
    }
    keys.push(match[1]);
    const value = match[2].trim();
    if ((value[0] === '"' || value[0] === "'") && !value.slice(1).includes(value[0])) quote = value[0];
    else if (value.includes('-----BEGIN') && !value.includes('-----END')) pem = true;
  }
  return { keys, hidden };
}

const looksHtml = (response) =>
  /html/i.test(response.headers['content-type'] ?? '') || response.body.toString('latin1', 0, 200).trimStart().startsWith('<');

const found = (response) => response && (response.status === 200 || response.status === 206);

function isEnv(response) {
  if (!found(response) || looksHtml(response)) return false;
  const lines = response.body.toString('utf8').split(/\r?\n/).filter((l) => l.trim() && !l.trimStart().startsWith('#'));
  return lines.length > 0 && /^\s*(export\s+)?[A-Z][A-Z0-9_]*\s*=/.test(lines[0]);
}

function isDump(path, response) {
  if (!found(response)) return null;
  const { body } = response;
  if (path.endsWith('.zip')) return body.subarray(0, 4).equals(Buffer.from('PK\x03\x04')) ? 'a zip archive' : null;
  if (path.endsWith('.gz')) return body[0] === 0x1f && body[1] === 0x8b ? 'a gzip archive' : null;
  if (looksHtml(response)) return null;
  const sql = /^(-- (MySQL|MariaDB|PostgreSQL|phpMyAdmin)|--\r?\n-- |\/\*!\d|CREATE TABLE |INSERT INTO |DROP TABLE )/m;
  return sql.test(body.toString('utf8', 0, 1024)) ? 'an SQL dump' : null;
}

/** Scripts and other files an https page loads over plain http. */
function mixedContent(html) {
  const active = [];
  const passive = [];
  for (const [tag, name] of html.matchAll(/<(script|iframe|link|object|img|audio|video|source|embed)\b[^<>]{0,2000}>/gi)) {
    const element = name.toLowerCase();
    if (element === 'link' && !/\brel\s*=\s*["']?stylesheet/i.test(tag)) continue;
    const url = /\s(?:src|href|data)\s*=\s*["']?(http:\/\/[^"'\s>?#]{1,300})/i.exec(tag)?.[1];
    if (url) (['script', 'iframe', 'link', 'object'].includes(element) ? active : passive).push(url);
  }
  return { active, passive };
}

/**
 * Runs the checks of one site. target is { host, ip, port, scheme }; every connection goes to target.ip.
 * onFinding is called for each thing found. Returns { requests, summary }.
 * ca and usualPorts are only for tests: the certificate authority to trust besides the usual ones,
 * and the ports that stand for 80 and 443.
 */
export async function runHttpChecks(target, { rate = DEFAULT_RATE, signal, onFinding, ca, usualPorts = USUAL_PORTS } = {}) {
  const { host, ip, port, scheme } = target;
  if (isBlockedAddress(ip, { allowPrivate: true })) throw new Error('That address cannot be checked.');
  if (scheme !== 'http' && scheme !== 'https') throw new Error('Only http and https can be checked.');
  const gap = 1000 / Math.min(rate > 0 ? rate : DEFAULT_RATE, MAX_RATE);
  const name = isIP(host) === 6 ? `[${host}]` : host;
  const origin = (base) =>
    `${base.scheme}://${name}${base.port === (base.scheme === 'https' ? 443 : 80) ? '' : `:${base.port}`}`;
  let requests = 0;
  let findings = 0;
  let next = 0;

  function report(category, severity, title, whereAt, evidence, why, fix, key) {
    findings += 1;
    onFinding?.({
      tool: 'http',
      category,
      severity,
      title: plain(title, 300),
      where_at: plain(whereAt, MAX_WHERE),
      evidence: plain(evidence, MAX_EVIDENCE),
      why,
      fix,
      cve: null,
      dedupe_key: `${category}:${key}`,
    });
  }

  function send(base, path, headers) {
    const secure = base.scheme === 'https';
    return new Promise((resolve, reject) => {
      const limit = AbortSignal.timeout(TIMEOUT_MS);
      const request = (secure ? https : http).request({
        // The pinned address, so the name is not looked up again.
        host: ip,
        port: base.port,
        path,
        method: 'GET',
        agent: false,
        signal: signal ? AbortSignal.any([signal, limit]) : limit,
        headers: {
          host: new URL(origin(base)).host,
          'user-agent': USER_AGENT,
          accept: 'text/html,*/*',
          'accept-encoding': 'identity',
          ...headers,
        },
        // A bad certificate is a finding, not a failure: it is inspected here and nothing secret is sent.
        ...(secure && { servername: isIP(host) ? '' : host, rejectUnauthorized: false, checkServerIdentity: () => undefined, ca }),
      });
      request.on('error', reject);
      request.on('response', (response) => {
        const tls = secure
          ? { certificate: response.socket.getPeerCertificate(), error: response.socket.authorizationError }
          : null;
        const chunks = [];
        let size = 0;
        const done = () =>
          resolve({
            status: response.statusCode,
            headers: response.headers,
            body: Buffer.concat(chunks),
            url: `${origin(base)}${path.replace(/\?.*$/, '?*****')}`,
            tls,
          });
        response.on('data', (chunk) => {
          chunks.push(chunk.subarray(0, MAX_BODY - size));
          size += chunk.length;
          if (size < MAX_BODY) return;
          done();
          response.destroy();
        });
        response.on('end', done);
        response.on('error', reject);
      });
      request.end();
    });
  }

  /** One request, spaced to the rate. Returns null when the page could not be read. */
  async function get(base, path, { headers, required = false } = {}) {
    signal?.throwIfAborted();
    if (requests >= MAX_REQUESTS) return null;
    const wait = next - performance.now();
    if (wait > 0) await sleep(wait, undefined, { signal });
    next = performance.now() + gap;
    requests += 1;
    try {
      return await send(base, path, headers);
    } catch (error) {
      signal?.throwIfAborted();
      if (!required) return null;
      // expose: the message is safe and plain enough to show.
      throw Object.assign(new Error(`The site did not answer (${error.code ?? error.name}).`), { expose: true });
    }
  }

  function certificateChecks(response) {
    const { certificate, error } = response.tls;
    if (!certificate?.valid_to) return;
    const where = new URL(response.url).origin;
    const evidence = [
      `Subject: ${certificate.subject?.CN ?? ''}`,
      `Issuer: ${certificate.issuer?.CN ?? certificate.issuer?.O ?? ''}`,
      `Names: ${certificate.subjectaltname ?? ''}`,
      `Valid until: ${certificate.valid_to}`,
      error ? `Verify result: ${error}` : '',
    ].join('\n');
    const renew = 'Renew the certificate and reload the web server. With Let\'s Encrypt: certbot renew, and check that its timer runs.';
    const days = (Date.parse(certificate.valid_to) - Date.now()) / 86_400_000;
    if (days < 0) {
      report('certificate', 'high', 'The certificate has expired', where, evidence,
        'Browsers block the site with a warning.', renew, 'expired');
    } else if (days < SOON_DAYS) {
      report('certificate', 'medium', 'The certificate expires soon', where, evidence,
        `It stops working in ${Math.floor(days)} days.`, renew, 'soon');
    }
    if (checkServerIdentity(host, certificate)) {
      report('certificate', 'high', 'The certificate is for another name', where, evidence,
        'Browsers block the site, and visitors cannot tell it apart from an impostor.',
        `Get a certificate that names ${name}, for example: certbot --nginx -d ${name}`, 'name');
    }
    if (error && error !== 'CERT_HAS_EXPIRED' && error !== 'ERR_TLS_CERT_ALTNAME_INVALID') {
      report('certificate', 'medium', 'The certificate is not trusted', where, evidence,
        'It is self-signed or its chain is incomplete, so browsers warn about it.',
        "Use a certificate from a public authority such as Let's Encrypt, and serve the full chain (fullchain.pem).",
        'trust');
    }
  }

  function headerChecks(response, secure) {
    const { headers } = response;
    const evidence = headerText(response);
    if (secure && !headers['strict-transport-security']) {
      report('headers', 'medium', 'Missing header: Strict-Transport-Security', response.url, evidence,
        'A visitor on a hostile network can be kept on plain HTTP.',
        NGINX('Strict-Transport-Security', 'max-age=31536000'), 'hsts');
    }
    const html = /html/i.test(headers['content-type'] ?? '');
    if (response.status !== 200 || !html) return;
    for (const header of HEADERS) {
      const value = headers[header.name.toLowerCase()];
      if (header.ok ? header.ok(value, headers) : value) continue;
      const fix = NGINX(header.name, header.value) + (header.note ? `\n${header.note}` : '');
      report('headers', header.severity, header.title ?? `Missing header: ${header.name}`, response.url, evidence,
        header.why, fix, header.name.toLowerCase());
    }
  }

  const seenCookies = new Set();
  function cookieChecks(response, secure) {
    for (const cookie of response.headers['set-cookie'] ?? []) {
      const [pair, ...rest] = cookie.split(';');
      const cookieName = pair.includes('=') ? pair.slice(0, pair.indexOf('=')).trim().slice(0, 100) : '(no name)';
      if (seenCookies.has(cookieName)) continue;
      seenCookies.add(cookieName);
      const flags = new Set(rest.map((a) => a.split('=')[0].trim().toLowerCase()));
      const missing = [secure && 'Secure', 'HttpOnly', 'SameSite'].filter((f) => f && !flags.has(f.toLowerCase()));
      if (!missing.length) continue;
      report('cookies', missing.some((f) => f !== 'SameSite') ? 'medium' : 'low',
        `Cookie ${cookieName} lacks ${missing.join(', ')}`, response.url, `Set-Cookie: ${maskCookie(cookie)}`,
        'Scripts, other sites or an unencrypted connection may get at the cookie.',
        'Set Secure; HttpOnly; SameSite=Lax where the cookie is created.\nnginx: proxy_cookie_flags ~ secure httponly samesite=lax;\nApache: Header edit Set-Cookie ^(.*)$ "$1; Secure; HttpOnly; SameSite=Lax"',
        cookieName);
    }
  }

  function bannerChecks(response) {
    for (const header of ['server', 'x-powered-by', 'x-aspnet-version']) {
      const value = String(response.headers[header] ?? '');
      if (!/\d+\.\d+/.test(value)) continue;
      report('version', 'low', 'The server tells its software version', response.url, `${header}: ${value}`,
        'It helps an attacker pick a known weakness.',
        'nginx: server_tokens off;\nApache: ServerTokens Prod\nPHP: expose_php = Off', header);
    }
  }

  function listingCheck(response) {
    if (response?.status !== 200) return;
    const html = response.body.toString('utf8');
    const match = /<title>Index of (\/[^<]{0,200})<\/title>/i.exec(html);
    if (!match || !/<h1>Index of \//i.test(html)) return;
    report('exposure', 'medium', 'A folder lists its files', response.url, `Page title: Index of ${match[1]}`,
      'Anyone can see and download files that were not meant to be found.',
      'nginx: autoindex off;\nApache: Options -Indexes', `listing:${match[1]}`);
  }

  // The first page, following redirects only on this host.
  let base = { scheme, port };
  let response = await get(base, '/', { required: true });
  let plainPage = scheme === 'http' ? response : null;
  let upgraded = false;
  const seen = [];
  for (let hop = 0; ; hop += 1) {
    seen.push({ response, secure: base.scheme === 'https' });
    const location = response.headers.location;
    if (response.status < 300 || response.status >= 400 || !location) break;
    if (!sameHost(location, { host, scheme: base.scheme })) {
      report('transport', 'info', 'The site redirects to another host', response.url, headerText(response),
        'The other host was not checked.', 'Nothing to fix if this is meant. Check the other host on its own.', 'offsite');
      break;
    }
    const url = new URL(location, response.url);
    const to = { scheme: url.protocol.slice(0, -1), port: Number(url.port) || (url.protocol === 'https:' ? 443 : 80) };
    if (base.scheme === 'https' && to.scheme === 'http') {
      report('transport', 'medium', 'The site redirects from HTTPS to plain HTTP', response.url, headerText(response),
        'What follows can be read and changed on the way.', 'Redirect to an https:// address.', 'downgrade');
      break;
    }
    if (hop >= MAX_REDIRECTS || ![port, 80, 443].includes(to.port)) break;
    const followed = await get(to, url.pathname + url.search);
    if (!followed) break;
    upgraded ||= to.scheme === 'https' && base.scheme === 'http';
    base = to;
    response = followed;
  }

  // An https site: does plain http on the usual port send people to it?
  if (scheme === 'https' && port === usualPorts.https) plainPage = await get({ scheme: 'http', port: usualPorts.http }, '/');
  if (plainPage) {
    const location = plainPage.headers.location;
    const redirects = plainPage.status >= 300 && plainPage.status < 400 && /^https:\/\//i.test(location ?? '');
    // A site asked for over http may first redirect to another of its own http pages.
    if (!redirects && !upgraded && plainPage.status < (scheme === 'http' ? 400 : 300)) {
      report('transport', 'medium', 'HTTP is not redirected to HTTPS', plainPage.url, headerText(plainPage),
        'Visitors who type the name stay on an unencrypted connection.',
        'nginx: return 301 https://$host$request_uri;\nApache: Redirect permanent / https://your-site/', 'https-redirect');
    }
  }

  const tlsPage = seen.find((page) => page.response.tls);
  if (tlsPage) certificateChecks(tlsPage.response);
  for (const page of seen) cookieChecks(page.response, page.secure);
  const secure = base.scheme === 'https';
  headerChecks(response, secure);
  bannerChecks(response);
  listingCheck(response);
  if (secure && response.status === 200) {
    const { active, passive } = mixedContent(response.body.toString('utf8'));
    const fix = 'Load these files over https://. Header set Content-Security-Policy "upgrade-insecure-requests" helps meanwhile.';
    for (const [list, severity, what] of [[active, 'medium', 'scripts or styles'], [passive, 'low', 'images or media']]) {
      if (!list.length) continue;
      report('content', severity, `The page loads ${what} over plain HTTP`, response.url, list.slice(0, 20).join('\n'),
        'Someone on the way can change these files.', fix, `mixed:${severity}`);
    }
  }

  for (const folder of FOLDERS) listingCheck(await get(base, folder));

  const hide = 'nginx: location ~ /\\.(git|svn|env) { deny all; }\nApache: RedirectMatch 404 "/\\.(git|svn|env)"';

  const git = await get(base, '/.git/HEAD', { headers: { range: PEEK } });
  if (found(git) && /^(ref: refs\/[\w./-]+|[0-9a-f]{40})\s*$/.test(git.body.toString('latin1'))) {
    report('exposure', 'high', 'The Git folder is public', git.url, git.body.toString('latin1').trim(),
      'Anyone can rebuild your source code and its history, with any secret ever committed.',
      `Delete the .git folder from the web root, or block it.\n${hide}`, 'git');
  }

  const env = await get(base, '/.env', { headers: { range: 'bytes=0-16383' } });
  if (isEnv(env)) {
    const { keys, hidden } = envKeys(env.body.toString('utf8'));
    const evidence = [...keys.map((key) => `${key}=*****`), hidden ? `(${hidden} other lines not shown)` : ''].join('\n');
    report('exposure', 'critical', 'The .env file is public', env.url, evidence,
      'It usually holds passwords and keys that give control of your app and data.',
      `Block or move the file, then change every secret in it.\n${hide}`, 'env');
  }

  const svn = await get(base, '/.svn/entries', { headers: { range: PEEK } });
  if (found(svn) && /^((8|9|10)\n+dir\n|1[0-2]\n$)|<wc-entries/.test(svn.body.toString('latin1'))) {
    report('exposure', 'high', 'The Subversion folder is public', svn.url, 'The file starts like a Subversion entries file.',
      'Anyone can read file names and often the source code.', `Delete the .svn folder from the web root, or block it.\n${hide}`, 'svn');
  }

  for (const path of DUMPS) {
    const dump = await get(base, path, { headers: { range: PEEK } });
    const kind = isDump(path, dump);
    if (!kind) continue;
    const size = dump.headers['content-range']?.split('/')[1] ?? dump.headers['content-length'] ?? 'unknown';
    report('exposure', 'critical', `A backup file is public: ${path}`, dump.url,
      `GET ${path} -> ${dump.status}, starts like ${kind}, size ${size}. The contents are not stored.`,
      'Anyone can download your data.',
      'Delete the file from the web root and keep backups outside it. Treat the data in it as read by others.',
      `dump:${path}`);
  }

  const status = await get(base, '/server-status');
  if (status?.status === 200 && /<title>Apache Status<\/title>|<h1>Apache Server Status for/i.test(status.body.toString('utf8'))) {
    report('exposure', 'medium', 'The Apache status page is public', status.url, 'The page is titled Apache Server Status.',
      'It shows visitors, addresses being requested and internal details.',
      'Apache: <Location /server-status>\n  Require local\n</Location>\nnginx: location /server-status { deny all; }',
      'server-status');
  }

  for (const path of ['/phpinfo.php', '/info.php']) {
    const info = await get(base, path);
    if (info?.status !== 200) continue;
    const html = info.body.toString('utf8');
    if (!/<title>[^<]{0,100}phpinfo\(\)|<h1 class="p">PHP Version/i.test(html)) continue;
    const version = /PHP Version (\d[\w.-]{0,30})/.exec(html)?.[1] ?? 'unknown';
    report('exposure', 'medium', 'A phpinfo page is public', info.url, `PHP Version ${version}`,
      'It shows paths, settings and sometimes secrets of the server.', `Delete ${path}.`, 'phpinfo');
  }

  return { requests, summary: `${requests} requests, ${findings} findings` };
}
