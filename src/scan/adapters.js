// The tools of a security check, as the engine runs them: { id, label, group, applies(target), limitMs,
// run({ target, rate, signal, onFinding, scanner, openSsh }) }. lane marks a tool that works over SSH on
// the server: it may run beside the others.
import http from 'node:http';
import https from 'node:https';
import { isIP } from 'node:net';
import { NO_SCANNER } from './client.js';
import { LYNIS_SECONDS, checkPackage, runLynis } from './host-lynis.js';
import { COLLECT_SECONDS, LIMITS, collectPackages } from './host-packages.js';
import { runHttpChecks } from './http-checks.js';
import { parseLynis } from './parse-lynis.js';
import { parseNikto } from './parse-nikto.js';
import { parseNmap } from './parse-nmap.js';
import { parseNuclei } from './parse-nuclei.js';
import { parseSshAudit } from './parse-ssh-audit.js';
import { parseTestssl } from './parse-testssl.js';
import { parseTrivy } from './parse-trivy.js';
import { parseZap } from './parse-zap.js';
import { checkWordPress } from './wp-collect.js';

const MINUTE = 60_000;
// The time limits of the scanner (scanner/tools.js), and a little on top for the way there and back.
const NMAP_MS = 12 * MINUTE + 30_000;
const TESTSSL_MS = 10 * MINUTE + 30_000;
const NUCLEI_MS = 12 * MINUTE + 30_000;
const NIKTO_MS = 12 * MINUTE + 30_000;
// About what a whole run of the cut down Nikto sends.
const NIKTO_REQUESTS = 1200;
const ZAP_MS = 9 * MINUTE + 30_000;
const WORDPRESS_MS = 12 * MINUTE;
const SSH_AUDIT_MS = 3 * MINUTE + 30_000;
const TRIVY_DB_MS = 10 * MINUTE + 30_000;
const TRIVY_SCAN_MS = 6 * MINUTE + 30_000;

const NO_DATABASE =
  'The list of known holes could not be downloaded, and there is no earlier copy. The scanner container needs to reach ghcr.io or mirror.gcr.io, and about 4 GB of free disk space.';
// What Trivy was not given or could not read, in plain words with numbers and names.
const NOTES = {
  big: ({ big }, limits) => `Lock or package files too big (over ${limits.appBytes / 1024 / 1024} MB): ${big.join(', ')}.`,
  cut: (left, limits) => `Some files did not fit: at most ${limits.bytes / 1024 / 1024} MB in ${limits.files} files are read.`,
  late: () => 'Reading took too long, so the last lock files or containers were not read.',
  find: () => 'The search for lock files took too long, so some app folders were not found.',
  many: () => 'There are more than 500 lock files. The rest were not looked at.',
  apps: ({ apps }, limits) => `${apps} lock file${apps === 1 ? '' : 's'} after the first ${limits.apps}.`,
  containers: ({ containers }, limits) => `Containers after the ${limits.containers}th: ${containers - limits.containers} of ${containers}.`,
  docker: () => 'The containers: this login may not use Docker.',
  system: () => 'The programs of the system: no package list was found.',
  image: ({ images }) => `Programs of containers without a package list: ${images.join(', ')}.`,
};

const NO_HTTPS = 'No HTTPS on this host.';
const NO_SITE = 'No website answered on this host.';
const SHARED_PORTS = 'This address is shared hosting that other customers use too, so its ports are not scanned.';

/** A message that is safe to show. */
// missed: in plain words what was not looked at, shown under "Not checked".
const failed = (message, missed) => Object.assign(new Error(message), { expose: true, missed });

/**
 * The built-in web checks. A server or a site name has no scheme: HTTPS is tried first. What answered
 * is noted on the target for the web tools that run after this one.
 */
export const httpAdapter = {
  id: 'http',
  label: 'Web checks',
  group: 'web',
  applies: () => true,
  async run({ target, rate, signal, onFinding }) {
    const options = { rate, signal, onFinding };
    const at = async (scheme, port) => {
      const result = await runHttpChecks({ ...target, scheme, port }, options);
      target.found = { scheme, port };
      return result;
    };
    if (target.scheme) return at(target.scheme, target.port);
    try {
      return await at('https', 443);
    } catch (error) {
      if (!error.expose) throw error;
      return at('http', 80);
    }
  },
};

/** The site the web checks reached, or the address that was typed. */
const siteOf = (target) => (target.scheme ? target : target.found && { ...target, ...target.found });

/** True when a website answers there: one HEAD request to the pinned address. */
function answers({ host, ip }, scheme, signal) {
  return new Promise((resolve) => {
    const request = (scheme === 'https' ? https : http).request({
      host: ip,
      port: scheme === 'https' ? 443 : 80,
      method: 'HEAD',
      path: '/',
      headers: { host: host.includes(':') ? `[${host}]` : host },
      servername: isIP(host) ? '' : host,
      // Only whether something answers. The web checks look at the certificate.
      rejectUnauthorized: false,
      agent: false,
      signal: AbortSignal.any([signal, AbortSignal.timeout(10_000)]),
    });
    request.on('response', () => {
      resolve(true);
      request.destroy();
    });
    request.on('error', () => resolve(false));
    request.end();
  });
}

/** Like siteOf, but looks for the site itself when the web checks were not picked. */
async function findSite(target, signal) {
  const known = siteOf(target);
  if (known) return known;
  for (const [scheme, port] of [['https', 443], ['http', 80]]) {
    if (await answers(target, scheme, signal)) return { ...target, scheme, port };
  }
  return null;
}

const count = (findings) => `${findings.length} finding${findings.length === 1 ? '' : 's'}.`;

export const nmapAdapter = {
  id: 'nmap',
  label: 'Port scan (nmap)',
  group: 'ports',
  applies: () => true,
  limitMs: NMAP_MS + 30_000,
  async run({ target, rate, signal, onFinding, scanner }) {
    if (target.sharedIp) return { skipped: SHARED_PORTS };
    if (!(await scanner?.available())) return { skipped: NO_SCANNER };
    const result = await scanner.runTool({ tool: 'nmap', target, rate, signal, limitMs: NMAP_MS });
    const { findings, ports, broken } = parseNmap(result.output, { host: target.host });
    findings.forEach(onFinding);
    if (result.timedOut) throw failed('The port scan ran too long and was stopped.', ['Port scan: not all ports were tried.']);
    if (broken || result.code !== 0) throw failed('The port scan did not finish.');
    return { summary: `${ports} open port${ports === 1 ? '' : 's'}.` };
  },
};

/** The server itself, not a site name on it: only there is it sure whose SSH and system are looked at. */
const isServer = (target) => Boolean(target.serverId) && !target.site;

export const sshAuditAdapter = {
  id: 'ssh-audit',
  label: 'ssh-audit',
  group: 'ssh',
  applies: isServer,
  limitMs: SSH_AUDIT_MS + 30_000,
  async run({ target, rate, signal, onFinding, scanner }) {
    if (!(await scanner?.available())) return { skipped: NO_SCANNER };
    const to = { host: target.ip, ip: target.ip, port: target.sshPort, scheme: null };
    const result = await scanner.runTool({ tool: 'ssh-audit', target: to, rate, signal, limitMs: SSH_AUDIT_MS });
    const name = target.host.includes(':') ? `[${target.host}]` : target.host;
    const { findings, broken } = parseSshAudit(result.output, { where: `${name}:${target.sshPort}` });
    findings.forEach(onFinding);
    if (result.timedOut) throw failed('The SSH check ran too long and was stopped.');
    if (broken) throw failed('ssh-audit gave no result. The SSH server may have refused the connections.');
    return { summary: `${findings.length} problem${findings.length === 1 ? '' : 's'} with SSH.` };
  },
};

export const lynisAdapter = {
  id: 'lynis',
  label: 'Lynis',
  group: 'host',
  // Works on the server over one SSH connection, so it may run beside the tools that look from outside.
  lane: 'ssh',
  applies: isServer,
  limitMs: LYNIS_SECONDS * 1000 + 2 * MINUTE,
  async run({ target, signal, onFinding, scanner, openSsh }) {
    if (!(await scanner?.available())) return { skipped: NO_SCANNER };
    const data = checkPackage(await scanner.lynisPackage({ signal }));
    let conn = null;
    const close = () => conn?.end();
    try {
      let server;
      ({ conn, server } = await openSsh());
      signal.throwIfAborted();
      const run = runLynis(conn, server, data, { signal });
      // After the run has closed its own channel.
      signal.addEventListener('abort', close, { once: true });
      const { report, late, root } = await run;
      const { findings, complete, hardeningIndex } = parseLynis(report, { where: target.host });
      findings.forEach(onFinding);
      if (late) {
        throw failed('Stopped early: Lynis ran out of time. What it found by then is kept.', ['Lynis: not all server settings were tested.']);
      }
      if (!complete) throw failed('Lynis did not finish.');
      const index = hardeningIndex === null ? '' : `Hardening index ${hardeningIndex} of 100. `;
      const access = root ? '' : ' Without root rights, so some tests were left out.';
      const missed = root ? [] : ['Lynis: the tests that need root rights.'];
      return { summary: `${index}${count(findings)}${access}`, missed };
    } catch (error) {
      // The messages of SSH are written for the admin.
      if (error.name === 'SshError') throw failed(error.message);
      throw error;
    } finally {
      signal.removeEventListener('abort', close);
      close();
    }
  },
};

/** The database the scanner holds: { present, updatedAt, error }. */
function databaseOf(result) {
  try {
    return JSON.parse(result.output);
  } catch {
    return { present: false };
  }
}

const day = (value) => (Number.isFinite(Date.parse(value)) ? new Date(value).toISOString().slice(0, 10) : 'an unknown day');

export const trivyAdapter = {
  id: 'trivy',
  label: 'Trivy',
  group: 'cve',
  lane: 'ssh',
  applies: isServer,
  limitMs: TRIVY_DB_MS + COLLECT_SECONDS * 1000 + TRIVY_SCAN_MS + MINUTE,
  async run({ target, signal, onFinding, scanner, openSsh }) {
    if (!(await scanner?.available())) return { skipped: NO_SCANNER };
    // First, so that the server is not read for nothing.
    const database = databaseOf(await scanner.trivyDatabase({ signal, limitMs: TRIVY_DB_MS }));
    if (!database.present) throw failed(NO_DATABASE);
    let conn = null;
    const close = () => conn?.end();
    let read;
    try {
      let server;
      ({ conn, server } = await openSsh());
      signal.throwIfAborted();
      const collecting = collectPackages(conn, server, { signal });
      // After the run has closed its own channel.
      signal.addEventListener('abort', close, { once: true });
      read = await collecting;
    } catch (error) {
      if (error.name === 'SshError') throw failed(error.message);
      throw error;
    } finally {
      signal.removeEventListener('abort', close);
      close();
    }
    const missed = [...read.notes].filter((note) => NOTES[note]).map((note) => `Trivy: ${NOTES[note](read.left, LIMITS)}`);
    if (!read.root) missed.push('Trivy: folders that need root rights.');
    if (!read.files.length) return { skipped: 'No package list was found on this server.', missed };
    const result = await scanner.trivyScan(read.files, { signal, limitMs: TRIVY_SCAN_MS });
    const parsed = parseTrivy(result.output, { sources: read.sources, where: target.host });
    parsed.findings.forEach(onFinding);
    if (result.timedOut) throw failed('Trivy ran too long and was stopped.', [...missed, 'Trivy: the package lists that were read were not all checked.']);
    if (parsed.broken || parsed.failed.length) {
      const names = parsed.failed.map((id) => read.sources[id]?.names?.join(', ') ?? (id === 'apps' ? 'the app folders' : 'the system'));
      throw failed('Trivy did not finish. What it found is kept.', [...missed, `Trivy: ${names.join('; ') || 'not all package lists'} could not be checked.`]);
    }
    const sources = Object.values(read.sources);
    const counted = (kind, inContainer) => sources.filter((s) => s.kind === kind && Boolean(s.names) === inContainer).length;
    const images = sources.filter((s) => s.kind === 'container').length;
    const checked = `Checked: ${counted('host', false) ? 'the system, ' : ''}${images} container image${images === 1 ? '' : 's'}, ${counted('app', false) + counted('app', true)} app folder${counted('app', false) + counted('app', true) === 1 ? '' : 's'}.`;
    // A download that failed leaves the older copy in use.
    const stale = database.error ? 'It could not be updated.' : '';
    const age = `List of known holes from ${day(parsed.updatedAt)}. ${stale}`.trim();
    return { summary: [count(parsed.findings), checked, age].join(' '), missed };
  },
};

export const wordpressAdapter = {
  id: 'wordpress',
  label: 'WordPress break-in check',
  group: 'wordpress',
  lane: 'ssh',
  // A server, or one of its sites, also on shared hosting.
  applies: (target) => Boolean(target.serverId),
  limitMs: WORDPRESS_MS,
  async run({ target, signal, onFinding, openSsh, wp }) {
    let conn = null;
    const close = () => conn?.end();
    try {
      let server;
      ({ conn, server } = await openSsh());
      signal.throwIfAborted();
      const checking = checkWordPress(conn, server, { target, signal, onFinding, wp });
      // After the run has closed its own channel.
      signal.addEventListener('abort', close, { once: true });
      return await checking;
    } catch (error) {
      if (error.name === 'SshError') throw failed(error.message);
      throw error;
    } finally {
      signal.removeEventListener('abort', close);
      close();
    }
  },
};

export const testsslAdapter = {
  id: 'testssl',
  label: 'testssl.sh',
  group: 'tls',
  applies: () => true,
  limitMs: TESTSSL_MS + 30_000,
  async run({ target, rate, signal, onFinding, scanner }) {
    if (!(await scanner?.available())) return { skipped: NO_SCANNER };
    // Without a scheme, or with plain http, HTTPS is looked for on its usual port.
    const port = target.scheme === 'https' ? target.port : 443;
    const to = { ...target, scheme: 'https', port };
    const result = await scanner.runTool({ tool: 'testssl', target: to, rate, signal, limitMs: TESTSSL_MS });
    const name = target.host.includes(':') ? `[${target.host}]` : target.host;
    const { findings, broken, noHttps, entries } = parseTestssl(result.output, { where: `${name}:${port}`, ip: Boolean(isIP(target.host)) });
    findings.forEach(onFinding);
    if (result.timedOut) throw failed('The HTTPS check ran too long and was stopped.', ['testssl.sh: not all HTTPS tests ran.']);
    if (!entries) throw failed('testssl.sh gave no result.');
    if (noHttps) return { skipped: NO_HTTPS };
    if (broken) throw failed('The HTTPS check did not finish.');
    return { summary: `${findings.length} problem${findings.length === 1 ? '' : 's'} with HTTPS.` };
  },
};

export const nucleiAdapter = {
  id: 'nuclei',
  label: 'nuclei',
  group: 'web',
  applies: () => true,
  limitMs: NUCLEI_MS + 30_000,
  async run({ target, rate, signal, onFinding, scanner }) {
    if (!(await scanner?.available())) return { skipped: NO_SCANNER };
    const site = siteOf(target);
    if (!site) return { skipped: NO_SITE };
    const result = await scanner.runTool({ tool: 'nuclei', target: site, rate, signal, limitMs: NUCLEI_MS });
    const { findings } = parseNuclei(result.output);
    findings.forEach(onFinding);
    if (result.timedOut) {
      throw failed('Stopped early: nuclei ran out of time. What it found by then is kept.', ['nuclei: not all of its templates ran.']);
    }
    if (result.code !== 0) throw failed('nuclei did not finish.');
    return { summary: count(findings) };
  },
};

export const niktoAdapter = {
  id: 'nikto',
  label: 'Nikto',
  group: 'web',
  applies: () => true,
  limitMs: NIKTO_MS + 30_000,
  async run({ target, rate, signal, onFinding, scanner }) {
    if (!(await scanner?.available())) return { skipped: NO_SCANNER };
    const site = siteOf(target);
    if (!site) return { skipped: NO_SITE };
    const result = await scanner.runTool({ tool: 'nikto', target: site, rate, signal, limitMs: NIKTO_MS });
    const name = site.host.includes(':') ? `[${site.host}]` : site.host;
    const usual = site.port === (site.scheme === 'https' ? 443 : 80);
    const origin = `${site.scheme}://${name}${usual ? '' : `:${site.port}`}`;
    const { findings, broken, entries, stoppedEarly } = parseNikto(result.output, { origin });
    findings.forEach(onFinding);
    if (result.timedOut || stoppedEarly) {
      const sent = [...String(result.stderr).matchAll(/holdfast-sent (\d{1,6})/g)].at(-1)?.[1];
      const ran = sent ? `about ${sent} of about ${NIKTO_REQUESTS} requests ran` : `not all of its about ${NIKTO_REQUESTS} requests ran`;
      throw failed('Stopped early: Nikto ran out of time. What it found by then is kept.', [
        `Nikto: ${ran} before its time was up. The site answers slowly.`,
      ]);
    }
    if (broken || !entries) throw failed('Nikto did not finish.');
    return { summary: count(findings) };
  },
};

export const zapAdapter = {
  id: 'zap',
  label: 'ZAP',
  group: 'zap',
  // Only when it is ticked: it is slow, and a check with it gets more time in total.
  optIn: true,
  slow: true,
  applies: () => true,
  // Twice: the scanner runs one ZAP at a time, and a second check waits for its turn.
  limitMs: 2 * ZAP_MS + 30_000,
  async run({ target, rate, signal, onFinding, scanner }) {
    if (!(await scanner?.available())) return { skipped: NO_SCANNER };
    const site = await findSite(target, signal);
    if (!site) return { skipped: NO_SITE };
    const result = await scanner.runTool({ tool: 'zap', target: site, rate, signal, limitMs: 2 * ZAP_MS });
    const { findings, broken } = parseZap(result.output);
    findings.forEach(onFinding);
    if (result.timedOut) throw failed('ZAP ran too long and was stopped.', ['ZAP: the deep website check did not look at every page.']);
    if (broken || result.code === null || ![0, 2].includes(result.code)) throw failed('ZAP did not finish.');
    return { summary: count(findings) };
  },
};

// The tools run one after the other in this order: what matters most comes first.
export const ADAPTERS = [
  httpAdapter,
  sshAuditAdapter,
  testsslAdapter,
  nmapAdapter,
  nucleiAdapter,
  niktoAdapter,
  zapAdapter,
  wordpressAdapter,
  lynisAdapter,
  trivyAdapter,
];
