// Turns what Trivy found into findings. The system and each container image get one finding for each
// severity, for everything one update fixes. Apps get one finding for each package in each folder.
// Names and versions come from the server, so they are not trusted, and nothing is ever thrown.
import { shellQuote } from '../ssh.js';

const MAX_TEXT = 20 * 1024 * 1024;
const MAX_FINDINGS = 400;
const MAX_CVES = 10;
const MAX_FIX = 3500;
const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];

// What may stand in a command the admin copies.
const PACKAGE = /^@?[A-Za-z0-9][A-Za-z0-9+._:~\/-]{0,150}$/;
const VERSION = /^v?[0-9][A-Za-z0-9+._:~-]{0,80}$/;

const line = (value, max) => (typeof value === 'string' ? value.slice(0, max).replace(/\p{Cc}+/gu, ' ').trim() : '');
const list = (value) => (Array.isArray(value) ? value : []);

/** Compares version numbers part by part, numbers as numbers. */
export function compareVersions(a, b) {
  const parts = (v) => String(v).replace(/^v/, '').match(/\d+|[A-Za-z]+/g) ?? [];
  const [x, y] = [parts(a), parts(b)];
  for (let i = 0; i < Math.max(x.length, y.length); i += 1) {
    const [p, q] = [x[i], y[i]];
    if (p === q) continue;
    if (p === undefined) return /^\d/.test(q) ? -1 : 1;
    if (q === undefined) return /^\d/.test(p) ? 1 : -1;
    const [m, n] = [/^\d/.test(p), /^\d/.test(q)];
    if (m && n) {
      if (Number(p) !== Number(q)) return Number(p) - Number(q);
    } else if (m !== n) return m ? 1 : -1;
    else return p < q ? -1 : 1;
  }
  return 0;
}

/**
 * Of the fixed versions of one hole ("13.5.9, 14.2.25"), the one to move to: the next one with the
 * same first number, else the next higher one.
 */
function fixedFor(installed, fixed) {
  const higher = fixed
    .split(',')
    // Ruby writes "~> 2.0.8, >= 2.1.4".
    .map((v) => v.trim().replace(/^(~>|>=|=)\s*/, ''))
    .filter((v) => VERSION.test(v) && compareVersions(v, installed) > 0)
    .sort(compareVersions);
  const major = (v) => v.replace(/^v/, '').split('.')[0];
  return higher.find((v) => major(v) === major(installed)) ?? higher[0] ?? null;
}

/**
 * The holes of one report, one entry for each package of each target, at its worst. For the system,
 * the holes with a fix and those without are apart, as only the first are ended by an update.
 */
function packages(report, wanted) {
  const found = new Map();
  for (const result of list(report?.Results)) {
    if (result?.Class !== wanted) continue;
    const target = line(result.Target, 500);
    for (const v of list(result.Vulnerabilities)) {
      const name = line(v?.PkgName, 160);
      const id = line(v?.VulnerabilityID, 30);
      const installed = line(v?.InstalledVersion, 90);
      if (!name || !/^[A-Za-z0-9.-]+$/.test(id)) continue;
      const fixed = line(v.FixedVersion, 200);
      // Without a fix there is nothing to do but to know it.
      const given = String(v.Severity).toLowerCase();
      const severity = !fixed ? 'info' : SEVERITIES.includes(given) ? given : 'low';
      const key = wanted === 'lang-pkgs' ? `${target}\n${name}` : `${name}\n${Boolean(fixed)}`;
      if (!found.has(key)) {
        found.set(key, { target, type: line(result.Type, 20), name, installed, severity: 'info', holes: [], fixed: false, to: null });
      }
      const entry = found.get(key);
      if (SEVERITIES.indexOf(severity) < SEVERITIES.indexOf(entry.severity)) entry.severity = severity;
      if (!entry.holes.some((h) => h.id === id)) entry.holes.push({ id, severity, title: line(v.Title, 120) });
      if (!fixed) continue;
      entry.fixed = true;
      const to = fixedFor(installed, fixed);
      if (to && (!entry.to || compareVersions(to, entry.to) > 0)) entry.to = to;
    }
  }
  for (const entry of found.values()) {
    entry.holes.sort((a, b) => SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity));
  }
  return [...found.values()].sort((a, b) => SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity));
}

/** At most ten, then how many more. */
function cves(holes) {
  const names = holes.slice(0, MAX_CVES).map((h) => h.id).join(', ');
  return holes.length > MAX_CVES ? `${names} and ${holes.length - MAX_CVES} more` : names;
}

/** The first ids that fit the CVE column. */
function column(holes) {
  let out = '';
  for (const { id } of holes) {
    if (out.length + id.length > 90) break;
    out += `${out ? ', ' : ''}${id}`;
  }
  return out || null;
}

const COMMANDS = {
  apt: { families: ['debian', 'ubuntu'], some: 'sudo apt-get update && sudo apt-get install --only-upgrade', all: 'sudo apt-get update && sudo apt-get upgrade' },
  apk: { families: ['alpine', 'wolfi', 'chainguard'], some: 'sudo apk update && sudo apk add --upgrade', all: 'sudo apk update && sudo apk upgrade' },
  dnf: { families: ['redhat', 'centos', 'rocky', 'alma', 'fedora', 'amazon', 'oracle'], some: 'sudo dnf upgrade', all: 'sudo dnf upgrade' },
  zypper: { families: ['opensuse', 'opensuse-leap', 'opensuse-tumbleweed', 'suse linux enterprise server', 'sles'], some: 'sudo zypper update', all: 'sudo zypper update' },
};

/** The exact command that updates these packages on this system. */
export function updateCommand(family, names) {
  const command = Object.values(COMMANDS).find((c) => c.families.includes(family));
  if (!command) return 'Update these packages with the package manager of the system.';
  const some = `${command.some} ${names.filter((n) => PACKAGE.test(n)).join(' ')}`;
  return some.length <= MAX_FIX ? some : command.all;
}

const WHY_SYSTEM = 'These are published holes in installed programs. Attackers look for servers that still run them.';
const WHY_NOFIX = 'These holes are known, but there is no fixed package yet. Nothing has to be done now.';

function systemFindings(report, source, where) {
  const family = line(report?.Metadata?.OS?.Family, 40).toLowerCase();
  const release = `${family} ${line(report?.Metadata?.OS?.Name, 40)}`.trim();
  const container = source.kind === 'container';
  const names = list(source.names).map((n) => line(n, 80)).join(', ');
  const at = container ? `container ${names} (${line(source.image, 150)})` : where;
  const key = `trivy:${container ? `ct:${names}` : 'host'}`;
  const thing = container ? `container ${names}` : 'the system';
  const found = [];
  const entries = packages(report, 'os-pkgs');
  for (const severity of SEVERITIES) {
    const group = entries.filter((e) => e.severity === severity);
    if (!group.length) continue;
    const many = group.length === 1 ? `1 package of ${thing} has` : `${group.length} packages of ${thing} have`;
    const update = updateCommand(family, group.map((e) => e.name));
    const rebuild = 'Pull a newer image, or rebuild it on an updated base image, and create the container again:\ndocker compose pull && docker compose up -d --build';
    found.push({
      category: 'software',
      severity,
      title: severity === 'info' ? `${many} known holes with no fix yet` : `${many} ${severity} holes that an update fixes`,
      where_at: at,
      evidence: [
        `Packages: ${group.map((e) => e.name).join(' ')}`,
        ...group.map((e) => `${e.name} ${e.installed}${e.to ? ` -> ${e.to}` : ''}: ${cves(e.holes)}`),
      ].join('\n'),
      why: severity === 'info' ? WHY_NOFIX : WHY_SYSTEM,
      fix: severity === 'info' ? 'Keep the system updated. A fix may come later.' : container ? rebuild : `${update}\nThen restart the services that use them, or the server.`,
      cve: column(group.flatMap((e) => e.holes)),
      dedupe_key: `${key}:os:${severity}`,
    });
  }
  if (report?.Metadata?.OS?.EOSL === true) {
    found.push({
      category: 'software',
      severity: 'medium',
      title: `${release} of ${thing} gets no more security updates`,
      where_at: at,
      evidence: `Release: ${release}`,
      why: 'New holes in it are not fixed any more, so an update cannot close them.',
      fix: container ? 'Rebuild the image on a supported release.' : 'Move to a release that still gets updates: upgrade the system, or set up a new server.',
      cve: null,
      dedupe_key: `${key}:eol`,
    });
  }
  return found;
}

/** How one package of an app is brought to a fixed version. */
export function appFix(type, file, folder, name, version) {
  const safe = PACKAGE.test(name) && VERSION.test(version ?? '');
  if (!safe) return 'Update the package to a fixed version with the package manager of the app.';
  const bare = version.replace(/^v/, '');
  const command = {
    npm: `npm install ${name}@${version}`,
    yarn: `yarn add ${name}@${version}`,
    pnpm: `pnpm add ${name}@${version}`,
    composer: `composer require ${name}:^${bare} --with-all-dependencies`,
    pip: `pip install '${name}==${version}'    (and set ${name}==${version} in ${file})`,
    poetry: `poetry add ${name}@${version}`,
    bundler: `bundle update ${name}    (to ${version} or newer; set it in the Gemfile if needed)`,
    gomod: `go get ${name}@v${bare} && go mod tidy`,
  }[type] ?? `Update ${name} to ${version} or newer.`;
  return `cd ${shellQuote(folder)} && ${command}\nThen build and restart the app. If another package brings ${name} in, update that one.`;
}

function appFindings(report, source, file, key) {
  const container = Array.isArray(source.names) && source.names.length > 0;
  const names = container ? source.names.map((n) => line(n, 80)).join(', ') : '';
  const folder = line(source.folder, 300);
  const where = container ? `container ${names}: ${folder}` : folder;
  return packages({ Results: list(report?.Results).filter((r) => r?.Target === file) }, 'lang-pkgs').map((e) => {
    const command = appFix(e.type, file.split('/').pop(), folder, e.name, e.to);
    return {
      category: 'software',
      severity: e.severity,
      title: `${e.name} ${e.installed} has ${e.holes.length === 1 ? 'a known hole' : `${e.holes.length} known holes`}`.slice(0, 300),
      where_at: where,
      evidence: [
        `File: ${folder}/${file.split('/').pop()}`,
        `Installed: ${e.name} ${e.installed}`,
        e.to ? `Fixed in: ${e.to}` : 'No fixed version yet.',
        `Holes: ${cves(e.holes)}`,
        ...e.holes.slice(0, MAX_CVES).filter((h) => h.title).map((h) => `${h.id}: ${h.title}`),
      ].join('\n'),
      why: e.fixed ? 'An app that uses this package can be attacked through it. This is how many servers get hacked.' : WHY_NOFIX,
      fix: !e.fixed
        ? 'Watch for a new version of the package, or use another one.'
        : container
          ? `Update ${e.name}${e.to ? ` to ${e.to}` : ''} in the source of the app, then rebuild the image and create the container again.`
          : command,
      cve: column(e.holes),
      dedupe_key: `trivy:${key}:${folder}:${e.name}`.slice(0, 500),
    };
  });
}

/**
 * input is what scanner/trivy-run.js printed, sources what host-packages.js said each one is, where
 * the name of the server. Returns { findings, updatedAt, failed, broken }.
 */
export function parseTrivy(input, { sources = {}, where = '' } = {}) {
  const empty = { findings: [], updatedAt: null, failed: [], broken: true };
  if (typeof input !== 'string' || input.length > MAX_TEXT) return empty;
  let data;
  try {
    data = JSON.parse(input);
  } catch {
    return empty;
  }
  if (!Array.isArray(data?.sources)) return empty;
  const findings = [];
  let broken = false;
  for (const entry of data.sources) {
    try {
      if (entry.id === 'apps') {
        const files = new Set(list(entry.report?.Results).map((r) => r?.Target));
        for (const file of files) {
          const id = `apps/${String(file).split('/')[0]}`;
          if (!Object.hasOwn(sources, id)) continue;
          const source = sources[id];
          const key = source.names ? `ct:${source.names[0]}:app` : 'host:app';
          findings.push(...appFindings(entry.report, source, file, key));
        }
      } else if (Object.hasOwn(sources, entry.id)) {
        findings.push(...systemFindings(entry.report, sources[entry.id], where));
      }
    } catch {
      broken = true;
    }
  }
  findings.sort((a, b) => SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity));
  const updatedAt = Number.isFinite(Date.parse(data.updatedAt)) ? data.updatedAt : null;
  return {
    findings: findings.slice(0, MAX_FINDINGS),
    updatedAt,
    failed: list(data.failed).map((id) => line(id, 20)),
    broken,
  };
}
