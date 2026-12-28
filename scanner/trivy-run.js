// Runs Trivy for one job of the scanner, as `node trivy-run.js <mode> <volume> <trivy> [job folder]`.
//   db    keeps the vulnerability database on the volume, not older than a day
//   scan  reads the package files in the job folder, without any download
// It prints one line of JSON.
import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, readdirSync, realpathSync, renameSync, rmSync, symlinkSync } from 'node:fs';
import path from 'node:path';

// The official repository first, then the public mirror.
export const REPOSITORIES = ['ghcr.io/aquasecurity/trivy-db:2', 'mirror.gcr.io/aquasec/trivy-db:2'];
export const MAX_AGE_MS = 24 * 60 * 60_000;
const DOWNLOAD_MS = 4 * 60_000;
const MAX_REPORT = 200 * 1024 * 1024;
const MAX_VULNS = 20_000;

const COMMON = ['--config=', '--ignorefile=', '--disable-telemetry', '--skip-version-check', '--no-progress'];

/** The database in use: { dir, updatedAt, downloadedAt }, or null. */
function current(volume) {
  try {
    const dir = realpathSync(path.join(volume, 'current'));
    const meta = JSON.parse(readFileSync(path.join(dir, 'db', 'metadata.json'), 'utf8'));
    return { dir, updatedAt: meta.UpdatedAt, downloadedAt: meta.DownloadedAt };
  } catch {
    return null;
  }
}

/** Everything on the volume but the database in use. */
function tidy(volume) {
  const keep = current(volume)?.dir;
  for (const name of readdirSync(volume)) {
    const full = path.join(volume, name);
    if (name.startsWith('db-') && full !== keep) rmSync(full, { recursive: true, force: true });
  }
}

/** Downloads into a new folder, so that a failed download leaves the old database as it was. */
function download(volume, trivy, repository) {
  const dir = mkdtempSync(path.join(volume, 'db-'));
  mkdirSync(path.join(dir, 'tmp'));
  const args = ['image', '--download-db-only', '--db-repository', repository, '--cache-dir', dir, ...COMMON];
  const ran = spawnSync(trivy, args, {
    encoding: 'utf8',
    timeout: DOWNLOAD_MS,
    maxBuffer: 1024 * 1024,
    env: { ...process.env, TMPDIR: path.join(dir, 'tmp') },
  });
  rmSync(path.join(dir, 'tmp'), { recursive: true, force: true });
  try {
    if (ran.status !== 0) throw new Error(String(ran.stderr || ran.error?.code || '').trim().split('\n').at(-1));
    readFileSync(path.join(dir, 'db', 'metadata.json'));
    const link = path.join(volume, 'next');
    rmSync(link, { force: true });
    symlinkSync(path.basename(dir), link);
    renameSync(link, path.join(volume, 'current'));
    return null;
  } catch (error) {
    rmSync(dir, { recursive: true, force: true });
    return String(error.message).slice(-300) || 'The download failed.';
  }
}

export function refreshDatabase(volume, trivy) {
  tidy(volume);
  let held = current(volume);
  let error = null;
  if (!held || !(Date.now() - Date.parse(held.downloadedAt) < MAX_AGE_MS)) {
    for (const repository of REPOSITORIES) {
      error = download(volume, trivy, repository);
      if (!error) break;
    }
    tidy(volume);
    held = current(volume);
  }
  return { present: Boolean(held), updatedAt: held?.updatedAt ?? null, error };
}

const text = (value, max) => (typeof value === 'string' ? value.slice(0, max) : undefined);

/** Only what the app reads: the full report of an old system is many megabytes of prose. */
function slim(report) {
  let left = MAX_VULNS;
  return {
    Metadata: { OS: report.Metadata?.OS },
    Results: (report.Results ?? []).map((result) => {
      const list = (result.Vulnerabilities ?? []).slice(0, left);
      left -= list.length;
      return {
        Target: text(result.Target, 500),
        Class: result.Class,
        Type: result.Type,
        Vulnerabilities: list.map((v) => ({
          VulnerabilityID: text(v.VulnerabilityID, 40),
          PkgName: text(v.PkgName, 200),
          InstalledVersion: text(v.InstalledVersion, 100),
          FixedVersion: text(v.FixedVersion, 200),
          Severity: v.Severity,
          Title: text(v.Title, 120),
        })),
      };
    }),
  };
}

/** One source: "rootfs" reads the packages of a system, "fs" the lock files of apps. */
function trivyOn(trivy, cache, mode, folder, output) {
  const args = [
    mode,
    '--scanners', 'vuln',
    '--format', 'json',
    '--output', output,
    '--cache-dir', cache,
    '--skip-db-update',
    '--skip-java-db-update',
    '--offline-scan',
    '--list-all-pkgs=false',
    '--parallel', '2',
    '--quiet',
    ...COMMON,
    folder,
  ];
  const ran = spawnSync(trivy, args, { stdio: ['ignore', 'ignore', 'inherit'] });
  if (ran.status !== 0) return null;
  try {
    const data = readFileSync(output);
    return data.length > MAX_REPORT ? null : slim(JSON.parse(data.toString('utf8')));
  } catch {
    return null;
  } finally {
    rmSync(output, { force: true });
  }
}

export function scan(volume, trivy, dir) {
  const held = current(volume);
  if (!held) return null;
  const sources = [];
  const failed = [];
  const list = (folder) => {
    try {
      return readdirSync(path.join(dir, folder)).sort();
    } catch {
      return [];
    }
  };
  const runs = list('os').map((n) => ['rootfs', `os/${n}`]);
  if (list('apps').length) runs.push(['fs', 'apps']);
  for (const [mode, id] of runs) {
    const report = trivyOn(trivy, held.dir, mode, path.join(dir, id), path.join(dir, 'report.json'));
    if (report) sources.push({ id, report });
    else failed.push(id);
  }
  return { updatedAt: held.updatedAt, sources, failed };
}

if (process.argv[1] === import.meta.filename) {
  const [mode, volume, trivy, dir] = process.argv.slice(2);
  const result = mode === 'db' ? refreshDatabase(volume, trivy) : scan(volume, trivy, dir);
  process.stdout.write(`${JSON.stringify(result)}\n`);
  process.exitCode = mode === 'db' ? Number(!result.present) : Number(!result || result.failed.length > 0);
}
