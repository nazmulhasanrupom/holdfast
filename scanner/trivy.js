// Trivy's side of the scanner: the two jobs, and taking in the package files of a server. Only names
// from a fixed list are ever written, each into the folder of its source inside the job's own folder.
import { mkdir, open } from 'node:fs/promises';
import path from 'node:path';
import { Refused } from './jobs.js';

export const TRIVY_DIR = '/trivy';
export const UPLOAD_LIMITS = { bytes: 80 * 1024 * 1024, files: 1500, atOnce: 2 };
const MAX_HEADER = 512;
const RUNNER = path.join(import.meta.dirname, 'trivy-run.js');

export const LOCK_FILES = [
  'package-lock.json',
  'yarn.lock',
  'pnpm-lock.yaml',
  'composer.lock',
  'requirements.txt',
  'poetry.lock',
  'Gemfile.lock',
  'go.mod',
  'go.sum',
];

const RELEASES = 'debian_version|alpine-release|redhat-release|centos-release|rocky-release|almalinux-release|oracle-release|fedora-release|system-release';
const SYSTEM = [
  `etc/(?:os-release|${RELEASES})`,
  'usr/lib/os-release',
  'var/lib/dpkg/status',
  'var/lib/dpkg/status\\.d/[A-Za-z0-9][A-Za-z0-9+._-]{0,200}',
  'lib/apk/db/installed',
  '(?:var/lib|usr/lib/sysimage)/rpm/(?:rpmdb\\.sqlite|Packages|Packages\\.db)',
].join('|');
const APPS = LOCK_FILES.map((name) => name.replaceAll('.', '\\.')).join('|');

/** Every name an upload may have. No "..", no leading slash, nothing else. */
export const FILE_PATH = new RegExp(`^(?:os/\\d{1,2}/(?:${SYSTEM})|apps/\\d{1,3}/(?:${APPS}))$`);

/** The two jobs, in the form of the tools in tools.js. They are not in that table: /jobs cannot start them. */
export function trivyTools({ dir = TRIVY_DIR, command = 'trivy' } = {}) {
  const tool = (id, args, limitMs) => ({
    id,
    command: process.execPath,
    args,
    env: (job) => ({ TMPDIR: job.dir }),
    limitMs,
    okCodes: [0],
    usesProxy: false,
    output: 'stdout',
  });
  return {
    db: tool('trivy-db', () => [RUNNER, 'db', dir, command], 10 * 60_000),
    scan: tool('trivy', (job) => [RUNNER, 'scan', dir, command, job.dir], 6 * 60_000),
  };
}

function header(line, seen, limits, total) {
  let entry;
  try {
    entry = JSON.parse(line.toString('utf8'));
  } catch {
    throw new Refused('A file header is not JSON.');
  }
  const { path: name, size } = entry ?? {};
  if (typeof name !== 'string' || !FILE_PATH.test(name)) throw new Refused('That file is not one that is taken.');
  if (seen.has(name)) throw new Refused('A file was sent twice.');
  if (!Number.isSafeInteger(size) || size < 0) throw new Refused('Bad file size.');
  if (seen.size >= limits.files || total + size > limits.bytes) throw new Refused('The files are too large.', 413);
  seen.add(name);
  return { name, size };
}

/**
 * Writes the files of a request into dir. The body is one JSON line {path, size} and then size bytes,
 * for each file. A refused body is still read to its end, so that the sender gets the answer.
 */
export async function receiveFiles(req, dir, limits = UPLOAD_LIMITS) {
  const seen = new Set();
  let head = Buffer.alloc(0);
  let file = null;
  let left = 0;
  let total = 0;
  let received = 0;
  let problem = null;
  const finish = async () => {
    await file.close();
    file = null;
  };
  try {
    for await (let chunk of req) {
      received += chunk.length;
      if (received > limits.bytes + limits.files * MAX_HEADER) {
        problem ??= new Refused('The files are too large.', 413);
      }
      try {
        while (!problem && chunk.length) {
          if (file) {
            const part = chunk.subarray(0, left);
            await file.writeFile(part);
            left -= part.length;
            chunk = chunk.subarray(part.length);
          } else {
            const at = chunk.indexOf(10);
            head = Buffer.concat([head, chunk.subarray(0, at < 0 ? MAX_HEADER + 1 : at)]);
            if (head.length > MAX_HEADER) throw new Refused('A file header is too long.');
            if (at < 0) break;
            chunk = chunk.subarray(at + 1);
            const { name, size } = header(head, seen, limits, total);
            head = Buffer.alloc(0);
            total += size;
            left = size;
            const target = path.join(dir, name);
            await mkdir(path.dirname(target), { recursive: true, mode: 0o700 });
            file = await open(target, 'wx', 0o600);
          }
          if (file && !left) await finish();
        }
      } catch (error) {
        problem = error;
      }
    }
  } finally {
    await file?.close();
  }
  if (problem) throw problem;
  if (file || head.length) throw new Refused('The upload was cut off.');
  if (!seen.size) throw new Refused('No files were sent.');
}
