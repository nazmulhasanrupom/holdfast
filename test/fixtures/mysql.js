// What the tests of database users share: throwaway database containers, and the same steps
// over a backup and a restore as the app takes. Every container is named smtest-* and removed.
import assert from 'node:assert/strict';
import { execFile, execFileSync, spawn, spawnSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { mkdtempSync, readFileSync, readdirSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { after } from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { promisify } from 'node:util';
import { backupScript, newBackupMarker } from '../../src/backup-script.js';
import { loginData } from '../../src/db-logins.js';
import { PREPARE, applyScript, receiveScript, verifyScript } from '../../src/restore-script.js';

export const exec = promisify(execFile);
export const tag = randomBytes(4).toString('hex');
export const scratch = mkdtempSync(path.join(tmpdir(), 'sm-users-'));
const made = new Set();
const removeAll = () => made.size && spawnSync('docker', ['rm', '-f', '-v', ...made], { timeout: 120_000 });
export const remove = (...names) => {
  spawnSync('docker', ['rm', '-f', '-v', ...names], { timeout: 120_000 });
  for (const name of names) made.delete(name);
};
process.on('exit', removeAll);
after(() => {
  removeAll();
  rmSync(scratch, { recursive: true, force: true });
});

// A password that means something to a shell, to SQL and to an option file.
export const PASSWORD = `p w$x'y"z\\ q`;
export const lit = (text) => `'${text.replace(/\\/g, '\\\\').replace(/'/g, "\\'")}'`;
export const hex = (text) => Buffer.from(text).toString('hex').toUpperCase();

export const ROOT = { source: 'smtest-source-root', target: 'smtest-target-root' };
export const SMALL = ['--innodb-buffer-pool-size=32M'];
export const TINY = ['--innodb-buffer-pool-size=32M', '--performance-schema=OFF'];

export async function start(name, image, password, options, env = []) {
  made.add(name);
  const key = image.startsWith('mysql') ? 'MYSQL_ROOT_PASSWORD' : 'MARIADB_ROOT_PASSWORD';
  const set = [`${key}=${password}`, ...env].flatMap((value) => ['-e', value]);
  await exec('docker', ['run', '-d', '--name', name, ...set, image, ...options], { timeout: 540_000 });
}

/** SQL on stdin of the client in a container. Resolves with what it printed. */
export function query(name, text, { user = 'root', password, tcp = false, timeout = 60_000 } = {}) {
  const client = 'c=mysql; ! command -v mariadb >/dev/null 2>&1 || c=mariadb; exec "$c" "$@"';
  const args = ['exec', '-i', '-e', `MYSQL_PWD=${password}`, name, 'sh', '-c', client, 'sh', '--no-defaults', '-N', '-B', '-r', `-u${user}`];
  return new Promise((resolve, reject) => {
    const child = execFile('docker', [...args, ...(tcp ? ['-h127.0.0.1'] : [])], { timeout }, (error, out, err) =>
      error ? reject(new Error(err)) : resolve(out.trim()),
    );
    child.stdin.end(text);
  });
}

export async function ready(name, password) {
  const how = { password, tcp: true, timeout: 10_000 };
  const end = Date.now() + 120_000;
  while (Date.now() < end) {
    try {
      return await query(name, 'SELECT 1;', how);
    } catch {
      await delay(250);
    }
  }
  return query(name, 'SELECT 1;', how);
}

/** work, or a failure after two minutes. */
export async function within(work, what) {
  const stop = new AbortController();
  const late = delay(120_000, null, { signal: stop.signal }).then(() => assert.fail(`${what} did not end`));
  try {
    return await Promise.race([work, late]);
  } finally {
    stop.abort();
    late.catch(() => {});
  }
}

export function sh(command, script, input) {
  return new Promise((resolve, reject) => {
    const child = spawn(command[0], [...command.slice(1), 'sh', '-c', script], { timeout: 200_000 });
    const out = [];
    const log = [];
    child.stdout.on('data', (chunk) => out.push(chunk));
    child.stderr.on('data', (chunk) => log.push(chunk));
    child.on('error', reject);
    child.stdin.on('error', () => {});
    child.on('close', (code) => resolve({ code, out: Buffer.concat(out), log: Buffer.concat(log).toString() }));
    child.stdin.end(input);
  });
}

export const said = (log, marker, what) =>
  log
    .split('\n')
    .filter((line) => line.startsWith(`${marker} ${what} `))
    .map((line) => line.slice(marker.length + what.length + 2));

export async function backUp(command, id, logins = [], { fails = false } = {}) {
  const marker = newBackupMarker();
  const script = backupScript({ databases: [id] }, marker, { logins: logins.length > 0 });
  const { out, log } = await sh(command, script, loginData(marker, logins));
  // A backup with nothing in it does not complete.
  if (!fails) assert.ok(log.includes(`${marker} complete`), log);
  const problems = said(log, marker, 'problem');
  if (!fails) assert.deepEqual(problems, [], log);
  return { archive: out, log, problems };
}

/** The same steps as the app takes, on this machine or in a container. */
export async function restore(command, archive, order, logins = []) {
  const marker = newBackupMarker();
  const prepared = await sh(command, PREPARE);
  const dir = prepared.out.toString().split('\n')[0];
  assert.match(dir, /^\/var\/tmp\/server-manager\./, prepared.log);
  assert.equal((await sh(command, receiveScript(dir, archive.length), archive)).code, 0);
  const verified = await sh(command, verifyScript(dir, archive.length, order, marker));
  assert.ok(verified.log.includes(`${marker} complete`), verified.log);
  const applied = await sh(command, applyScript(dir, { ...order, logins: logins.length > 0 }, marker), loginData(marker, logins));
  assert.ok(applied.log.includes(`${marker} complete`), applied.log);
  assert.notEqual((await sh(command, `ls -d '${dir}'`)).code, 0, 'the temporary folder is removed');
  return {
    problems: said(applied.log, marker, 'problem'),
    notes: said(applied.log, marker, 'note'),
    whole: said(applied.log, marker, 'done'),
    log: applied.log,
  };
}

/** The archive unpacked, changed by edit, and packed again. */
export function repack(archive, edit) {
  const dir = mkdtempSync(path.join(scratch, 'pack-'));
  execFileSync('tar', ['-xzf', '-', '-C', dir], { input: archive, timeout: 60_000 });
  edit(path.join(dir, 'databases'));
  return execFileSync('tar', ['-czf', '-', '-C', dir, ...readdirSync(dir).sort().reverse()], { maxBuffer: 1e8, timeout: 60_000 });
}
/** A dump of one container, given the name of another, as if it were its own. */
export const renamed = (archive, from, to, edit = (text) => text) =>
  repack(archive, (dir) => {
    for (const end of ['sql', 'users']) {
      const file = path.join(dir, `mysql-docker-${from}.${end}`);
      if (!readdirSync(dir).includes(path.basename(file))) continue;
      if (end === 'users') writeFileSync(file, edit(readFileSync(file, 'utf8')));
      renameSync(file, path.join(dir, `mysql-docker-${to}.${end}`));
    }
  });
