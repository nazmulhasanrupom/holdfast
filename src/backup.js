// The backup engine: queue, run the remote script, store the result on disk or in Google Drive.
import { createHash, randomUUID } from 'node:crypto';
import { createReadStream, existsSync, readdirSync, rmSync, unlinkSync } from 'node:fs';
import { chmod, mkdir, open, rename, rm, stat } from 'node:fs/promises';
import path from 'node:path';
import { Readable } from 'node:stream';
import { StringDecoder } from 'node:string_decoder';
import { encrypt, openAge } from './age.js';
import { backupScript, newBackupMarker } from './backup-script.js';
import { helpersFor, helpersOf, isHelperId } from './db-image.js';
import { loginData } from './db-logins.js';
import { databaseId } from './discovery.js';
import { GoogleError } from './google.js';
import { inspectArchive } from './inspect.js';
import { BUSY, EMPTY, retryPlan } from './retry.js';
import { SITE_PREFIX, siteRows, siteSpec, siteSpecs } from './sites.js';
import { SshError, asRoot, connect, detectSudo, shellQuote, stream, sudoPassword, tooLong } from './ssh.js';

export const DISK_FOLDER = 'server-manager-backups';
export const CHUNK = 8 * 1024 * 1024;
const MAX_RUNNING = 2;
const MAX_RUN_MS = 24 * 60 * 60 * 1000;
const MAX_PROBLEMS = 20;
const MAX_LINE = 300;
// Enough of the compressed file to read the description at its start.
const HEAD_BYTES = 1024 * 1024;

export { BUSY, EMPTY };
export const SKIPPED = 'Skipped: the backup before it was still running.';
export const RESTORING = 'A restore of this server is running. Wait for it to finish.';
export const SKIPPED_RESTORE = 'Skipped: a restore was running.';
const RESTARTED = 'The app restarted during this backup.';
const DRIVE_ENDED = 'Google access ended. Connect Google Drive again.';
const READ_RESTARTED = 'The app restarted while reading this file. Import it again.';
const DISK_FULL = "The app's disk is full.";

class BackupError extends Error {}
/** The file of a backup is not where it was. */
export class MissingError extends Error {}
/** A safety backup found nothing of what it was asked to save. */
class NothingToSave extends Error {}

/** Collects the marked lines of stderr. Everything else there is noise from tools. */
export function readReport(stderr, marker, problems, { step, done } = {}) {
  const report = { complete: false, refused: null, nothing: false, items: [], notes: [] };
  let rest = '';
  let more = 0;
  const clean = (text) => [...text.replace(/\p{Cc}/gu, ' ')].slice(0, MAX_LINE).join('');
  const short = (text, head, tail) => {
    const chars = [...text];
    return chars.length <= head + tail + 1 ? text : `${chars.slice(0, head).join('')}…${chars.slice(-tail).join('')}`;
  };
  // A problem ends with its reason: long paths lose their middle, not the line its end.
  const trouble = (text) => {
    if ([...text].length <= MAX_LINE) return clean(text);
    const parts = text.split(/(: | ‘|’| '|' )/);
    const shorter = parts.map((part) => (part.includes('/') ? short(part, 30, 60) : part)).join('');
    return clean(shorter === text ? text : short(shorter, 100, MAX_LINE - 101));
  };
  // The channel's other listener needs Buffers, so no setEncoding here.
  const decoder = new StringDecoder('utf8');
  stderr.on('data', (chunk) => {
    const lines = (rest + decoder.write(chunk)).split('\n');
    rest = lines.pop().slice(0, 32768);
    for (const line of lines) {
      if (!line.startsWith(`${marker} `)) continue;
      const said = line.slice(marker.length + 1);
      const item = /^item ([fvd]) (\d+) (.+)$/s.exec(said);
      // A restore says which of its items came back whole.
      const whole = /^done ([fvd]) (\d+)$/.exec(said);
      if (said === 'complete') report.complete = true;
      else if (said === 'nothing') report.nothing = true;
      else if (said.startsWith('step ')) step?.(clean(said.slice(5)));
      else if (said.startsWith('note ')) {
        if (report.notes.length < MAX_PROBLEMS) report.notes.push(clean(said.slice(5)));
      }
      else if (whole) done?.(whole[1], Number(whole[2]));
      else if (item) report.items.push({ kind: item[1], index: Number(item[2]), path: item[3] });
      else if (said.startsWith('refused ')) report.refused = clean(said.slice(8));
      else if (said.startsWith('problem ')) {
        if (problems.length < MAX_PROBLEMS - 1) problems.push(trouble(said.slice(8)));
        else {
          more += 1;
          problems[MAX_PROBLEMS - 1] = `And ${more} more.`;
        }
      }
    }
  });
  return report;
}

/** The items of one selection that the script says are in the archive. */
function contentsOf(selection, items) {
  const of = (kind, list) =>
    items.filter((item) => item.kind === kind && item.index < list.length).map((item) => ({ ...item, name: list[item.index] }));
  return {
    folders: of('f', selection.folders).map(({ name, path }) => ({ name, path })),
    volumes: of('v', selection.volumes).map(({ name, path }) => ({ name, path })),
    databases: of('d', selection.databases).map(({ name }) => name),
  };
}

// Selection

const MAX_FOLDERS = 100;
const MAX_PATH = 1000;
// The whole script travels as one argument, which Linux limits to 128 KiB.
const MAX_QUOTED = 60_000;

export const emptySelection = (selection) =>
  !selection || !(selection.folders.length + selection.volumes.length + selection.databases.length);

/** Returns { path } in its plain form, or { error }. */
export function cleanFolder(text) {
  const value = String(text);
  if (/[\0\r\n]/.test(value)) return { error: 'A folder cannot contain a line break or a zero byte.' };
  if (!value.startsWith('/')) return { error: `A folder must start with /: ${value.slice(0, 80)}` };
  const clean = value.replace(/\/{2,}/g, '/').replace(/(.)\/$/, '$1');
  if (clean === '/') return { error: 'Choose folders, not the whole disk (/).' };
  if (clean.split('/').some((part) => part === '.' || part === '..')) {
    return { error: `A folder cannot contain . or .. parts: ${value.slice(0, 80)}` };
  }
  if (clean.length > MAX_PATH) return { error: `A folder can be at most ${MAX_PATH} characters long.` };
  return { path: clean };
}

/** What discovery found, from a row of the servers table. With db, the typed databases too. */
export function candidatesOf(server, db = null) {
  const found = server.info ? JSON.parse(server.info).candidates : null;
  const helpers = helpersOf(server.info);
  // What an older discovery took for a database is left out.
  const databases = (found?.databases ?? [])
    .map((item) => ({ ...item, id: databaseId(item) }))
    .filter((item) => !isHelperId(item.id, helpers));
  for (const row of db ? siteRows(db, server.id) : []) {
    if (!row.db_name || databases.some((item) => item.id === row.database_id)) continue;
    const container = row.database_id.slice(SITE_PREFIX.length);
    databases.push({ kind: 'mysql', where: 'site', container, id: row.database_id });
  }
  return { folders: found?.folders ?? [], volumes: found?.volumes ?? [], databases };
}

/** Checks what the form sent. Returns { selection } or { error }. */
export function checkSelection({ folders = [], volumes = [], databases = [] }, candidates, saved = null) {
  const paths = new Set();
  for (const folder of folders) {
    const { path: clean, error } = cleanFolder(folder);
    if (error) return { error };
    paths.add(clean);
  }
  if (paths.size > MAX_FOLDERS) return { error: `Choose at most ${MAX_FOLDERS} folders.` };
  const quoted = [...paths].reduce((sum, p) => sum + shellQuote(shellQuote(p)).length, 0);
  if (quoted > MAX_QUOTED) return { error: 'The list of folders is too long. Choose fewer or shorter ones.' };

  const known = {
    volumes: new Set([...candidates.volumes.map((v) => v.name), ...(saved?.volumes ?? [])]),
    databases: new Set([...candidates.databases.map((d) => d.id), ...(saved?.databases ?? [])]),
  };
  if (volumes.some((name) => !known.volumes.has(name))) {
    return { error: 'A volume in the form is not known. Reload the page and try again.' };
  }
  if (databases.some((id) => !known.databases.has(id))) {
    return { error: 'A database in the form is not known. Reload the page and try again.' };
  }
  return {
    selection: { folders: [...paths], volumes: [...new Set(volumes)], databases: [...new Set(databases)] },
  };
}

export function savedSettings(db, serverId) {
  const row = db.prepare('SELECT * FROM backup_settings WHERE server_id = ?').get(serverId);
  const selection = row ? JSON.parse(row.selection) : null;
  if (selection?.databases) {
    const helpers = helpersFor(db, serverId);
    selection.databases = selection.databases.filter((id) => !isHelperId(id, helpers));
  }
  return {
    selection,
    schedule: row?.schedule ? JSON.parse(row.schedule) : null,
  };
}

/** All backups of a server, with what Retry and the parts need. */
export const backupRows = (db, serverId) =>
  db
    .prepare(
      `SELECT id, "trigger", state, part, parent_id, selection, contents, problems, created_at
       FROM backups WHERE server_id = ? ORDER BY id`,
    )
    .all(serverId);

export function saveSelection(db, serverId, selection) {
  db.prepare(
    `INSERT INTO backup_settings (server_id, selection) VALUES (?, ?)
     ON CONFLICT(server_id) DO UPDATE SET selection = excluded.selection`,
  ).run(serverId, JSON.stringify(selection));
}

// Names

/** A server name as it stands in a file name. */
export const slugOf = (serverName) =>
  serverName
    .normalize('NFKD')
    .replace(/\p{M}/gu, '')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '') || 'server';

export function fileName(serverName, date = new Date()) {
  const [day, time] = date.toISOString().slice(0, 19).split('T');
  return `${slugOf(serverName)}_${day}_${time.replaceAll(':', '-')}.tar.gz`;
}

export function createBackups(context) {
  const { db, crypto, google, passwords, dataDir } = context;
  const root = path.join(dataDir, DISK_FOLDER);
  const serverDir = (serverId) => {
    if (!Number.isSafeInteger(serverId) || serverId < 1) throw new Error('Bad server id');
    return path.join(root, String(serverId));
  };
  const filePath = (serverId, backupId) => path.join(serverDir(serverId), `${Number(backupId)}.tar.gz`);

  const jobs = new Map(); // serverId -> job
  let running = 0;
  let closed = false;

  // At app start nothing is running, and half-written files are useless.
  db.prepare(`UPDATE backups SET state = 'failed', error = ?, finished_at = ? WHERE state = 'running' AND "trigger" = 'import'`).run(
    READ_RESTARTED,
    Date.now(),
  );
  const cut = db.prepare(`SELECT id FROM backups WHERE state IN ('queued', 'running') AND "trigger" = 'schedule'`).all();
  db.prepare("UPDATE backups SET state = 'failed', error = ?, finished_at = ? WHERE state IN ('queued', 'running')").run(
    RESTARTED,
    Date.now(),
  );
  // The message goes out after the start.
  for (const { id } of cut) context.mail?.backupEnded(id);
  if (existsSync(root)) {
    for (const entry of readdirSync(root, { withFileTypes: true })) {
      if (!entry.isDirectory() || !/^\d+$/.test(entry.name)) continue;
      const dir = path.join(root, entry.name);
      for (const name of readdirSync(dir)) {
        if (name.endsWith('.part')) unlinkSync(path.join(dir, name));
      }
    }
  }

  // parent: the backup that this one is a part of. part stays 1 when that one is deleted.
  function insert(server, trigger, target, state, { error = null, accountId = null, selection, parent = null } = {}) {
    const now = Date.now();
    // What was asked for, kept so that a failed backup can be tried again.
    const asked = selection ?? savedSettings(db, server.id).selection;
    const { lastInsertRowid } = db
      .prepare(
        `INSERT INTO backups (server_id, "trigger", state, target, file_name, account_id, error, created_at, finished_at, selection,
           parent_id, part)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        server.id,
        trigger,
        state,
        target,
        fileName(server.name, new Date(now)),
        accountId,
        error,
        now,
        state === 'failed' ? now : null,
        asked ? JSON.stringify(asked) : null,
        parent,
        parent ? 1 : 0,
      );
    return Number(lastInsertRowid);
  }

  /** Queues a backup. Never throws: returns { id } and, when it did not start, { error }. */
  function startBackup(serverId, trigger = 'manual', { selection: asked, parent = null } = {}) {
    try {
      if (closed) return { error: 'The app is stopping.' };
      const server = db.prepare('SELECT * FROM servers WHERE id = ?').get(serverId);
      if (!server) return { error: 'This server no longer exists.' };
      const drive = google.connection(server.id);
      const target = drive ? 'drive' : 'disk';
      const refuse = (error) => {
        // A scheduled run that cannot start must leave a trace.
        const id = trigger === 'schedule' ? insert(server, trigger, target, 'failed', { error }) : null;
        if (id) context.mail?.backupEnded(id);
        return { id, error };
      };
      // One job per server: a backup of half-restored data would be worthless.
      if (context.restores?.running(server.id)) {
        return refuse(trigger === 'schedule' ? SKIPPED_RESTORE : RESTORING);
      }
      if (jobs.has(server.id)) return refuse(trigger === 'schedule' ? SKIPPED : BUSY);
      const selection = asked ?? savedSettings(db, server.id).selection;
      if (emptySelection(selection)) return refuse(EMPTY);
      if (drive && drive.state !== 'connected') {
        const error = drive.error ?? DRIVE_ENDED;
        const id = insert(server, trigger, target, 'failed', { error, accountId: drive.account_id, selection, parent });
        context.mail?.backupEnded(id);
        return { id, error };
      }
      const id = insert(server, trigger, target, 'queued', { accountId: drive?.account_id, selection, parent });
      addJob(id, server.id, target, selection);
      // A check of this server would only look at a server in the middle of a backup.
      context.preflight?.drop(server.id);
      pump();
      return { id };
    } catch (error) {
      console.error(`Could not start a backup of server ${serverId}: ${error.message}`);
      return { error: 'The backup could not be started. Check the container log.' };
    }
  }

  /**
   * Tries a failed or partly done backup again: only the missing items, as a part of the first one,
   * or else everything. Returns {id, kind} or {error}; notFound when the server has no such backup.
   */
  function retryBackup(serverId, backupId) {
    const rows = backupRows(db, serverId);
    const backup = rows.find((row) => row.id === backupId);
    if (!backup) return { error: 'This backup no longer exists.', notFound: true };
    const plan = retryPlan(backup, rows, savedSettings(db, serverId).selection, helpersFor(db, serverId));
    if (plan.error) return { error: plan.error };
    if (context.retention.deleting(plan.root.id)) return { error: 'This backup is being deleted.' };
    const parent = plan.kind === 'part' ? plan.root.id : null;
    const result = startBackup(serverId, 'manual', { selection: plan.selection, parent });
    // An older backup has no record of what was asked. From now on it must not move.
    if (parent && result.id) {
      db.prepare('UPDATE backups SET selection = ? WHERE id = ? AND selection IS NULL').run(JSON.stringify(plan.asked), parent);
    }
    return { ...result, kind: plan.kind };
  }

  function addJob(id, serverId, target, selection, { safety = false, sites = {}, logins = [] } = {}) {
    let done;
    const job = {
      id,
      serverId,
      target,
      selection,
      safety,
      // Site databases that a restore places itself: their specs, and logins that are not saved.
      sites,
      logins,
      bytes: 0,
      head: [],
      headBytes: 0,
      // A safety backup does not wait in the queue: its restore runs it.
      started: safety,
      reason: null,
      stop: null,
      done: new Promise((resolve) => (done = resolve)),
    };
    job.settle = done;
    jobs.set(serverId, job);
    return job;
  }

  /**
   * The backup a restore makes first. The restore holds the lock of the server, so nothing else
   * can start. Returns { id }, { nothing: true } or { error }.
   */
  async function safetyBackup(serverId, selection, { sites, logins } = {}) {
    if (closed) return { error: 'The app is stopping.' };
    if (jobs.has(serverId)) return { error: BUSY };
    const server = db.prepare('SELECT * FROM servers WHERE id = ?').get(serverId);
    if (!server) return { error: 'This server no longer exists.' };
    const drive = google.connection(server.id);
    if (drive && drive.state !== 'connected') return { error: drive.error ?? DRIVE_ENDED };
    const target = drive ? 'drive' : 'disk';
    const id = insert(server, 'safety', target, 'queued', { accountId: drive?.account_id, selection });
    const job = addJob(id, server.id, target, selection, { safety: true, sites, logins });
    try {
      await runJob(job);
    } finally {
      if (jobs.get(job.serverId) === job) jobs.delete(job.serverId);
      job.settle();
    }
    if (job.nothing) return { nothing: true };
    if (closed) return { error: RESTARTED };
    const row = db.prepare('SELECT state, error FROM backups WHERE id = ?').get(id);
    return row?.state === 'done' ? { id } : { error: row?.error ?? 'The server was deleted.' };
  }

  function pump() {
    for (const job of jobs.values()) {
      if (running >= MAX_RUNNING || closed) return;
      if (job.started) continue;
      job.started = true;
      running += 1;
      runJob(job)
        .catch((error) => console.error(`Backup ${job.id} stopped: ${error.message}`))
        .finally(() => {
          running -= 1;
          if (jobs.get(job.serverId) === job) jobs.delete(job.serverId);
          job.settle();
          pump();
        });
    }
  }

  function abort(job, reason) {
    if (job.reason) return;
    job.reason = reason;
    job.stop?.();
    if (!job.started) {
      jobs.delete(job.serverId);
      job.settle();
    }
  }

  const check = (job) => {
    if (job.reason) throw new BackupError(job.reason);
  };

  async function runJob(job) {
    const problems = [];
    let size = null;
    let fileId = null;
    let conn = null;
    let timer = null;
    let failure = null;
    let contents = null;
    let manifest = null;
    try {
      db.prepare("UPDATE backups SET state = 'running', started_at = ? WHERE id = ?").run(Date.now(), job.id);
      job.password = passwords.current();
      if (job.password) db.prepare("UPDATE backups SET locked = 1, file_name = file_name || '.age' WHERE id = ?").run(job.id);
      timer = setTimeout(() => abort(job, 'The backup ran longer than 24 hours and was stopped.'), MAX_RUN_MS);
      const server = db.prepare('SELECT * FROM servers WHERE id = ?').get(job.serverId);
      conn = await connect(server, {
        crypto,
        onHostKey: (key) =>
          db.prepare('UPDATE servers SET host_key = ? WHERE id = ? AND host_key IS NULL').run(key, server.id),
      });
      job.stop = () => conn.end();
      check(job);
      const access = await detectSudo(conn, server);
      check(job);
      const marker = newBackupMarker();
      const logins = [
        ...context.logins.forDatabases(server.id, job.selection.databases).filter((login) => !job.sites[login.databaseId]),
        ...job.logins,
      ];
      const command = asRoot(
        access,
        backupScript(job.selection, marker, {
          manifest: describe(job, server),
          safety: job.safety,
          logins: logins.length > 0,
          sites: { ...siteSpecs(db, server.id, job.selection.databases), ...job.sites },
        }),
        sudoPassword(conn),
        loginData(marker, logins),
      );
      if (tooLong(command)) throw new BackupError('The list of folders is too long. Choose fewer or shorter ones.');
      const remote = await stream(conn, command);
      job.stop = () => {
        remote.abort();
        remote.stdout.destroy(new Error('stopped'));
        conn.end();
      };
      const report = readReport(remote.stdout.stderr, marker, problems);
      check(job);

      const finish = async () => {
        const { code } = await remote.exit;
        check(job);
        // A safety backup is whole or it is not there: a partial one could not undo the restore.
        if (job.safety && report.nothing && code === 0) throw new NothingToSave();
        if (job.safety && problems.length) throw new BackupError(problems.splice(0).join(' '));
        if (code !== 0 || !report.complete) {
          if (code === 90 || code === 91) throw new BackupError('Could not make a temporary folder in /var/tmp on the server.');
          throw new BackupError(
            problems.includes('Nothing could be backed up.')
              ? 'Nothing could be backed up.'
              : 'The backup did not finish on the server.',
          );
        }
      };
      const store = job.target === 'drive' ? toDrive : toDisk;
      ({ size, fileId } = await store(job, remote.stdout, finish));
      contents = JSON.stringify(contentsOf(job.selection, report.items));
      manifest = await manifestOf(job);
    } catch (error) {
      if (error instanceof NothingToSave) job.nothing = true;
      else failure = job.reason ?? explain(error);
    } finally {
      clearTimeout(timer);
      conn?.end();
    }
    if (closed) return;
    if (job.nothing) return void db.prepare('DELETE FROM backups WHERE id = ?').run(job.id);
    const state = failure ? 'failed' : problems.length ? 'partial' : 'done';
    db.prepare(
      `UPDATE backups SET state = ?, size = ?, plain_size = ?, drive_file_id = ?, contents = ?, manifest = ?, problems = ?, error = ?,
       finished_at = ? WHERE id = ?`,
    ).run(state, size, job.password && size !== null ? job.bytes : null, fileId, contents, manifest, problems.length ? problems.join('\n') : null, failure, Date.now(), job.id);
    // Only stores a message; it is sent apart from the backup.
    context.mail?.backupEnded(job.id);
    // A part counts only when it makes the first backup whole.
    if (state !== 'done' || job.safety || !context.retention.counts(job.id)) return;
    // Trouble with old backups is no error of this one.
    await context.retention
      .afterBackup(job.serverId)
      .catch((error) => console.error(`Old backups of server ${job.serverId} were not deleted: ${error.message}`));
  }

  /** What the app knows about a backup before it starts. It goes into the archive. */
  function describe(job, server) {
    const info = server.info ? JSON.parse(server.info) : null;
    const { created_at: createdAt, parent_id: parent } = db
      .prepare('SELECT created_at, parent_id FROM backups WHERE id = ?')
      .get(job.id);
    const first = parent && db.prepare('SELECT manifest FROM backups WHERE id = ?').get(parent)?.manifest;
    const partOf = first ? JSON.parse(first).backupId : null;
    const { name, host, port, username } = server;
    // Where each site database belongs, never its login.
    const sites = job.selection.databases
      .filter((id) => id.startsWith(SITE_PREFIX))
      .flatMap((id) => {
        const site = job.sites[id] ?? siteSpec(db, server.id, id);
        if (!site) return [];
        const kind = site.database ? 'typed' : 'wordpress';
        return [{ name: id.slice(SITE_PREFIX.length), folder: site.folder, kind, ...(site.database && { database: site.database }) }];
      });
    return {
      format: 1,
      app: 'server-manager',
      backupId: randomUUID(),
      createdAt: new Date(createdAt).toISOString(),
      server: { name, host, port, username, os: info?.os?.name ?? null, hostname: info?.hostname ?? null },
      ...(job.safety && { safety: true }),
      ...(partOf && { partOf }),
      ...(sites.length && { sites }),
    };
  }

  /** The description as it really is in the archive, as JSON. Null when it cannot be read. */
  async function manifestOf(job) {
    try {
      const { manifest } = await inspectArchive(Readable.from([Buffer.concat(job.head)]), { head: true });
      return manifest && JSON.stringify(manifest);
    } catch {
      return null;
    }
  }

  function explain(error) {
    if (error instanceof BackupError || error instanceof SshError || error instanceof GoogleError) return error.message;
    if (error.code === 'ENOSPC') return DISK_FULL;
    console.error(`A backup failed: ${error.message}`);
    return 'The backup failed. Check the container log.';
  }

  /** The bytes of the remote archive. A broken stream reads as a lost connection. */
  async function* read(job, source) {
    try {
      for await (const chunk of source) {
        job.bytes += chunk.length;
        if (job.headBytes < HEAD_BYTES) {
          job.head.push(chunk);
          job.headBytes += chunk.length;
        }
        yield chunk;
      }
    } catch {
      throw new SshError('The connection to the server was lost before the command finished.', 'lost');
    }
  }

  /** What is stored: the archive, locked when a password is set. Its end comes only after finish(). */
  function stored(job, source, finish) {
    async function* checked() {
      yield* read(job, source);
      await finish();
    }
    return job.password ? encrypt(checked(), job.password) : checked();
  }

  async function toDisk(job, source, finish) {
    const dir = serverDir(job.serverId);
    const part = path.join(dir, `${job.id}.part`);
    let file = null;
    try {
      await mkdir(dir, { recursive: true, mode: 0o700 });
      await chmod(root, 0o700);
      await chmod(dir, 0o700);
      file = await open(part, 'wx', 0o600);
      let size = 0;
      for await (const chunk of stored(job, source, finish)) {
        await file.writeFile(chunk);
        size += chunk.length;
      }
      await file.sync();
      await file.close();
      file = null;
      check(job);
      await rename(part, filePath(job.serverId, job.id));
      return { size, fileId: null };
    } catch (error) {
      await file?.close().catch(() => {});
      await rm(part, { force: true });
      throw error;
    }
  }

  async function toDrive(job, source, finish) {
    const session = await google.startUpload(job.serverId, {
      name: db.prepare('SELECT file_name FROM backups WHERE id = ?').get(job.id).file_name,
      mimeType: job.password ? 'application/octet-stream' : 'application/gzip',
    });
    let pieces = [];
    let held = 0;
    let offset = 0;
    let file = null;
    const md5 = createHash('md5');
    try {
      for await (const chunk of stored(job, source, finish)) {
        md5.update(chunk);
        pieces.push(chunk);
        held += chunk.length;
        // Strictly more than a chunk: the last bytes stay here until the backup is known to be good.
        while (held > CHUNK) {
          const all = Buffer.concat(pieces);
          check(job);
          await google.uploadChunk(session, all.subarray(0, CHUNK), offset, null);
          offset += CHUNK;
          pieces = [all.subarray(CHUNK)];
          held = pieces[0].length;
        }
      }
      const size = offset + held;
      file = await google.uploadChunk(session, Buffer.concat(pieces), offset, size);
      const sum = md5.digest('hex');
      if (!file || Number(file.size) !== size || (file.md5Checksum && file.md5Checksum !== sum)) {
        throw new BackupError('The file in Google Drive does not match what was sent. It was removed. Try again.');
      }
      return { size, fileId: file.id };
    } catch (error) {
      if (file) await google.deleteFile(job.serverId, file.id).catch(() => {});
      else await google.cancelUpload(session);
      throw error;
    }
  }

  /** The stored file of a backup, as it is. */
  async function openRaw(backup) {
    if (backup.target === 'disk') {
      const file = context.backups.filePath(backup.server_id, backup.id);
      try {
        await stat(file);
      } catch {
        throw new MissingError("This backup is no longer on the app's disk.");
      }
      return createReadStream(file);
    }
    const response = await google.downloadFile(google.serverFor(backup), backup.drive_file_id);
    return Readable.fromWeb(response.body);
  }

  /** The .tar.gz of a backup. A locked one is opened with the passwords the app knows. */
  async function openPlain(backup) {
    const raw = await openRaw(backup);
    if (!backup.locked) return raw;
    raw.on('error', () => {});
    try {
      const { body } = await openAge(raw, passwords.all());
      const plain = Readable.from(body, { objectMode: false });
      plain.once('close', () => raw.destroy());
      return plain;
    } catch (error) {
      raw.destroy();
      throw error;
    }
  }

  /** Stops the backup of a server and removes its folder on disk. Files in Drive stay. */
  async function removeServer(serverId) {
    const job = jobs.get(serverId);
    if (job) {
      abort(job, 'The server was deleted.');
      await Promise.race([job.done, new Promise((resolve) => setTimeout(resolve, 5000).unref())]);
    }
    rmSync(serverDir(serverId), { recursive: true, force: true });
  }

  function close() {
    if (closed) return;
    closed = true;
    for (const job of [...jobs.values()]) abort(job, RESTARTED);
  }

  return {
    startBackup,
    retryBackup,
    safetyBackup,
    /** Stops the job of a server, for the restore that runs it. */
    abort: (serverId, reason) => jobs.has(serverId) && abort(jobs.get(serverId), reason),
    removeServer,
    close,
    filePath,
    openRaw,
    openPlain,
    running: (serverId) => jobs.has(serverId),
    /** Bytes read so far, or null when the server has no running job. */
    progress: (serverId) => jobs.get(serverId)?.bytes ?? null,
    wait: (serverId) => jobs.get(serverId)?.done ?? Promise.resolve(),
  };
}
