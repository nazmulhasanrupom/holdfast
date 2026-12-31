// The restore engine: send the archive to the server, check it there, then put it back.
import { AgeError } from './age.js';
import { MissingError, RESTORING, candidatesOf, cleanFolder, readReport, savedSettings } from './backup.js';
import { newBackupMarker } from './backup-script.js';
import { GoogleError } from './google.js';
import { replaceList } from './mysql-users.js';
import { isDatabase, planItems, planRestore } from './restore-plan.js';
import { neverPutBack, retryPlan } from './restore-retry.js';
import {
  PREPARE,
  applyScript,
  isSystemFolder,
  liveScript,
  moveCheckScript,
  parseLive,
  receiveScript,
  removeScript,
  verifyScript,
} from './restore-script.js';
import { cleanLogin, loginData } from './db-logins.js';
import { movableSites, placeSites, valueFiles } from './restore-sites.js';
import { SshError, asRoot, connect, detectSudo, run, stream, sudoPassword, tooLong } from './ssh.js';
import { SITE_PREFIX, cleanSiteDatabase, validFolder } from './sites.js';

const MAX_RUN_MS = 24 * 60 * 60 * 1000;
// Room that must stay free on the server after the archive arrived.
const RESERVE = 100 * 1024 * 1024;

export const BACKUP_RUNNING = 'A backup of this server is running. Wait for it to finish.';
export const NOTHING_TICKED = 'Tick at least one thing to restore.';
const NOT_THIS_RETRY = 'This is not a retry of that restore. Reload the page and try again.';
const RESTARTED = 'The app restarted during this restore. Check the server.';
const UNCHANGED = 'Nothing was changed on the server.';
const APPLY_LOST =
  'The connection was lost while restoring. The restore may have finished or not. Check the server.';

class RestoreError extends Error {}
/** Its message says already that nothing was changed. */
class SafetyError extends RestoreError {}

const dumpOf = ({ name, image }) =>
  `${/mysql|mariadb|percona/i.test(image) ? 'mysql' : 'postgres'}:docker:${name}`;

/** The volumes of a safety backup that no container was running on, so their copy is whole. */
function coldVolumes(backup, volumes) {
  if (backup.trigger !== 'safety' || !backup.manifest) return [];
  const { containers = [] } = JSON.parse(backup.manifest);
  const busy = new Set(containers.filter((c) => c.running).flatMap((c) => c.volumes ?? []));
  return volumes.map((v) => v.name).filter((name) => !busy.has(name));
}

/** What a restore is going to overwrite, as a selection for a backup. A new folder overwrites nothing. */
function overwritten(order, manifest, live) {
  // In a smart restore only these go in place: the old /etc of another machine goes aside.
  const folders =
    order.mode === 'smart'
      ? order.plan.steps.filter((step) => step.kind === 'folders').flatMap((step) => step.folders)
      : order.folders;
  const volumes = new Set(order.volumes.map((volume) => volume.name));
  const databases = new Set(order.databases);
  const runningOn = (volume) => live?.containers.filter((c) => c.running && c.volumes.includes(volume)) ?? [];
  const dumpUsers = (volume) => {
    const users = runningOn(volume).filter((c) => isDatabase(c.image));
    for (const user of users) databases.add(dumpOf(user));
    return users.length > 0;
  };
  // A copy of the files of a running database is worth nothing: it is dumped instead.
  for (const volume of order.cold) if (dumpUsers(volume)) volumes.delete(volume);

  for (const step of order.plan?.steps ?? []) {
    if (step.kind !== 'database' || !step.project) continue;
    const [kind, , ...rest] = step.id.split(':');
    const name = rest.join(':');
    const box =
      live.containers.find((c) => c.project === step.project && c.service === step.service) ??
      live.containers.find((c) => c.name === name);
    if (box) {
      databases.add(`${kind}:docker:${box.name}`);
      continue;
    }
    // The container is not there yet. It will start on the volume it used before and replace its data.
    for (const volume of manifest?.containers?.find((c) => c.name === name)?.volumes ?? []) {
      if (!live.volumes.includes(volume)) continue;
      if (runningOn(volume).length) dumpUsers(volume);
      else volumes.add(volume);
    }
  }
  return {
    folders: [...new Set(folders.flatMap((folder) => [folder.name, folder.path]))],
    volumes: [...volumes],
    databases: [...databases],
  };
}

/**
 * What can be chosen from a backup: {folders:[{name,path}], volumes:[{name,path}], databases:[ids]}.
 * An older backup did not record it, so the saved selection is the best guess.
 */
export function restorableItems(db, backup) {
  if (backup.contents) return { ...JSON.parse(backup.contents), guessed: false };
  const server = db.prepare('SELECT * FROM servers WHERE id = ?').get(backup.server_id);
  const selection = savedSettings(db, server.id).selection ?? { folders: [], volumes: [], databases: [] };
  const found = new Map(candidatesOf(server).volumes.map((v) => [v.name, v.path]));
  return {
    folders: selection.folders.map((name) => ({ name, path: name })),
    // Where the volume was is searched for in the archive; discovery may know it too.
    volumes: selection.volumes.map((name) => ({ name, path: found.get(name) ?? null })),
    databases: selection.databases,
    guessed: true,
  };
}

/** Checks the target of a restore into a new folder. Returns { path } or { error }. */
export function cleanTarget(text) {
  const value = String(text ?? '').trim();
  if (value === '/') return { error: 'Choose a folder that is not a system folder.' };
  const { path, error } = cleanFolder(value);
  if (error) return { error };
  return isSystemFolder(path) ? { error: 'Choose a folder that is not a system folder.' } : { path };
}

/** Checks what the form of a move sent, apart from the database login. Returns {move} or {error}. */
export function cleanMove(sources, { source, folder, login = null } = {}) {
  const site = sources.find((s) => s.name === source);
  if (!site) return { error: 'Choose the site to move.' };
  const target = validFolder(String(folder ?? '').trim());
  if (!target) return { error: 'The target folder must be a full path, such as /home/customer/www/example.com/public_html.' };
  if (isSystemFolder(target)) return { error: 'Choose a folder that is not a system folder.' };
  let typed = null;
  if (login) {
    const place = cleanSiteDatabase({ database: login.database, host: login.host });
    if (place.error) return { error: place.error };
    const checked = cleanLogin(login);
    if (checked.error) return { error: checked.error };
    const { database, host, port, socket } = place.entry;
    typed = { database, host, port, socket, ...checked.login, dbHost: String(login.host ?? '').trim() || 'localhost' };
  }
  return { move: { ...site, folder: target, from: site.folder, login: typed } };
}

export function createRestores(context) {
  const { db, crypto, google, backups } = context;
  const jobs = new Map(); // serverId -> job
  const checks = new Map(); // serverId -> {seq, running, live, error, at, done}
  let checked = 0;
  let closed = false;

  db.prepare("UPDATE restores SET state = 'failed', error = ?, finished_at = ? WHERE state IN ('queued', 'running')").run(
    RESTARTED,
    Date.now(),
  );

  const hostKeyOf = (server) => (key) =>
    db.prepare('UPDATE servers SET host_key = ? WHERE id = ? AND host_key IS NULL').run(key, server.id);

  /** What the server is like now. Reads only. users: {databases, logins} to read user names too. */
  async function readLive(conn, access, { databases = [], logins = [] } = {}) {
    const marker = newBackupMarker();
    const script = liveScript(marker, { databases, logins: logins.length > 0 });
    // A saved login goes on stdin, never into a command line.
    const data = logins.length ? loginData(marker, logins) : '';
    const result = await run(conn, asRoot(access, script, sudoPassword(conn), data), {
      timeoutMs: 120_000,
      maxBytes: 4 * 1024 * 1024,
    });
    const live = parseLive(result.stdout, marker, access, databases);
    if (!live) throw new RestoreError('The server could not be checked. Try again.');
    return live;
  }

  /**
   * Looks at the server in the background, for the plan on the restore page. databases: the MySQL
   * ids of the backup whose user names the page needs.
   */
  function startCheck(serverId, databases = []) {
    const server = db.prepare('SELECT * FROM servers WHERE id = ?').get(serverId);
    if (closed || !server || checks.get(server.id)?.running) return;
    const check = { seq: (checked += 1), running: true, live: null, error: null, databases };
    checks.set(server.id, check);
    check.done = (async () => {
      let conn = null;
      try {
        conn = await connect(server, { crypto, onHostKey: hostKeyOf(server) });
        const logins = context.logins.forDatabases(server.id, databases);
        check.live = await readLive(conn, await detectSudo(conn, server), { databases, logins });
      } catch (error) {
        check.error = closed ? RESTARTED : explain(error);
      } finally {
        conn?.end();
        check.running = false;
        check.at = Date.now();
      }
    })();
  }

  const sharedOf = (server) => Boolean(server?.info && JSON.parse(server.info).shared);

  /** What a retry of this restore does, or the plain reason why there is none. See retryPlan. */
  function retryOf(restoreId) {
    const row = db.prepare('SELECT * FROM restores WHERE id = ?').get(restoreId);
    if (!row) return { error: 'This restore no longer exists.' };
    const rows = db.prepare('SELECT * FROM restores WHERE server_id = ?').all(row.server_id);
    const found = row.backup_id ? db.prepare('SELECT * FROM backups WHERE id = ?').get(row.backup_id) : null;
    const backup = found && !context.retention.deleting(found.id) ? found : null;
    let never = null;
    if (backup && row.mode === 'smart') {
      const server = db.prepare('SELECT * FROM servers WHERE id = ?').get(row.server_id);
      const manifest = backup.manifest ? JSON.parse(backup.manifest) : null;
      never = neverPutBack(restorableItems(db, backup), manifest, sharedOf(server));
    }
    return retryPlan(row, rows, { backup, busy: jobs.has(row.server_id) || backups.running(row.server_id), never });
  }

  /**
   * Never throws: returns { id } or { error }. from is the server that the backup belongs to;
   * only "smart" may put it on another one. retry is the id of a restore to try again: only then
   * does "smart" take a part of the backup.
   */
  function startRestore(serverId, backupId, { items = {}, mode, targetFolder, from = serverId, safety = false, move: asked, retry = null, replaceUsers = [] } = {}) {
    if (closed) return { error: 'The app is stopping.' };
    const server = db.prepare('SELECT * FROM servers WHERE id = ?').get(serverId);
    if (!server) return { error: 'This server no longer exists.' };
    const backup = db
      .prepare("SELECT * FROM backups WHERE id = ? AND server_id = ? AND state IN ('done', 'partial')")
      .get(backupId, mode === 'smart' || mode === 'move' ? from : server.id);
    if (!backup) return { error: 'This backup cannot be restored.' };
    if (context.retention.deleting(backup.id)) return { error: 'This backup is being deleted.' };
    if (jobs.has(server.id)) return { error: RESTORING };
    if (backups.running(server.id)) return { error: BACKUP_RUNNING };
    if (!['inplace', 'folder', 'smart', 'move'].includes(mode)) return { error: 'Choose where to restore to.' };

    let again = null;
    if (retry !== null) {
      again = retryOf(retry);
      if (again.error) return { error: again.error };
      if (again.to !== server.id || again.backup !== backup.id || again.mode !== mode) return { error: NOT_THIS_RETRY };
    }
    const offered = restorableItems(db, backup);
    let move = null;
    if (mode === 'move') {
      const sources = movableSites(backup.manifest ? JSON.parse(backup.manifest) : null, offered);
      const cleaned = cleanMove(sources, asked);
      if (cleaned.error) return { error: cleaned.error };
      move = cleaned.move;
      if (again) {
        if (move.name !== again.move.site || move.folder !== again.move.to) return { error: NOT_THIS_RETRY };
        // What came back is not copied or imported again.
        if (!again.items.folders.length) move.at = null;
        if (!again.items.databases.length) move.database = false;
      }
    }
    const chosen = {};
    if (mode === 'smart' && !again) items = { folders: offered.folders.map((f) => f.name), volumes: offered.volumes.map((v) => v.name), databases: offered.databases };
    for (const [kind, key] of move ? [] : [['folders', 'name'], ['volumes', 'name'], ['databases', null]]) {
      const wanted = new Set(items[kind] ?? []);
      chosen[kind] = offered[kind].filter((item) => wanted.has(key ? item[key] : item));
      if (chosen[kind].length !== wanted.size) {
        return { error: 'An item in the form is not in this backup. Reload the page and try again.' };
      }
      // A smart retry takes only what is left. By hand, any item of that restore may be ticked.
      const allowed = again && (mode === 'smart' ? again.items : again.original)[kind];
      if (allowed && ![...wanted].every((item) => allowed.includes(item))) return { error: NOT_THIS_RETRY };
    }
    if (move) {
      chosen.folders = move.at ? [{ name: move.at, path: move.at }] : [];
      chosen.volumes = [];
      chosen.databases = move.database ? [`${SITE_PREFIX}${move.name}`] : [];
    } else if (!(chosen.folders.length + chosen.volumes.length + chosen.databases.length)) return { error: NOTHING_TICKED };
    // Database users on the server that the person ticked: only ones that this backup holds. A
    // tick for a database that is not restored means nothing.
    const ticked = Array.isArray(replaceUsers) ? replaceUsers.filter((u) => chosen.databases.includes(u?.database)) : replaceUsers;
    const replaced = replaceList(backup.manifest ? JSON.parse(backup.manifest) : null, chosen.databases, ticked);
    if (!replaced) return { error: 'An item in the form is not in this backup. Reload the page and try again.' };
    let target = move?.folder ?? null;
    if (mode === 'folder') {
      const { path, error } = cleanTarget(targetFolder);
      if (error) return { error };
      target = path;
    }

    const never =
      mode === 'smart' && !again
        ? neverPutBack(offered, backup.manifest ? JSON.parse(backup.manifest) : null, sharedOf(server))
        : null;
    const id = Number(
      db
        .prepare(
          `INSERT INTO restores (server_id, backup_id, backup_name, mode, target_folder, items, state, created_at, finished, retry_of)
           VALUES (?, ?, ?, ?, ?, ?, 'queued', ?, ?, ?)`,
        )
        .run(
          server.id,
          backup.id,
          backup.file_name,
          // A move is kept as 'inplace' with a target folder.
          move ? 'inplace' : mode,
          target,
          JSON.stringify({
            ...chosen,
            ...(never && { never }),
            // Names only, so that it can be seen later.
            ...(replaced.length && { replaceUsers: replaced }),
            // Not the password: a retry asks for it again.
            ...(move && {
              move: {
                site: move.name,
                from: move.from,
                to: move.folder,
                database: move.login?.database ?? null,
                host: move.login?.dbHost ?? null,
                username: move.login?.username ?? null,
              },
            }),
          }),
          Date.now(),
          JSON.stringify({ folders: [], volumes: [], databases: [] }),
          again?.root ?? null,
        ).lastInsertRowid,
    );
    let done;
    const job = {
      id,
      serverId: server.id,
      bytes: 0,
      phase: mode === 'smart' || move ? 'check' : safety && mode === 'inplace' ? 'safety' : 'send',
      step: null,
      steps: [],
      reason: null,
      stop: null,
      done: new Promise((resolve) => (done = resolve)),
    };
    jobs.set(server.id, job);
    context.preflight?.drop(server.id);
    runJob(job, server, backup, { mode, target, safety: safety && mode !== 'folder', move, replaceUsers: replaced, ...chosen })
      .catch((error) => console.error(`Restore ${id} stopped: ${error.message}`))
      .finally(() => {
        if (jobs.get(job.serverId) === job) jobs.delete(job.serverId);
        done();
      });
    return { id };
  }

  const check = (job) => {
    if (job.reason) throw new RestoreError(job.reason);
  };

  function abort(job, reason) {
    if (job.reason) return;
    job.reason = reason;
    job.stop?.();
  }

  /** Runs a script and returns its report and exit code. */
  async function report(job, conn, command, problems, keep, done) {
    const step = (text) => {
      job.step = text;
      job.steps.push(text);
    };
    const marker = newBackupMarker();
    const remote = await stream(conn, command(marker));
    if (keep) job.stop = () => remote.abort();
    const result = readReport(remote.stdout.stderr, marker, problems, { step, done });
    remote.stdout.resume();
    const { code } = await remote.exit;
    return { ...result, code };
  }

  /** Writes the source into the stdin of the receive script, no faster than it is taken. */
  async function send(job, conn, dir, size, source) {
    const remote = await stream(conn, receiveScript(dir, size), { keepStdin: true });
    const channel = remote.stdin;
    let wake = null;
    let ended = false;
    const resume = () => wake?.();
    const over = () => {
      ended = true;
      resume();
      // Nothing more will be taken, so a download must not go on.
      source.destroy();
    };
    channel.on('drain', resume);
    remote.exit.then(over, over);
    channel.resume();
    job.stop = () => {
      source.destroy(new Error('stopped'));
      channel.end();
      over();
    };
    try {
      for await (const chunk of source) {
        if (ended || job.reason) break;
        job.bytes += chunk.length;
        if (!channel.write(chunk)) {
          await new Promise((resolve) => {
            wake = resolve;
            if (ended) resolve();
          });
          wake = null;
        }
      }
    } catch (error) {
      if (job.reason) {
        channel.end();
        throw new RestoreError(job.reason);
      }
      // When the server side ended first, its own answer below says why.
      if (!ended) {
        channel.end();
        if (error instanceof GoogleError || error instanceof AgeError) throw error;
        throw new RestoreError('The backup could not be read completely. Try again.');
      }
    }
    channel.end();
    const { code } = await remote.exit;
    check(job);
    if (code !== 0) {
      throw new RestoreError(
        job.bytes === size
          ? 'The backup could not be written on the server.'
          : 'The backup did not arrive whole on the server.',
      );
    }
  }

  async function removeTemp(conn, server, access, dir) {
    const attempt = async (on) => (await run(on, asRoot(access, removeScript(dir), sudoPassword(on)))).code === 0;
    try {
      if (await attempt(conn)) return true;
    } catch {
      // The connection is gone: try a new one.
    }
    if (closed) return false;
    let again = null;
    try {
      again = await connect(server, { crypto });
      return await attempt(again);
    } catch {
      return false;
    } finally {
      again?.end();
    }
  }

  /** A temporary folder on the server, with room for size bytes. */
  async function makeTemp(conn) {
    const prepared = await run(conn, PREPARE);
    const [made, free] = prepared.stdout.trim().split('\n');
    if (prepared.code !== 0 || !made) throw new RestoreError('Could not make a temporary folder in /var/tmp on the server.');
    return { made, free: Number(free) };
  }

  /** What a script of a move reads on stdin: only a typed login. */
  const moveData = ({ name, login }) => (marker) =>
    login
      ? loginData(marker, [{ databaseId: `${SITE_PREFIX}${name}`, ...login }], valueFiles(login))
      : '';

  /** Looks at the target of a move before anything else happens. */
  async function checkMove(job, server, conn, access, move, problems) {
    const { made } = await makeTemp(conn);
    const data = moveData(job.move);
    const checked = await report(
      job,
      conn,
      (marker) =>
        asRoot(access, moveCheckScript(made, move, marker, { logins: Boolean(job.move.login) }), sudoPassword(conn), data(marker)),
      problems,
      true,
    );
    check(job);
    if (checked.refused) throw new RestoreError(checked.refused.replace(/ Nothing was changed on the server\.$/, ''));
    if (!checked.complete) {
      await removeTemp(conn, server, access, made);
      throw new RestoreError('The target could not be checked on the server.');
    }
  }

  /** Saves what will be overwritten, and keeps the restore from going on when that fails. */
  async function saveFirst(job, server, selection, notes, extra) {
    job.phase = 'safety';
    job.stop = () => backups.abort(server.id, job.reason);
    const empty = !(selection.folders.length + selection.volumes.length + selection.databases.length);
    const saved = empty ? { nothing: true } : await backups.safetyBackup(server.id, selection, extra);
    check(job);
    // What a restore imports over must be in it, or there is no way back.
    const wanted = selection.databases.filter((id) => id.startsWith(SITE_PREFIX));
    if (!saved.error && wanted.length) {
      const row = saved.id && db.prepare('SELECT contents FROM backups WHERE id = ?').get(saved.id);
      const held = row?.contents ? JSON.parse(row.contents).databases : [];
      if (!wanted.every((id) => held.includes(id))) {
        saved.error = 'The database of a site could not be saved. Is mysqldump on the server?';
      }
    }
    if (saved.error) {
      throw new SafetyError(
        `The safety backup did not work, so nothing was restored: ${saved.error.replace(/\.$/, '')}. You can untick it and try again.`,
      );
    }
    if (saved.nothing) return void notes.push('Nothing to save first.');
    db.prepare('UPDATE restores SET safety_backup_id = ? WHERE id = ?').run(saved.id, job.id);
    await context.retention
      .afterSafety(server.id)
      .catch((error) => console.error(`Old safety backups of server ${server.id} were not deleted: ${error.message}`));
    check(job);
  }

  /** Stores each item that came back whole at once, so it is known when the restore is cut off. */
  function keeper(job, { folders, volumes, databases }) {
    const lists = { f: ['folders', folders.map((f) => f.name)], v: ['volumes', volumes.map((v) => v.name)], d: ['databases', databases] };
    const finished = { folders: [], volumes: [], databases: [] };
    return (kind, index) => {
      const [key, names] = lists[kind];
      if (closed || index >= names.length || finished[key].includes(names[index])) return;
      finished[key].push(names[index]);
      db.prepare('UPDATE restores SET finished = ? WHERE id = ?').run(JSON.stringify(finished), job.id);
    };
  }

  async function runJob(job, server, backup, order) {
    const problems = [];
    const notes = [];
    let conn = null;
    let source = null;
    let access = null;
    let dir = null;
    let timer = null;
    let failure = null;
    let state = 'failed';
    const { safety } = order;
    try {
      db.prepare("UPDATE restores SET state = 'running', started_at = ? WHERE id = ?").run(Date.now(), job.id);
      timer = setTimeout(() => abort(job, 'The restore ran longer than 24 hours and was stopped.'), MAX_RUN_MS);
      timer.unref();
      conn = await connect(server, { crypto, onHostKey: hostKeyOf(server) });
      job.stop = () => conn.end();
      check(job);
      access = await detectSudo(conn, server);
      check(job);
      const shared = Boolean(server.info && JSON.parse(server.info).shared);
      let live = null;
      const manifest = backup.manifest ? JSON.parse(backup.manifest) : null;
      if (order.mode === 'smart' || (safety && coldVolumes(backup, order.volumes).length)) {
        live = await readLive(conn, access);
        check(job);
      }
      if (order.mode === 'smart') {
        const stamp = `${new Date().toISOString().slice(0, 19).replace('T', '-').replaceAll(':', '')}-${job.id}`;
        const plan = planRestore(manifest, order, live, { side: `/var/restore-${stamp}`, shared });
        problems.push(...plan.problems);
        notes.push(...plan.warnings, ...plan.notes);
        order = { mode: 'smart', safety, plan, stamp, replaceUsers: order.replaceUsers, ...planItems(plan) };
        if (!(order.folders.length + order.volumes.length + order.databases.length)) {
          throw new RestoreError(['Nothing can be restored on this server.', ...plan.warnings].join(' '));
        }
      }
      order.cold = coldVolumes(backup, order.volumes);
      // Where each site database goes, and what the safety backup needs to know of it.
      let extra;
      let logins = [];
      if (order.mode === 'move') {
        const { name, at, folder, login, database } = order.move;
        const databaseId = `${SITE_PREFIX}${name}`;
        job.move = { name, login };
        order.move = { name, at, folder, database: login?.database ?? null, shared, hasDatabase: database };
        job.phase = 'check';
        await checkMove(job, server, conn, access, order.move, problems);
        extra = {
          sites: { [databaseId]: { folder, database: login?.database ?? null } },
          logins: login ? [{ databaseId, ...login }] : [],
        };
      } else if (order.mode !== 'folder') {
        const placed = placeSites(db, context.logins, server.id, manifest, order.databases);
        if (placed.error) throw new RestoreError(placed.error);
        order.sites = placed.sites;
        logins = placed.sites.flatMap((site) => site.login ?? []);
        extra = {
          sites: Object.fromEntries(
            placed.sites.map(({ id, folder, database, login }) => [
              id,
              { folder, database, host: login?.host, port: login?.port, socket: login?.socket },
            ]),
          ),
          logins,
        };
      }
      // Checked before the safety backup and the upload: a script that the server cannot run
      // would stop the restore halfway.
      order.login = server.username;
      // The longest folder that PREPARE can make, or near it.
      const place = `/${'x'.repeat(200)}/.server-manager.xxxxxxxx`;
      const marker = newBackupMarker();
      const scripts = [
        verifyScript(place, 1, order, marker),
        applyScript(place, { ...order, safety, logins: true }, marker),
      ];
      if (scripts.some((script) => tooLong(asRoot(access, script, sudoPassword(conn))))) {
        throw new RestoreError('There are too many or too long folders for one restore. Restore them by hand, a part at a time.');
      }
      if (safety) {
        // It can take long, and it uses a connection of its own.
        conn.end();
        // A move overwrites the target, not the place that the backup was made from.
        const selection =
          order.mode === 'move'
            ? { folders: order.folders.length ? [order.move.folder] : [], volumes: [], databases: order.databases }
            : overwritten(order, manifest, live);
        await saveFirst(job, server, selection, notes, extra);
        conn = await connect(server, { crypto });
        job.stop = () => conn.end();
        check(job);
      }
      job.phase = 'send';
      source = await backups.openPlain(backup);
      const size = backup.locked ? backup.plain_size : backup.size;
      // Until it is read, a failing source must not crash the app.
      source.on('error', () => {});
      check(job);

      const { made, free } = await makeTemp(conn);
      dir = made;
      check(job);
      if (free * 1024 < size + RESERVE) {
        const need = Math.ceil((size + RESERVE) / 1024 / 1024);
        throw new RestoreError(`There is not enough free space in /var/tmp on the server. ${need} MB are needed.`);
      }
      await send(job, conn, dir, size, source);

      const verified = await report(
        job,
        conn,
        (marker) => verifyScript(dir, size, order, marker),
        problems,
        true,
      );
      check(job);
      if (verified.refused) throw new RestoreError(verified.refused);
      if (!verified.complete) throw new RestoreError('The backup could not be checked on the server.');

      // From here on the script runs to its end by itself, and removes the folder.
      job.phase = 'apply';
      job.stop = () => conn.end();
      let applied;
      const saved = ['folder', 'move'].includes(order.mode)
        ? []
        : [...context.logins.forDatabases(server.id, order.databases.filter((id) => !id.startsWith(SITE_PREFIX))), ...logins];
      const data = order.mode === 'move' ? moveData(job.move) : (marker) => loginData(marker, saved);
      try {
        applied = await report(
          job,
          conn,
          (marker) =>
            asRoot(
              access,
              applyScript(dir, { ...order, safety, logins: saved.length > 0 || Boolean(job.move?.login) }, marker),
              sudoPassword(conn),
              data(marker),
            ),
          problems,
          false,
          keeper(job, order),
        );
      } catch (error) {
        if (!(error instanceof SshError)) throw error;
        throw new RestoreError(APPLY_LOST);
      }
      notes.push(...applied.notes);
      if (applied.refused) {
        failure = applied.refused;
      } else if (!applied.complete) {
        const why = job.reason ? `${job.reason} Check the server.` : 'The restore did not finish on the server. Check the server.';
        failure = why + soFar(job, order);
      } else if (applied.nothing) {
        failure = 'Nothing was restored.';
      } else {
        state = problems.length ? 'partial' : 'done';
        if (order.mode === 'move') {
          notes.push(
            'The address of the site did not change. Point the domain to the new place, or change the address inside WordPress by hand.',
          );
          if (job.move.login) {
            notes.push('The login you typed is not saved. To undo the database later, wp-config.php or a login added by hand is used.');
          }
        }
      }
    } catch (error) {
      const why = job.reason ?? explain(error);
      if (job.phase === 'apply') {
        failure = (job.reason ? `${job.reason} Check the server.` : why) + soFar(job, order);
      } else {
        failure = error instanceof SafetyError && !job.reason ? why : `${why} ${UNCHANGED}`;
        if (dir && !(await removeTemp(conn, server, access, dir))) {
          failure += ` A temporary folder may be left on the server: ${dir}`;
        }
      }
    } finally {
      clearTimeout(timer);
      source?.destroy();
      conn?.end();
    }
    if (closed) return;
    db.prepare('UPDATE restores SET state = ?, problems = ?, notes = ?, error = ?, finished_at = ? WHERE id = ?').run(
      state,
      problems.length ? problems.join('\n') : null,
      notes.length ? notes.join('\n') : null,
      failure,
      Date.now(),
      job.id,
    );
  }

  /** What a restore of sites had begun when it was cut off. */
  function soFar(job, order) {
    if (!order.move && !order.sites?.length) return '';
    const done = job.steps.length ? ` Begun until then: ${job.steps.join(' ')}` : ' No step was reported yet.';
    return `${done} The restore goes on by itself on the server, so wait a few minutes before you check the site.`;
  }

  function explain(error) {
    const known = [RestoreError, SshError, GoogleError, AgeError, MissingError];
    if (known.some((kind) => error instanceof kind)) return error.message;
    console.error(`A restore failed: ${error.message}`);
    return 'The restore failed. Check the container log.';
  }

  /** Stops a restore that is still sending. One that is applying goes on by itself on the server. */
  async function removeServer(serverId) {
    checks.delete(serverId);
    const job = jobs.get(serverId);
    if (!job) return;
    abort(job, 'The server was deleted.');
    await Promise.race([job.done, new Promise((resolve) => setTimeout(resolve, 5000).unref())]);
  }

  function close() {
    if (closed) return;
    closed = true;
    for (const job of [...jobs.values()]) abort(job, RESTARTED);
  }

  return {
    startRestore,
    retryOf,
    startCheck,
    /** {seq, running, live, error, at, done, databases} of the last look at this server, or null. */
    checkOf: (serverId) => checks.get(serverId) ?? null,
    removeServer,
    close,
    running: (serverId) => jobs.has(serverId),
    /** {phase: 'check' | 'safety' | 'send' | 'apply', step, bytes}, or null when the server has no restore. */
    progress: (serverId) => {
      const job = jobs.get(serverId);
      return job ? { phase: job.phase, step: job.step, bytes: job.bytes } : null;
    },
    wait: (serverId) => jobs.get(serverId)?.done ?? Promise.resolve(),
  };
}
