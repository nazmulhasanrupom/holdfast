import { stat } from 'node:fs/promises';
import { pipeline } from 'node:stream/promises';
import { Router } from 'express';
import { AgeError } from '../age.js';
import { field } from '../auth.js';
import {
  MissingError,
  backupRows,
  candidatesOf,
  checkSelection,
  emptySelection,
  saveSelection,
  savedSettings,
} from '../backup.js';
import { FOLDERS } from '../discovery.js';
import { GoogleError } from '../google.js';
import {
  SITE_PREFIX,
  cleanSiteDatabase,
  placeSite,
  removeSiteDatabase,
  saveFoundSites,
  saveSiteDatabase,
  siteRows,
} from '../sites.js';
import { databaseLabel } from '../preflight.js';
import { checkRetention, retentionOf, saveRetention } from '../retention.js';
import { helpersOf } from '../db-image.js';
import { openProblems, partsOf, retryPlan, rootOf, unitState } from '../retry.js';
import { FREQUENCIES, WEEKDAYS, checkSchedule } from '../scheduler.js';
import { STATUS, findServer, size } from './servers.js';

const STATES = {
  queued: { style: 'status-busy', label: 'Waiting' },
  running: { style: 'status-busy', label: 'Running' },
  done: { style: 'status-ok', label: 'Done' },
  partial: { style: 'status-error', label: 'Partly done' },
  failed: { style: 'status-error', label: 'Failed' },
};

export const bytes = (value) => (value < 1024 ? `${value} bytes` : size(value / 1024));

/** The checkboxes and the typed folders, for a selection or for none saved yet. */
function choices(candidates, selection) {
  // tick is false for what is not ticked while nothing is saved yet, on shared hosting.
  const ticked = (list, id, found) => (selection ? list.includes(id) : found.tick !== false);
  const found = new Set(candidates.folders.map((f) => f.path));
  const folders = candidates.folders.map((f) => ({
    value: f.path,
    label: f.path,
    note: f.sizeKb === null ? '' : size(f.sizeKb),
    checked: ticked(selection?.folders, f.path, f),
  }));
  const volumes = candidates.volumes.map((v) => ({
    value: v.name,
    label: v.name,
    note: '',
    checked: ticked(selection?.volumes, v.name, v),
  }));
  const databases = candidates.databases.map((d) => ({
    value: d.id,
    label: databaseLabel(d),
    note: '',
    checked: ticked(selection?.databases, d.id, d),
  }));
  const typed = [];
  const lost = (value, label = value) => ({ value, label, note: 'not found', checked: true });
  for (const folder of selection?.folders ?? []) {
    if (found.has(folder)) continue;
    if (FOLDERS.includes(folder)) folders.push(lost(folder));
    else typed.push(folder);
  }
  for (const name of selection?.volumes ?? []) {
    if (!volumes.some((v) => v.value === name)) volumes.push(lost(name));
  }
  for (const id of selection?.databases ?? []) {
    if (databases.some((d) => d.value === id)) continue;
    const [kind, where, container] = id.split(':');
    databases.push(lost(id, databaseLabel({ kind, where, container })));
  }
  return { folders, volumes, databases, more: typed.join('\n') };
}

const itemLabels = ({ folders = [], volumes = [], databases = [] }) => [
  ...folders,
  ...volumes.map((name) => `volume ${name}`),
  ...databases.map((id) => {
    const [kind, where, ...rest] = id.split(':');
    return databaseLabel({ kind, where, container: rest.join(':') });
  }),
];

/** What the archive of a backup holds, in words. */
export function holds(row) {
  const { folders = [], volumes = [], databases = [] } = row.contents ? JSON.parse(row.contents) : {};
  return itemLabels({ folders: folders.map((f) => f.name), volumes: volumes.map((v) => v.name), databases }).join(', ');
}

/**
 * What the list says about one backup and Retry. rows: all backups of the server.
 * Returns {retry, parts, done, problems, first, orphan}.
 */
function retryView(row, rows, saved, helpers) {
  const view = { retry: null, parts: [], done: 0, idle: [], problems: row.problems?.split('\n') ?? [], first: null, orphan: false };
  if (row.part) {
    view.first = rootOf(row, rows);
    view.orphan = !view.first;
  } else {
    const parts = partsOf(row, rows);
    const { data, complete, idle } = unitState(row, parts, undefined, helpers);
    view.parts = data.map((part) => ({ ...part, holds: holds(part) }));
    if (complete) {
      view.done = 1 + data.length;
      view.idle = idle;
    }
    // What a part fetched is no problem of the first one any more.
    if (data.length || complete) view.problems = openProblems([row], [row, ...data], helpers);
  }
  if (row.state !== 'failed' && row.state !== 'partial') return view;
  const plan = retryPlan(row, rows, saved, helpers);
  if (!plan.error) {
    view.retry =
      plan.kind === 'part'
        ? { label: 'Retry missing part', fetch: itemLabels(plan.selection).join(', ') }
        : { label: 'Retry whole backup', fetch: '' };
  }
  return view;
}

export const list = (value) => [value ?? []].flat().map(String);

export function backupsRoutes(context) {
  const { db, google, backups, restores, scheduler, imports, logins, preflight } = context;
  const router = Router();

  const withServer = (handler) => (req, res, next) => {
    const server = findServer(db, req.params.id);
    return server ? handler(req, res, server, next) : next();
  };

  const rows = (serverId) =>
    db.prepare('SELECT * FROM backups WHERE server_id = ? ORDER BY id DESC LIMIT 50').all(serverId);

  /** What the page polls: state changes reload it, text is replaced in place. */
  function pollState(serverId) {
    const active = db
      .prepare("SELECT id, state, \"trigger\" FROM backups WHERE server_id = ? AND state IN ('queued', 'running') ORDER BY id")
      .all(serverId);
    const restoring = db
      .prepare("SELECT id, state FROM restores WHERE server_id = ? AND state IN ('queued', 'running') ORDER BY id")
      .all(serverId);
    const state = [
      ...active.map((row) => `${row.id}:${row.state}`),
      ...restoring.map((row) => `r${row.id}:${row.state}`),
    ].join(',');
    // Only one job runs per server, so one text is enough.
    let text = '';
    if (restoring.length) {
      const progress = restores.progress(serverId);
      if (progress?.phase === 'apply') text = progress.step ?? 'Putting the data back…';
      else if (progress?.phase === 'safety') text = `Making a safety backup… ${bytes(backups.progress(serverId) ?? 0)}`;
      else text = progress?.phase === 'check' ? 'Checking the server…' : `${bytes(progress?.bytes ?? 0)} sent`;
    } else if (active.some((row) => row.trigger === 'import')) {
      text = 'Reading the file…';
    } else if (state) {
      const running = active.some((row) => row.state === 'running');
      text = running ? `${bytes(backups.progress(serverId) ?? 0)} so far` : 'Waiting for its turn';
    }
    return { state, text, restoring: restoring.length > 0 };
  }

  function page(res, status, server, { error = null, form = null, scheduleForm = null, keepForm = null, loginForm = null, siteForm = null } = {}) {
    const candidates = candidatesOf(server, db);
    const { selection, schedule } = savedSettings(db, server.id);
    const info = server.info ? JSON.parse(server.info) : null;
    const what = choices(candidates, selection);
    const shown = rows(server.id);
    const all = backupRows(db, server.id);
    if (form) {
      for (const [key, values] of [['folders', form.folders], ['volumes', form.volumes], ['databases', form.databases]]) {
        for (const choice of what[key]) choice.checked = values.includes(choice.value);
      }
      what.more = form.more;
    }
    res.status(status).render('servers/backups', {
      title: server.name,
      server,
      tab: 'backups',
      status: STATUS[server.info_state],
      drive: google.connection(server.id) ?? null,
      error,
      what,
      unread: !info,
      noRoot: info?.access === 'none',
      shared: Boolean(info?.shared),
      // Information from before Holdfast looked for sites.
      oldInfo: info?.access === 'none' && !info.siteFolders,
      systemTicked: info?.shared ? what.folders.filter((f) => f.checked && FOLDERS.includes(f.value)).map((f) => f.value) : [],
      typedSites: siteRows(db, server.id)
        .filter((row) => row.db_name)
        .map((row) => ({ ...row, label: databaseLabel({ kind: 'mysql', where: 'site', container: row.database_id.slice(SITE_PREFIX.length) }) })),
      siteForm,
      schedule: scheduleForm ?? schedule ?? { enabled: false, frequency: 'daily', weekday: 1, day: 1, time: '03:00', timezone: '' },
      next: scheduler.next(server.id),
      keep: keepForm ?? retentionOf(db, server.id),
      frequencies: FREQUENCIES,
      weekdays: WEEKDAYS,
      backups: shown,
      retries: new Map(
        shown.map((row) => [row.id, retryView(all.find((other) => other.id === row.id), all, selection, helpersOf(server.info))]),
      ),
      partOfAnother: (row) => Boolean(row.trigger === 'import' && row.manifest && JSON.parse(row.manifest).partOf),
      states: STATES,
      poll: pollState(server.id),
      check: preflight.state(server.id),
      saved: new Map(logins.list(server.id).map((login) => [login.databaseId, login.username])),
      loginForm,
      older: imports.olderOf(server.id),
      restores: restoreRows(server.id),
      bytes,
    });
  }

  /** The last restores, each with its Retry: {href, done, reason}. */
  function restoreRows(serverId) {
    const shown = db.prepare('SELECT * FROM restores WHERE server_id = ? ORDER BY id DESC LIMIT 10').all(serverId);
    return shown.map((row) => {
      if (row.state !== 'failed' && row.state !== 'partial') return { ...row, retry: {} };
      const plan = restores.retryOf(row.id);
      const retry = plan.error
        ? // Only the first restore says that a later one got everything back.
          { done: Boolean(plan.done) && !row.retry_of, reason: plan.show ? plan.error : null }
        : { href: `/servers/${plan.from}/backups/${plan.backup}/restore?retry=${row.id}` };
      return { ...row, retry };
    });
  }

  const back = (res, server) => res.redirect(303, `/servers/${server.id}/backups`);

  router.get(
    '/servers/:id/backups',
    withServer((req, res, server) => {
      preflight.auto(server.id);
      page(res, 200, server);
    }),
  );

  router.get(
    '/servers/:id/backups/check/state',
    withServer((req, res, server) => {
      const { seq, running } = preflight.state(server.id);
      res.json({ state: `${seq}:${running ? 1 : 0}` });
    }),
  );

  router.post(
    '/servers/:id/backups/check',
    withServer((req, res, server) => {
      const { error } = preflight.start(server.id);
      if (error) res.flash('error', error);
      back(res, server);
    }),
  );

  /** The database that a login form names, when this server has it or it is saved to be backed up. */
  const knownDatabase = (server, value) => {
    const known = [
      ...candidatesOf(server, db).databases.map((d) => d.id),
      ...(savedSettings(db, server.id).selection?.databases ?? []),
    ];
    return known.includes(value) ? value : null;
  };
  const UNKNOWN_DATABASE = 'This database is not known. Reload the page and try again.';

  router.post(
    '/servers/:id/backups/login',
    withServer(async (req, res, server) => {
      const databaseId = knownDatabase(server, field(req, 'database'));
      if (!databaseId) return page(res, 400, server, { error: UNKNOWN_DATABASE });
      const entered = { username: field(req, 'username'), password: field(req, 'password') };
      const refuse = (error) =>
        page(res, 400, server, { error, loginForm: { databaseId, username: entered.username } });
      const tested = await preflight.testLogin(server, databaseId, entered);
      if (tested.error) return refuse(tested.error);
      // The server may have been deleted while the database answered.
      if (!findServer(db, server.id)) return res.redirect(303, '/servers');
      const { error } = logins.save(server.id, databaseId, entered);
      if (error) return refuse(error);
      preflight.start(server.id, { changed: true });
      res.flash('success', 'The login works. It is saved.');
      back(res, server);
    }),
  );

  router.post(
    '/servers/:id/backups/login/remove',
    withServer((req, res, server) => {
      const databaseId = knownDatabase(server, field(req, 'database'));
      if (!databaseId) return page(res, 400, server, { error: UNKNOWN_DATABASE });
      logins.remove(server.id, databaseId);
      preflight.start(server.id, { changed: true });
      res.flash('success', 'The login is removed.');
      back(res, server);
    }),
  );

  router.post(
    '/servers/:id/backups/database',
    withServer(async (req, res, server) => {
      const entered = {
        folder: field(req, 'folder'),
        database: field(req, 'database'),
        host: field(req, 'host'),
        username: field(req, 'username'),
      };
      // The password is never put back into the page.
      const refuse = (error) => page(res, 400, server, { error, siteForm: entered });
      const { entry, error } = cleanSiteDatabase(entered);
      if (error) return refuse(error);
      const found = server.info ? (JSON.parse(server.info).siteFolders ?? []) : [];
      const { databaseId, folder } = placeSite(db, server.id, found, entry);
      const login = { username: entered.username, password: field(req, 'password') };
      const tested = await preflight.testLogin(server, databaseId, login, { ...entry, folder });
      if (tested.error) return refuse(tested.error);
      // The server may have been deleted while the database answered.
      if (!findServer(db, server.id)) return res.redirect(303, '/servers');
      const saved = logins.save(server.id, databaseId, login);
      if (saved.error) return refuse(saved.error);
      saveSiteDatabase(db, server.id, databaseId, { ...entry, folder });
      // Adding it by hand is asking for it to be backed up.
      const { selection } = savedSettings(db, server.id);
      if (selection && !selection.databases.includes(databaseId)) {
        saveSelection(db, server.id, { ...selection, databases: [...selection.databases, databaseId] });
      }
      preflight.start(server.id, { changed: true });
      res.flash('success', 'The login works. The database is added.');
      back(res, server);
    }),
  );

  router.post(
    '/servers/:id/backups/database/remove',
    withServer((req, res, server) => {
      const databaseId = field(req, 'database');
      if (!siteRows(db, server.id).some((row) => row.db_name && row.database_id === databaseId)) {
        return page(res, 400, server, { error: UNKNOWN_DATABASE });
      }
      logins.remove(server.id, databaseId);
      removeSiteDatabase(db, server.id, databaseId);
      const found = server.info ? (JSON.parse(server.info).siteFolders ?? []) : [];
      const wordpress = found.filter((site) => site.wordpress && `${SITE_PREFIX}${site.name}` === databaseId);
      // A WordPress site goes back to the login in wp-config.php. Another one leaves the selection.
      saveFoundSites(db, server.id, wordpress);
      const { selection } = savedSettings(db, server.id);
      if (!wordpress.length && selection?.databases.includes(databaseId)) {
        saveSelection(db, server.id, { ...selection, databases: selection.databases.filter((id) => id !== databaseId) });
      }
      preflight.start(server.id, { changed: true });
      res.flash('success', 'The database is removed.');
      back(res, server);
    }),
  );

  router.get('/servers/:id/backups/state', withServer((req, res, server) => res.json(pollState(server.id))));

  router.get(
    '/servers/:id/backups/older/state',
    withServer((req, res, server) => {
      const older = imports.olderOf(server.id);
      res.json({ state: older ? `${older.seq}:${older.running ? 1 : 0}` : '', text: '' });
    }),
  );

  router.post(
    '/servers/:id/backups/older/search',
    withServer((req, res, server) => {
      imports.findOlder(server.id);
      back(res, server);
    }),
  );

  router.post(
    '/servers/:id/backups/older/unlock',
    withServer(async (req, res, server) => {
      const { error } = await imports.unlockOlder(server.id, String(req.body?.password ?? ''));
      if (error) res.flash('error', error);
      else res.flash('success', 'The password is right. It is kept for these backups.');
      back(res, server);
    }),
  );

  router.post(
    '/servers/:id/backups/older/restore',
    withServer((req, res, server) => {
      const result = imports.add(String(req.body?.key ?? ''), String(server.id));
      if (result.error) {
        res.flash('error', result.error);
        return back(res, server);
      }
      // A backup without a description is read completely first.
      if (result.state !== 'done') return back(res, server);
      res.redirect(303, `/servers/${server.id}/backups/${result.id}/restore?check=1`);
    }),
  );

  router.post(
    '/servers/:id/backups/selection',
    withServer((req, res, server) => {
      const body = req.body ?? {};
      const more = String(body.more ?? '');
      const typed = more
        .split('\n')
        .map((line) => line.trim())
        .filter(Boolean);
      const form = {
        folders: list(body.folder),
        volumes: list(body.volume),
        databases: list(body.database),
        more,
      };
      const { selection, error } = checkSelection(
        { ...form, folders: [...form.folders, ...typed] },
        candidatesOf(server, db),
        savedSettings(db, server.id).selection,
      );
      if (error) return page(res, 400, server, { error, form });
      const before = savedSettings(db, server.id).selection;
      saveSelection(db, server.id, selection);
      const changed = JSON.stringify(before) !== JSON.stringify(selection);
      if (body.action === 'run') {
        const result = backups.startBackup(server.id, 'manual');
        if (result.error) res.flash('error', result.error);
        else res.flash('success', 'Backup started.');
      } else {
        res.flash('success', 'Saved.');
      }
      // Refused while the backup runs, but the result of another selection is gone either way.
      preflight.start(server.id, { changed: changed || body.action !== 'run' });
      back(res, server);
    }),
  );

  router.post(
    '/servers/:id/backups/schedule',
    withServer((req, res, server) => {
      const body = req.body ?? {};
      const enabled = body.enabled === 'on';
      const { schedule, error } = checkSchedule({ ...body, enabled });
      const { selection, schedule: old } = savedSettings(db, server.id);
      const problem = enabled && (error ?? (emptySelection(selection) ? 'Save what to back up first.' : null));
      if (problem) {
        const typed = { ...schedule, ...body, enabled };
        return page(res, 400, server, { error: problem, scheduleForm: typed });
      }
      // Switching off works even when the other fields are not filled in.
      const next = schedule ?? (old && { ...old, enabled: false });
      db.prepare('UPDATE backup_settings SET schedule = ? WHERE server_id = ?').run(
        next ? JSON.stringify(next) : null,
        server.id,
      );
      scheduler.apply(server.id);
      res.flash('success', enabled ? 'Schedule saved.' : 'Schedule is off.');
      back(res, server);
    }),
  );

  router.post(
    '/servers/:id/backups/keep',
    withServer((req, res, server) => {
      const body = req.body ?? {};
      const enabled = body.enabled === 'on';
      const { retention, error } = checkRetention({ enabled, keep: body.keep }, retentionOf(db, server.id));
      if (error) return page(res, 400, server, { error, keepForm: { enabled, keep: String(body.keep ?? '') } });
      // Nothing is deleted now: that happens after the next backup.
      saveRetention(db, server.id, retention);
      res.flash('success', 'Saved.');
      back(res, server);
    }),
  );

  router.post(
    '/servers/:id/backups/:backupId/retry',
    withServer((req, res, server, next) => {
      const { backupId } = req.params;
      if (!/^\d{1,15}$/.test(backupId)) return next();
      const result = backups.retryBackup(server.id, Number(backupId));
      if (result.notFound) return next();
      if (result.error) res.flash('error', result.error);
      else res.flash('success', result.kind === 'part' ? 'Retry of the missing part started.' : 'Backup started.');
      back(res, server);
    }),
  );

  router.get(
    '/servers/:id/backups/:backupId/download',
    withServer(async (req, res, server, next) => {
      const { backupId } = req.params;
      const row = /^\d{1,15}$/.test(backupId)
        ? db
            .prepare("SELECT * FROM backups WHERE id = ? AND server_id = ? AND state IN ('done', 'partial')")
            .get(Number(backupId), server.id)
        : null;
      if (!row) return next();
      const refuse = (message) => {
        res.flash('error', message);
        back(res, server);
      };
      // A locked backup is opened here; "?locked=1" gives the stored file as it is.
      const locked = row.locked === 1 && req.query.locked === '1';
      const plain = row.locked === 1 && !locked;
      let source;
      let length = plain ? row.plain_size : row.size;
      try {
        if (row.target === 'disk' && !plain) {
          length = (await stat(backups.filePath(server.id, row.id)).catch(() => null))?.size;
        }
        source = await (plain ? backups.openPlain(row) : backups.openRaw(row));
      } catch (error) {
        if (![GoogleError, AgeError, MissingError].some((kind) => error instanceof kind)) throw error;
        return refuse(error.message);
      }
      const name = plain ? row.file_name.replace(/\.age$/, '') : row.file_name;
      res.set({
        'Content-Type': locked ? 'application/octet-stream' : 'application/gzip',
        'Content-Length': String(length),
        'Content-Disposition': `attachment; filename="${name.replace(/[^\w.-]/g, '_')}"`,
      });
      try {
        // Ends the source when the browser goes away, which also stops the Drive request.
        await pipeline(source, res);
      } catch {
        res.destroy();
      }
    }),
  );

  return router;
}
