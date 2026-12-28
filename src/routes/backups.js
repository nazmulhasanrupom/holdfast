import { stat } from 'node:fs/promises';
import { pipeline } from 'node:stream/promises';
import { Router } from 'express';
import { AgeError } from '../age.js';
import {
  MissingError,
  candidatesOf,
  checkSelection,
  emptySelection,
  saveSelection,
  savedSettings,
} from '../backup.js';
import { FOLDERS } from '../discovery.js';
import { GoogleError } from '../google.js';
import { checkRetention, retentionOf, saveRetention } from '../retention.js';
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

const databaseLabel = ({ kind, where, container }) =>
  `${kind === 'mysql' ? 'MySQL or MariaDB' : 'PostgreSQL'} ${where === 'host' ? 'on the server' : `in container ${container}`}`;

/** The checkboxes and the typed folders, for a selection or for none saved yet. */
function choices(candidates, selection) {
  const ticked = (list, id) => !selection || list.includes(id);
  const found = new Set(candidates.folders.map((f) => f.path));
  const folders = candidates.folders.map((f) => ({
    value: f.path,
    label: f.path,
    note: f.sizeKb === null ? '' : size(f.sizeKb),
    checked: ticked(selection?.folders, f.path),
  }));
  const volumes = candidates.volumes.map((v) => ({
    value: v.name,
    label: v.name,
    note: '',
    checked: ticked(selection?.volumes, v.name),
  }));
  const databases = candidates.databases.map((d) => ({
    value: d.id,
    label: databaseLabel(d),
    note: '',
    checked: ticked(selection?.databases, d.id),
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

export const list = (value) => [value ?? []].flat().map(String);

export function backupsRoutes(context) {
  const { db, google, backups, restores, scheduler, imports } = context;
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

  function page(res, status, server, { error = null, form = null, scheduleForm = null, keepForm = null } = {}) {
    const candidates = candidatesOf(server);
    const { selection, schedule } = savedSettings(db, server.id);
    const info = server.info ? JSON.parse(server.info) : null;
    const what = choices(candidates, selection);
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
      schedule: scheduleForm ?? schedule ?? { enabled: false, frequency: 'daily', weekday: 1, day: 1, time: '03:00', timezone: '' },
      next: scheduler.next(server.id),
      keep: keepForm ?? retentionOf(db, server.id),
      frequencies: FREQUENCIES,
      weekdays: WEEKDAYS,
      backups: rows(server.id),
      states: STATES,
      poll: pollState(server.id),
      older: imports.olderOf(server.id),
      restores: db.prepare('SELECT * FROM restores WHERE server_id = ? ORDER BY id DESC LIMIT 10').all(server.id),
      bytes,
    });
  }

  const back = (res, server) => res.redirect(303, `/servers/${server.id}/backups`);

  router.get('/servers/:id/backups', withServer((req, res, server) => page(res, 200, server)));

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
        candidatesOf(server),
        savedSettings(db, server.id).selection,
      );
      if (error) return page(res, 400, server, { error, form });
      saveSelection(db, server.id, selection);
      if (body.action === 'run') {
        const result = backups.startBackup(server.id, 'manual');
        if (result.error) res.flash('error', result.error);
        else res.flash('success', 'Backup started.');
      } else {
        res.flash('success', 'Saved.');
      }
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
