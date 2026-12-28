import { Router } from 'express';
import { BACKUP_RUNNING, cleanTarget, restorableItems } from '../restore.js';
import { RESTORING, backupRows } from '../backup.js';
import { planRestore } from '../restore-plan.js';
import { movableSites } from '../restore-sites.js';
import { databaseName } from '../restore-script.js';
import { holdsData, partsOf, rootOf, unitState } from '../retry.js';
import { bytes, holds, list } from './backups.js';
import { STATUS, findServer } from './servers.js';

const label = (id) => {
  const [kind, where, ...rest] = id.split(':');
  return databaseName({ kind, where, container: rest.join(':') });
};

// A check older than this is made again when the page is opened. A failed one counts too.
const CHECK_FRESH_MS = 5 * 60 * 1000;

const defaultTarget = (date = new Date()) =>
  `/var/restore-${date.toISOString().slice(0, 16).replace('T', '-').replace(':', '')}`;

export function restoresRoutes(context) {
  const { db, restores } = context;
  const router = Router();

  /** Calls the handler with a finished backup of this server, or answers 404. */
  const withBackup = (handler) => (req, res, next) => {
    const server = findServer(db, req.params.id);
    const { backupId } = req.params;
    const backup =
      server && /^\d{1,15}$/.test(backupId)
        ? db
            .prepare("SELECT * FROM backups WHERE id = ? AND server_id = ? AND state IN ('done', 'partial')")
            .get(Number(backupId), server.id)
        : null;
    return backup ? handler(req, res, server, backup) : next();
  };

  /**
   * The other backups that belong to this one, when Retry made parts: {others, first, whole}.
   * first is the root of a part; it is null for the root itself and for a deleted one.
   */
  function unitOf(backup) {
    const rows = backupRows(db, backup.server_id);
    const row = rows.find((other) => other.id === backup.id);
    const root = rootOf(row, rows);
    if (!root) return { orphan: true, others: [], first: null, whole: false };
    const parts = partsOf(root, rows);
    const others = [root, ...parts.filter(holdsData)]
      .filter((other) => other.id !== row.id && holdsData(other))
      .map((other) => ({ id: other.id, createdAt: other.created_at, holds: holds(other) }));
    return { orphan: false, others, first: root.id === row.id ? null : root, whole: unitState(root, parts).complete };
  }

  /** The server to restore to: the chosen one, or the one of the backup. */
  const targetOf = (value, server) => (value ? findServer(db, String(value)) : null) ?? server;

  const infoOf = (server) => (server.info ? JSON.parse(server.info) : {});

  function page(res, status, server, backup, { error = null, form = null, to = server, move = null } = {}) {
    const items = restorableItems(db, backup);
    const manifest = backup.manifest ? JSON.parse(backup.manifest) : null;
    const target = infoOf(to);
    const check = restores.checkOf(to.id);
    res.status(status).render('servers/restore', {
      title: server.name,
      server,
      tab: 'backups',
      status: STATUS[server.info_state],
      backup,
      bytes,
      unit: unitOf(backup),
      partOfAnother: Boolean(backup.trigger === 'import' && manifest?.partOf),
      error,
      to,
      undoOf:
        backup.trigger === 'safety'
          ? db.prepare('SELECT created_at FROM restores WHERE safety_backup_id = ?').get(backup.id)
          : null,
      servers: db.prepare('SELECT id, name FROM servers ORDER BY name').all(),
      told: manifest?.server ?? null,
      check,
      plan: planRestore(manifest, items, check?.live ?? null, { shared: Boolean(target.shared) }),
      sources: movableSites(manifest, items),
      targets: target.siteFolders ?? [],
      // A typed password is never sent back.
      move: move ?? { source: '', site: '', folder: '', login: 'config', database: '', host: '', username: '', confirm: '' },
      guessed: items.guessed,
      groups: [
        ['Folders', 'folder', items.folders.map((f) => ({ value: f.name, label: f.path === f.name ? f.name : `${f.name} (${f.path})` }))],
        ['Docker volumes', 'volume', items.volumes.map((v) => ({ value: v.name, label: v.name }))],
        ['Databases', 'database', items.databases.map((id) => ({ value: id, label: label(id) }))],
      ],
      // Nothing is ticked until the admin ticks it.
      form: form ?? {
        folder: [],
        volume: [],
        database: [],
        mode: 'folder',
        target: defaultTarget(),
        confirm: '',
        safety: true,
      },
    });
  }

  const address = (server, backup) => `/servers/${server.id}/backups/${backup.id}/restore`;

  router.get(
    '/servers/:id/backups/:backupId/restore',
    withBackup((req, res, server, backup) => {
      const to = targetOf(req.query.to, server);
      if (req.query.check !== '1') {
        const last = restores.checkOf(to.id);
        if (!last || (!last.running && Date.now() - last.at >= CHECK_FRESH_MS)) restores.startCheck(to.id);
        return page(res, 200, server, backup, { to });
      }
      restores.startCheck(to.id);
      // Without check=1, so that a reload does not look again.
      res.redirect(303, `${address(server, backup)}?to=${to.id}`);
    }),
  );

  router.get(
    '/servers/:id/backups/:backupId/restore/state',
    withBackup((req, res, server) => {
      const check = restores.checkOf(targetOf(req.query.to, server).id);
      res.json({ state: check ? `${check.seq}:${check.running ? 1 : 0}` : '', text: '' });
    }),
  );

  router.post(
    '/servers/:id/backups/:backupId/restore',
    withBackup((req, res, server, backup) => {
      const body = req.body ?? {};
      const smart = body.mode === 'smart';
      if (body.mode === 'move') return startMove(res, server, backup, body);
      const to = smart ? targetOf(body.to, server) : server;
      const form = {
        folder: list(body.folder),
        volume: list(body.volume),
        database: list(body.database),
        mode: smart || body.mode === 'inplace' ? body.mode : 'folder',
        target: smart ? defaultTarget() : String(body.target ?? ''),
        confirm: String(body.confirm ?? ''),
        safety: body.safety === 'on',
      };
      const refuse = (error, status = 400) => page(res, status, server, backup, { error, form, to });
      if (!['smart', 'inplace', 'folder'].includes(body.mode)) return refuse('Choose where to restore to.');
      if (smart && body.to && String(to.id) !== String(body.to)) return refuse('That server no longer exists.');
      if (smart && form.confirm !== to.name) return refuse(`Type the server name exactly: ${to.name}`);
      if (form.mode === 'inplace' && form.confirm !== server.name) {
        return refuse(`To restore to the original place, type the server name exactly: ${server.name}`);
      }
      if (form.mode === 'folder') {
        const { error } = cleanTarget(form.target);
        if (error) return refuse(error);
      }
      const { error } = restores.startRestore(to.id, backup.id, {
        items: { folders: form.folder, volumes: form.volume, databases: form.database },
        mode: form.mode,
        targetFolder: form.target,
        from: server.id,
        safety: form.safety,
      });
      if (error) return refuse(error, error === RESTORING || error === BACKUP_RUNNING ? 409 : 400);
      res.flash('success', 'Restore started.');
      res.redirect(303, `/servers/${to.id}/backups`);
    }),
  );

  /** "Move a site to another place". The target server is confirmed by typing its name. */
  function startMove(res, server, backup, body) {
    const to = targetOf(body.to, server);
    const move = Object.fromEntries(
      ['source', 'site', 'folder', 'database', 'host', 'username', 'confirm'].map((key) => [key, String(body[key] ?? '')]),
    );
    move.login = body.login === 'typed' ? 'typed' : 'config';
    const safety = body.safety === 'on';
    const refuse = (error, status = 400) => page(res, status, server, backup, { error, to, move });
    if (body.to && String(to.id) !== String(body.to)) return refuse('That server no longer exists.');
    if (move.confirm !== to.name) return refuse(`Type the server name exactly: ${to.name}`);
    const login = move.login === 'typed' ? { ...move, password: String(body.password ?? '') } : null;
    const { error } = restores.startRestore(to.id, backup.id, {
      mode: 'move',
      from: server.id,
      safety,
      move: { source: move.source, folder: move.site || move.folder, login },
    });
    if (error) return refuse(error, error === RESTORING || error === BACKUP_RUNNING ? 409 : 400);
    res.flash('success', 'Move started.');
    res.redirect(303, `/servers/${to.id}/backups`);
  }

  return router;
}
