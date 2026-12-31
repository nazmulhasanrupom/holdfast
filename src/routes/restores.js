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

const hex = (text) => Buffer.from(text).toString('hex');
const unhex = (text) => Buffer.from(text, 'hex').toString('utf8');

/** A ticked database user of the form, as hex so that any name survives. Null fields match none. */
const ticked = (value) => {
  const found = /^([0-9a-f]*)\.([0-9a-f]*)\.([0-9a-f]*)$/.exec(value);
  const [database, user, host] = found ? found.slice(1).map(unhex) : [];
  return { database, user, host };
};

/** The MySQL ids of a backup that have saved users. */
const usersIds = (backup) => Object.keys((backup.manifest && JSON.parse(backup.manifest).databaseUsers) || {});

const defaultTarget = (date = new Date()) =>
  `/var/restore-${date.toISOString().slice(0, 16).replace('T', '-').replace(':', '')}`;

export function restoresRoutes(context) {
  const { db, restores } = context;
  const router = Router();

  /** The restore that the address or the form names, when it is one of this backup, else null. */
  const restoreOf = (value, backup) =>
    /^\d{1,15}$/.test(String(value))
      ? (db.prepare('SELECT * FROM restores WHERE id = ? AND backup_id = ?').get(Number(value), backup.id) ?? null)
      : null;

  /** What the page of a retry says and offers. plan: see retryPlan. */
  function retryView(id, plan) {
    const row = db.prepare('SELECT * FROM restores WHERE id = ?').get(plan.root);
    const labels = ({ folders, volumes, databases }) => [
      ...folders,
      ...volumes.map((name) => `volume ${name}`),
      ...databases.map(label),
    ];
    return {
      ...plan,
      id,
      at: new Date(row.created_at).toISOString(),
      cameLabels: labels(plan.came),
      nowLabels: labels(plan.items),
      typed: Boolean(plan.move?.database),
    };
  }

  /** A new folder that no run of this restore has used: the first one is not empty any more. */
  function newTarget(plan) {
    const used = new Set(
      db.prepare('SELECT target_folder FROM restores WHERE id = ? OR retry_of = ?').all(plan.root, plan.root).map((r) => r.target_folder),
    );
    const base = defaultTarget();
    let target = base;
    for (let n = 2; used.has(target); n += 1) target = `${base}-${n}`;
    return target;
  }

  /**
   * The database users of a restore in place of these databases onto target, by names only:
   * [{label, missing}] for a database without saved users, else [{label, own, looked, users}].
   * exists is null when the server was not looked at.
   */
  function usersOf(manifest, target, databases) {
    const looked = restores.checkOf(target.id)?.live?.dbUsers ?? {};
    return databases
      .filter((id) => /^mysql:(host|docker:)/.test(id))
      .map((id) => {
        const saved = manifest?.databaseUsers?.[id];
        if (!saved) return { label: label(id), missing: true };
        const there = looked[id];
        const login = context.logins.get(target.id, id)?.username;
        const users = saved.accounts.map(({ user, host, kind }) => ({
          name: kind === 'role' ? `the role '${user}'` : `'${user}'@'${host}'`,
          value: [id, user, host].map(hex).join('.'),
          login: user === login,
          exists: there ? there.some((other) => other.user === user && other.host.toLowerCase() === host.toLowerCase()) : null,
        }));
        return { label: label(id), missing: false, own: saved.scope === 'own', looked: Boolean(there), users };
      });
  }

  /** The form of a retry: only what is left is ticked. */
  const retryForm = (plan) => ({
    folder: plan.items.folders,
    volume: plan.items.volumes,
    database: plan.items.databases,
    mode: plan.mode === 'move' ? 'folder' : plan.mode,
    target: plan.mode === 'folder' ? newTarget(plan) : defaultTarget(),
    confirm: '',
    safety: true,
    replace: [],
  });

  /** The fields of a move as they were, apart from the password. */
  function retryMove({ move }, to) {
    const known = (infoOf(to).siteFolders ?? []).some((site) => site.root === move.to);
    return {
      source: move.site,
      site: known ? move.to : '',
      folder: move.to,
      login: move.database ? 'typed' : 'config',
      database: move.database ?? '',
      host: move.host ?? '',
      username: move.username ?? '',
      confirm: '',
    };
  }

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
    return backup ? handler(req, res, server, backup, next) : next();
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

  function page(res, status, server, backup, { error = null, form = null, to = server, move = null, retry = null } = {}) {
    const items = restorableItems(db, backup);
    // A retry shows the plan of what is left, and by hand only what that restore was about.
    const within = (names) => ({
      folders: items.folders.filter((f) => names.folders.includes(f.name)),
      volumes: items.volumes.filter((v) => names.volumes.includes(v.name)),
      databases: items.databases.filter((id) => names.databases.includes(id)),
    });
    const planned = retry?.mode === 'smart' ? within(retry.items) : items;
    const offered = retry && retry.mode !== 'move' ? within(retry.original) : items;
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
      plan: planRestore(manifest, planned, check?.live ?? null, { shared: Boolean(target.shared) }),
      retry,
      planned,
      sources: movableSites(manifest, items).filter((site) => !retry || site.name === retry.move?.site),
      targets: target.siteFolders ?? [],
      // A typed password is never sent back.
      move: move ?? { source: '', site: '', folder: '', login: 'config', database: '', host: '', username: '', confirm: '' },
      guessed: items.guessed,
      smartUsers: usersOf(manifest, to, planned.databases),
      // By hand, only the server of the backup can be restored in place.
      handUsers: usersOf(manifest, server, offered.databases),
      groups: [
        ['Folders', 'folder', offered.folders.map((f) => ({ value: f.name, label: f.path === f.name ? f.name : `${f.name} (${f.path})` }))],
        ['Docker volumes', 'volume', offered.volumes.map((v) => ({ value: v.name, label: v.name }))],
        ['Databases', 'database', offered.databases.map((id) => ({ value: id, label: label(id) }))],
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
        replace: [],
      },
    });
  }

  const address = (server, backup) => `/servers/${server.id}/backups/${backup.id}/restore`;

  router.get(
    '/servers/:id/backups/:backupId/restore',
    withBackup((req, res, server, backup, next) => {
      let to = targetOf(req.query.to, server);
      let shown = {};
      let asked = '';
      if (req.query.retry !== undefined) {
        const row = restoreOf(req.query.retry, backup);
        if (!row) return next();
        const plan = restores.retryOf(row.id);
        if (plan.error) {
          res.flash('error', plan.error);
          return res.redirect(303, `/servers/${row.server_id}/backups`);
        }
        // The server is the one of the restore, whatever the address says.
        to = findServer(db, String(row.server_id));
        const retry = retryView(row.id, plan);
        shown = { retry, form: retryForm(plan), move: plan.move ? retryMove(plan, to) : null };
        asked = `&retry=${row.id}`;
      }
      if (req.query.check !== '1') {
        const last = restores.checkOf(to.id);
        const wanted = usersIds(backup);
        const stale = last && !last.running && (Date.now() - last.at >= CHECK_FRESH_MS || !wanted.every((id) => last.databases.includes(id)));
        if (!last || stale) restores.startCheck(to.id, wanted);
        return page(res, 200, server, backup, { to, ...shown });
      }
      restores.startCheck(to.id, usersIds(backup));
      // Without check=1, so that a reload does not look again.
      res.redirect(303, `${address(server, backup)}?to=${to.id}${asked}`);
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
    withBackup((req, res, server, backup, next) => {
      const body = req.body ?? {};
      const smart = body.mode === 'smart';
      const move = body.mode === 'move';
      const to = smart || move ? targetOf(body.to, server) : server;
      let retry = null;
      if (body.retry !== undefined) {
        const row = restoreOf(body.retry, backup);
        if (!row || row.server_id !== to.id) return next();
        const plan = restores.retryOf(row.id);
        retry = { id: row.id, view: plan.error ? null : retryView(row.id, plan) };
      }
      if (move) return startMove(res, server, backup, body, retry);
      const form = {
        folder: list(body.folder),
        volume: list(body.volume),
        database: list(body.database),
        mode: smart || body.mode === 'inplace' ? body.mode : 'folder',
        target: smart ? defaultTarget() : String(body.target ?? ''),
        confirm: String(body.confirm ?? ''),
        safety: body.safety === 'on',
        replace: list(body.replace),
      };
      const refuse = (error, status = 400) => page(res, status, server, backup, { error, form, to, retry: retry?.view });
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
        replaceUsers: form.mode === 'folder' ? [] : form.replace.map(ticked),
        retry: retry?.id ?? null,
      });
      if (error) return refuse(error, error === RESTORING || error === BACKUP_RUNNING ? 409 : 400);
      res.flash('success', 'Restore started.');
      res.redirect(303, `/servers/${to.id}/backups`);
    }),
  );

  /** "Move a site to another place". The target server is confirmed by typing its name. */
  function startMove(res, server, backup, body, retry) {
    const to = targetOf(body.to, server);
    const move = Object.fromEntries(
      ['source', 'site', 'folder', 'database', 'host', 'username', 'confirm'].map((key) => [key, String(body[key] ?? '')]),
    );
    move.login = body.login === 'typed' ? 'typed' : 'config';
    const safety = body.safety === 'on';
    const refuse = (error, status = 400) => page(res, status, server, backup, { error, to, move, retry: retry?.view });
    if (body.to && String(to.id) !== String(body.to)) return refuse('That server no longer exists.');
    if (move.confirm !== to.name) return refuse(`Type the server name exactly: ${to.name}`);
    const login = move.login === 'typed' ? { ...move, password: String(body.password ?? '') } : null;
    const { error } = restores.startRestore(to.id, backup.id, {
      mode: 'move',
      from: server.id,
      safety,
      move: { source: move.source, folder: move.site || move.folder, login },
      retry: retry?.id ?? null,
    });
    if (error) return refuse(error, error === RESTORING || error === BACKUP_RUNNING ? 409 : 400);
    res.flash('success', 'Move started.');
    res.redirect(303, `/servers/${to.id}/backups`);
  }

  return router;
}
