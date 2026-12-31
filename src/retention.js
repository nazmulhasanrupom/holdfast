// What the app deletes by itself: the old backups and safety backups of a server.
import { rm } from 'node:fs/promises';
import { helpersFor } from './db-image.js';
import { OWN, holdsData, partsOf, unitState } from './retry.js';

export const DEFAULT_KEEP = 7;
const MAX_KEEP = 365;
export const SAFETY_KEEP = 3;
const FAILED_KEEP = 50;

const newestFirst = (rows) => [...rows].sort((a, b) => b.id - a.id);

/**
 * One unit for each backup, or for a first backup with its parts. as: how it counts.
 * A part whose first backup is gone is never a complete one.
 */
function unitOf(row, rows, helpers) {
  if (row.part) return { rows: [row], id: row.id, newest: row.id, as: holdsData(row) ? 'partial' : row.state };
  const parts = partsOf(row, rows);
  const data = parts.filter(holdsData);
  let as = row.state;
  if (row.state === 'partial' && unitState(row, parts, undefined, helpers).complete) as = 'done';
  else if (row.state === 'failed' && data.length) as = 'partial';
  return { rows: [...newestFirst(parts), row], id: row.id, newest: Math.max(row.id, ...data.map((part) => part.id)), as };
}

/**
 * What to delete from the backups of one server: a list of units, each a list of ids with the first
 * backup last. A unit goes whole or not at all. Only the server's own backups count: imported and
 * safety backups are never picked. The newest good backup always stays. A unit with a waiting or
 * running job, or with an id in used, is left alone.
 */
export function pickUnits(rows, keep, used = new Set(), helpers = new Set()) {
  const count = Math.max(1, Math.trunc(keep) || DEFAULT_KEEP);
  const own = newestFirst(rows.filter((row) => OWN.has(row.trigger)));
  const roots = new Set(own.filter((row) => !row.part).map((row) => row.id));
  const units = own.filter((row) => !row.part || !roots.has(row.parent_id)).map((row) => unitOf(row, own, helpers));
  const done = units.filter((unit) => unit.as === 'done');
  // A partial one may hold what no newer one has, until enough complete ones are newer than it.
  const partial =
    done.length >= count ? units.filter((unit) => unit.as === 'partial' && unit.newest < done[count - 1].id) : [];
  const free = (unit) => unit.rows.every((row) => row.state !== 'queued' && row.state !== 'running' && !used.has(row.id));
  const picked = [...done.slice(count), ...partial].filter(free).map((unit) => unit.rows.map((row) => row.id));
  // Only the list of failed tries is trimmed: a failed one has no file.
  const gone = new Set(picked.flat());
  const busy = new Set(units.filter((unit) => !free(unit)).flatMap((unit) => unit.rows.map((row) => row.id)));
  const failed = own.filter((row) => row.state === 'failed').slice(FAILED_KEEP);
  for (const row of failed) {
    if (gone.has(row.id) || busy.has(row.id)) continue;
    // A failed first backup that still has parts is a unit of its own.
    if (!row.part && partsOf(row, own).some(holdsData)) continue;
    const ids = row.part ? [row.id] : unitOf(row, own).rows.map((other) => other.id);
    for (const id of ids) gone.add(id);
    picked.push(ids);
  }
  return picked;
}

/** The ids of pickUnits in one list. */
export const pickExpired = (rows, keep, used) => [...new Set(pickUnits(rows, keep, used).flat())];

/** The ids of the safety backups beyond the newest ones. used: ids that a running restore needs. */
export function pickSafety(rows, used = new Set()) {
  return newestFirst(rows.filter((row) => row.trigger === 'safety' && row.state === 'done'))
    .slice(SAFETY_KEEP)
    .map((row) => row.id)
    .filter((id) => !used.has(id));
}

export function retentionOf(db, serverId) {
  const row = db.prepare('SELECT enabled, keep FROM retention WHERE server_id = ?').get(serverId);
  return row ? { enabled: Boolean(row.enabled), keep: row.keep } : { enabled: true, keep: DEFAULT_KEEP };
}

export function saveRetention(db, serverId, { enabled, keep }) {
  db.prepare(
    `INSERT INTO retention (server_id, enabled, keep) VALUES (?, ?, ?)
     ON CONFLICT(server_id) DO UPDATE SET enabled = excluded.enabled, keep = excluded.keep`,
  ).run(serverId, enabled ? 1 : 0, keep);
}

/** Checks the form fields. Returns { retention } or { error }. */
export function checkRetention({ enabled, keep }, old) {
  const value = /^\d{1,3}$/.test(keep ?? '') ? Number(keep) : 0;
  const valid = value >= 1 && value <= MAX_KEEP;
  // Switching off works even when the number is not filled in.
  if (!valid && enabled) return { error: `Enter how many backups to keep, from 1 to ${MAX_KEEP}.` };
  return { retention: { enabled: Boolean(enabled), keep: valid ? value : old.keep } };
}

export function createRetention(context) {
  const { db, google } = context;
  const deleting = new Set();

  const rowsOf = (serverId) =>
    db
      .prepare('SELECT id, "trigger", state, part, parent_id, selection, contents, problems FROM backups WHERE server_id = ?')
      .all(serverId);

  /** A restore of this server, or from one of its backups onto any server. */
  const restoring = (serverId) =>
    db
      .prepare(
        `SELECT 1 FROM restores WHERE state IN ('queued', 'running')
         AND (server_id = ? OR backup_id IN (SELECT id FROM backups WHERE server_id = ?))`,
      )
      .get(serverId, serverId) !== undefined;

  const used = () =>
    new Set(
      db
        .prepare("SELECT backup_id, safety_backup_id FROM restores WHERE state IN ('queued', 'running')")
        .all()
        .flatMap((row) => [row.backup_id, row.safety_backup_id]),
    );

  async function removeFile(row) {
    if (row.target === 'disk') return rm(context.backups.filePath(row.server_id, row.id), { force: true });
    if (!row.drive_file_id) return;
    // An imported entry of the same file keeps it.
    const imported = db
      .prepare(`SELECT 1 FROM backups WHERE drive_file_id = ? AND id != ? AND "trigger" = 'import'`)
      .get(row.drive_file_id, row.id);
    // deleteFile takes "not found" as deleted.
    if (!imported) await google.deleteFile(google.serverFor(row), row.drive_file_id);
  }

  /** First the file, then the row. When the file cannot be deleted the row stays for next time. */
  async function remove(id) {
    const row = db.prepare('SELECT * FROM backups WHERE id = ?').get(id);
    if (!row) return true;
    try {
      if (row.state !== 'failed') await removeFile(row);
      db.prepare('DELETE FROM backups WHERE id = ?').run(row.id);
      return true;
    } catch (error) {
      console.warn(`Old backup ${row.id} of server ${row.server_id} could not be deleted yet: ${error.message}`);
      return false;
    }
  }

  /**
   * The ids of one unit, the first backup last. It stops at a file that cannot be deleted, so that
   * the first backup never goes before its parts. While this runs, none of them is restored or
   * tried again.
   */
  async function removeUnit(ids) {
    for (const id of ids) deleting.add(id);
    try {
      for (const id of ids) {
        if (!(await remove(id))) return;
      }
    } finally {
      for (const id of ids) deleting.delete(id);
    }
  }

  /** Call after a backup that is done. */
  async function afterBackup(serverId) {
    const { enabled, keep } = retentionOf(db, serverId);
    if (!enabled) return;
    const tried = new Set();
    for (;;) {
      // Looked at again each time: a restore or a retry may have started while one was deleted.
      if (restoring(serverId)) return;
      const unit = pickUnits(rowsOf(serverId), keep, used(), helpersFor(db, serverId)).find((ids) => !tried.has(ids.at(-1)));
      if (!unit) return;
      tried.add(unit.at(-1));
      await removeUnit(unit);
    }
  }

  /** Whether a backup that is done counts as a new one: a part only when it made its unit whole. */
  function counts(backupId) {
    const row = db.prepare('SELECT server_id, part, parent_id FROM backups WHERE id = ?').get(backupId);
    if (!row?.part) return true;
    const rows = rowsOf(row.server_id);
    const root = rows.find((other) => other.id === row.parent_id);
    return root !== undefined && unitState(root, partsOf(root, rows), undefined, helpersFor(db, row.server_id)).complete;
  }

  /** Call after a safety backup that is done. */
  async function afterSafety(serverId) {
    for (const id of pickSafety(rowsOf(serverId))) {
      if (!used().has(id)) await removeUnit([id]);
    }
  }

  return { afterBackup, afterSafety, counts, deleting: (id) => deleting.has(id) };
}
