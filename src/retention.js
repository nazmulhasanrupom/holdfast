// What the app deletes by itself: the old backups and safety backups of a server.
import { rm } from 'node:fs/promises';

export const DEFAULT_KEEP = 7;
const MAX_KEEP = 365;
export const SAFETY_KEEP = 3;
const FAILED_KEEP = 50;
const OWN = new Set(['manual', 'schedule']);

const newestFirst = (rows) => [...rows].sort((a, b) => b.id - a.id);

/**
 * The ids to delete from the backups of one server. Only its own backups count: imported and
 * safety backups are never picked. The newest good backup always stays.
 */
export function pickExpired(rows, keep) {
  const count = Math.max(1, Math.trunc(keep) || DEFAULT_KEEP);
  const own = newestFirst(rows.filter((row) => OWN.has(row.trigger)));
  const done = own.filter((row) => row.state === 'done');
  // A partial one may hold what no newer one has, until enough complete ones are newer than it.
  const partial = done.length >= count ? own.filter((row) => row.state === 'partial' && row.id < done[count - 1].id) : [];
  const failed = own.filter((row) => row.state === 'failed').slice(FAILED_KEEP);
  return [...done.slice(count), ...partial, ...failed].map((row) => row.id);
}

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

  const rowsOf = (serverId) => db.prepare('SELECT id, "trigger", state FROM backups WHERE server_id = ?').all(serverId);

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
    if (!row) return;
    deleting.add(row.id);
    try {
      if (row.state !== 'failed') await removeFile(row);
      db.prepare('DELETE FROM backups WHERE id = ?').run(row.id);
    } catch (error) {
      console.warn(`Old backup ${row.id} of server ${row.server_id} could not be deleted yet: ${error.message}`);
    } finally {
      deleting.delete(row.id);
    }
  }

  /** Call after a backup that is done. */
  async function afterBackup(serverId) {
    const { enabled, keep } = retentionOf(db, serverId);
    if (!enabled) return;
    for (const id of pickExpired(rowsOf(serverId), keep)) {
      // A restore may have started while the one before was deleted.
      if (restoring(serverId)) return;
      await remove(id);
    }
  }

  /** Call after a safety backup that is done. */
  async function afterSafety(serverId) {
    for (const id of pickSafety(rowsOf(serverId))) {
      if (!used().has(id)) await remove(id);
    }
  }

  return { afterBackup, afterSafety, deleting: (id) => deleting.has(id) };
}
