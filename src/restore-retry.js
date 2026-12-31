// Retry of a restore. The first restore and its retries are one unit. All pure.
import { planItems, planRestore } from './restore-plan.js';

export const BUSY = 'A backup or restore of this server is running. Wait for it to finish.';
export const GONE = 'The backup of this restore is gone, so it cannot be tried again.';
export const NOTHING_LEFT =
  'All files and data came back, so there is nothing to retry. Look at the problems above. To restore again anyway, use the Restore button of the backup.';
export const DONE_LATER = 'A later retry got everything back.';
const NOT_RETRIED = 'Only a failed or partly done restore can be tried again.';

const KINDS = ['folders', 'volumes', 'databases'];
const nameOf = (item) => (typeof item === 'string' ? item : item.name);
const listed = (items, kind) => (items?.[kind] ?? []).map(nameOf);
const active = (row) => row.state === 'queued' || row.state === 'running';
const count = (items) => KINDS.reduce((n, kind) => n + items[kind].length, 0);
const byKind = (make) => Object.fromEntries(KINDS.map((kind) => [kind, make(kind)]));

/**
 * What a smart restore never puts back, however often it runs: a volume that the database copy
 * covers, and on shared hosting what is not part of a site.
 */
export function neverPutBack(offered, manifest, shared) {
  const planned = planItems(planRestore(manifest, offered, null, { shared }));
  return byKind((kind) => listed(offered, kind).filter((name) => !listed(planned, kind).includes(name)));
}

/**
 * What a retry of this restore does. row: a restore; rows: all restores of its server.
 * backup is the backup of the restore, or null. never: see neverPutBack, for an older row.
 * Returns {root, from, to, backup, mode, target, move, items, came, original, unknown}, with the
 * items that are left as names, or {error, done, show}. done: a later retry got everything back.
 * show: the reason belongs in the list of restores.
 */
export function retryPlan(row, rows, { backup = null, busy = false, never = null } = {}) {
  if (row.state !== 'failed' && row.state !== 'partial') return { error: NOT_RETRIED };
  const root = (row.retry_of && rows.find((other) => other.id === row.retry_of)) || row;
  const retries = rows.filter((other) => other.retry_of === root.id).sort((a, b) => a.id - b.id);
  const chosen = JSON.parse(root.items);
  const skipped = chosen.never ?? never;
  const original = byKind((kind) => listed(chosen, kind).filter((name) => !listed(skipped, kind).includes(name)));
  // What came back whole in any run stays so: a database is never imported twice by a retry.
  const finished = [root, ...retries].map((run) => (run.finished ? JSON.parse(run.finished) : null));
  const came = byKind((kind) => original[kind].filter((name) => finished.some((done) => done?.[kind]?.includes(name))));
  const items = byKind((kind) => original[kind].filter((name) => !came[kind].includes(name)));

  if (!count(items) && retries.some((run) => run.state === 'done' && run.id > row.id)) {
    return { error: DONE_LATER, done: true };
  }
  if (busy || rows.some(active)) return { error: BUSY };
  if (!backup || (backup.state !== 'done' && backup.state !== 'partial')) return { error: GONE, show: true };
  if (!count(items)) return { error: NOTHING_LEFT, show: true };
  const move = chosen.move ?? null;
  return {
    root: root.id,
    from: backup.server_id,
    to: root.server_id,
    backup: backup.id,
    mode: move ? 'move' : root.mode,
    target: root.target_folder,
    move,
    items,
    came,
    original,
    unknown: !root.finished,
  };
}
