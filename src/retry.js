// A backup that was tried again. The first one (the root) and its parts are one unit. All pure.
import { isHelperId } from './db-image.js';
import { databaseName } from './restore-script.js';

export const BUSY = 'A backup of this server is already running.';
export const EMPTY = 'Tick at least one thing to back up.';
export const WHOLE = 'All of this backup is there already. There is nothing to try again.';
export const ORPHAN = 'This is a part of a deleted backup, so it cannot be tried again. Press "Back up now" instead.';

/** The backups that the app made by itself or on a click: the only ones that are tried again or deleted. */
export const OWN = new Set(['manual', 'schedule']);

const active = (row) => row.state === 'queued' || row.state === 'running';
export const holdsData = (row) => row.state === 'done' || row.state === 'partial';

export const countItems = (items) =>
  (items?.folders?.length ?? 0) + (items?.volumes?.length ?? 0) + (items?.databases?.length ?? 0);

/** What the rows have in their archives. */
function heldBy(rows) {
  const folders = new Map();
  const volumes = new Map();
  const databases = new Set();
  for (const row of rows) {
    const contents = row.contents ? JSON.parse(row.contents) : {};
    for (const { name, path } of contents.folders ?? []) folders.set(name, path);
    for (const { name, path } of contents.volumes ?? []) volumes.set(name, path);
    for (const id of contents.databases ?? []) databases.add(id);
  }
  return { folders, volumes, databases };
}

/** The asked items that none of the rows holds. A database of a helper container is never missing. */
function missingFrom(asked, rows, helpers) {
  const held = heldBy(rows);
  return {
    folders: (asked.folders ?? []).filter((name) => !held.folders.has(name)),
    volumes: (asked.volumes ?? []).filter((name) => !held.volumes.has(name)),
    databases: (asked.databases ?? []).filter((id) => !held.databases.has(id) && !isHelperId(id, helpers)),
  };
}

// A problem line as readReport keeps it.
const asLine = (text) => [...text.replace(/\p{Cc}/gu, ' ')].slice(0, 300).join('');

const NOT_TAKEN = [
  'Not found or not readable: ',
  'Skipped a system folder: ',
  'Skipped, backups use the name /server-manager themselves: ',
  'Not readable: ',
];

/**
 * The problems of the rows that are still true: all but those about an item that one of the rows
 * holds now, and failed dumps of containers that hold no database. A line that names no such item
 * stays, such as a file that could not be read.
 */
export function openProblems(rows, all = rows, helpers = new Set()) {
  const held = heldBy(all);
  const lines = new Set();
  for (const path of [...held.folders.keys(), ...held.folders.values(), ...held.volumes.values()]) {
    for (const start of NOT_TAKEN) lines.add(asLine(start + path));
  }
  for (const name of held.volumes.keys()) lines.add(asLine(`Docker volume not found, or Docker cannot be used: ${name}`));
  const none = [...helpers].flatMap((name) => [`mysql:docker:${name}`, `postgres:docker:${name}`]);
  const dumps = [...held.databases, ...none].map((id) => {
    const [kind, where, ...rest] = id.split(':');
    return asLine(`Database dump failed (${databaseName({ kind, where, container: rest.join(':') })}): `);
  });
  return rows
    .flatMap((row) => (row.problems ? row.problems.split('\n') : []))
    .filter((line) => !lines.has(line) && !dumps.some((start) => line.startsWith(start)));
}

/**
 * A partly done root with its parts. asked is what the root was asked to hold.
 * complete: together they hold all of it, and nothing else went wrong. idle: the asked containers
 * that hold no database.
 */
export function unitState(root, parts, asked = root.selection ? JSON.parse(root.selection) : null, helpers = new Set()) {
  const data = parts.filter(holdsData);
  const members = [root, ...data];
  const missing = asked ? missingFrom(asked, members, helpers) : null;
  const held = heldBy(members).databases;
  const idle = (asked?.databases ?? [])
    .filter((id) => !held.has(id) && isHelperId(id, helpers))
    .map((id) => id.split(':').slice(2).join(':'));
  const complete =
    root.state === 'partial' &&
    (data.length > 0 || idle.length > 0) &&
    missing !== null &&
    !countItems(missing) &&
    !openProblems(members, members, helpers).length;
  return { data, missing, idle: [...new Set(idle)], complete };
}

export const partsOf = (root, rows) => rows.filter((row) => row.part && row.parent_id === root.id);

/** The root of a row: itself, or for a part the first backup. Null when that one was deleted. */
export const rootOf = (row, rows) =>
  row.part ? (rows.find((other) => other.id === row.parent_id && !other.part) ?? null) : row;

/**
 * What Retry on a backup does. rows: all backups of the server; saved: the selection saved now.
 * helpers: the containers that hold no database. Returns {kind: 'part' | 'whole', root, asked, selection} or {error}.
 */
export function retryPlan(backup, rows, saved, helpers = new Set()) {
  if (backup.trigger === 'import') return { error: 'An imported backup cannot be tried again.' };
  if (!OWN.has(backup.trigger)) return { error: 'A safety backup cannot be tried again.' };
  const root = rootOf(backup, rows);
  if (!root || !OWN.has(root.trigger)) return { error: ORPHAN };
  const parts = partsOf(root, rows);
  if ([root, backup, ...parts].some(active)) return { error: BUSY };
  if (root.state === 'done') return { error: WHOLE };
  const stored = root.selection ? JSON.parse(root.selection) : saved;
  const asked = stored?.databases
    ? { ...stored, databases: stored.databases.filter((id) => !isHelperId(id, helpers)) }
    : stored;
  if (root.state === 'partial' && unitState(root, parts, stored, helpers).complete) return { error: WHOLE };
  if (!countItems(asked)) return { error: EMPTY };
  if (root.state === 'partial') {
    const { missing } = unitState(root, parts, asked, helpers);
    // Without a record of what went in, it is not known what is missing.
    if (root.contents && countItems(missing)) return { kind: 'part', root, asked, selection: missing };
  }
  return { kind: 'whole', root, asked, selection: asked };
}
