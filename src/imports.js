// Import of backups that are not in the list: uploaded files and files found in Google Drive.
// Names and contents of all of them are untrusted input.
import { randomBytes } from 'node:crypto';
import { createReadStream, mkdirSync, renameSync, rmSync } from 'node:fs';
import { mkdir, open, rm, statfs } from 'node:fs/promises';
import path from 'node:path';
import { Readable } from 'node:stream';
import { AgeError, LockedError, openAge, plainSize } from './age.js';
import { createLoginLimiter } from './auth.js';
import { DISK_FOLDER, fileName, slugOf } from './backup.js';
import { FOLDER_TYPE, GoogleError, quote } from './google.js';
import { InspectError, fromFileName, inspectArchive } from './inspect.js';

export const PIECE = 8 * 1024 * 1024;
const RESERVE = 100 * 1024 * 1024;
const MAX_SIZE = 2 ** 40;
const MAX_OPEN = 3;
const MAX_UPLOADS = 50;
const DAY = 24 * 60 * 60 * 1000;
const IDLE = 15 * 60 * 1000;
const MAX_FILES = 1000;
const MAX_FOLDERS = 500;
const MAX_DEPTH = 3;
const HEAD_BYTES = 256 * 1024;
const AT_ONCE = 5;
// Of the locked files of a folder, only this many are opened by a search: opening costs time.
const OPEN_NOW = 2;
// Enough of a locked file for its header.
const HEADER_BYTES = 4096;

export const BAD_LINK = 'This is not a Google Drive folder link. Copy the link of the folder from Google Drive.';
export const NO_DRIVE = "No Google Drive is connected. Connect it on a server's Backups page first.";
export const NOT_VISIBLE =
  'The app cannot see this folder. It can only see folders and backups that it made, with the same Google client ID and the same Google account. Download the files and upload them here instead.';
export const WRONG_PASSWORD = 'This password does not open the backup. Type it again.';
const TOO_MANY_TRIES = 'Too many wrong passwords. Wait 15 minutes, then try again.';
const TOO_MANY = `${MAX_OPEN} uploads are still open. Wait for one to finish, then try again.`;
const NO_ROOM = "There is not enough free space on the app's disk for this file.";
const GONE = 'This upload no longer exists. Choose the file again.';
const UNREADABLE = 'The file could not be read. Import it again.';

const ID = /^[\w-]{10,200}$/;

/** The id in a Drive folder or file link, or null. The link itself is never opened. */
export function parseDriveLink(text) {
  const value = String(text).trim();
  if (ID.test(value)) return value;
  let url;
  try {
    url = new URL(value);
  } catch {
    return null;
  }
  if (url.protocol !== 'https:' || url.host !== 'drive.google.com') return null;
  const id =
    url.pathname === '/open'
      ? url.searchParams.get('id')
      : /^\/(?:drive\/(?:u\/\d+\/)?folders|file\/d)\/([^/]+)(?:\/(?:view|edit|preview))?\/?$/.exec(url.pathname)?.[1];
  return id && ID.test(id) ? id : null;
}

const equal = (a, b) => Boolean(a && b) && a.toLowerCase() === b.toLowerCase();

/**
 * Which server a backup belongs to. source: {name, host, machineId, fromName};
 * servers: [{id, name, host, machineId}]. Returns {serverId, kind, reason}. Pure.
 */
export function matchServer(source, servers) {
  // A name taken from a file name lost its spaces and capitals.
  const named = (s) => (source.fromName ? Boolean(source.name) && slugOf(s.name) === slugOf(source.name) : equal(s.name, source.name));
  const hosted = (s) => equal(s.host, source.host);
  const machine = servers.filter((s) => source.machineId && s.machineId === source.machineId);
  const exact = machine.find(named) ?? machine.find(hosted);
  if (exact) {
    const what = named(exact) ? 'name' : 'address';
    return { serverId: exact.id, kind: 'same', reason: `Same server: the same machine and ${what}.` };
  }
  for (const [found, why] of [
    [machine[0], 'the same machine'],
    [servers.find(named), 'the same name'],
    [servers.find(hosted), 'the same address'],
  ]) {
    if (found) return { serverId: found.id, kind: 'probably', reason: `Probably ${found.name}: ${why}.` };
  }
  return { serverId: null, kind: 'unknown', reason: 'Unknown server. Choose one, or add it.' };
}

const described = (info) => ({
  manifest: info.manifest,
  contents: info.contents,
  serverName: info.serverName,
  createdAt: info.createdAt,
});

/** What a file name and its folder say, for a file whose description cannot be read. */
function byName(name, folder) {
  const named = fromFileName(name);
  // The app's folders in Drive are named after their server.
  const serverName = named && folder && slugOf(folder) === slugOf(named.serverName) ? folder : named?.serverName;
  return { manifest: null, contents: null, serverName: serverName ?? null, createdAt: named?.createdAt ?? null };
}

export function createImports(context) {
  const { db, google, backups, passwords, dataDir } = context;
  const tries = createLoginLimiter({ perAddress: 10, total: 10 });
  const incoming = path.join(dataDir, DISK_FOLDER, 'incoming');
  const uploads = new Map();
  const reads = new Set();
  let search = { seq: 0, running: false, items: [], error: null, link: '', done: null };
  // The backups found by themselves after a connect, per Google account. Apart from the search above.
  const older = new Map(); // accountId -> {seq, running, items, error}
  let looks = 0;
  const everyItem = () => [...search.items, ...[...older.values()].flatMap((result) => result.items)];
  let closed = false;

  // Nothing from before the start is known any more.
  rmSync(incoming, { recursive: true, force: true });

  function track(promise) {
    reads.add(promise);
    promise.finally(() => reads.delete(promise));
    return promise;
  }

  function discard(upload) {
    uploads.delete(upload.key);
    rmSync(upload.file, { force: true });
  }

  function expire() {
    for (const upload of [...uploads.values()]) {
      if (!upload.busy && upload.state !== 'reading' && Date.now() - upload.touched > DAY) discard(upload);
    }
  }
  const timer = setInterval(expire, 60 * 60 * 1000);
  timer.unref();

  // Uploads

  /** Returns {id, piece} or {status, error}. The name is only a label. */
  async function startUpload(session, name, size) {
    expire();
    const label = String(name).replace(/\p{Cc}/gu, ' ').slice(0, 200);
    const length = /^\d{1,15}$/.test(String(size)) ? Number(size) : 0;
    if (!label || length < 1 || length > MAX_SIZE) return { status: 400, error: 'Choose a file that is not empty.' };
    let open_ = [...uploads.values()].filter((u) => u.session === session && u.state === 'open');
    // The same file again: the new attempt replaces the old one.
    const again = open_.find((u) => u.fileName === label && u.size === length && !u.busy);
    const idle = open_.length >= MAX_OPEN ? open_.find((u) => !u.busy && Date.now() - u.touched > IDLE) : null;
    for (const old of new Set([again, idle].filter(Boolean))) discard(old);
    open_ = open_.filter((u) => uploads.has(u.key));
    if (open_.length >= MAX_OPEN || uploads.size >= MAX_UPLOADS) return { status: 429, error: TOO_MANY };

    const key = randomBytes(16).toString('hex');
    const upload = {
      key,
      from: 'upload',
      session,
      fileName: label,
      size: length,
      received: 0,
      busy: true,
      touched: Date.now(),
      state: 'open',
      file: path.join(incoming, `${key}.part`),
      folder: 'Upload',
    };
    // Entered before the first await, so the limit holds for calls made at the same time.
    uploads.set(key, upload);
    try {
      await mkdir(incoming, { recursive: true, mode: 0o700 });
      const disk = await statfs(incoming);
      if (disk.bavail * disk.bsize < length + RESERVE) {
        uploads.delete(key);
        return { status: 507, error: NO_ROOM };
      }
      await (await open(upload.file, 'wx', 0o600)).close();
    } catch (error) {
      discard(upload);
      console.error(`An upload could not be started: ${error.message}`);
      return { status: 500, error: 'The upload could not be started. Check the container log.' };
    }
    upload.busy = false;
    return { id: key, piece: PIECE };
  }

  const received = (id) => uploads.get(id)?.received ?? null;

  /**
   * Appends one piece. It must start where the file ends. Returns {received, done},
   * or {status, error, received}.
   */
  async function writePiece(id, offset, source) {
    const upload = uploads.get(id);
    if (!upload) return { status: 404, error: GONE };
    if (upload.busy || upload.state !== 'open' || offset !== upload.received) {
      return { status: 409, error: 'The upload is at another place.', received: upload.received };
    }
    upload.busy = true;
    let file = null;
    let piece = 0;
    let refused = null;
    try {
      file = await open(upload.file, 'r+');
      for await (const chunk of source) {
        piece += chunk.length;
        // The rest is still read, so that the answer can be sent.
        if (piece > PIECE) refused ??= { status: 413, error: 'This piece is too large.' };
        else if (upload.received + chunk.length > upload.size) {
          refused = { status: 400, error: 'The file is larger than announced. Choose the file again.' };
        }
        if (refused) {
          if (piece > 2 * PIECE) break;
          continue;
        }
        await file.write(chunk, 0, chunk.length, upload.received);
        upload.received += chunk.length;
      }
    } catch (error) {
      // A broken connection: what arrived stays, and the next piece goes on from there.
      if (error.code === 'ENOSPC') refused = { status: 507, error: NO_ROOM };
    } finally {
      await file?.close().catch(() => {});
      upload.busy = false;
      upload.touched = Date.now();
    }
    if (refused) {
      discard(upload);
      return refused;
    }
    const done = upload.received === upload.size;
    if (done) read(upload);
    return { received: upload.received, done };
  }

  /** The plain bytes of a source, and what a locked one is known to hold. */
  async function opened(source, locked, size) {
    if (!locked) return { source };
    const { body, headerLength } = await openAge(source, passwords.all());
    const plain = Readable.from(body, { objectMode: false });
    plain.once('close', () => source.destroy());
    return { source: plain, plainSize: plainSize(size, headerLength) };
  }

  async function looksLocked(file) {
    const handle = await open(file, 'r');
    try {
      const { buffer } = await handle.read(Buffer.alloc(22), 0, 22, 0);
      return buffer.toString('latin1') === 'age-encryption.org/v1\n';
    } finally {
      await handle.close();
    }
  }

  /** An uploaded file is read to its end, so that a damaged one is refused at once. */
  function read(upload) {
    upload.state = 'reading';
    let raw = null;
    track(
      (async () => {
        upload.locked = await looksLocked(upload.file);
        raw = createReadStream(upload.file);
        raw.on('error', () => {});
        const { source, plainSize: plain } = await opened(raw, upload.locked, upload.size);
        const info = await inspectArchive(source, { full: true, fileName: upload.fileName });
        Object.assign(upload, described(info), { plainSize: plain, state: 'ready' });
      })().catch((error) => {
        raw?.destroy();
        if (error instanceof LockedError) {
          return Object.assign(upload, byName(upload.fileName, ''), { state: 'locked' });
        }
        const known = error instanceof InspectError || error instanceof AgeError;
        if (!known) console.error(`An upload could not be read: ${error.message}`);
        upload.state = 'error';
        upload.error = known ? error.message : 'The file could not be read. Upload it again.';
        rmSync(upload.file, { force: true });
      }),
    );
  }

  function remove(key) {
    const upload = uploads.get(key);
    if (upload && !upload.busy && upload.state !== 'reading') discard(upload);
    search.items = search.items.filter((item) => item.key !== key);
    for (const result of older.values()) result.items = result.items.filter((item) => item.key !== key);
  }

  // Google Drive

  function accounts() {
    const rows = db
      .prepare("SELECT server_id, account_id FROM drive_connections WHERE state = 'connected' ORDER BY connected_at")
      .all();
    return [...new Map(rows.map((row) => [row.account_id, row])).values()];
  }

  async function everyFile(serverId, q, work) {
    let pageToken;
    do {
      const page = await google.listFiles(serverId, q, { pageToken });
      for (const file of page.files) work(file);
      pageToken = page.nextPageToken;
    } while (pageToken && !closed);
  }

  const isArchive = (file) => file.mimeType !== FOLDER_TYPE && /\.tar\.gz(\.age)?$/i.test(String(file.name));

  async function walk(serverId, top, take) {
    const queue = [{ id: top.id, name: top.name, depth: 0 }];
    const seen = new Set([top.id]);
    for (let i = 0; i < queue.length && i < MAX_FOLDERS; i += 1) {
      const folder = queue[i];
      await everyFile(serverId, `${quote(folder.id)} in parents and trashed = false`, (file) => {
        if (isArchive(file)) take(file, folder.name);
        else if (file.mimeType === FOLDER_TYPE && folder.depth < MAX_DEPTH && !seen.has(file.id)) {
          seen.add(file.id);
          queue.push({ id: file.id, name: file.name, depth: folder.depth + 1 });
        }
      });
    }
  }

  /** The .tar.gz files to show: [{id, name, size, modifiedTime, folder, serverId, accountId}]. */
  async function collect(id, from = accounts()) {
    const found = new Map();
    const takeFor = (account) => (file, folder) => {
      if (found.size < MAX_FILES && !found.has(file.id)) {
        found.set(file.id, { ...file, folder, serverId: account.server_id, accountId: account.account_id });
      }
    };
    let failed = null;
    for (const account of from) {
      const serverId = account.server_id;
      const take = takeFor(account);
      try {
        if (id) {
          const top = await google.getFile(serverId, id);
          if (!top || top.trashed) continue;
          if (top.mimeType === FOLDER_TYPE) await walk(serverId, top, take);
          else if (isArchive(top)) take(top, '');
          return [...found.values()];
        }
        const folders = new Map();
        await everyFile(serverId, `mimeType = ${quote(FOLDER_TYPE)} and trashed = false`, (f) => folders.set(f.id, f.name));
        await everyFile(serverId, `mimeType != ${quote(FOLDER_TYPE)} and trashed = false`, (file) => {
          if (isArchive(file)) take(file, folders.get(file.parents?.[0]) ?? '');
        });
      } catch (error) {
        if (!(error instanceof GoogleError)) throw error;
        failed = error;
      }
    }
    if (failed && !found.size) throw failed;
    if (id) throw new GoogleError(NOT_VISIBLE);
    return [...found.values()];
  }

  /** A found file before it is read. */
  function itemOf(file) {
    const name = String(file.name).slice(0, 200);
    const folder = String(file.folder ?? '').slice(0, 200);
    return {
      key: randomBytes(16).toString('hex'),
      from: 'drive',
      state: 'ready',
      fileName: name,
      size: Number(file.size) || 0,
      folder,
      group: `${file.accountId} ${file.parents?.[0] ?? folder}`,
      driveFileId: file.id,
      accountId: file.accountId,
      serverId: file.serverId,
      locked: /\.age$/i.test(name),
      ...byName(name, folder),
    };
  }

  async function download(item, options) {
    const from = google.serverFor({ server_id: item.serverId, account_id: item.accountId });
    const response = await google.downloadFile(from, item.driveFileId, options);
    return Readable.fromWeb(response.body);
  }

  /** Reads the description at the start of a found file into its item. */
  async function describeFound(item) {
    if (item.locked && !passwords.all().length) return void (item.state = 'locked');
    let raw = null;
    try {
      raw = await download(item, { range: `bytes=0-${HEAD_BYTES - 1}` });
      raw.on('error', () => {});
      const { source, plainSize: plain } = await opened(raw, item.locked, item.size);
      item.plainSize = plain;
      const info = await inspectArchive(source, { head: true, fileName: item.fileName });
      if (info.manifest) Object.assign(item, described(info));
      item.state = 'ready';
    } catch (error) {
      // Shown by its file name; an import reads all of it.
      item.state = error instanceof LockedError ? 'locked' : 'ready';
    } finally {
      raw?.destroy();
    }
  }

  /**
   * Reads the descriptions of found files. Of the locked ones of a folder only the newest are opened now,
   * the others when they are chosen. read is told about each item when its state is known.
   */
  async function readFound(items, read = () => {}) {
    const first = new Map(); // folder -> its newest locked items
    const now = [];
    const later = [];
    for (const item of [...items].sort((a, b) => (b.createdAt ?? 0) - (a.createdAt ?? 0))) {
      if (!item.locked) {
        now.push(item);
        continue;
      }
      const seen = first.get(item.group) ?? [];
      first.set(item.group, seen);
      if (seen.length < OPEN_NOW) {
        seen.push(item);
        now.push(item);
      } else later.push(item);
    }
    let next = 0;
    const worker = async () => {
      while (next < now.length && !closed) {
        const item = now[next++];
        await describeFound(item);
        read(item);
      }
    };
    await Promise.all(Array.from({ length: AT_ONCE }, worker));
    for (const item of later) {
      item.state = first.get(item.group).some((other) => other.state === 'ready') ? 'ready' : 'locked';
      read(item);
    }
  }

  async function runSearch(current, id, from) {
    try {
      const files = await collect(id, from);
      await readFound(files.map(itemOf), (item) => {
        // A file that is not a backup of this app is left out.
        if (item.manifest || fromFileName(item.fileName)) current.items.push(item);
      });
      current.items.sort((a, b) => (b.createdAt ?? 0) - (a.createdAt ?? 0));
      if (!current.items.length) current.error = 'No backups were found there.';
    } catch (error) {
      if (!(error instanceof GoogleError)) console.error(`A search in Google Drive failed: ${error.message}`);
      current.error = error instanceof GoogleError ? error.message : 'The search failed. Check the container log.';
    } finally {
      current.running = false;
    }
  }

  // Locked files

  /** Whether the password opens the file of this item. Only its header is read. */
  async function opens(item, password) {
    const source =
      item.from === 'upload'
        ? createReadStream(item.file)
        : await download(item, { range: `bytes=0-${HEADER_BYTES - 1}` });
    source.on('error', () => {});
    try {
      await openAge(source, [password]);
      return true;
    } catch (error) {
      if (error instanceof AgeError) return false;
      throw error;
    } finally {
      source.destroy();
    }
  }

  /** Every locked item is tried again, in the background. */
  function retryLocked() {
    for (const upload of uploads.values()) if (upload.state === 'locked') read(upload);
    for (const result of [search, ...older.values()]) {
      const locked = result.items.filter((item) => item.state === 'locked' && item.from === 'drive');
      if (!locked.length) continue;
      for (const item of locked) item.state = 'reading';
      // A search of the same list may run too, so the two are counted apart.
      result.reading = (result.reading ?? 0) + 1;
      track(readFound(locked).finally(() => (result.reading -= 1)));
    }
  }

  /** Tries a typed password on these items. One that fits is kept, and every locked item is tried with it. */
  async function tryPassword(items, password) {
    if (!items.length) return { error: 'This backup is no longer in the list. Find it again.' };
    if (!password || password.length > 1000) return { error: WRONG_PASSWORD };
    const right = tries.take('unlock');
    if (!right) return { error: TOO_MANY_TRIES };
    try {
      for (const item of items) {
        if (!(await opens(item, password))) continue;
        right();
        passwords.remember(password);
        retryLocked();
        return {};
      }
    } catch (error) {
      if (!(error instanceof GoogleError)) console.error(`A locked file could not be read: ${error.message}`);
      return { error: error instanceof GoogleError ? error.message : UNREADABLE };
    }
    return { error: WRONG_PASSWORD };
  }

  const unlock = (key, password) =>
    tryPassword(
      [...uploads.values(), ...everyItem()].filter((item) => item.key === key && item.state === 'locked'),
      password,
    );

  /** One password for the older backups: it is tried on the newest locked file of each folder. */
  function unlockOlder(serverId, password) {
    const own = connectionOf(serverId);
    const result = own && older.get(own.account_id);
    const locked = (result?.items ?? []).filter((item) => item.state === 'locked');
    const folders = new Map(locked.reverse().map((item) => [item.group, item]));
    return tryPassword([...folders.values()].slice(0, 10), password);
  }

  /** Starts a search in the background. Returns {} or {error}. */
  function startSearch(text) {
    if (closed) return { error: 'The app is stopping.' };
    if (search.running) return { error: 'A search is already running.' };
    const link = String(text).trim();
    const id = link ? parseDriveLink(link) : null;
    if (link && !id) return { error: BAD_LINK };
    if (!accounts().length) return { error: NO_DRIVE };
    search = { seq: search.seq + 1, running: true, items: [], error: null, link };
    search.done = runSearch(search, id);
    return {};
  }

  const connectionOf = (serverId) =>
    db.prepare("SELECT server_id, account_id FROM drive_connections WHERE server_id = ? AND state = 'connected'").get(serverId);

  /** Looks in the Google account of this server for every backup this app made. Never throws. */
  function findOlder(serverId) {
    try {
      const own = closed ? null : connectionOf(serverId);
      if (!own || older.get(own.account_id)?.running) return;
      const current = { seq: (looks += 1), running: true, items: [], error: null };
      older.set(own.account_id, current);
      track(runSearch(current, null, [own]));
    } catch (error) {
      console.error(`The search for older backups did not start: ${error.message}`);
    }
  }

  /**
   * The found backups that are in no list, by the server they are from, newest first:
   * {seq, running, error, groups: [{key, name, host, createdAt, count}]}. Null before any search.
   */
  function olderOf(serverId) {
    const own = connectionOf(serverId);
    const result = own && older.get(own.account_id);
    if (!result) return null;
    const groups = new Map();
    // A safety backup holds the state before a restore, so it is offered only when there is no other.
    const safety = (item) => (item.manifest?.safety ? 1 : 0);
    const newest = [...result.items].sort((a, b) => safety(a) - safety(b) || (b.createdAt ?? 0) - (a.createdAt ?? 0));
    for (const item of newest.filter((found) => !inList(null, found))) {
      const told = item.manifest?.server;
      const name = told?.name ?? item.serverName ?? 'Unknown server';
      const host = told?.host ?? null;
      // A file that was not read joins the server of the same name.
      const id =
        (!item.manifest && [...groups].find(([, group]) => slugOf(group.name) === slugOf(name))?.[0]) ||
        JSON.stringify([name, host]);
      if (!groups.has(id)) {
        groups.set(id, { key: item.key, name, host, createdAt: item.createdAt, count: 0, locked: item.state === 'locked' });
      }
      groups.get(id).count += 1;
    }
    const running = result.running || result.reading > 0;
    return { seq: result.seq, running, error: result.error, groups: [...groups.values()] };
  }

  /** "Show all": the found backups become the list on the Import page. */
  function showOlder(serverId) {
    const own = connectionOf(serverId);
    const result = own && older.get(own.account_id);
    if (!result || search.running) return;
    search = { seq: search.seq + 1, running: false, items: [...result.items], error: null, link: '' };
  }

  // The list and the import

  const items = () => [...uploads.values()].filter((u) => u.state !== 'open').concat(search.items);

  const inList = (serverId, item) =>
    db
      .prepare(
        `SELECT 1 FROM backups WHERE (? IS NULL OR server_id = ?) AND state != 'failed'
         AND (drive_file_id = ? OR json_extract(manifest, '$.backupId') = ?)`,
      )
      .get(serverId, serverId, item.driveFileId ?? null, item.manifest?.backupId ?? null) !== undefined;

  /** What the page shows: the items with the server each seems to belong to. */
  function list() {
    const servers = db
      .prepare('SELECT id, name, host, info FROM servers ORDER BY name')
      .all()
      .map(({ info, ...server }) => ({ ...server, machineId: info ? (JSON.parse(info).machineId ?? null) : null }));
    const rows = items().map((item) => {
      const told = item.manifest?.server;
      const source = told?.name || told?.host
        ? { name: told.name, host: told.host, machineId: told.machineId }
        : { name: item.serverName, host: null, machineId: told?.machineId ?? null, fromName: true };
      return {
        ...item,
        source,
        server: told ?? null,
        match: matchServer(source, servers),
        already: item.state === 'ready' && inList(null, item),
      };
    });
    return { rows, servers };
  }

  /** A drive file without a description is read completely before it can be restored. */
  function readFromDrive(backupId, serverId, item) {
    const finish = (values) => {
      if (closed) return;
      const set = Object.keys(values).map((key) => `${key} = ?`);
      db.prepare(`UPDATE backups SET ${set.join(', ')}, finished_at = ? WHERE id = ?`).run(
        ...Object.values(values),
        Date.now(),
        backupId,
      );
    };
    track(
      (async () => {
        try {
          const raw = await download({ ...item, serverId });
          raw.on('error', () => {});
          const { source, plainSize: plain } = await opened(raw, item.locked, item.size);
          const info = await inspectArchive(source, { full: true, fileName: item.fileName });
          finish({
            state: 'done',
            ...(item.locked && { plain_size: plain }),
            contents: JSON.stringify(info.contents),
            manifest: info.manifest && JSON.stringify(info.manifest),
          });
        } catch (error) {
          const known = [InspectError, GoogleError, AgeError].some((kind) => error instanceof kind);
          if (!known && !closed) console.error(`Reading backup ${backupId} failed: ${error.message}`);
          finish({ state: 'failed', error: known ? error.message : UNREADABLE });
        }
      })(),
    );
  }

  /** Makes one row in the list. Returns {id, serverId, state} or {error}. */
  function addOne(key, serverId) {
    const item = uploads.get(key) ?? everyItem().find((other) => other.key === key);
    if (item?.state === 'locked') return { error: `${item.fileName}: type its password first.` };
    if (!item || item.state !== 'ready') return { error: 'A chosen file is no longer in the list. Find it again.' };
    const server = /^\d{1,15}$/.test(serverId) ? db.prepare('SELECT * FROM servers WHERE id = ?').get(Number(serverId)) : null;
    if (!server) return { error: `${item.fileName}: choose a server under "Belongs to".` };
    if (inList(server.id, item)) return { error: `${item.fileName}: already in the list of ${server.name}.` };

    const createdAt = item.createdAt ?? Date.now();
    let name = /^[\w .()-]{1,200}\.tar\.gz(\.age)?$/.test(item.fileName) ? item.fileName : fileName(server.name, new Date(createdAt));
    if (item.locked && !name.endsWith('.age')) name += '.age';
    const upload = item.from === 'upload';
    const state = upload || item.manifest ? 'done' : 'running';
    const id = Number(
      db
        .prepare(
          `INSERT INTO backups (server_id, "trigger", state, target, file_name, drive_file_id, account_id, size,
             contents, manifest, created_at, finished_at, locked, plain_size)
           VALUES (?, 'import', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        )
        .run(
          server.id,
          state,
          upload ? 'disk' : 'drive',
          name,
          item.driveFileId ?? null,
          item.accountId ?? null,
          item.size,
          item.contents ? JSON.stringify(item.contents) : null,
          item.manifest ? JSON.stringify(item.manifest) : null,
          createdAt,
          state === 'done' ? Date.now() : null,
          item.locked ? 1 : 0,
          item.plainSize ?? null,
        ).lastInsertRowid,
    );
    if (upload) {
      try {
        const target = backups.filePath(server.id, id);
        mkdirSync(path.dirname(target), { recursive: true, mode: 0o700 });
        renameSync(item.file, target);
      } catch (error) {
        db.prepare('DELETE FROM backups WHERE id = ?').run(id);
        console.error(`An upload could not be kept: ${error.message}`);
        return { error: `${item.fileName}: the file could not be kept. Upload it again.` };
      }
      uploads.delete(item.key);
    } else if (state === 'running') {
      readFromDrive(id, server.id, item);
    }
    return { id, serverId: server.id, state };
  }

  return {
    startUpload,
    writePiece,
    received,
    remove,
    startSearch,
    findOlder,
    olderOf,
    showOlder,
    list,
    add: addOne,
    unlock,
    unlockOlder,
    connected: () => accounts().length > 0,
    search: () => search,
    /** What the page polls: it reloads when state changes. */
    progress() {
      const reading = [...uploads.values(), ...search.items].filter((u) => u.state === 'reading').length;
      let text = '';
      if (search.running) text = `Searching Google Drive… ${search.items.length} found`;
      else if (reading) text = 'Reading the file…';
      return { state: `${search.seq}:${search.running ? 1 : 0}:${reading}`, text };
    },
    async wait() {
      await search.done;
      await Promise.all(reads);
    },
    close() {
      closed = true;
      clearInterval(timer);
    },
  };
}
