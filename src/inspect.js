// Reads a backup file to learn what it holds. The file is untrusted: it is streamed, nothing is
// stored or unpacked, and everything that is kept has a limit and a checked shape.
import { pipeline } from 'node:stream';
import { createGunzip } from 'node:zlib';
import { cleanFolder } from './backup.js';
import { FOLDERS } from './discovery.js';
import { savedUsers } from './mysql-users.js';
import { SITE_NAME, validDatabase, validFolder } from './sites.js';

export const NOT_BACKUP = 'This file is not a Holdfast backup.';
export const DAMAGED = 'The file is damaged or not complete.';

export class InspectError extends Error {}

const BLOCK = 512;
const MAX_ENTRIES = 5_000_000;
const MAX_NAME = 16 * 1024;
const MAX_META = 4 * 1024 * 1024;
const MAX_ITEMS = 500;
const META = 'server-manager/';
const META_FILES = new Set(['manifest.json', 'facts', 'items', 'containers', 'users', 'dbusers']);
const CONTAINER = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,254}$/;
const DATABASE = /^((mysql|postgres):(host|docker:[A-Za-z0-9][A-Za-z0-9_.-]{0,254})|mysql:site:[a-z0-9][a-z0-9-]{0,59})$/;
const SITE_DUMP = /^databases\/mysql-site-([a-z0-9][a-z0-9-]{0,59})\.sql$/;
const DUMP = /^databases\/(mysql|postgres)-(?:(host)|docker-([A-Za-z0-9][A-Za-z0-9_.-]*))\.sql$/;
const VOLUME = /^(var\/lib\/docker\/volumes\/([A-Za-z0-9][A-Za-z0-9_.-]*)\/_data)(\/|$)/;
// A browser adds " (1)" to a second download of the same file.
const FILE_NAME = /^([a-z0-9-]+)_(\d{4}-\d\d-\d\d)_(\d\d)-(\d\d)-(\d\d)(?: ?\(\d{1,3}\))?\.tar\.gz(?:\.age)?$/i;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const EARLIEST = Date.UTC(2000, 0, 1);
const LATEST = Date.UTC(2100, 0, 1);

/** {serverName, createdAt} as the file name says, or null. */
export function fromFileName(name) {
  const match = FILE_NAME.exec(String(name ?? ''));
  if (!match) return null;
  const [, slug, day, hour, minute, second] = match;
  const createdAt = date(`${day}T${hour}:${minute}:${second}Z`);
  return createdAt === null ? null : { serverName: slug.slice(0, 60), createdAt };
}

function date(value) {
  const time = typeof value === 'string' ? Date.parse(value) : NaN;
  return time >= EARLIEST && time < LATEST ? time : null;
}

/** A short text without control characters, or null. */
const text = (value, max = 200) =>
  typeof value === 'string' && value && value.length <= max && !/[\p{Cc}]/u.test(value) ? value : null;

const folderPath = (value) => (typeof value === 'string' ? (cleanFolder(value).path ?? null) : null);

const zeroSeparated = (buffer, width) => {
  const fields = (buffer?.toString('utf8') ?? '').split('\0');
  const rows = [];
  for (let i = 0; i + width < fields.length && rows.length < MAX_ITEMS; i += width) rows.push(fields.slice(i, i + width));
  return rows;
};

const linesOf = (buffer) => (buffer?.toString('utf8') ?? '').split('\n').filter(Boolean).slice(0, MAX_ITEMS);

function json(value) {
  try {
    const parsed = JSON.parse(value);
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : null;
  } catch {
    return null;
  }
}

/** Puts the files of server-manager/ together. Null when this is not our description. */
function buildManifest(meta) {
  const head = json(meta.get('manifest.json')?.toString('utf8') ?? '');
  if (head?.format !== 1 || head.app !== 'server-manager') return null;
  const server = head.server && typeof head.server === 'object' ? head.server : {};
  const [facts = []] = zeroSeparated(meta.get('facts'), 3);
  const [machine, hostname, os] = facts;

  const contents = { folders: [], volumes: [], databases: [] };
  for (const [kind, name, path] of zeroSeparated(meta.get('items'), 3)) {
    if (kind === 'd') {
      if (DATABASE.test(name)) contents.databases.push(name);
    } else if (kind === 'f') {
      const item = { name: folderPath(name), path: folderPath(path) };
      if (item.name && item.path) contents.folders.push(item);
    } else if (kind === 'v' && CONTAINER.test(name) && folderPath(path)) {
      contents.volumes.push({ name, path: folderPath(path) });
    }
  }

  const containers = [];
  for (const line of linesOf(meta.get('containers'))) {
    const found = json(line);
    const name = text(found?.name, 256)?.replace(/^\//, '');
    if (!name || !CONTAINER.test(name)) continue;
    const mounted = (Array.isArray(found.mounts) ? found.mounts : [])
      .filter((mount) => mount?.Type === 'volume' && typeof mount.Name === 'string' && CONTAINER.test(mount.Name))
      .slice(0, MAX_ITEMS)
      .map((mount) => mount.Name);
    containers.push({
      name,
      image: text(found.image, 500),
      running: found.running === true,
      project: text(found.project),
      service: text(found.service),
      workingDir: text(found.workingDir, 1000),
      configFiles: text(found.configFiles, 4000),
      // The names of the volumes it uses.
      ...(mounted.length && { volumes: mounted }),
    });
  }

  const users = [];
  for (const line of linesOf(meta.get('users'))) {
    const match = /^([^:\s\p{Cc}]{1,64}):(\d{1,6})$/u.exec(line);
    const uid = Number(match?.[2]);
    if (uid >= 1000 && uid <= 65533) users.push({ name: match[1], uid });
  }

  const databaseUsers = savedUsers(meta.get('dbusers'));

  const sites = (Array.isArray(head.sites) ? head.sites : []).slice(0, MAX_ITEMS).flatMap((site) => {
    if (typeof site?.name !== 'string' || !SITE_NAME.test(site.name) || !['wordpress', 'typed'].includes(site.kind)) return [];
    const folder = site.folder ? validFolder(site.folder) : null;
    const database = validDatabase(site.database) ? site.database : null;
    return [{ name: site.name, folder, kind: site.kind, ...(database && { database }) }];
  });

  const port = Number(server.port);
  const createdAt = date(head.createdAt);
  return {
    format: 1,
    app: 'server-manager',
    backupId: typeof head.backupId === 'string' && UUID.test(head.backupId) ? head.backupId : null,
    createdAt: createdAt === null ? null : new Date(createdAt).toISOString(),
    server: {
      name: text(server.name, 60),
      host: text(server.host, 253),
      port: Number.isInteger(port) && port >= 1 && port <= 65535 ? port : null,
      username: text(server.username, 64),
      os: text(os) ?? text(server.os),
      hostname: text(hostname, 253) ?? text(server.hostname, 253),
      machineId: /^[0-9a-f]{64}$/.test(machine ?? '') ? machine : null,
    },
    contents,
    containers,
    users,
    // Names only, for the restore page.
    ...(databaseUsers && { databaseUsers }),
    ...(head.safety === true && { safety: true }),
    // A part that Retry made: it holds only what the named backup does not.
    ...(typeof head.partOf === 'string' && UUID.test(head.partOf) && { partOf: head.partOf }),
    ...(sites.length && { sites }),
  };
}

/** What an archive without a description holds, from the names of its members. */
function inference() {
  const databases = new Set();
  const volumes = new Map();
  const roots = new Set();

  const covered = (name) => {
    for (let at = name.lastIndexOf('/'); at > 0; at = name.lastIndexOf('/', at - 1)) {
      if (roots.has(name.slice(0, at))) return true;
    }
    return false;
  };

  return {
    add(raw) {
      const name = raw.replace(/^\.\//, '').replace(/\/+$/, '');
      if (!name || name === '.' || name.length > 1000) return;
      const site = SITE_DUMP.exec(name);
      if (site) {
        if (databases.size < MAX_ITEMS) databases.add(`mysql:site:${site[1]}`);
        return;
      }
      const dump = DUMP.exec(name);
      if (dump) {
        const [, kind, host, container] = dump;
        if (databases.size < MAX_ITEMS) databases.add(host ? `${kind}:host` : `${kind}:docker:${container}`);
        return;
      }
      if (name === 'databases' || name.startsWith('databases/')) return;
      const volume = VOLUME.exec(name);
      if (volume) {
        if (volumes.size < MAX_ITEMS) volumes.set(volume[2], `/${volume[1]}`);
        return;
      }
      // Parents come before what is in them, so the first name seen is the highest.
      if (roots.has(name) || roots.size >= MAX_ITEMS || covered(name)) return;
      roots.add(name);
    },
    contents() {
      const paths = [...roots].map((name) => folderPath(`/${name}`)).filter(Boolean);
      // A known folder is offered as itself, however the archive spells its parts.
      const known = (path) => FOLDERS.indexOf(path);
      paths.sort((a, b) => known(b) - known(a) || a.localeCompare(b));
      return {
        folders: paths.map((path) => ({ name: path, path })),
        volumes: [...volumes].map(([name, path]) => ({ name, path })),
        databases: [...databases],
      };
    },
  };
}

/** Exact reads from the unpacked stream. */
function reader(stream) {
  const iterator = stream[Symbol.asyncIterator]();
  let buffer = Buffer.alloc(0);
  const more = async () => {
    const { value, done } = await iterator.next();
    if (!done) buffer = value;
    return !done;
  };
  return {
    /** n bytes, or null when the stream ends first. */
    async take(n) {
      const parts = [];
      let left = n;
      while (left > buffer.length) {
        parts.push(buffer);
        left -= buffer.length;
        if (!(await more())) return null;
      }
      parts.push(buffer.subarray(0, left));
      buffer = buffer.subarray(left);
      return parts.length === 1 ? parts[0] : Buffer.concat(parts);
    },
    async skip(n) {
      let left = n;
      while (left > buffer.length) {
        left -= buffer.length;
        if (!(await more())) return false;
      }
      buffer = buffer.subarray(left);
      return true;
    },
    async drain() {
      while (await more());
    },
  };
}

const cString = (buffer, at, length) => {
  const field = buffer.subarray(at, at + length);
  const end = field.indexOf(0);
  return field.toString('utf8', 0, end < 0 ? field.length : end);
};

/** Octal, or base-256 for big numbers. NaN when it is neither. */
function numberAt(block, at, length) {
  if (block[at] & 0x80) {
    let value = block[at] & 0x7f;
    for (let i = at + 1; i < at + length; i += 1) value = value * 256 + block[i];
    return value;
  }
  const digits = cString(block, at, length).trim();
  return /^[0-7]*$/.test(digits) ? Number.parseInt(digits || '0', 8) : Number.NaN;
}

function checksumOk(block) {
  let sum = 0;
  for (let i = 0; i < BLOCK; i += 1) sum += i >= 148 && i < 156 ? 32 : block[i];
  return sum === numberAt(block, 148, 8);
}

/** The path and size of a pax header: records of "length key=value\n". */
function paxFields(data) {
  const fields = {};
  let at = 0;
  while (at < data.length) {
    const space = data.indexOf(32, at);
    const length = Number(data.toString('latin1', at, space));
    if (space < 0 || !Number.isSafeInteger(length) || length <= space - at + 1 || at + length > data.length) break;
    const record = data.toString('utf8', space + 1, at + length - 1);
    const equals = record.indexOf('=');
    const key = record.slice(0, equals);
    if (key === 'path' || key === 'size') fields[key] = record.slice(equals + 1);
    at += length;
  }
  return fields;
}

const padded = (size) => Math.ceil(size / BLOCK) * BLOCK;

async function scan(input, { head, full }) {
  const meta = new Map();
  const found = inference();
  let manifest = null;
  let describing = false;
  let entries = 0;
  let headers = 0;
  let metaBytes = 0;
  let longName = null;
  let pax = {};

  const need = (value) => {
    if (value === null || value === false) throw new InspectError(headers ? DAMAGED : NOT_BACKUP);
    return value;
  };
  /** The data of a small entry. */
  const data = async (size) => {
    if (size > MAX_META) throw new InspectError(NOT_BACKUP);
    return need(await input.take(padded(size))).subarray(0, size);
  };
  const describedEnough = () => {
    describing = false;
    manifest = buildManifest(meta);
  };

  for (;;) {
    const block = need(await input.take(BLOCK));
    if (block.every((byte) => byte === 0)) break;
    if (!checksumOk(block)) need(null);
    headers += 1;
    if (headers > MAX_ENTRIES) throw new InspectError(NOT_BACKUP);
    let size = numberAt(block, 124, 12);
    if (!(size >= 0 && size <= 2 ** 50)) need(null);
    const type = String.fromCharCode(block[156]);

    // Headers that only say something about the next entry.
    if (type === 'L' || type === 'x') {
      if (size > (type === 'L' ? MAX_NAME : MAX_META / 4)) throw new InspectError(NOT_BACKUP);
      const extra = await data(size);
      if (type === 'L') longName = cString(extra, 0, extra.length);
      else pax = paxFields(extra);
      continue;
    }
    if (type === 'K' || type === 'g') {
      need(await input.skip(padded(size)));
      continue;
    }

    let name = longName ?? pax.path;
    if (name === undefined || name === null) {
      name = cString(block, 0, 100);
      if (block.toString('latin1', 257, 263) === 'ustar\0') {
        const prefix = cString(block, 345, 155);
        if (prefix) name = `${prefix}/${name}`;
      }
    }
    if (pax.size !== undefined) size = Number(pax.size);
    if (!(size >= 0 && size <= 2 ** 50) || name.length > MAX_NAME) need(null);
    longName = null;
    pax = {};
    entries += 1;

    // A link or a folder has no data, whatever its size field says.
    if ('123456'.includes(type)) size = 0;
    if (entries === 1) describing = name === `${META}manifest.json`;
    if (describing && name.startsWith(META)) {
      const file = name.slice(META.length);
      metaBytes += size;
      if (metaBytes > MAX_META) throw new InspectError(NOT_BACKUP);
      const bytes = await data(size);
      if (META_FILES.has(file) && !meta.has(file)) meta.set(file, Buffer.from(bytes));
      continue;
    }
    if (describing) describedEnough();
    if (manifest && !full) return { manifest, complete: false };
    if (!manifest && head) return { manifest: null, complete: false };
    if (!manifest) found.add(name);
    need(await input.skip(padded(size)));
  }

  if (describing) describedEnough();
  // The end of the gzip stream carries its check sum: only now is the file known to be whole.
  if (full || (!manifest && !head)) await input.drain();
  else return { manifest, complete: false };
  return { manifest, complete: true, contents: manifest ? null : found.contents() };
}

/**
 * {manifest, contents, serverName, createdAt, complete} of a readable .tar.gz.
 * head: give up at once when there is no description at the start.
 * full: read to the end even when there is one, to prove that the file is whole.
 * Without a description the file name has to be one that this app makes.
 */
export async function inspectArchive(readable, { head = false, full = false, fileName = null } = {}) {
  const gunzip = createGunzip();
  let failure = null;
  pipeline(readable, gunzip, (error) => (failure = error));
  let result;
  try {
    result = await scan(reader(gunzip), { head, full });
  } catch (error) {
    if (error instanceof InspectError) throw error;
    if (String(error.code ?? failure?.code).startsWith('Z_')) {
      throw new InspectError(error.message.includes('header check') ? NOT_BACKUP : DAMAGED);
    }
    throw error;
  } finally {
    gunzip.destroy();
    readable.destroy();
  }

  const { manifest, complete } = result;
  const named = fromFileName(fileName);
  if (manifest) {
    return {
      manifest,
      contents: manifest.contents,
      serverName: manifest.server.name ?? named?.serverName ?? null,
      createdAt: date(manifest.createdAt) ?? named?.createdAt ?? null,
      complete,
    };
  }
  const contents = result.contents ?? { folders: [], volumes: [], databases: [] };
  const empty = !(contents.folders.length + contents.volumes.length + contents.databases.length);
  if (!head && (!named || empty)) throw new InspectError(NOT_BACKUP);
  return {
    manifest: null,
    contents,
    serverName: named?.serverName ?? null,
    createdAt: named?.createdAt ?? null,
    complete,
  };
}
