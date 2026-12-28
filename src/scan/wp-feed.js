// The list of known holes of Wordfence Intelligence, with the free key of the admin. It is one JSON
// object of about 100 MB, so it is read record by record into its own small database in the data
// folder. It is downloaded at most once a day, matched here, and nothing about a site is sent.
import { existsSync, renameSync, rmSync } from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { getSetting, setSetting } from '../db.js';

export const FEED_URL = 'https://www.wordfence.com/api/intelligence/v3/vulnerabilities/production';
const DAY = 24 * 60 * 60_000;
export const STALE_MS = 7 * DAY;
// How long to wait before another try.
const BUSY_WAIT = 60 * 60_000;
const ERROR_WAIT = 15 * 60_000;
const TIME_LIMIT = 10 * 60_000;
const MAX_BYTES = 600 * 1024 * 1024;
const MAX_RECORD = 4 * 1024 * 1024;
const KEY = /^[\x21-\x7e]{8,300}$/;

const BAD_KEY = 'Wordfence refused the key. Check it and paste it again.';
const BUSY = 'Wordfence was asked too often. Try again in an hour.';
const UNREACHABLE = 'Wordfence cannot be reached.';
const CUT = 'The download from Wordfence was not complete.';
const NOT_A_LIST = 'Wordfence did not send a list.';

// The messages are made here and nowhere else, so the key can never be in one.
const problem = (message, wait = ERROR_WAIT) => Object.assign(new Error(message), { expose: true, wait });

/**
 * Cuts the big object into its records without holding it in memory. push(chunk) calls onRecord for
 * each value of the outer object. complete() says whether the object was closed.
 */
export function splitRecords(onRecord, max = MAX_RECORD) {
  let depth = 0;
  let inString = false;
  let escaped = false;
  let capturing = false;
  let closed = false;
  let pieces = [];
  let size = 0;
  const keep = (piece) => {
    size += piece.length;
    // A record that is too big is left out.
    if (size <= max) pieces.push(Buffer.from(piece));
  };
  return {
    push(chunk) {
      let from = 0;
      for (let i = 0; i < chunk.length; i += 1) {
        const byte = chunk[i];
        if (inString) {
          if (escaped) escaped = false;
          else if (byte === 92) escaped = true;
          else if (byte === 34) inString = false;
        } else if (byte === 34) inString = true;
        else if (byte === 123 || byte === 91) {
          depth += 1;
          if (depth === 2 && !capturing) {
            capturing = true;
            from = i;
          }
        } else if (byte === 125 || byte === 93) {
          depth -= 1;
          if (depth === 1 && capturing) {
            keep(chunk.subarray(from, i + 1));
            if (size <= max) onRecord(Buffer.concat(pieces).toString('utf8'));
            pieces = [];
            size = 0;
            capturing = false;
          } else if (depth === 0) closed = true;
        }
      }
      if (capturing) keep(chunk.subarray(from));
    },
    complete: () => closed && depth === 0 && !inString,
  };
}

const text = (value, max) =>
  typeof value === 'string' ? value.replace(/[\p{Cc}\u2028\u2029\u202a-\u202e\u2066-\u2069]+/gu, ' ').trim().slice(0, max) : '';

const version = (value) => text(value, 40) || '*';

function linkOf(references) {
  const links = (Array.isArray(references) ? references : []).filter(
    (link) => typeof link === 'string' && link.length <= 300 && /^https?:\/\/[!-~]+$/.test(link),
  );
  return links.find((link) => /^https:\/\/(www\.)?wordfence\.com\//.test(link)) ?? links[0] ?? '';
}

function creditOf(copyrights) {
  const notices = Object.values(copyrights ?? {}).map((entry) => text(entry?.notice, 250));
  return notices.filter(Boolean).join(' ') || text(copyrights?.message, 400);
}

/** What is kept of one record of the feed: a row for each software it names. */
export function feedRows(record) {
  if (!record || typeof record !== 'object' || !Array.isArray(record.software)) return [];
  const shared = {
    id: text(record.id, 80),
    title: text(record.title, 300),
    cve: /^CVE-\d{4}-\d{4,10}$/.test(record.cve) ? record.cve : '',
    score: Number.isFinite(Number(record.cvss?.score)) ? Number(record.cvss?.score) : null,
    rating: text(record.cvss?.rating, 20).toLowerCase(),
    link: linkOf(record.references),
    copyright: creditOf(record.copyrights),
    informational: record.informational === true ? 1 : 0,
  };
  return record.software.slice(0, 200).flatMap((software) => {
    const type = software?.type;
    const slug = text(software?.slug, 200).toLowerCase();
    if (!['plugin', 'theme', 'core'].includes(type) || !slug) return [];
    const ranges = Object.values(software.affected_versions ?? {})
      .slice(0, 100)
      .filter((r) => r && typeof r === 'object')
      .map((r) => ({
        from: version(r.from_version),
        fromInclusive: r.from_inclusive !== false,
        to: version(r.to_version),
        toInclusive: r.to_inclusive === true,
      }));
    if (!ranges.length) return [];
    const patched = Array.isArray(software.patched_versions) ? software.patched_versions : [];
    const fixed = software.patched === false ? [] : patched.slice(0, 50).map((v) => text(v, 40)).filter(Boolean);
    return [{ ...shared, type, slug, name: text(software.name, 200), ranges: JSON.stringify(ranges), fixed: JSON.stringify(fixed) }];
  });
}

const COLUMNS = ['type', 'slug', 'name', 'id', 'title', 'cve', 'score', 'rating', 'ranges', 'fixed', 'link', 'copyright', 'informational'];

/** A new list, built beside the old one and put in its place only when it is complete. */
function builder(file) {
  const temporary = `${file}.new`;
  rmSync(temporary, { force: true });
  const db = new DatabaseSync(temporary);
  db.exec(`PRAGMA journal_mode = OFF; PRAGMA synchronous = OFF;
    CREATE TABLE holes (${COLUMNS.join(', ')});
    CREATE TABLE meta (at INTEGER, count INTEGER);
    BEGIN`);
  const insert = db.prepare(`INSERT INTO holes VALUES (${COLUMNS.map(() => '?').join(', ')})`);
  let count = 0;
  const records = splitRecords((json) => {
    let record;
    try {
      record = JSON.parse(json);
    } catch {
      return;
    }
    for (const row of feedRows(record)) {
      insert.run(...COLUMNS.map((column) => row[column]));
      count += 1;
    }
  });
  return {
    push: records.push,
    finish(at) {
      if (!records.complete()) throw problem(CUT);
      if (!count) throw problem(NOT_A_LIST);
      db.prepare('INSERT INTO meta VALUES (?, ?)').run(at, count);
      db.exec('COMMIT; CREATE INDEX holes_software ON holes (type, slug)');
      db.close();
      renameSync(temporary, file);
    },
    drop() {
      if (db.isOpen) db.close();
      rmSync(temporary, { force: true });
    },
  };
}

export function createWpFeed({ db, dataDir, crypto, url = FEED_URL, now = Date.now, timeMs = TIME_LIMIT }) {
  const file = path.join(dataDir, 'wordfence.db');
  let current = null;
  let closed = false;

  const savedKey = () => {
    const stored = getSetting(db, 'wp_feed_key');
    return stored ? crypto.decrypt(stored) : '';
  };
  const note = (error, wait) => {
    if (closed) return;
    setSetting(db, 'wp_feed_error', error);
    setSetting(db, 'wp_feed_next', String(wait ? now() + wait : 0));
  };

  function list() {
    if (!existsSync(file)) return null;
    const reader = new DatabaseSync(file, { readOnly: true });
    try {
      const meta = reader.prepare('SELECT at, count FROM meta').get();
      return meta ? { reader, at: meta.at, count: meta.count } : null;
    } catch {
      reader.close();
      return null;
    }
  }
  const age = () => {
    const found = list();
    found?.reader.close();
    return found ? now() - found.at : Infinity;
  };

  async function request(key, signal) {
    let address = new URL(url);
    for (let hop = 0; hop < 4; hop += 1) {
      const response = await fetch(address, {
        headers: { authorization: `Bearer ${key}`, accept: 'application/json' },
        redirect: 'manual',
        signal,
      });
      if (response.status < 300 || response.status >= 400) return response;
      await response.body?.cancel();
      const next = new URL(response.headers.get('location') ?? '', address);
      // The key goes to no other host.
      if (next.origin !== address.origin) throw problem('Wordfence sent the request to another address.');
      address = next;
    }
    throw problem(UNREACHABLE);
  }

  /** ready: the key is taken and a list is coming. done: the list is in place. */
  function download(key, { testOnly = false } = {}) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeMs);
    let started;
    let refused;
    const ready = new Promise((resolve, reject) => {
      started = resolve;
      refused = reject;
    });
    const work = async () => {
      let building = null;
      try {
        const response = await request(key, controller.signal);
        if (response.status === 401 || response.status === 403) throw problem(BAD_KEY);
        if (response.status === 429) throw problem(BUSY, BUSY_WAIT);
        if (!response.ok || !response.body) throw problem(`Wordfence answered with status ${response.status}.`);
        let size = 0;
        for await (const chunk of response.body) {
          size += chunk.length;
          if (size > MAX_BYTES) throw problem('The list of Wordfence is bigger than this app takes.');
          if (!building) {
            const first = Buffer.from(chunk).toString('latin1').trimStart()[0];
            if (first === undefined) continue;
            if (first !== '{' && first !== '[') throw problem(NOT_A_LIST);
            started();
            if (testOnly) return;
            building = builder(file);
          }
          building.push(Buffer.from(chunk.buffer, chunk.byteOffset, chunk.length));
        }
        if (!building) throw problem(NOT_A_LIST);
        if (closed) return;
        building.finish(now());
        building = null;
        note('', 0);
      } catch (error) {
        const known = error.expose ? error : problem(building ? CUT : UNREACHABLE);
        if (!testOnly) note(known.message, known.wait);
        refused(known);
        throw known;
      } finally {
        building?.drop();
        clearTimeout(timer);
        controller.abort();
      }
    };
    const done = work();
    done.catch(() => {});
    ready.catch(() => {});
    const running = { ready, done, abort: () => controller.abort() };
    // A test alone brings no list, so nothing waits for it.
    if (!testOnly) {
      current = running;
      done.finally(() => current === running && (current = null)).catch(() => {});
    }
    return running;
  }

  return {
    /** For the settings page. The key itself is never given out. */
    status() {
      const found = list();
      found?.reader.close();
      return {
        hasKey: Boolean(getSetting(db, 'wp_feed_key')),
        at: found?.at ?? null,
        count: found?.count ?? 0,
        running: current !== null,
        error: getSetting(db, 'wp_feed_error') ?? '',
      };
    },

    /**
     * Asks Wordfence with this key, and saves the key when it is taken. When the list is a day old,
     * its download goes on in the background. Returns { error } or { downloading }.
     */
    async test(typed) {
      const key = String(typed ?? '').trim() || savedKey();
      if (!KEY.test(key)) return { error: 'Paste the API key from your Wordfence account.' };
      const waiting = Number(getSetting(db, 'wp_feed_next')) > now() && getSetting(db, 'wp_feed_error') === BUSY;
      if (waiting) return { error: BUSY };
      current?.abort();
      await current?.done.catch(() => {});
      const testOnly = age() < DAY;
      // Before the download, which may note its own error soon.
      note('', 0);
      const running = download(key, { testOnly });
      try {
        await running.ready;
      } catch (error) {
        return { error: error.message };
      }
      setSetting(db, 'wp_feed_key', crypto.encrypt(key));
      return { downloading: !testOnly };
    },

    remove() {
      current?.abort();
      for (const name of ['wp_feed_key', 'wp_feed_error', 'wp_feed_next']) db.prepare('DELETE FROM settings WHERE key = ?').run(name);
    },

    hasKey: () => Boolean(getSetting(db, 'wp_feed_key')),

    /** Downloads a new list when it is due, and waits at most ms for it. */
    async refresh(ms, signal) {
      const key = savedKey();
      if (!key || closed) return;
      if (!current) {
        if (age() < DAY || Number(getSetting(db, 'wp_feed_next')) > now()) return;
        download(key);
      }
      let timer;
      let stop;
      await Promise.race([
        current.done.catch(() => {}),
        new Promise((resolve) => {
          timer = setTimeout(resolve, ms);
          stop = resolve;
          signal?.addEventListener('abort', stop, { once: true });
        }),
      ]);
      clearTimeout(timer);
      signal?.removeEventListener('abort', stop);
    },

    /** The list to look things up in: { at, find(type, slug), close() }, or null. */
    open() {
      if (!getSetting(db, 'wp_feed_key')) return null;
      const found = list();
      if (!found) return null;
      const query = found.reader.prepare('SELECT * FROM holes WHERE type = ? AND slug = ? LIMIT 1000');
      return {
        at: found.at,
        find: (type, slug) =>
          query.all(type, slug).map((row) => ({ ...row, ranges: JSON.parse(row.ranges), fixed: JSON.parse(row.fixed) })),
        close: () => found.reader.close(),
      };
    },

    /** Waits for a download that runs. For tests. */
    wait: () => current?.done.catch(() => {}) ?? Promise.resolve(),

    close() {
      closed = true;
      current?.abort();
    },
  };
}
