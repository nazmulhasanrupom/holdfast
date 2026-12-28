// Email messages to the admin through one Google account: an outbox, its sender and the daily check.
// A server name and an error text are untrusted: nothing of them may start a new header line.
import { randomInt, randomUUID } from 'node:crypto';
import { Cron } from 'croner';
import { savedSettings } from './backup.js';
import { sha256 } from './crypto.js';
import { getSetting, setSetting } from './db.js';
import { GoogleError, retryable } from './google.js';
import { changeOf } from './scan/engine.js';

const MINUTE = 60_000;
const DAY = 24 * 60 * MINUTE;
const DELAYS = [1, 5, 30, 120].map((minutes) => minutes * MINUTE);
const FIRST_CHECK_MS = 10 * MINUTE;
const KEEP_MS = 30 * DAY;
const MAX_SUBJECT = 200;
const MAX_BODY = 6000;

const ADDRESS = /^[A-Za-z0-9!#$%&'*+/=?^_`{|}~.-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63})+$/;

/** One plain e-mail address, or null. */
export const emailAddress = (text) =>
  typeof text === 'string' && text.length <= 254 && ADDRESS.test(text) ? text : null;

/** A text on one line. */
const oneLine = (text, max) => [...String(text).replace(/[\p{Cc}\u2028\u2029]/gu, ' ')].slice(0, max).join('');

/** A header value of any language: RFC 2047 words of at most 75 characters. */
function encodedWords(text) {
  if (/^[\x20-\x7e]*$/.test(text) && !text.includes('=?')) return text;
  const words = [];
  let part = '';
  for (const char of text) {
    if (Buffer.byteLength(part + char) > 45) {
      words.push(part);
      part = '';
    }
    part += char;
  }
  words.push(part);
  return words.map((word) => `=?UTF-8?B?${Buffer.from(word).toString('base64')}?=`).join('\r\n ');
}

/** The RFC 5322 text of a message, as base64url for Gmail. */
export function buildMessage({ from, to, subject, body, date = new Date() }) {
  if (!emailAddress(from) || !emailAddress(to)) {
    throw new GoogleError('The e-mail address is not valid. Check it in Settings.', { code: 'address' });
  }
  const content = Buffer.from(body.replace(/\r?\n/g, '\r\n')).toString('base64');
  const lines = [
    `From: ${from}`,
    `To: ${to}`,
    `Subject: ${encodedWords(oneLine(subject, MAX_SUBJECT))}`,
    `Date: ${date.toUTCString().replace('GMT', '+0000')}`,
    `Message-ID: <${randomUUID()}@${from.split('@')[1]}>`,
    'MIME-Version: 1.0',
    'Content-Type: text/plain; charset=UTF-8',
    'Content-Transfer-Encoding: base64',
    '',
    ...content.match(/.{1,76}/g),
    '',
  ];
  return Buffer.from(lines.join('\r\n')).toString('base64url');
}

const temporary = (error) => error instanceof GoogleError && (error.code === 'network' || retryable(error.status, error.code));

export function createMail(context) {
  const { db, google } = context;
  let closed = false;
  let pumping = null;
  let timer = null;

  const recipient = () => getSetting(db, 'mail_to') ?? '';
  const enabled = () => getSetting(db, 'mail_enabled') !== '0';
  const ready = () => enabled() && recipient() !== '' && google.mail()?.state === 'connected';
  const outboxRow = (id) => db.prepare('SELECT * FROM outbox WHERE id = ?').get(id);

  /** Why messages cannot be sent, or null. */
  function problem() {
    const connection = google.mail();
    if (!connection || !enabled()) return null;
    if (connection.state !== 'connected') return connection.error;
    return getSetting(db, 'mail_problem') || null;
  }

  // The sender

  function update(row, state, { attempts = row.attempts, nextAt = row.next_at, error = null } = {}) {
    db.prepare('UPDATE outbox SET state = ?, attempts = ?, next_at = ?, error = ? WHERE id = ?').run(
      state,
      attempts,
      nextAt,
      error,
      row.id,
    );
    if (state === 'failed') setSetting(db, 'mail_problem', error);
  }

  async function deliver(row) {
    if (row.attempts && Date.now() - row.created_at > DAY) {
      return update(row, 'failed', { error: `Given up after 24 hours. ${row.error ?? ''}`.trim() });
    }
    try {
      const connection = google.mail();
      if (!connection) return void db.prepare('DELETE FROM outbox WHERE id = ?').run(row.id);
      await google.sendMail(
        buildMessage({ from: connection.email, to: row.recipient, subject: row.subject, body: row.body }),
      );
      if (closed) return;
      update(row, 'sent');
      setSetting(db, 'mail_problem', '');
    } catch (error) {
      if (closed) return;
      const known = error instanceof GoogleError;
      if (!known) console.error(`A message could not be sent: ${error.message}`);
      const reason = known ? error.message : 'The message could not be sent. Check the container log.';
      const attempts = row.attempts + 1;
      const nextAt = Date.now() + DELAYS[Math.min(attempts, DELAYS.length) - 1];
      const again = temporary(error) && nextAt - row.created_at <= DAY;
      update(row, again ? 'open' : 'failed', { attempts, nextAt, error: reason });
    }
  }

  async function run() {
    const due = db.prepare("SELECT * FROM outbox WHERE state = 'open' AND next_at <= ? ORDER BY id LIMIT 1");
    for (let row; !closed && (row = due.get(Date.now())); ) await deliver(row);
  }

  /** Sends what is due. Only one sender runs at a time. */
  function pump() {
    if (closed) return Promise.resolve();
    pumping ??= run()
      .catch((error) => console.error(`Sending messages stopped: ${error.message}`))
      .finally(() => {
        pumping = null;
        schedule();
      });
    return pumping;
  }

  function schedule() {
    clearTimeout(timer);
    if (closed) return;
    const { at } = db.prepare("SELECT MIN(next_at) AS at FROM outbox WHERE state = 'open'").get();
    if (at === null) return;
    timer = setTimeout(pump, Math.max(0, at - Date.now()));
    timer.unref();
  }

  // What is said

  function store(subject, body, key = null) {
    const now = Date.now();
    db.prepare("DELETE FROM outbox WHERE state != 'open' AND created_at < ?").run(now - KEEP_MS);
    const { lastInsertRowid } = db
      .prepare(
        `INSERT INTO outbox (dedupe_key, recipient, subject, body, state, next_at, created_at)
         VALUES (?, ?, ?, ?, 'open', ?, ?)`,
      )
      .run(key, recipient(), oneLine(subject, MAX_SUBJECT), body.slice(0, MAX_BODY), now, now);
    return Number(lastInsertRowid);
  }

  /** Was this said, or is it about to be, within a day? */
  const recent = (key) =>
    Boolean(
      db
        .prepare("SELECT 1 FROM outbox WHERE dedupe_key = ? AND state != 'failed' AND created_at > ?")
        .get(key, Date.now() - DAY),
    );

  function queue(key, subject, body) {
    if (!ready() || recent(key)) return;
    store(subject, body, key);
    // After the caller is done: sending never holds up a backup.
    setImmediate(pump);
  }

  function body(serverId, { happened, at, reason, todo }) {
    const timeZone = savedSettings(db, serverId).schedule?.timezone ?? 'UTC';
    const when = new Intl.DateTimeFormat('en-GB', { dateStyle: 'long', timeStyle: 'short', timeZone }).format(at);
    // No path of a temporary folder leaves the app.
    const clean = String(reason ?? 'Not known.').replace(/\/(?:var\/)?tmp\/[^\s:'"]+/g, 'a temporary file');
    return [
      happened,
      '',
      `When: ${when} (${timeZone})`,
      '',
      'Reason:',
      clean,
      '',
      `What to do: ${todo}`,
      '',
      `${getSetting(db, 'app_url')}/servers/${serverId}/backups`,
      '',
    ].join('\n');
  }

  /** A backup has ended. Only a scheduled one that did not go well makes a message. */
  function backupEnded(backupId) {
    try {
      const row = db
        .prepare('SELECT backups.*, servers.name FROM backups JOIN servers ON servers.id = backups.server_id WHERE backups.id = ?')
        .get(backupId);
      if (row?.trigger !== 'schedule' || (row.state !== 'failed' && row.state !== 'partial')) return;
      const id = row.server_id;
      const failed = row.state === 'failed';
      // An ended connection is one message: the backups that fail because of it add none that day.
      if (failed && row.target === 'drive' && google.connection(id)?.state === 'expired' && recent(`expired:${id}`)) return;
      const reason = failed ? row.error : row.problems;
      queue(
        `backup:${id}:${row.state}:${sha256(reason ?? '')}`,
        `${failed ? 'Backup failed' : 'Backup partly done'}: ${row.name}`,
        body(id, {
          happened: failed
            ? `The scheduled backup of "${oneLine(row.name, 100)}" failed.`
            : `The scheduled backup of "${oneLine(row.name, 100)}" was made, but something was left out.`,
          at: row.finished_at ?? Date.now(),
          reason,
          todo: 'Open the link below, check the reason, fix it and press "Back up now".',
        }),
      );
    } catch (error) {
      console.error(`Could not make a message about backup ${backupId}: ${error.message}`);
    }
  }

  /** The text of a message about a security check: names, grades and numbers only, never what was found. */
  const checkText = (scanId, lines) => [...lines, '', `${getSetting(db, 'app_url')}/checks/scans/${scanId}`, ''].join('\n');

  /** A security check has ended. Only a scheduled one that failed or got worse makes a message. */
  function checkEnded(scanId) {
    try {
      const scan = db
        .prepare('SELECT scans.*, scan_targets.name FROM scans JOIN scan_targets ON scan_targets.id = scans.target_id WHERE scans.id = ?')
        .get(scanId);
      if (scan?.trigger !== 'schedule') return;
      const name = oneLine(scan.name, 100);
      if (scan.state === 'failed') {
        const lines = [`The scheduled security check of "${name}" failed.`, '', 'Open the link below to see why.'];
        return queue(`check:${scanId}`, `Security check failed: ${name}`, checkText(scanId, lines));
      }
      if (scan.state !== 'done' && scan.state !== 'partial') return;
      const change = changeOf(db, scan);
      if (!change.added.length && !change.worse) return;
      const first = change.last === null;
      const before = change.before ?? change.last;
      const after = change.after ?? scan.score_grade;
      const counts = JSON.parse(scan.counts);
      const lines = [
        `The scheduled security check of "${name}" ${first ? 'found serious problems' : 'found that it got worse'}.`,
        '',
        first ? `Grade: ${after} (first check)` : `Grade: was ${before}, now ${after}`,
        `New critical or high findings: ${change.added.length}`,
        `Findings now: ${counts.critical} critical, ${counts.high} high, ${counts.medium} medium, ${counts.low} low, ${counts.info} information`,
      ];
      if (!first && (before !== change.last || after !== scan.score_grade)) {
        lines.push('Not every tool ran both times, so the two grades cover only the tools that did.');
      }
      queue(
        `check:${scanId}`,
        `Security check ${first ? 'found problems' : 'got worse'}: ${name}`,
        checkText(scanId, lines),
      );
    } catch (error) {
      console.error(`Could not make a message about security check ${scanId}: ${error.message}`);
    }
  }

  function driveExpired(serverId) {
    try {
      const server = db.prepare('SELECT name FROM servers WHERE id = ?').get(serverId);
      if (!server) return;
      queue(
        `expired:${serverId}`,
        `Google Drive access ended: ${server.name}`,
        body(serverId, {
          happened: `The app can no longer use the Google Drive of "${oneLine(server.name, 100)}". Backups to it fail until it is connected again.`,
          at: Date.now(),
          reason: google.connection(serverId)?.error,
          todo: "Open the link below, go to the server's Google Drive page, generate a new link and connect again.",
        }),
      );
    } catch (error) {
      console.error(`Could not make a message about server ${serverId}: ${error.message}`);
    }
  }

  async function sendTest() {
    if (!recipient()) return { error: 'Save the address to send to first.' };
    if (google.mail()?.state !== 'connected') return { error: 'Connect Google for messages first.' };
    const id = store('Test message from Holdfast', 'This is a test message. Messages work.\n');
    await pump();
    const row = outboxRow(id);
    if (row?.state === 'sent') return {};
    if (row?.state === 'failed') return { error: row.error };
    return { error: `${row?.error ?? 'It is still waiting.'} The app tries again.` };
  }

  // Settings

  const dropOpen = () => db.prepare("DELETE FROM outbox WHERE state = 'open'").run();

  function save({ to, on }) {
    setSetting(db, 'mail_to', to);
    setSetting(db, 'mail_enabled', on ? '1' : '0');
    if (!on) dropOpen();
  }

  /** A finished sign-in. */
  function connected(email, refreshToken) {
    db.prepare(
      `INSERT OR REPLACE INTO mail_connection (id, state, email, refresh_token_enc, connected_at)
       VALUES (1, 'connected', ?, ?, ?)`,
    ).run(email, context.crypto.encrypt(refreshToken), Date.now());
    if (!recipient()) setSetting(db, 'mail_to', email);
    setSetting(db, 'mail_problem', '');
  }

  async function disconnect() {
    dropOpen();
    setSetting(db, 'mail_problem', '');
    await google.disconnectMail();
  }

  // The daily check, to learn early that an access ended. A network error changes nothing.

  async function checkAccess() {
    const drives = db.prepare("SELECT server_id FROM drive_connections WHERE state = 'connected'").all();
    for (const { server_id: id } of drives) {
      if (closed) return;
      await google.renew(id).catch(() => {});
    }
    if (!closed && google.mail()?.state === 'connected') await google.renewMail().catch(() => {});
  }

  // A random minute, so that not every install asks Google at the same time.
  let minute = Number(getSetting(db, 'access_check_minute') ?? NaN);
  if (!Number.isInteger(minute)) {
    minute = randomInt(24 * 60);
    setSetting(db, 'access_check_minute', String(minute));
  }
  const check = () => checkAccess().catch((error) => console.error(`The access check stopped: ${error.message}`));
  const daily = new Cron(`${minute % 60} ${Math.floor(minute / 60)} * * *`, { unref: true, catch: true }, check);
  const first = setTimeout(check, FIRST_CHECK_MS);
  first.unref();
  // Messages that were open at the last stop go on.
  schedule();

  function close() {
    closed = true;
    clearTimeout(timer);
    clearTimeout(first);
    daily.stop();
  }

  return {
    recipient,
    enabled,
    ready,
    problem,
    save,
    connected,
    disconnect,
    backupEnded,
    checkEnded,
    driveExpired,
    sendTest,
    checkAccess,
    pump,
    close,
    daily: () => daily.nextRun(),
  };
}
