// The backup check: would a backup of the saved selection work? It only reads, and it keeps its
// last result in memory. After a restart of the app it runs again.
import { statfs } from 'node:fs/promises';
import { emptySelection, savedSettings } from './backup.js';
import { newBackupMarker, preflightScript } from './backup-script.js';
import { cleanLogin, testDatabase } from './db-logins.js';
import { GoogleError } from './google.js';
import { SITE_PREFIX, siteSpec } from './sites.js';
import { SshError, asRoot, connect, detectSudo, run, sudoPassword } from './ssh.js';

const MAX_CHECK_MS = 10 * 60_000;
const MAX_AGE_MS = 24 * 60 * 60_000;
const LOOK_MS = 5 * 60_000;
const MAX_TEXT = 300;

export const CHECK_WAITS = 'A backup or restore of this server is running. Check when it is done.';
const TOO_LONG = 'The check ran longer than 10 minutes and was stopped.';
const NOT_CHECKED = 'The server could not be checked. Try again.';
const NO_TEMP = 'Could not make a temporary folder in /var/tmp on the server.';

const NO_FOLDER = 'This folder is not in the backup.';
const NO_VOLUME = 'This volume is not in the backup.';
const NO_DATABASE = 'This database is not in the backup.';
const NOTHING = 'Everything. No backup can be made.';

class CheckError extends Error {}

export const databaseLabel = ({ kind, where, container }) => {
  const engine = kind === 'mysql' ? 'MySQL or MariaDB' : 'PostgreSQL';
  if (where === 'site') return `${engine} of the site ${container}`;
  return `${engine} ${where === 'host' ? 'on the server' : `in container ${container}`}`;
};

const labelOf = (id) => {
  const [kind, where, ...rest] = id.split(':');
  return databaseLabel({ kind, where, container: rest.join(':') });
};

/** Text of a server, made fit for one line of the page. */
const clean = (text) => [...String(text).replace(/\p{Cc}/gu, ' ')].slice(0, MAX_TEXT).join('');

export function sizeText(kb) {
  if (kb >= 1024 * 1024) return `${(kb / 1024 / 1024).toFixed(1)} GB`;
  return kb >= 1024 ? `${Math.round(kb / 1024)} MB` : `${Math.round(kb)} KB`;
}

const line = (status, title, what, more = {}) => ({ status, title, what, missing: '', todo: '', ...more });
const ok = (title, what, more) => line('ok', title, what, more);
const warning = (title, what, missing, todo, more) => line('warning', title, what, { missing, todo, ...more });
const problem = (title, what, missing, todo, more) => line('problem', title, what, { missing, todo, ...more });

/** The answers of preflightScript. */
function parse(stdout, marker) {
  const facts = { end: false, docker: null, free: null, homeTemp: false, tools: [], items: new Map() };
  let item = null;
  for (const text of stdout.split('\n')) {
    if (!text.startsWith(`${marker} `)) continue;
    const [word, ...rest] = text.slice(marker.length + 1).split(' ');
    const value = rest.join(' ');
    const number = /^\d+$/.test(value) ? Number(value) : null;
    if (word === 'end') facts.end = true;
    else if (word === 'docker') facts.docker = value;
    else if (word === 'free') facts.free = number;
    else if (word === 'temp') facts.homeTemp = value === 'home';
    else if (word === 'tool') facts.tools.push(clean(value));
    else if (word === 'item') {
      item = { problems: [], got: false, size: null, dump: null, running: null };
      facts.items.set(value, item);
    } else if (!item) continue;
    else if (word === 'problem') item.problems.push(clean(value));
    else if (word === 'got') item.got = true;
    else if (word === 'size') item.size = number;
    else if (word === 'dump') item.dump = number;
    else if (word === 'running') item.running = value;
  }
  return facts;
}

function pathLine(title, item, missing, todo) {
  if (!item) return problem(title, 'This could not be checked.', missing, 'Check again.');
  if (item.problems.length) {
    const part = item.got ? 'The files that cannot be read are not in the backup.' : missing;
    return problem(title, item.problems.join(' '), part, todo);
  }
  if (!item.got) return warning(title, "This is Holdfast's own backup folder.", missing, 'Untick it.');
  return ok(title, item.size === null ? 'Can be read.' : `Can be read. About ${sizeText(item.size)}.`);
}

const sourceText = (source) => {
  if (source === 'wp-config.php') return 'A test dump worked with the login in wp-config.php.';
  if (source === 'saved') return 'A test dump worked with the saved login.';
  if (source === 'container') return 'A test dump worked with the login of the container.';
  if (source === 'server') return 'A test dump worked.';
  return `A test dump worked with the password from ${source}.`;
};

function databaseLine(id, item, tested) {
  const title = labelOf(id);
  const more = { databaseId: id };
  if (item?.running === 'missing') {
    return problem(title, 'The container was not found.', NO_DATABASE, 'Start the container, or untick this database.', more);
  }
  if (item?.running && item.running !== 'true') {
    return problem(title, 'The container is not running.', NO_DATABASE, 'Start the container, or untick this database.', more);
  }
  // The login of a site database is changed in its own form, so there is none on this line.
  if (id.startsWith(SITE_PREFIX)) {
    if (!tested) return problem(title, 'This could not be checked.', NO_DATABASE, 'Check again.');
    if (tested.ok) return ok(title, sourceText(tested.source));
    const todo = tested.needsLogin
      ? 'Use "Add a database by hand" below.'
      : 'Check that the database runs and that mysqldump works on the server.';
    return problem(title, clean(tested.message), NO_DATABASE, todo);
  }
  if (!tested) return problem(title, 'This could not be checked.', NO_DATABASE, 'Check again.', more);
  if (tested.needsLogin) {
    return problem(title, tested.message, NO_DATABASE, 'Enter the user name and password of the database here.', {
      ...more,
      askLogin: true,
    });
  }
  if (!tested.ok) {
    const todo = 'Check that the database runs and that its dump tool works on the server.';
    return problem(title, clean(tested.message), NO_DATABASE, todo, more);
  }
  // No login can list the database users: a warning, the backup is still made.
  const only = tested.own && `This login sees only its own database user. The backup saves only ${clean(tested.own)}.`;
  const withUsers = (what) => (only ? `${what} ${only}` : what);
  if (tested.limited) {
    return warning(
      title,
      withUsers('The login works, but it may not read all databases.'),
      'Databases that this user cannot see.',
      'Add a database login that may read everything, such as root.',
      { ...more, askLogin: true },
    );
  }
  // The saved login failed and another one worked.
  if (tested.message) return warning(title, withUsers(clean(tested.message)), '', 'Change the saved login or remove it.', more);
  if (only) {
    return warning(title, withUsers(sourceText(tested.source)), 'Other database users.', 'Add the root login to save all database users.', more);
  }
  return ok(title, sourceText(tested.source), more);
}

/** The lines of everything on the server. failure: why the server could not be looked at. */
function serverLines(selection, { facts, access, tested, failure, shared }) {
  const items = [
    ...selection.folders.map((path, i) => ({ title: path, key: `f ${i}` })),
    ...selection.volumes.map((name, i) => ({ title: `Volume ${name}`, key: `v ${i}` })),
    ...selection.databases.map((id, i) => ({ title: labelOf(id), key: `d ${i}`, id })),
  ];
  if (failure) {
    return [
      problem('Server', failure, NOTHING, 'Check the server, and its address and login under Edit.'),
      ...items.map(({ title, id }) =>
        warning(title, 'Not checked, because of the problem above.', '', '', id && { databaseId: id }),
      ),
    ];
  }

  const lines = [ok('Server', 'The SSH login works.')];
  if (access === 'none' && shared) {
    const what = 'This login cannot act as root, which is normal there. Your own files and databases are backed up.';
    lines.push(ok('Shared hosting', what));
  } else {
    lines.push(
      access === 'none'
        ? warning(
          'Root access',
            'This user cannot act as root.',
            'Files and databases that only root can read.',
            'Log in as root, or as a user that may use sudo.',
          )
        : ok('Root access', 'Holdfast can act as root.'),
    );
  }
  if (!facts) return lines;

  const dumps = selection.databases.reduce((sum, id, i) => sum + (facts.items.get(`d ${i}`)?.dump ?? 0), 0);
  if (selection.databases.length) {
    const free = facts.free === null ? 'The free space could not be read.' : `${sizeText(facts.free)} are free.`;
    const folder = facts.homeTemp ? 'A folder in your home folder' : '/var/tmp';
    lines.push(
      facts.free !== null && dumps > facts.free
        ? warning(
            'Temporary folder',
            `The databases take about ${sizeText(dumps)} and ${folder.replace(/^A/, 'a')} has ${sizeText(facts.free)} free.`,
            'Database copies that do not fit.',
            'Free space on the server.',
          )
        : ok('Temporary folder', `${folder} ${facts.homeTemp ? 'is used, because /var/tmp cannot be' : 'can be used'}. ${free}`),
    );
  }
  if (facts.tools.length) {
    lines.push(problem('Tools', `Not found on the server: ${facts.tools.join(', ')}.`, NOTHING, 'Install them on the server.'));
  }
  if (facts.docker !== null) {
    lines.push(
      facts.docker === 'ok'
        ? ok('Docker', 'Docker can be used.')
        : problem(
            'Docker',
            facts.docker === 'missing' ? 'Docker was not found.' : 'Docker cannot be used by this login.',
            'Volumes and databases in containers.',
            'Check that Docker runs and that Holdfast can act as root.',
          ),
    );
  }

  selection.folders.forEach((path, i) => {
    const todo = 'Check that the folder exists and that Holdfast may read it, or untick it.';
    lines.push(pathLine(path, facts.items.get(`f ${i}`), NO_FOLDER, todo));
  });
  selection.volumes.forEach((name, i) => {
    const todo = 'Check the volume and Docker, or untick it.';
    lines.push(pathLine(`Volume ${name}`, facts.items.get(`v ${i}`), NO_VOLUME, todo));
  });
  selection.databases.forEach((id, i) => lines.push(databaseLine(id, facts.items.get(`d ${i}`), tested.get(i))));
  return lines;
}

/** Everything that was measured, before compression, in KiB. */
const estimate = (facts) =>
  [...(facts?.items.values() ?? [])].reduce((sum, item) => sum + (item.size ?? 0) + (item.dump ?? 0), 0);

export function createPreflight(context) {
  const { db, crypto, google, dataDir } = context;
  const jobs = new Map(); // serverId -> job
  const results = new Map(); // serverId -> {at, target, lines}
  const seqs = new Map(); // serverId -> number, for the page that waits
  let seq = 0;
  let closed = false;

  const find = (serverId) => db.prepare('SELECT * FROM servers WHERE id = ?').get(serverId);
  const targetOf = (serverId) => google.connection(serverId)?.state ?? 'disk';
  const busy = (serverId) => context.backups.running(serverId) || context.restores.running(serverId);
  const connectTo = (server, wanted = () => true) =>
    connect(server, {
      crypto,
      onHostKey: (key) => {
        if (wanted()) db.prepare('UPDATE servers SET host_key = ? WHERE id = ? AND host_key IS NULL').run(key, server.id);
      },
    });

  function explain(error) {
    if (error instanceof SshError || error instanceof CheckError || error instanceof GoogleError) return error.message;
    console.error(`A backup check failed: ${error.message}`);
    return 'The check failed. Check the container log.';
  }

  /** Where the backup will go: Google Drive, or the disk of this app. */
  async function storageLine(serverId, neededKb) {
    const drive = google.connection(serverId);
    const short = (title, free, todo) =>
      warning(
        title,
        `The data is about ${sizeText(neededKb)} before compression and ${sizeText(free)} are free.`,
        'The whole backup, if it does not fit.',
        todo,
      );
    if (!drive) {
      const { bavail, bsize } = await statfs(dataDir);
      const free = (bavail * bsize) / 1024;
      const title = "Holdfast's disk";
      return neededKb > free
        ? short(title, free, 'Free space where Holdfast runs, or connect Google Drive.')
        : ok(title, `${sizeText(free)} are free.`);
    }
    const title = 'Google Drive';
    const broken = (what) => problem(title, what, NOTHING, 'Connect Google Drive again.');
    if (drive.state !== 'connected') return broken(drive.error ?? 'Google access ended.');
    let bytes;
    try {
      bytes = await google.freeSpace(serverId);
    } catch (error) {
      // Google answered, but would not say how much room there is.
      if (error.status >= 400 && error.status < 500 && error.code !== 'expired') {
        return warning(title, 'The free space could not be read.', '', 'Check the free space in Google Drive.');
      }
      return broken(explain(error));
    }
    if (bytes === null) return ok(title, 'Connected.');
    const free = bytes / 1024;
    return neededKb > free
      ? short(title, free, 'Free space in Google Drive.')
      : ok(title, `Connected. ${sizeText(free)} are free.`);
  }

  /** What the server says about the selection. Stops early when the job is dropped. */
  async function look(job, server, selection) {
    const shared = Boolean(server.info && JSON.parse(server.info).shared);
    const seen = { facts: null, access: null, tested: new Map(), failure: null, shared };
    try {
      job.conn = await connectTo(server, () => !job.dropped);
      if (job.dropped || job.timedOut) throw new CheckError(TOO_LONG);
      seen.access = await detectSudo(job.conn, server);
      if (emptySelection(selection)) return seen;
      const marker = newBackupMarker();
      const script = preflightScript(selection, marker);
      const result = await run(job.conn, asRoot(seen.access, script, sudoPassword(job.conn)), { timeoutMs: LOOK_MS });
      if (result.code === 91) throw new CheckError(NO_TEMP);
      seen.facts = parse(result.stdout, marker);
      if (!seen.facts.end) throw new CheckError(NOT_CHECKED);
      for (const [i, id] of selection.databases.entries()) {
        const running = seen.facts.items.get(`d ${i}`)?.running;
        if (running && running !== 'true') continue;
        if (job.dropped) break;
        const login = context.logins.get(server.id, id);
        seen.tested.set(i, await testDatabase(job.conn, seen.access, id, login, siteSpec(db, server.id, id)));
      }
    } catch (error) {
      if (!job.dropped) seen.failure = job.timedOut ? TOO_LONG : explain(error);
    }
    return seen;
  }

  async function check(job, server) {
    const timer = setTimeout(() => {
      job.timedOut = true;
      job.conn?.end();
    }, MAX_CHECK_MS);
    try {
      const target = targetOf(server.id);
      const selection = savedSettings(db, server.id).selection ?? { folders: [], volumes: [], databases: [] };
      const seen = await look(job, server, selection);
      if (job.dropped) return;
      const lines = serverLines(selection, seen);
      if (emptySelection(selection)) {
        lines.push(problem('Selection', 'Nothing is saved to back up.', NOTHING, 'Tick what to back up and press Save.'));
      }
      const storage = await storageLine(server.id, estimate(seen.facts));
      if (job.dropped || job.again) return;
      lines.push(storage);
      results.set(server.id, { at: Date.now(), target, lines });
    } catch (error) {
      if (!job.dropped) {
        results.set(server.id, {
          at: Date.now(),
          target: targetOf(server.id),
          lines: [problem('Check', explain(error), '', 'Check again.')],
        });
      }
    } finally {
      clearTimeout(timer);
      job.conn?.end();
    }
  }

  const changed = (serverId) => seqs.set(serverId, (seq += 1));

  /**
   * Looks at the server in the background. Never throws: returns {} or { error }.
   * changed: what is checked is not what it was, so the last result is thrown away.
   */
  function start(serverId, { changed: stale = false } = {}) {
    if (closed) return { error: 'The app is stopping.' };
    const server = find(serverId);
    if (!server) return { error: 'This server no longer exists.' };
    if (stale) results.delete(server.id);
    const current = jobs.get(server.id);
    if (current) {
      // One check per server: this one starts over when it ends.
      if (stale) current.again = true;
      return {};
    }
    if (busy(server.id)) return { error: CHECK_WAITS };
    const job = { conn: null, dropped: false, timedOut: false, again: false };
    jobs.set(server.id, job);
    changed(server.id);
    job.done = check(job, server)
      .catch((error) => console.error(`A backup check stopped: ${error.message}`))
      .finally(() => {
        if (jobs.get(server.id) !== job) return;
        jobs.delete(server.id);
        changed(server.id);
        if (job.again) start(server.id);
      });
    return {};
  }

  /** Stops a running check. Its result is thrown away; the one before stays. */
  function drop(serverId) {
    const job = jobs.get(serverId);
    if (!job) return;
    job.dropped = true;
    job.conn?.end();
    jobs.delete(serverId);
    changed(serverId);
  }

  return {
    start,
    drop,
    /** For the page: checks when there is no result, an old one, or one for another storage. */
    auto(serverId) {
      if (jobs.has(serverId) || emptySelection(savedSettings(db, serverId).selection)) return;
      const result = results.get(serverId);
      if (result && Date.now() - result.at < MAX_AGE_MS && result.target === targetOf(serverId)) return;
      start(serverId);
    },
    /** {seq, running, result}; result is null or {at, lines, problems, warnings}. */
    state(serverId) {
      const result = results.get(serverId);
      const count = (status) => result.lines.filter((l) => l.status === status).length;
      return {
        seq: seqs.get(serverId) ?? 0,
        running: jobs.has(serverId),
        result: result ? { ...result, problems: count('problem'), warnings: count('warning') } : null,
      };
    },
    /** Tries a login that was typed in. Saves nothing. Returns {} or { error }. */
    async testLogin(server, databaseId, entered, site = siteSpec(db, server.id, databaseId)) {
      const { login, error } = cleanLogin(entered);
      if (error) return { error };
      let conn = null;
      try {
        conn = await connectTo(server);
        const tested = await testDatabase(conn, await detectSudo(conn, server), databaseId, login, site);
        if (tested.ok && tested.source === 'saved') return {};
        if (tested.ok) return { error: 'This login did not work, so it was not saved. The database can be read without it.' };
        return {
          error: tested.needsLogin
            ? 'The database refused this login. Check the user name and the password.'
            : clean(tested.message),
        };
      } catch (failed) {
        return { error: explain(failed) };
      } finally {
        conn?.end();
      }
    },
    removeServer(serverId) {
      drop(serverId);
      results.delete(serverId);
      seqs.delete(serverId);
    },
    close() {
      closed = true;
      for (const serverId of [...jobs.keys()]) drop(serverId);
    },
    /** Resolves when no check of this server runs. */
    async wait(serverId) {
      while (jobs.has(serverId)) await jobs.get(serverId).done;
    },
  };
}
