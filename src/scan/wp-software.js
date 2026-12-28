// Versions, known holes and changed files of the WordPress sites of one server.
import { validFolder } from '../sites.js';
import { shellQuote } from '../ssh.js';
import { coreFindings, createChecksumLists, pluginFindings, readSums, sumsScript, validSlug, validVersion } from './wp-checksums.js';
import { STALE_MS, createWpFeed } from './wp-feed.js';
import { clean } from './wp-files.js';
import { head, insideScript, records } from './wp-ssh.js';
import { holeFindings, readVersions, readable, versionsScript } from './wp-versions.js';

export const NO_KEY = 'Other plugins were not compared with a list of known holes. Add a free Wordfence key in Settings.';

/** What the check needs besides the server. endpoints ({ feed, core, plugins }) is for tests. */
export function createWp({ db, dataDir, crypto, logins }, endpoints = {}) {
  return {
    db,
    logins,
    feed: createWpFeed({ db, dataDir, crypto, url: endpoints.feed }),
    lists: createChecksumLists({ dataDir, core: endpoints.core, plugins: endpoints.plugins, gapMs: endpoints.gapMs }),
  };
}

function softwareFolders({ folder, consts = {} }) {
  const content = validFolder(consts.WP_CONTENT_DIR) ?? `${folder}/wp-content`;
  return {
    folder,
    plugins: validFolder(consts.WP_PLUGIN_DIR) ?? `${content}/plugins`,
    mu: validFolder(consts.WPMU_PLUGIN_DIR) ?? `${content}/mu-plugins`,
    themes: `${content}/themes`,
  };
}

const names = (list) => {
  const shown = list.slice(0, 10).map((name) => clean(name).slice(0, 80)).join(', ');
  return list.length > 10 ? `${shown} and ${list.length - 10} more` : shown;
};

function versionNotes(site, notes, miss) {
  if (notes.has('swmany')) miss(`${site.folder}: ${notes.get('swmany')} plugins and themes after the first 300 were not read.`);
  if (notes.has('swlate')) miss(`${site.folder}: reading the versions took too long, so not all plugins and themes were read.`);
  if (notes.has('swdenied')) miss(`${site.folder}: some plugin or theme folders cannot be read with this login.`);
  if (notes.has('swoutside')) miss(`${site.folder}: plugin or theme folders that are links out of the website folders were not read.`);
  if (notes.has('swname')) miss(`${site.folder}: folders with control characters in their name were not read.`);
}

async function knownHoles(sites, read, wp, { signal, seconds, emit, miss, notCompared }) {
  const feed = wp?.feed;
  let list = null;
  if (!feed?.hasKey()) notCompared(NO_KEY);
  else {
    await feed.refresh(seconds.feed * 1000, signal);
    signal?.throwIfAborted();
    list = feed.open();
    const { error, running } = feed.status();
    const why = error || (running ? 'The download is still running.' : '');
    if (!list) notCompared(`The list of known holes of Wordfence is not there yet, so only the built-in list was used. ${why}`.trim());
    else if (Date.now() - list.at > STALE_MS) {
      notCompared(`The list of known holes is ${Math.floor((Date.now() - list.at) / 86_400_000)} days old, so newer holes are not known. ${why}`.trim());
    }
  }
  try {
    for (const [i, site] of sites.entries()) {
      const { core, items } = read[i];
      const { findings, unread } = holeFindings(site.folder, { core, items }, list?.find);
      findings.forEach(emit);
      if (unread.length) miss(`${site.folder}: no version could be read, so no known holes were looked up for: ${names(unread)}.`);
    }
  } finally {
    list?.close();
  }
}

const NOT_COMPARED = 'files were not compared with the official checksums';

/** The official lists of one site: what to compare, and what cannot be. */
async function listsOf(site, { core, items }, lists, state, { signal, miss }) {
  const jobs = [];
  const unverified = [];
  const get = async (ask) => {
    if (state.down || Date.now() > state.until) return undefined;
    try {
      return await ask();
    } catch (error) {
      if (!error.unreachable) throw error;
      state.down = true;
      return undefined;
    }
  };
  if (readable(core?.version)) {
    const list = await get(() => lists.core(core.version, core.locale || 'en_US', signal));
    if (list) jobs.push({ kind: 'core', folder: site.folder, algo: list.algo, list, version: core.version });
    else if (list === null) miss(`${site.folder}: there is no official list for WordPress ${clean(core.version)}, so its files were not compared.`);
  } else miss(`${site.folder}: the WordPress version could not be read, so its files were not compared.`);
  for (const item of items) {
    // Another place for updates means it is not the plugin of wordpress.org.
    const elsewhere = item.uri && !/^(https?:\/\/)?(w\.org|wordpress\.org)(\/|$)/i.test(item.uri);
    const possible = item.type === 'plugin' && item.real && !elsewhere && validSlug(item.dir) && validVersion(item.version);
    const list = possible ? await get(() => lists.plugin(item.dir, item.version, signal)) : null;
    if (list) jobs.push({ kind: 'plugin', folder: item.real, algo: list.algo, list, item });
    else if (list === null) unverified.push(item);
  }
  const why = state.down ? 'wordpress.org cannot be reached' : Date.now() > state.until ? 'getting the lists took too long' : null;
  if (why && !state.said) miss(`${NOT_COMPARED}, or not all of them: ${why}.`);
  state.said ||= Boolean(why);
  return { jobs, unverified };
}

const info = (folder, title, evidence, why, fix, key) => ({
  category: 'wordpress',
  severity: 'info',
  title,
  where_at: folder,
  evidence,
  why,
  fix,
  dedupe_key: key,
});

async function changedFiles(conn, access, allowed, sites, read, lists, { signal, seconds, until, emit, miss }) {
  const state = { down: false, until: Math.min(Date.now() + seconds.lists * 1000, until) };
  const end = () => state.sumsUntil ?? Infinity;
  for (const [i, site] of sites.entries()) {
    const { jobs, unverified } = await listsOf(site, read[i], lists, state, { signal, miss });
    signal?.throwIfAborted();
    const missing = [];
    if (jobs.length) {
      state.sumsUntil ??= Math.min(Date.now() + seconds.allSums * 1000, until);
      const time = Math.min(seconds.sums, Math.ceil((end() - Date.now()) / 1000));
      if (time <= 0) {
        miss(`${site.folder}: ${NOT_COMPARED}, the time for this was used up.`);
        continue;
      }
      const output = await records(
        conn,
        access,
        (mark) => `${head(mark, time)}${insideScript(allowed)}${sumsScript(shellQuote, jobs)}rec done\n`,
        { signal, seconds: time },
      );
      const sums = new Map(output.filter((r) => r.kind === 'sums').map((r) => {
        const [n, text] = r.take(2);
        return [Number(n), readSums(text ?? '')];
      }));
      for (const [n, job] of jobs.entries()) {
        const what = job.kind === 'core' ? 'WordPress' : `plugin ${clean(job.item.name)}`;
        const found = sums.get(n);
        if (!found) {
          miss(`${site.folder}: the files of ${what} were not compared in time.`);
          continue;
        }
        if (!found.ended || found.failed) miss(`${site.folder}: not all files of ${what} could be read.`);
        if (job.kind === 'core') {
          const result = coreFindings({ folder: site.folder, version: job.version, list: job.list, found });
          result.findings.forEach(emit);
          if (result.missing.length) missing.push(`WordPress: ${result.missing.length} files`);
        } else {
          const result = pluginFindings({ folder: site.folder, item: job.item, list: job.list, found });
          if (!result.verify) unverified.push(job.item);
          result.findings.forEach(emit);
          if (result.missing.length) missing.push(`${clean(job.item.name)}: ${result.missing.length} files`);
        }
      }
    }
    if (missing.length) {
      emit(
        info(
          site.folder,
          'Official files are missing',
          missing.slice(0, 40).join('\n'),
          'Some hosts remove files they do not need. A broken update looks the same.',
          'If the site has problems, install WordPress or the plugin again.',
          `wp:missing:${site.folder}`,
        ),
      );
    }
    if (unverified.length) {
      const lines = unverified.slice(0, 60).map((item) => `${item.type} ${clean(item.name).slice(0, 80)} ${clean(item.version) || '(no version)'}`);
      if (unverified.length > 60) lines.push(`and ${unverified.length - 60} more`);
      emit(
        info(
          site.folder,
          'Cannot verify these plugins and themes',
          lines.join('\n'),
          'There is no official list of their files, for example for paid plugins and for themes. Nobody checked whether their files were changed. This does not mean they are clean.',
          'If you doubt one of them, install it again from the place you got it from.',
          `wp:unverified:${site.folder}`,
        ),
      );
    }
  }
}

/**
 * Reads the versions of each site, looks up known holes and compares the files. Each site gets the
 * items that were read; then between() runs. until: when the whole check has to be over.
 */
export async function checkSoftware(conn, access, { sites, allowed, wp, signal, seconds: given, until, between, emit, miss, notCompared }) {
  const left = () => Math.max(5, Math.floor((until - Date.now()) / 1000));
  const seconds = { ...given, versions: Math.min(given.versions, left()) };
  const output = await records(
    conn,
    access,
    (mark) =>
      `${head(mark, seconds.versions)}${insideScript(allowed)}${versionsScript(shellQuote, sites.map(softwareFolders))}rec done\n`,
    { signal, seconds: seconds.versions },
  );
  if (!output.some((r) => r.kind === 'done')) miss('reading the versions took too long, so not all of them were read.');
  const read = readVersions(output, sites.length);
  sites.forEach((site, i) => {
    site.items = read[i].items;
    versionNotes(site, read[i].notes, miss);
  });
  seconds.feed = Math.min(given.feed, left());
  await knownHoles(sites, read, wp, { signal, seconds, emit, miss, notCompared });
  // The database first: the file lists may take all the time that is left.
  await between();
  if (!wp?.lists) return miss(`${NOT_COMPARED}.`);
  await changedFiles(conn, access, allowed, sites, read, wp.lists, { signal, seconds, until, emit, miss });
}
