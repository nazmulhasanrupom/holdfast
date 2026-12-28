// The security check engine: who may be checked, the queue, the tools and what they found.
import { lookup as dnsLookup } from 'node:dns/promises';
import { createConnection, isIP } from 'node:net';
import { transaction } from '../db.js';
import { connect } from '../ssh.js';
import { ADAPTERS } from './adapters.js';
import { ipFinding } from './ip-cert.js';
import { changeSince } from './report.js';
import { ScopeError, parseTarget, resolveTarget } from './scope.js';
import { domainOf } from '../sites.js';
import { score } from './score.js';

const LIMITS = {
  running: 2,
  totalMs: 30 * 60_000,
  // For a check with a slow tool (adapter.slow).
  slowTotalMs: 45 * 60_000,
  // Per tool; an adapter may ask for less or more with limitMs.
  toolMs: 10 * 60_000,
  // How long a stopped tool may take to end before the check goes on without it.
  graceMs: 5000,
  findings: 500,
  keep: 20,
};

export const RATES = { gentle: 5, normal: 15 };
export const GROUP_LABELS = {
  web: 'Website checks',
  wordpress: 'WordPress break-in check',
  ssh: 'SSH server',
  tls: 'HTTPS and certificates',
  ports: 'Open ports',
  host: 'Server settings',
  cve: 'Known holes in programs',
  zap: 'Deep website check (ZAP, slow)',
};

const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];

export const BUSY = 'A check of this target is already running.';
export const NEEDS_PERMISSION = 'Tick the box to confirm that you own this site or have permission to test it.';
export const SHARED_SERVER = 'Other customers use this server too. Pick one of your sites.';
const SHARED_TOOLS = 'On shared hosting only the website and HTTPS checks and the WordPress check run. Tick one of them.';
// What looks at one website. The rest looks at the machine, which other customers use too. The
// WordPress check reads only the own site folders there.
const SHARED_GROUPS = ['web', 'tls', 'zap', 'wordpress'];
const NOT_FOUND = 'That site was not found on this server.';
export const isShared = (server) => Boolean(server?.info && JSON.parse(server.info).shared);
export const SKIPPED_BUSY = 'The scheduled check was skipped: a check of this target was still running.';
export const NO_SAVED_PERMISSION =
  'No permission to test this site is saved. Start a new check by hand and tick the box.';
const MOVED =
  'This name no longer points to the server, and no permission to test it is saved. Start a new check by hand and tick the box.';
const RESTARTED = 'The app restarted during this check.';
const tooLong = (minutes) =>
  `The check reached its limit of ${minutes} minutes and was stopped. What was found by then is kept. Pick fewer tool groups to let each one finish.`;
const notRun = (minutes) => `Not run: the check reached its limit of ${minutes} minutes.`;
const TOOL_TOO_LONG = 'This tool ran too long and was stopped.';
const CANCELLED = 'The check was cancelled.';
const DELETED = 'The check target was deleted.';
const NO_TARGET = 'This check target no longer exists.';
const NO_SERVER = 'This server no longer exists.';
const NO_TOOL = 'Pick at least one tool group.';
const ALL_SKIPPED = 'No tool could run.';

/** A message that is safe to show. Anything else may hold what a tool read, so it is not repeated. */
const explain = (error, fallback) => (error instanceof ScopeError || error?.expose ? error.message : fallback);

const text = (value, max) => (typeof value === 'string' ? value.slice(0, max) : '');

// A leaked file of these kinds holds, or may hold, passwords and keys.
const LEAKED = /^exposure:(env$|git$|svn$|dump:)/;
export const CHANGE_SECRETS = 'Close it first, then change every password and key in it.';

/** Does the port take a connection? Nothing is sent. */
const portAnswers = (host, port, signal) =>
  new Promise((resolveProbe) => {
    if (signal?.aborted) return resolveProbe(false);
    const socket = createConnection({ host, port });
    const stop = () => end(false);
    signal?.addEventListener('abort', stop, { once: true });
    const end = (answered) => {
      signal?.removeEventListener('abort', stop);
      socket.destroy();
      resolveProbe(answered);
    };
    socket.setTimeout(5000, () => end(false));
    socket.once('connect', () => end(true));
    socket.once('error', () => end(false));
  });

/** What a tool reported, cut down to what is stored. Tool output is not trusted. */
function clean(finding, tool) {
  const title = text(finding?.title, 300);
  if (!title) return null;
  const category = text(finding.category, 50) || 'other';
  const where = text(finding.where_at, 500);
  const key = text(finding.dedupe_key, 500) || `${tool}:${category}:${title}:${where}`.slice(0, 500);
  const fix = text(finding.fix, 4000);
  return {
    category,
    severity: SEVERITIES.includes(finding.severity) ? finding.severity : 'info',
    title,
    where,
    evidence: text(finding.evidence, 4096),
    why: text(finding.why, 2000),
    fix: LEAKED.test(key) ? `${CHANGE_SECRETS}\n${fix}`.trim() : fix,
    cve: text(finding.cve, 100) || null,
    key,
  };
}

/** What changed with one check: see changeSince. last is the grade of the finished check before it. */
export function changeOf(db, scan) {
  const tools = db.prepare('SELECT tool, state FROM scan_tools WHERE scan_id = ?');
  const findings = db.prepare('SELECT tool, category, severity, dedupe_key FROM findings WHERE scan_id = ? ORDER BY id');
  const load = ({ id }) => ({ tools: tools.all(id), findings: findings.all(id) });
  const earlier = db
    .prepare(
      `SELECT id, score_grade FROM scans WHERE target_id = ? AND id < ? AND state IN ('done', 'partial') ORDER BY id DESC`,
    )
    .all(scan.target_id, scan.id);
  return { last: earlier[0]?.score_grade ?? null, ...changeSince(load(scan), earlier.map(load)) };
}

export function createScans(context) {
  const { db, crypto } = context;
  const { adapters = ADAPTERS, lookup = dnsLookup, probe = portAnswers, limits: given } = context.scanOptions ?? {};
  const limits = { ...LIMITS, ...given };

  const jobs = new Map(); // targetId -> job
  let running = 0;
  let closed = false;

  // At app start nothing is running.
  const now = Date.now();
  const cut = db.prepare(`SELECT id FROM scans WHERE state IN ('queued', 'running') AND "trigger" = 'schedule'`).all();
  db.prepare(
    `UPDATE scan_tools SET state = CASE state WHEN 'running' THEN 'failed' ELSE 'cancelled' END, error = ?, finished_at = ?
     WHERE state IN ('pending', 'running')`,
  ).run(RESTARTED, now);
  db.prepare("UPDATE scans SET state = 'failed', error = ?, finished_at = ? WHERE state IN ('queued', 'running')").run(
    RESTARTED,
    now,
  );
  for (const { id } of cut) context.mail?.checkEnded(id);

  const targetRow = (id) => db.prepare('SELECT * FROM scan_targets WHERE id = ?').get(id);
  const serverRow = (id) => db.prepare('SELECT * FROM servers WHERE id = ?').get(id);

  async function addressesOf(host) {
    if (isIP(host)) return [{ address: host, family: isIP(host) }];
    try {
      return await lookup(host, { all: true, verbatim: true });
    } catch {
      return [];
    }
  }

  /**
   * The scope rule, for a typed address, an added server or a site name on one: what is checked,
   * the address it is pinned to, and whether it needs the permission of the owner.
   */
  async function resolve({ serverId, site, url }) {
    if (!serverId) {
      const parsed = parseTarget(url);
      const ip = await resolveTarget(parsed.host, { lookup });
      return { ...parsed, ip, needsPermission: true, server: null };
    }
    const server = serverRow(serverId);
    if (!server) throw new ScopeError(NO_SERVER);
    // The scheme is not known: the web checks find it out.
    const unknown = { scheme: null, port: null, url: null, server };
    if (!site) {
      if (isShared(server)) throw new ScopeError(SHARED_SERVER);
      const ip = await resolveTarget(server.host, { allowPrivate: true, lookup });
      return { ...unknown, host: server.host, ip, needsPermission: false };
    }
    const { host } = parseTarget(site);
    // Also for a saved target: on shared hosting only the folders of this account count.
    if (isShared(server) && !sitesOf(server).includes(host)) throw new ScopeError(NOT_FOUND);
    const own = (await addressesOf(server.host)).map((a) => a.address);
    // One look, so what is compared is what is pinned.
    const found = await addressesOf(host);
    const same = async () => found;
    let ip = await resolveTarget(host, { allowPrivate: true, lookup: same });
    const mine = own.includes(ip);
    // Only the server's own address may be a private one.
    if (!mine) ip = await resolveTarget(host, { lookup: same });
    return { ...unknown, host, ip, needsPermission: !mine };
  }

  /**
   * The names found on a server that can be checked. On shared hosting they are the folder names of
   * the sites: the web server's own settings may name the sites of other customers.
   */
  function sitesOf(server) {
    const names = new Set();
    const info = server.info ? JSON.parse(server.info) : {};
    const found = info.shared
      ? (info.siteFolders ?? []).map((site) => domainOf(site.root))
      : (info.sites ?? []).map((site) => String(site.name));
    for (const name of found) {
      try {
        const { host } = parseTarget(name);
        // A folder such as public_html or shop is no domain name.
        if (info.shared && !/\.[a-z][a-z0-9-]*$/i.test(host)) continue;
        if (host !== '_' && host !== 'localhost') names.add(host);
      } catch {
        // Not a name that can be checked, such as a wildcard.
      }
    }
    return [...names].sort();
  }

  /** The tool groups the adapters offer. */
  function groups() {
    const list = new Map();
    for (const adapter of adapters) {
      if (!list.has(adapter.group)) {
        const label = GROUP_LABELS[adapter.group] ?? adapter.group;
        list.set(adapter.group, { id: adapter.group, label, optIn: Boolean(adapter.optIn), tools: [] });
      }
      list.get(adapter.group).tools.push(adapter.label);
    }
    return [...list.values()];
  }

  /**
   * Creates or finds what is to be checked. Either serverId (with a site name of that server, or
   * none for the server itself) or url. Returns its id. Throws ScopeError.
   */
  async function saveTarget({ serverId = null, site = null, url = null, options = {}, attested = false, user = null }) {
    if (serverId && url) throw new ScopeError('Pick a server or type an address, not both.');
    if (!serverId && !url) throw new ScopeError('Pick a server or type an address.');
    const offered = groups().map((group) => group.id);
    const chosen = offered.filter((id) => options.groups?.includes(id));
    if (!chosen.length) throw new ScopeError(NO_TOOL);
    const rate = options.rate === 'normal' ? 'normal' : 'gentle';
    let name = null;
    if (serverId && site) {
      const server = serverRow(serverId);
      if (!server) throw new ScopeError(NO_SERVER);
      name = parseTarget(site).host;
      if (!sitesOf(server).includes(name)) throw new ScopeError(NOT_FOUND);
    }
    const plan = await resolve({ serverId, site: name, url });
    if (plan.needsPermission && !attested) throw new ScopeError(NEEDS_PERMISSION);
    const stored = JSON.stringify({ site: name, groups: chosen, rate });
    const label = plan.server ? (name ?? plan.server.name) : plan.url;
    const existing = plan.server
      ? db
          .prepare(
            `SELECT id FROM scan_targets WHERE server_id = ? AND json_extract(options, '$.site') IS ?`,
          )
          .get(plan.server.id, name)
      : db.prepare('SELECT id FROM scan_targets WHERE server_id IS NULL AND url = ?').get(plan.url);
    // The server may have been deleted while its name was looked up.
    if (plan.server && !serverRow(plan.server.id)) throw new ScopeError(NO_SERVER);
    const by = attested ? (user ?? null) : null;
    const at = attested ? Date.now() : null;
    if (existing) {
      db.prepare(
        `UPDATE scan_targets SET host = ?, name = ?, options = ?, attested_by = COALESCE(?, attested_by),
         attested_at = COALESCE(?, attested_at) WHERE id = ?`,
      ).run(plan.host, label, stored, by, at, existing.id);
      return existing.id;
    }
    const { lastInsertRowid } = db
      .prepare(
        `INSERT INTO scan_targets (server_id, url, host, name, options, attested_by, attested_at, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(plan.server?.id ?? null, plan.url, plan.host, label, stored, by, at, Date.now());
    return Number(lastInsertRowid);
  }

  /** True when this address is the one of an added server that other customers use too. */
  async function onSharedHosting(ip) {
    for (const server of db.prepare('SELECT host, info FROM servers WHERE info IS NOT NULL').all()) {
      if (isShared(server) && (await addressesOf(server.host)).some((a) => a.address === ip)) return true;
    }
    return false;
  }

  /** What one run of a stored target may reach, with the permission rule checked again. */
  async function authorize(target) {
    const options = JSON.parse(target.options);
    const { needsPermission, server, ...plan } = await resolve({
      serverId: target.server_id,
      site: options.site,
      url: target.url,
    });
    if (needsPermission && !target.attested_at) throw new ScopeError(NEEDS_PERMISSION);
    const rate = RATES[options.rate] ?? RATES.gentle;
    const full = {
      ...plan,
      serverId: target.server_id,
      site: options.site,
      sshPort: server?.port ?? null,
      name: target.name,
      // For a typed address: the port scan is left out there.
      sharedIp: !server && (await onSharedHosting(plan.ip)),
    };
    const shared = isShared(server);
    const groups = shared ? options.groups.filter((id) => SHARED_GROUPS.includes(id)) : options.groups;
    const tools = adapters.filter((a) => groups.includes(a.group) && a.applies(full));
    if (!tools.length) throw new ScopeError(shared ? SHARED_TOOLS : NO_TOOL);
    const { host, ip, scheme, port } = plan;
    return { target: full, tools, rate, scope: { host, ip, scheme, port, groups, rate } };
  }

  /** The last two finished checks stay, however many failed after them: the next one is compared with them. */
  function prune(targetId) {
    db.prepare(
      `DELETE FROM scans WHERE target_id = ? AND state NOT IN ('queued', 'running')
       AND id NOT IN (SELECT id FROM scans WHERE target_id = ? ORDER BY id DESC LIMIT ?)
       AND id NOT IN (SELECT id FROM scans WHERE target_id = ? AND state IN ('done', 'partial') ORDER BY id DESC LIMIT 2)`,
    ).run(targetId, targetId, limits.keep, targetId);
  }

  /** Queues a check. Returns { id }, or { error } with the id of the running one when there is one. */
  async function startScan(targetId, { trigger = 'manual', user = null } = {}) {
    const refused = () => {
      if (closed) return { error: 'The app is stopping.' };
      const job = jobs.get(targetId);
      if (job) return { id: job.id, error: BUSY };
      return targetRow(targetId) ? null : { error: NO_TARGET };
    };
    try {
      const early = refused();
      if (early) return early;
      const plan = await authorize(targetRow(targetId));
      // Things may have changed while the name was looked up.
      const late = refused();
      if (late) return late;
      const id = transaction(db, () => {
        const { lastInsertRowid } = db
          .prepare(`INSERT INTO scans (target_id, state, "trigger", scope, created_by) VALUES (?, 'queued', ?, ?, ?)`)
          .run(targetId, trigger, JSON.stringify(plan.scope), user);
        const add = db.prepare("INSERT INTO scan_tools (scan_id, tool, state) VALUES (?, ?, 'pending')");
        for (const tool of plan.tools) add.run(lastInsertRowid, tool.id);
        return Number(lastInsertRowid);
      });
      let settle;
      const done = new Promise((resolveDone) => (settle = resolveDone));
      const { server_id: serverId } = targetRow(targetId);
      jobs.set(targetId, {
        id,
        targetId,
        serverId,
        controller: new AbortController(),
        started: false,
        reason: null,
        cancelled: false,
        found: 0,
        done,
        settle,
      });
      prune(targetId);
      pump();
      return { id };
    } catch (error) {
      if (!(error instanceof ScopeError)) console.error(`Could not start a security check: ${error.message}`);
      return { error: explain(error, 'The check could not be started. Check the container log.') };
    }
  }

  /**
   * A check that the schedule asks for. One that cannot start leaves a row that says why, and
   * nothing is sent to the target.
   */
  async function startScheduled(targetId) {
    const result = await startScan(targetId, { trigger: 'schedule' });
    const target = !closed && result.error && targetRow(targetId);
    if (!target) return result;
    const busy = result.error === BUSY;
    let error = busy ? SKIPPED_BUSY : result.error;
    if (error === NEEDS_PERMISSION) error = target.server_id ? MOVED : NO_SAVED_PERMISSION;
    const options = JSON.parse(target.options);
    // Nothing was looked up, so the name stands for the address.
    const scope = { host: target.host, ip: target.host, groups: options.groups, rate: RATES[options.rate] ?? RATES.gentle };
    const { lastInsertRowid } = db
      .prepare(`INSERT INTO scans (target_id, state, "trigger", scope, error, finished_at) VALUES (?, ?, 'schedule', ?, ?, ?)`)
      .run(targetId, busy ? 'cancelled' : 'failed', JSON.stringify(scope), error, Date.now());
    if (!busy) context.mail?.checkEnded(Number(lastInsertRowid));
    prune(targetId);
    return { ...result, error };
  }

  function pump() {
    for (const job of jobs.values()) {
      if (running >= limits.running || closed) return;
      if (job.started) continue;
      job.started = true;
      running += 1;
      runJob(job)
        .catch((error) => console.error(`Security check ${job.id} stopped: ${error.message}`))
        .finally(() => {
          running -= 1;
          if (jobs.get(job.targetId) === job) jobs.delete(job.targetId);
          job.settle();
          pump();
        });
    }
  }

  const finishTools = (scanId, state) =>
    db
      .prepare("UPDATE scan_tools SET state = ?, finished_at = ? WHERE scan_id = ? AND state IN ('pending', 'running')")
      .run(state, Date.now(), scanId);

  function abort(job, reason, { cancelled = false } = {}) {
    if (job.reason) return;
    job.reason = reason;
    job.cancelled = cancelled;
    job.controller.abort();
    if (job.started) return;
    jobs.delete(job.targetId);
    // A check that waits at app stop is marked at the next start.
    if (!closed) {
      finishTools(job.id, 'cancelled');
      db.prepare('UPDATE scans SET state = ?, error = ?, finished_at = ? WHERE id = ?').run(
        cancelled ? 'cancelled' : 'failed',
        cancelled ? null : reason,
        Date.now(),
        job.id,
      );
    }
    job.settle();
  }

  function store(job, tool, finding) {
    db.prepare(
      `INSERT INTO findings (scan_id, tool, category, severity, title, where_at, evidence_enc, why, fix, cve, dedupe_key)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    ).run(
      job.id,
      tool,
      finding.category,
      finding.severity,
      finding.title,
      finding.where,
      finding.evidence ? crypto.encrypt(finding.evidence) : null,
      finding.why,
      finding.fix,
      finding.cve,
      finding.key,
    );
    job.found += 1;
  }

  /**
   * A connection to the server of a target, with its pinned host key: at the address of this check,
   * or for a site, whose name may point at a CDN, at the address of the server.
   */
  async function openSsh(target) {
    const server = serverRow(target.serverId);
    if (!server) throw new ScopeError(NO_SERVER);
    const host = target.site ? await resolveTarget(server.host, { allowPrivate: true, lookup }) : target.ip;
    const conn = await connect(
      { ...server, host },
      {
        crypto,
        onHostKey: (key) =>
          db.prepare('UPDATE servers SET host_key = ? WHERE id = ? AND host_key IS NULL').run(key, server.id),
      },
    );
    return { conn, server };
  }

  async function runTool(job, row, adapter, { target, rate }) {
    db.prepare("UPDATE scan_tools SET state = 'running', started_at = ? WHERE id = ?").run(Date.now(), row.id);
    const own = new AbortController();
    const signal = AbortSignal.any([job.controller.signal, own.signal]);
    const limit = setTimeout(() => own.abort(), adapter.limitMs ?? limits.toolMs);
    let open = true;
    let count = 0;
    let grace = null;
    const onFinding = (given) => {
      if (!open || closed || count >= limits.findings) return;
      try {
        const finding = clean(ipFinding(given, target.host), adapter.id);
        if (!finding) return;
        store(job, adapter.id, finding);
        count += 1;
      } catch (error) {
        // The message of the error could repeat what the tool read.
        console.error(`Security check ${job.id}: a finding of ${adapter.id} was not stored (${error.code ?? error.name}).`);
      }
    };
    let state = 'done';
    let summary = null;
    let failure = null;
    let missed = [];
    try {
      // A tool that ignores its signal is left behind after a short wait.
      const abandoned = new Promise((_, reject) => {
        const give = () => (grace = setTimeout(() => reject(new Error('abandoned')), limits.graceMs));
        if (signal.aborted) give();
        else signal.addEventListener('abort', give, { once: true });
      });
      // Refused or no answer after it answered at the start: something now blocks us.
      const connectSsh = () =>
        openSsh(target).catch((error) => {
          if (error.code === 'refused' || error.code === 'timeout') job.sshFailed = true;
          throw error;
        });
      const given = { target, rate, signal, onFinding, scanner: context.scanner, openSsh: connectSsh, wp: context.wp };
      const run = (async () => adapter.run(given))();
      const result = await Promise.race([run, abandoned]);
      signal.throwIfAborted();
      // A tool that cannot run here says why. It did not fail.
      if (result?.skipped) state = 'skipped';
      summary = text(result?.skipped || result?.summary, 300) || null;
      missed = result?.missed ?? [];
    } catch (error) {
      missed = error?.missed ?? [];
      if (job.cancelled) {
        state = 'cancelled';
      } else {
        state = 'failed';
        failure = job.reason ?? (own.signal.aborted ? TOOL_TOO_LONG : explain(error, 'The tool failed.'));
        if (!signal.aborted && !error?.expose) {
          console.error(`Security check ${job.id}: ${adapter.id} failed (${error?.code ?? error?.name}).`);
        }
      }
    } finally {
      open = false;
      clearTimeout(limit);
      clearTimeout(grace);
    }
    if (closed) return;
    if (count >= limits.findings) missed = [...missed, `${adapter.label}: findings after the first ${limits.findings} were not kept.`];
    db.prepare('UPDATE scan_tools SET state = ?, summary = ?, error = ?, missed = ?, finished_at = ? WHERE id = ?').run(
      state,
      summary,
      failure,
      missed.length ? JSON.stringify(missed.slice(0, 30).map((line) => text(line, 1000))) : null,
      Date.now(),
      row.id,
    );
  }

  /**
   * Every tool that sends requests to the target from outside runs one after the other: two at once
   * would give the target twice the chosen rate. Only a tool that works over SSH on the server has
   * a lane of its own (adapter.lane) and may run beside them.
   */
  async function runLanes(job, plan) {
    const lanes = new Map();
    for (const row of db.prepare('SELECT id, tool FROM scan_tools WHERE scan_id = ? ORDER BY id').all(job.id)) {
      const adapter = plan.tools.find((a) => a.id === row.tool);
      if (!adapter) continue;
      if (!lanes.has(adapter.lane)) lanes.set(adapter.lane, []);
      lanes.get(adapter.lane).push([row, adapter]);
    }
    const run = async (list) => {
      for (const [row, adapter] of list) {
        if (closed || job.reason) break;
        await runTool(job, row, adapter, plan);
      }
    };
    // Every lane ends before the check does, also when one of them breaks.
    const ended = await Promise.allSettled([...lanes.values()].map(run));
    const broken = ended.find((lane) => lane.status === 'rejected');
    if (broken) throw broken.reason;
  }

  async function runJob(job) {
    let failure = null;
    const started = Date.now();
    let minutes = 30;
    const stopAfter = (ms) => setTimeout(() => abort(job, (job.tooLong = tooLong(minutes))), ms);
    let timer = stopAfter(limits.totalMs);
    try {
      db.prepare("UPDATE scans SET state = 'running', started_at = ? WHERE id = ?").run(Date.now(), job.id);
      const target = targetRow(job.targetId);
      if (!target) throw new ScopeError(NO_TARGET);
      // The name is looked up again now, and the whole check stays on that address.
      const plan = await authorize(target);
      if (closed || job.reason) return finish(job, job.reason);
      if (plan.tools.some((adapter) => adapter.slow)) {
        minutes = job.minutes = 45;
        clearTimeout(timer);
        timer = stopAfter(limits.slowTotalMs - (Date.now() - started));
      }
      db.prepare('UPDATE scans SET scope = ? WHERE id = ?').run(JSON.stringify(plan.scope), job.id);
      const { ip, sshPort } = plan.target;
      // Beside the tools, so that they do not wait for it.
      const atStart = sshPort ? probe(ip, sshPort, job.controller.signal) : false;
      await runLanes(job, plan);
      if ((await atStart) && !closed && !job.cancelled) {
        const lost = job.sshFailed || !(await probe(ip, sshPort));
        if (lost && !closed) {
          db.prepare('UPDATE scans SET scope = ? WHERE id = ?').run(JSON.stringify({ ...plan.scope, sshLost: true }), job.id);
        }
      }
      failure = job.reason;
    } catch (error) {
      if (!(error instanceof ScopeError)) console.error(`Security check ${job.id} failed (${error.code ?? error.name}).`);
      failure = job.reason ?? explain(error, 'The check failed. Check the container log.');
    } finally {
      clearTimeout(timer);
    }
    finish(job, failure);
  }

  /** The end of a run: its state and, when anything ran to the end or was found, its score. */
  function finish(job, failure) {
    if (closed) return;
    if (failure && failure === job.tooLong) {
      db.prepare("UPDATE scan_tools SET error = ? WHERE scan_id = ? AND state = 'pending'").run(notRun(job.minutes ?? 30), job.id);
    }
    finishTools(job.id, 'cancelled');
    const tools = db.prepare('SELECT state FROM scan_tools WHERE scan_id = ?').all(job.id);
    const found = db.prepare('SELECT category, severity, dedupe_key FROM findings WHERE scan_id = ?').all(job.id);
    const worked = tools.some((t) => t.state === 'done') || found.length > 0;
    let state = 'done';
    if (job.cancelled) state = 'cancelled';
    else if (failure || tools.some((t) => t.state === 'failed')) state = worked ? 'partial' : 'failed';
    else if (!worked && tools.some((t) => t.state === 'skipped')) {
      // Nothing was looked at, so there is nothing to give a grade for.
      state = 'failed';
      failure = ALL_SKIPPED;
    }
    const result = state === 'done' || state === 'partial' ? score(found) : null;
    db.prepare(
      `UPDATE scans SET state = ?, score_number = ?, score_grade = ?, counts = ?, error = ?, finished_at = ? WHERE id = ?`,
    ).run(
      state,
      result?.number ?? null,
      result?.grade ?? null,
      result && JSON.stringify(result.counts),
      job.cancelled ? null : failure,
      Date.now(),
      job.id,
    );
    if (job.reason !== DELETED) context.mail?.checkEnded(job.id);
    prune(job.targetId);
  }

  const jobOf = (scanId) => [...jobs.values()].find((job) => job.id === scanId);

  /** Waits for a stopped job, but not for ever. */
  async function ended(job) {
    let timer;
    await Promise.race([job.done, new Promise((resolveWait) => (timer = setTimeout(resolveWait, limits.graceMs + 1000)))]);
    clearTimeout(timer);
  }

  /** Returns false when this check is not waiting or running. */
  function cancel(scanId) {
    const job = jobOf(scanId);
    if (!job) return false;
    abort(job, CANCELLED, { cancelled: true });
    return true;
  }

  async function removeScan(scanId) {
    const job = jobOf(scanId);
    if (job) {
      abort(job, CANCELLED, { cancelled: true });
      await ended(job);
    }
    db.prepare('DELETE FROM scans WHERE id = ?').run(scanId);
  }

  async function removeTarget(targetId) {
    const job = jobs.get(targetId);
    if (job) {
      abort(job, DELETED);
      await ended(job);
    }
    db.prepare('DELETE FROM scan_targets WHERE id = ?').run(targetId);
  }

  /** Stops the checks of a server. Its rows go with the server. */
  async function removeServer(serverId) {
    const mine = [...jobs.values()].filter((job) => job.serverId === serverId);
    for (const job of mine) abort(job, DELETED);
    await Promise.all(mine.map(ended));
  }

  /** Stops all checks. Resolves once their tools have ended, so that the scanner is told to stop. */
  function close() {
    if (closed) return Promise.resolve();
    closed = true;
    const all = [...jobs.values()];
    for (const job of all) abort(job, RESTARTED);
    return Promise.all(all.map(ended));
  }

  return {
    saveTarget,
    startScan,
    startScheduled,
    cancel,
    removeScan,
    removeTarget,
    removeServer,
    close,
    groups,
    sitesOf,
    toolLabel: (id) => adapters.find((a) => a.id === id)?.label ?? id,
    /** What a waiting or running check is doing, or null. */
    progress(scanId) {
      const job = jobOf(scanId);
      return job ? { started: job.started, stopping: Boolean(job.reason), found: job.found } : null;
    },
    wait: (scanId) => jobOf(scanId)?.done ?? Promise.resolve(),
  };
}
