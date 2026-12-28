// The security check engine: who may be checked, the queue, the tools and what they found.
import { lookup as dnsLookup } from 'node:dns/promises';
import { isIP } from 'node:net';
import { transaction } from '../db.js';
import { runHttpChecks } from './http-checks.js';
import { ScopeError, parseTarget, resolveTarget } from './scope.js';
import { score } from './score.js';

const LIMITS = {
  running: 2,
  totalMs: 30 * 60_000,
  // Per tool; an adapter may ask for less or more with limitMs.
  toolMs: 10 * 60_000,
  // How long a stopped tool may take to end before the check goes on without it.
  graceMs: 5000,
  findings: 500,
  keep: 20,
};

export const RATES = { gentle: 5, normal: 15 };
export const GROUP_LABELS = { web: 'Website checks' };

const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];

export const BUSY = 'A check of this target is already running.';
export const NEEDS_PERMISSION = 'Tick the box to confirm that you own this site or have permission to test it.';
const RESTARTED = 'The app restarted during this check.';
const TOO_LONG = 'The check ran longer than 30 minutes and was stopped.';
const TOOL_TOO_LONG = 'This tool ran too long and was stopped.';
const CANCELLED = 'The check was cancelled.';
const DELETED = 'The check target was deleted.';
const NO_TARGET = 'This check target no longer exists.';
const NO_SERVER = 'This server no longer exists.';
const NO_TOOL = 'Pick at least one tool group.';

/** The built-in web checks. A server or a site name has no scheme: HTTPS is tried first. */
export const httpAdapter = {
  id: 'http',
  label: 'Web checks',
  group: 'web',
  applies: () => true,
  async run({ target, rate, signal, onFinding }) {
    const options = { rate, signal, onFinding };
    if (target.scheme) return runHttpChecks(target, options);
    try {
      return await runHttpChecks({ ...target, scheme: 'https', port: 443 }, options);
    } catch (error) {
      if (!error.expose) throw error;
      return runHttpChecks({ ...target, scheme: 'http', port: 80 }, options);
    }
  },
};

/** A message that is safe to show. Anything else may hold what a tool read, so it is not repeated. */
const explain = (error, fallback) => (error instanceof ScopeError || error?.expose ? error.message : fallback);

const text = (value, max) => (typeof value === 'string' ? value.slice(0, max) : '');

/** What a tool reported, cut down to what is stored. Tool output is not trusted. */
function clean(finding, tool) {
  const title = text(finding?.title, 300);
  if (!title) return null;
  const category = text(finding.category, 50) || 'other';
  const where = text(finding.where_at, 500);
  return {
    category,
    severity: SEVERITIES.includes(finding.severity) ? finding.severity : 'info',
    title,
    where,
    evidence: text(finding.evidence, 4096),
    why: text(finding.why, 2000),
    fix: text(finding.fix, 4000),
    cve: text(finding.cve, 100) || null,
    key: text(finding.dedupe_key, 500) || `${tool}:${category}:${title}:${where}`.slice(0, 500),
  };
}

export function createScans(context) {
  const { db, crypto } = context;
  const { adapters = [httpAdapter], lookup = dnsLookup, limits: given } = context.scanOptions ?? {};
  const limits = { ...LIMITS, ...given };

  const jobs = new Map(); // targetId -> job
  let running = 0;
  let closed = false;

  // At app start nothing is running.
  const now = Date.now();
  db.prepare(
    `UPDATE scan_tools SET state = CASE state WHEN 'running' THEN 'failed' ELSE 'cancelled' END, error = ?, finished_at = ?
     WHERE state IN ('pending', 'running')`,
  ).run(RESTARTED, now);
  db.prepare("UPDATE scans SET state = 'failed', error = ?, finished_at = ? WHERE state IN ('queued', 'running')").run(
    RESTARTED,
    now,
  );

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
      const ip = await resolveTarget(server.host, { allowPrivate: true, lookup });
      return { ...unknown, host: server.host, ip, needsPermission: false };
    }
    const { host } = parseTarget(site);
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

  /** The names found on a server that can be checked. */
  function sitesOf(server) {
    const names = new Set();
    for (const site of server.info ? (JSON.parse(server.info).sites ?? []) : []) {
      try {
        const { host } = parseTarget(String(site.name));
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
        list.set(adapter.group, { id: adapter.group, label: GROUP_LABELS[adapter.group] ?? adapter.group, tools: [] });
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
      if (!sitesOf(server).includes(name)) throw new ScopeError('That site was not found on this server.');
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
    const full = { ...plan, serverId: target.server_id, name: target.name };
    const tools = adapters.filter((a) => options.groups.includes(a.group) && a.applies(full));
    if (!tools.length) throw new ScopeError(NO_TOOL);
    const { host, ip, scheme, port } = plan;
    return { target: full, tools, rate, scope: { host, ip, scheme, port, groups: options.groups, rate } };
  }

  function prune(targetId) {
    db.prepare(
      `DELETE FROM scans WHERE target_id = ? AND state NOT IN ('queued', 'running')
       AND id NOT IN (SELECT id FROM scans WHERE target_id = ? ORDER BY id DESC LIMIT ?)`,
    ).run(targetId, targetId, limits.keep);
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
        const finding = clean(given, adapter.id);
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
    try {
      // A tool that ignores its signal is left behind after a short wait.
      const abandoned = new Promise((_, reject) => {
        const give = () => (grace = setTimeout(() => reject(new Error('abandoned')), limits.graceMs));
        if (signal.aborted) give();
        else signal.addEventListener('abort', give, { once: true });
      });
      const run = (async () => adapter.run({ target, rate, signal, onFinding, conn: null }))();
      const result = await Promise.race([run, abandoned]);
      signal.throwIfAborted();
      summary = text(result?.summary, 300) || null;
    } catch (error) {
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
    db.prepare('UPDATE scan_tools SET state = ?, summary = ?, error = ?, finished_at = ? WHERE id = ?').run(
      state,
      summary,
      failure,
      Date.now(),
      row.id,
    );
  }

  async function runJob(job) {
    let failure = null;
    const timer = setTimeout(() => abort(job, TOO_LONG), limits.totalMs);
    try {
      db.prepare("UPDATE scans SET state = 'running', started_at = ? WHERE id = ?").run(Date.now(), job.id);
      const target = targetRow(job.targetId);
      if (!target) throw new ScopeError(NO_TARGET);
      // The name is looked up again now, and the whole check stays on that address.
      const plan = await authorize(target);
      if (closed || job.reason) return finish(job, job.reason);
      db.prepare('UPDATE scans SET scope = ? WHERE id = ?').run(JSON.stringify(plan.scope), job.id);
      for (const row of db.prepare('SELECT id, tool FROM scan_tools WHERE scan_id = ? ORDER BY id').all(job.id)) {
        if (closed || job.reason) break;
        const adapter = plan.tools.find((a) => a.id === row.tool);
        if (adapter) await runTool(job, row, adapter, plan);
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
    finishTools(job.id, 'cancelled');
    const tools = db.prepare('SELECT state FROM scan_tools WHERE scan_id = ?').all(job.id);
    const found = db.prepare('SELECT category, severity, dedupe_key FROM findings WHERE scan_id = ?').all(job.id);
    const worked = tools.some((t) => t.state === 'done') || found.length > 0;
    let state = 'done';
    if (job.cancelled) state = 'cancelled';
    else if (failure || tools.some((t) => t.state === 'failed')) state = worked ? 'partial' : 'failed';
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

  function close() {
    if (closed) return;
    closed = true;
    for (const job of [...jobs.values()]) abort(job, RESTARTED);
  }

  return {
    saveTarget,
    startScan,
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
