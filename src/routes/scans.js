import { Router } from 'express';
import { field } from '../auth.js';
import { BUSY, NO_SAVED_PERMISSION, RATES, SKIPPED_BUSY, changeOf, isShared } from '../scan/engine.js';
import {
  REPORT_CSP,
  SEVERITIES,
  SSH_LOST,
  breakIn,
  buildReport,
  compare,
  fixFirst,
  copyText,
  notChecked,
  htmlReport,
  reportName,
  shortFix,
  toolReport,
  trend,
} from '../scan/report.js';
import { ScopeError } from '../scan/scope.js';
import { findAccount, markKnown } from '../scan/wp-database.js';
import { FREQUENCIES, WEEKDAYS, checkSchedule } from '../scheduler.js';
import { list } from './backups.js';
import { findServer } from './servers.js';

const STATES = {
  queued: { style: 'status-busy', label: 'Waiting' },
  running: { style: 'status-busy', label: 'Running' },
  done: { style: 'status-ok', label: 'Done' },
  partial: { style: 'status-error', label: 'Partly done' },
  failed: { style: 'status-error', label: 'Failed' },
  cancelled: { style: '', label: 'Cancelled' },
};

const TOOL_STATES = {
  pending: { style: '', label: 'Waiting' },
  running: { style: 'status-busy', label: 'Running' },
  done: { style: 'status-ok', label: 'Done' },
  failed: { style: 'status-error', label: 'Failed' },
  skipped: { style: '', label: 'Skipped' },
  cancelled: { style: '', label: 'Stopped' },
  unused: { style: '', label: 'Not run' },
  unpicked: { style: '', label: 'Not picked' },
};

const TRENDS = {
  worse: { style: 'status-error', label: 'Worse' },
  better: { style: 'status-ok', label: 'Better' },
  same: { style: '', label: 'Same' },
};

const NEW_SCHEDULE = { enabled: false, frequency: 'daily', weekday: 1, day: 1, time: '03:00', timezone: '' };

const UNREADABLE = 'This evidence cannot be read.';

function elapsed(ms) {
  const seconds = Math.max(0, Math.round(ms / 1000));
  return seconds < 60 ? `${seconds} s` : `${Math.floor(seconds / 60)} min ${seconds % 60} s`;
}

const active = (scan) => scan.state === 'queued' || scan.state === 'running';

export function scansRoutes(context) {
  const { db, crypto, scans, scheduler, mail } = context;
  const router = Router();

  const byId = (sql, id) => (/^\d{1,15}$/.test(id) ? db.prepare(sql).get(Number(id)) : undefined);
  const withScan = (handler) => (req, res, next) => {
    const scan = byId('SELECT * FROM scans WHERE id = ?', req.params.id);
    return scan ? handler(req, res, scan, next) : next();
  };
  const withTarget = (handler) => (req, res, next) => {
    const target = byId('SELECT * FROM scan_targets WHERE id = ?', req.params.id);
    return target ? handler(req, res, target, next) : next();
  };

  const toolRows = (scanId) => db.prepare('SELECT * FROM scan_tools WHERE scan_id = ? ORDER BY id').all(scanId);

  /** The newest check of a target that was not skipped. */
  const latestOf = (targetId) =>
    db.prepare('SELECT * FROM scans WHERE target_id = ? AND error IS NOT ? ORDER BY id DESC LIMIT 1').get(targetId, SKIPPED_BUSY);

  router.get('/checks', (req, res) => {
    const graded = db.prepare(
      `SELECT * FROM scans WHERE target_id = ? AND state IN ('done', 'partial') ORDER BY id DESC LIMIT 1`,
    );
    const targets = db
      .prepare(
        `SELECT t.id, t.name, s.id AS scan_id, s.state, s.started_at, s.finished_at
         FROM scan_targets t LEFT JOIN scans s
           ON s.id = (SELECT MAX(id) FROM scans WHERE target_id = t.id AND error IS NOT ?)
         ORDER BY COALESCE(s.id, 0) DESC, t.id DESC`,
      )
      .all(SKIPPED_BUSY)
      .map((target) => {
        const scan = graded.get(target.id);
        const trend = scan && changeOf(db, scan).trend;
        return {
          ...target,
          grade: scan ? `${scan.score_grade} (${scan.score_number})` : null,
          trend: trend ? TRENDS[trend] : null,
          next: scheduler.checks.next(target.id),
        };
      });
    res.render('scans/index', { title: 'Security check', targets, states: STATES });
  });

  function formPage(res, status, values, error = null) {
    const servers = db
      .prepare('SELECT id, name, host, info FROM servers ORDER BY name COLLATE NOCASE')
      .all()
      .map((server) => ({ ...server, shared: isShared(server), sites: scans.sitesOf(server) }));
    res.status(status).render('scans/form', {
      title: 'New security check',
      servers,
      groups: scans.groups(),
      rates: RATES,
      values,
      error,
    });
  }

  /** The groups saved for the check of a server itself. */
  function savedGroups(server) {
    const saved =
      server &&
      db.prepare(`SELECT options FROM scan_targets WHERE server_id = ? AND json_extract(options, '$.site') IS NULL`).get(server.id);
    return saved ? JSON.parse(saved.options).groups : [];
  }

  router.get('/checks/new', (req, res) => {
    const server = typeof req.query.server === 'string' ? findServer(db, req.query.server) : undefined;
    // Shared hosting is not checked itself, so its first site is picked.
    const site = isShared(server) ? scans.sitesOf(server)[0] : null;
    const pick = !server ? '' : !isShared(server) ? `${server.id}` : site ? `${server.id}:${site}` : '';
    formPage(res, 200, {
      pick,
      url: '',
      // A slow group is off, unless the last check of this server had it.
      groups: scans.groups().filter((g) => !g.optIn || savedGroups(server).includes(g.id)).map((g) => g.id),
      rate: 'gentle',
      attested: false,
    });
  });

  /** After a start: the page of the check, or of the one that already runs. */
  function started(res, result, fallback) {
    if (result.error) res.flash('error', result.error);
    res.redirect(303, result.id ? `/checks/scans/${result.id}` : fallback);
  }

  router.post('/checks', async (req, res) => {
    const values = {
      // "" for a typed address, "<server id>" or "<server id>:<site name>".
      pick: field(req, 'pick'),
      url: field(req, 'url').trim(),
      groups: list(req.body?.groups),
      rate: field(req, 'rate') === 'normal' ? 'normal' : 'gentle',
      attested: field(req, 'attested') !== '',
    };
    const [, serverId, site] = /^(\d{1,15})(?::(.+))?$/.exec(values.pick) ?? [];
    let targetId;
    try {
      if (values.pick && !serverId) throw new ScopeError('Pick a server or type an address.');
      targetId = await scans.saveTarget({
        serverId: serverId ? Number(serverId) : null,
        site: site ?? null,
        url: values.url || null,
        options: { groups: values.groups, rate: values.rate },
        attested: values.attested,
        user: req.user.username,
      });
    } catch (error) {
      if (!(error instanceof ScopeError)) throw error;
      return formPage(res, 400, values, error.message);
    }
    const result = await scans.startScan(targetId, { user: req.user.username });
    if (result.error && result.error !== BUSY) return formPage(res, 400, values, result.error);
    started(res, result, '/checks');
  });

  router.post(
    '/checks/targets/:id/start',
    withTarget(async (req, res, target) => {
      const last = db.prepare('SELECT MAX(id) AS id FROM scans WHERE target_id = ?').get(target.id).id;
      const result = await scans.startScan(target.id, { user: req.user.username });
      started(res, result, last ? `/checks/scans/${last}` : '/checks');
    }),
  );

  router.post(
    '/checks/targets/:id/delete',
    withTarget(async (req, res, target) => {
      scheduler.checks.remove(target.id);
      await scans.removeTarget(target.id);
      res.flash('success', `The checks of ${target.name} were deleted.`);
      res.redirect(303, '/checks');
    }),
  );

  /** What the page polls: a new state reloads it, the text is replaced in place. */
  function pollState(scan) {
    const tools = toolRows(scan.id);
    const progress = scans.progress(scan.id);
    const state = [scan.state, ...tools.map((t) => t.state), progress?.stopping ? 'stopping' : ''].join(',');
    let text = '';
    if (progress?.stopping) text = 'Stopping…';
    else if (scan.state === 'queued') text = 'Waiting for its turn';
    else if (scan.state === 'running') {
      const found = progress?.found ?? 0;
      text = `${elapsed(Date.now() - scan.started_at)} so far, ${found} ${found === 1 ? 'finding' : 'findings'}`;
    }
    return { state, text };
  }

  router.get('/checks/scans/:id/state', withScan((req, res, scan) => res.json(pollState(scan))));

  const targetOf = (scan) => db.prepare('SELECT * FROM scan_targets WHERE id = ?').get(scan.target_id);

  function findingsOf(scanId) {
    return db
      .prepare('SELECT * FROM findings WHERE scan_id = ? ORDER BY id')
      .all(scanId)
      .map((row) => {
        let evidence = null;
        try {
          if (row.evidence_enc) evidence = crypto.decrypt(row.evidence_enc);
        } catch {
          evidence = UNREADABLE;
        }
        return { ...row, evidence };
      });
  }

  /** The last finished check of the same target before this one, or null. */
  function previousOf(scan) {
    const earlier = db
      .prepare(
        `SELECT * FROM scans WHERE target_id = ? AND id < ? AND state IN ('done', 'partial') ORDER BY id DESC LIMIT 1`,
      )
      .get(scan.target_id, scan.id);
    if (!earlier) return null;
    return {
      scan: earlier,
      findings: db.prepare('SELECT * FROM findings WHERE scan_id = ? ORDER BY id').all(earlier.id),
      tools: toolRows(earlier.id),
      groups: JSON.parse(earlier.scope).groups,
    };
  }

  function showPage(res, status, scan, { form = null, error = null } = {}) {
    const target = targetOf(scan);
    const findings = findingsOf(scan.id).map((f) => {
      const account = findAccount(db, target.server_id, f.dedupe_key);
      return { ...f, account: account && (account.known ? 'known' : 'new') };
    });
    const rows = toolRows(scan.id);
    const scope = JSON.parse(scan.scope);
    const scored = scan.score_grade !== null;
    const finished = scan.state === 'done' || scan.state === 'partial';
    const previous = finished ? previousOf(scan) : null;
    const ran = toolReport(rows, { offered: scans.groups(), picked: scope.groups, label: scans.toolLabel });
    const gaps = active(scan) ? [] : notChecked(ran);
    res.status(status).render('scans/show', {
      title: target.name,
      schedule: form ?? (target.schedule ? JSON.parse(target.schedule) : NEW_SCHEDULE),
      scheduleError: error,
      next: scheduler.checks.next(target.id),
      frequencies: FREQUENCIES,
      weekdays: WEEKDAYS,
      mailsOn: mail.ready(),
      target,
      scan,
      scope,
      state: STATES[scan.state],
      active: active(scan),
      poll: pollState(scan),
      tools: ran.map((t) => ({
        ...t,
        status: t.state === 'done' && t.missed.length ? { style: 'is-busy', label: 'Done, not everything' } : TOOL_STATES[t.state],
        time: t.seconds === null ? '' : elapsed(t.seconds * 1000),
      })),
      notChecked: gaps,
      advice: active(scan) ? null : breakIn(findings, rows),
      severities: SEVERITIES,
      groups: SEVERITIES.map(([severity, label]) => ({
        severity,
        label,
        findings: findings.filter((f) => f.severity === severity),
      })).filter((group) => group.findings.length),
      counts: scored ? JSON.parse(scan.counts) : null,
      first: scored ? fixFirst(findings) : null,
      copy: scored ? copyText(findings, gaps) : '',
      shortFix,
      sshLost: scope.sshLost ? SSH_LOST : null,
      changes: previous && compare({ findings, tools: rows, groups: scope.groups }, previous, scans.toolLabel),
      since: previous && new Date(previous.scan.finished_at).toISOString(),
      history: trend(
        db.prepare('SELECT * FROM scans WHERE target_id = ? ORDER BY id DESC').all(target.id),
      ),
      states: STATES,
      elapsed: scan.started_at && scan.finished_at ? elapsed(scan.finished_at - scan.started_at) : null,
    });
  }

  router.get('/checks/scans/:id', withScan((req, res, scan) => showPage(res, 200, scan)));

  router.post(
    '/checks/targets/:id/schedule',
    withTarget((req, res, target) => {
      const body = req.body ?? {};
      const enabled = body.enabled === 'on';
      const { schedule, error } = checkSchedule({ ...body, enabled });
      const old = target.schedule ? JSON.parse(target.schedule) : null;
      // A typed address is only checked with the saved permission of who may give it.
      const refused = !target.server_id && !target.attested_at ? NO_SAVED_PERMISSION : null;
      const problem = enabled ? (refused ?? error) : null;
      const scan = latestOf(target.id);
      if (problem) {
        if (scan) return showPage(res, 400, scan, { form: { ...schedule, ...body, enabled }, error: problem });
        res.flash('error', problem);
        return res.redirect(303, '/checks');
      }
      // Switching off works even when the other fields are not filled in.
      const next = schedule ?? (old && { ...old, enabled: false });
      db.prepare('UPDATE scan_targets SET schedule = ? WHERE id = ?').run(next ? JSON.stringify(next) : null, target.id);
      scheduler.checks.apply(target.id);
      res.flash('success', enabled ? 'Schedule saved.' : 'Schedule is off.');
      res.redirect(303, scan ? `/checks/scans/${scan.id}` : '/checks');
    }),
  );

  router.get(
    '/checks/scans/:id/report.:format',
    withScan((req, res, scan, next) => {
      const { format } = req.params;
      if (format !== 'html' && format !== 'json') return next();
      if (active(scan)) {
        res.flash('error', 'The report is there when the check has ended.');
        return res.redirect(303, `/checks/scans/${scan.id}`);
      }
      const target = targetOf(scan);
      const report = buildReport({
        target,
        scan,
        findings: findingsOf(scan.id),
        rows: toolRows(scan.id),
        offered: scans.groups(),
        label: scans.toolLabel,
        previous: previousOf(scan),
      });
      res.attachment(reportName(target.name, scan.finished_at, format));
      res.set({ 'Cache-Control': 'no-store, no-transform', 'X-Content-Type-Options': 'nosniff' });
      if (format === 'json') return res.type('json').send(JSON.stringify(report, null, 2));
      res.set('Content-Security-Policy', REPORT_CSP);
      res.type('html').send(htmlReport(report));
    }),
  );

  // "I know this account": later checks do not report this administrator again.
  router.post('/checks/findings/:id/known', (req, res, next) => {
    const finding = byId(
      `SELECT findings.*, scan_targets.server_id FROM findings JOIN scans ON scans.id = findings.scan_id
       JOIN scan_targets ON scan_targets.id = scans.target_id WHERE findings.id = ?`,
      req.params.id,
    );
    const account = finding && findAccount(db, finding.server_id, finding.dedupe_key);
    if (!account) return next();
    markKnown(db, account);
    res.flash('success', `${account.name} is marked as known.`);
    res.redirect(303, `/checks/scans/${finding.scan_id}`);
  });

  router.post(
    '/checks/scans/:id/cancel',
    withScan((req, res, scan) => {
      if (!scans.cancel(scan.id)) res.flash('error', 'This check is not running any more.');
      res.redirect(303, `/checks/scans/${scan.id}`);
    }),
  );

  router.post(
    '/checks/scans/:id/delete',
    withScan(async (req, res, scan) => {
      await scans.removeScan(scan.id);
      res.flash('success', 'The check was deleted.');
      res.redirect(303, '/checks');
    }),
  );

  return router;
}
