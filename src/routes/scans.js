import { Router } from 'express';
import { field } from '../auth.js';
import { BUSY, RATES } from '../scan/engine.js';
import { ScopeError } from '../scan/scope.js';
import { score } from '../scan/score.js';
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
};

const SEVERITIES = [
  ['critical', 'Critical'],
  ['high', 'High'],
  ['medium', 'Medium'],
  ['low', 'Low'],
  ['info', 'Information'],
];

const UNREADABLE = 'This evidence cannot be read.';

function elapsed(ms) {
  const seconds = Math.max(0, Math.round(ms / 1000));
  return seconds < 60 ? `${seconds} s` : `${Math.floor(seconds / 60)} min ${seconds % 60} s`;
}

const active = (scan) => scan.state === 'queued' || scan.state === 'running';

export function scansRoutes(context) {
  const { db, crypto, scans } = context;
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

  router.get('/checks', (req, res) => {
    const targets = db
      .prepare(
        `SELECT t.id, t.name, s.id AS scan_id, s.state, s.score_grade, s.score_number, s.started_at, s.finished_at
         FROM scan_targets t LEFT JOIN scans s ON s.id = (SELECT MAX(id) FROM scans WHERE target_id = t.id)
         ORDER BY COALESCE(s.id, 0) DESC, t.id DESC`,
      )
      .all();
    res.render('scans/index', { title: 'Security check', targets, states: STATES });
  });

  function formPage(res, status, values, error = null) {
    const servers = db
      .prepare('SELECT id, name, host, info FROM servers ORDER BY name COLLATE NOCASE')
      .all()
      .map((server) => ({ ...server, sites: scans.sitesOf(server) }));
    res.status(status).render('scans/form', {
      title: 'New security check',
      servers,
      groups: scans.groups(),
      rates: RATES,
      values,
      error,
    });
  }

  router.get('/checks/new', (req, res) => {
    const server = typeof req.query.server === 'string' ? findServer(db, req.query.server) : undefined;
    formPage(res, 200, {
      pick: server ? `${server.id}` : '',
      url: '',
      groups: scans.groups().map((g) => g.id),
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

  router.get(
    '/checks/scans/:id',
    withScan((req, res, scan) => {
      const target = db.prepare('SELECT * FROM scan_targets WHERE id = ?').get(scan.target_id);
      const findings = db.prepare('SELECT * FROM findings WHERE scan_id = ? ORDER BY id').all(scan.id);
      const show = (row) => {
        let evidence = null;
        try {
          if (row.evidence_enc) evidence = crypto.decrypt(row.evidence_enc);
        } catch {
          evidence = UNREADABLE;
        }
        return { ...row, evidence };
      };
      const scored = scan.score_grade !== null;
      res.render('scans/show', {
        title: target.name,
        target,
        scan,
        scope: JSON.parse(scan.scope),
        state: STATES[scan.state],
        active: active(scan),
        poll: pollState(scan),
        tools: toolRows(scan.id).map((t) => ({ ...t, label: scans.toolLabel(t.tool), status: TOOL_STATES[t.state] })),
        severities: SEVERITIES,
        groups: SEVERITIES.map(([severity, label]) => ({
          severity,
          label,
          findings: findings.filter((f) => f.severity === severity).map(show),
        })).filter((group) => group.findings.length),
        counts: scored ? JSON.parse(scan.counts) : null,
        next: scored ? score(findings).next : null,
        history: db
          .prepare('SELECT id, state, score_grade, score_number, finished_at FROM scans WHERE target_id = ? ORDER BY id DESC')
          .all(target.id),
        states: STATES,
        elapsed: scan.started_at && scan.finished_at ? elapsed(scan.finished_at - scan.started_at) : null,
      });
    }),
  );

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
