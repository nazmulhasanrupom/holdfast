import { Router } from 'express';
import { NO_DRIVE } from '../imports.js';
import { bytes, list } from './backups.js';

/** The page that adds a server with what the backup says about it. */
function addServerLink(source, server) {
  const query = new URLSearchParams({ back: 'import' });
  for (const [key, value] of Object.entries({
    name: source.name,
    host: source.host,
    port: server?.port,
    username: server?.username,
  })) {
    if (value) query.set(key, value);
  }
  return `/servers/new?${query}`;
}

export function importRoutes(context) {
  const { imports } = context;
  const router = Router();

  function page(res, status, { error = null, link = imports.search().link } = {}) {
    const search = imports.search();
    const { rows, servers } = imports.list();
    res.status(status).render('import', {
      title: 'Import',
      error,
      link,
      search,
      rows: rows.map((row) => ({ ...row, addLink: addServerLink(row.source, row.server) })),
      servers,
      noDrive: !imports.connected(),
      noDriveText: NO_DRIVE,
      poll: imports.progress(),
      bytes,
    });
  }

  router.get('/import', (req, res) => page(res, 200));
  router.get('/import/state', (req, res) => res.json(imports.progress()));

  router.post('/import/search', (req, res) => {
    const link = String(req.body?.link ?? '');
    const { error } = imports.startSearch(link);
    if (error) return page(res, 400, { error, link });
    res.redirect(303, '/import');
  });

  router.post('/import/show', (req, res) => {
    imports.showOlder(Number(req.body?.server));
    res.redirect(303, '/import');
  });

  router.post('/import/upload', async (req, res) => {
    const { status = 200, ...result } = await imports.startUpload(req.sessionHash, req.body?.name ?? '', req.body?.size);
    res.status(status).json(result);
  });

  router.get('/import/upload/:id', (req, res) => {
    const received = imports.received(req.params.id);
    res.status(received === null ? 404 : 200).json({ received });
  });

  router.post('/import/upload/:id', async (req, res) => {
    const offset = /^\d{1,15}$/.test(req.query.offset) ? Number(req.query.offset) : -1;
    if (!req.is('application/octet-stream')) return res.status(415).json({ error: 'Send the file as bytes.' });
    const { status = 200, ...result } = await imports.writePiece(req.params.id, offset, req);
    res.status(status).json(result);
  });

  router.post('/import/unlock', async (req, res) => {
    const { error } = await imports.unlock(String(req.body?.key ?? ''), String(req.body?.password ?? ''));
    if (error) return page(res, 400, { error });
    res.flash('success', 'The password is right. It is kept for these backups.');
    res.redirect(303, '/import');
  });

  router.post('/import/remove', (req, res) => {
    imports.remove(String(req.body?.remove ?? ''));
    res.redirect(303, '/import');
  });

  router.post('/import/add', (req, res) => {
    const body = req.body ?? {};
    const picks = list(body.pick);
    if (!picks.length) return page(res, 400, { error: 'Tick at least one backup to import.' });
    const added = [];
    const errors = [];
    for (const key of picks) {
      const result = imports.add(key, String(body[`server-${key}`] ?? ''));
      if (result.error) errors.push(result.error);
      else added.push(result);
    }
    if (!added.length) return page(res, 400, { error: errors.join(' ') });
    const [first] = added;
    if (errors.length) res.flash('error', errors.join(' ').slice(0, 1000));
    else res.flash('success', added.length === 1 ? 'Backup imported.' : `${added.length} backups imported.`);
    const base = `/servers/${first.serverId}/backups`;
    res.redirect(303, picks.length === 1 && first.state === 'done' ? `${base}/${first.id}/restore` : base);
  });

  return router;
}
