import { isIP } from 'node:net';
import { Router } from 'express';
import { field } from '../auth.js';
import { discover, resetInterrupted } from '../discovery.js';
import { SshError, connect, fingerprint } from '../ssh.js';

const NAME_TAKEN = 'Another server has this name. Choose a different one.';

export function nameProblem(name) {
  const length = [...name].length;
  if (length < 1 || length > 60) return 'Enter a name of 1 to 60 characters.';
  return /[\p{Cc}/]/u.test(name) ? 'The name cannot contain a slash or control characters.' : null;
}

export function hostProblem(host) {
  if (isIP(host)) return null;
  const labels = host.replace(/\.$/, '').split('.');
  const hostname =
    host.length <= 253 &&
    labels.every((label) => /^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?$/i.test(label)) &&
    !/^\d+$/.test(labels.at(-1));
  return hostname ? null : 'Enter a host name or an IP address, without spaces, a port or http://.';
}

export function portProblem(port) {
  return /^\d{1,5}$/.test(port) && Number(port) >= 1 && Number(port) <= 65535
    ? null
    : 'Enter a port from 1 to 65535.';
}

export const STATUS = {
  pending: { style: 'status-busy', label: 'Reading' },
  running: { style: 'status-busy', label: 'Reading' },
  ready: { style: 'status-ok', label: 'Ready' },
  error: { style: 'status-error', label: 'Problem' },
};

const ACCESS = {
  root: 'Root',
  nopass: 'Sudo without a password',
  password: 'Sudo with a password',
  none: 'No root access',
};

export function size(kb) {
  if (kb === null || kb === undefined) return 'Unknown';
  const units = ['KB', 'MB', 'GB', 'TB', 'PB'];
  let value = kb;
  let unit = 0;
  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024;
    unit += 1;
  }
  return `${value < 10 && unit ? value.toFixed(1) : Math.round(value)} ${units[unit]}`;
}

function duration(seconds) {
  const minutes = Math.floor(seconds / 60);
  const parts = [
    [Math.floor(minutes / 1440), 'day'],
    [Math.floor(minutes / 60) % 24, 'hour'],
    [minutes % 60, 'minute'],
  ].filter(([count]) => count > 0);
  return (
    parts
      .slice(0, 2)
      .map(([count, unit]) => `${count} ${unit}${count === 1 ? '' : 's'}`)
      .join(' ') || 'Less than a minute'
  );
}

const percent = (used, total) => (total > 0 ? Math.min(100, Math.round((used / total) * 100)) : 0);

const parseInfo = (server) => (server.info ? JSON.parse(server.info) : null);

export function findServer(db, id) {
  return /^\d{1,15}$/.test(id) ? db.prepare('SELECT * FROM servers WHERE id = ?').get(Number(id)) : undefined;
}

export function serversRoutes(context) {
  const { db, crypto, mail } = context;
  const router = Router();
  resetInterrupted(db);

  const find = (id) => findServer(db, id);

  const nameTaken = (name, id) =>
    Boolean(db.prepare('SELECT 1 FROM servers WHERE name = ? AND id != ?').get(name, id));

  const formPage = (res, status, server, values, error = null, back = null) =>
    res.status(status).render('servers/form', {
      title: server ? `Edit ${server.name}` : 'Add server',
      server,
      values,
      error,
      back,
    });

  /** The import page is the only other place to return to. */
  const backTo = (value) => (value === 'import' ? 'import' : null);

  /** What a link may fill in: checked like typed values, and never a secret. */
  function prefill(query) {
    const given = (name) => (typeof query[name] === 'string' ? query[name] : '');
    const name = given('name');
    const host = given('host');
    const port = given('port');
    const username = given('username');
    return {
      name: name && !nameProblem(name) ? name : '',
      host: host && !hostProblem(host) ? host : '',
      port: port && !portProblem(port) ? port : '22',
      username: /^[^\s\p{Cc}]{1,64}$/u.test(username) ? username : 'root',
      auth_type: 'password',
    };
  }

  /** Validates the form, tries the connection, and returns what to save or an error. */
  async function check(req, server) {
    const values = {
      name: field(req, 'name').trim(),
      host: field(req, 'host').trim().replace(/^\[(.*)\]$/, '$1'),
      port: field(req, 'port').trim(),
      username: field(req, 'username').trim(),
      auth_type: field(req, 'auth_type') === 'key' ? 'key' : 'password',
      accept_key: field(req, 'accept_key') !== '',
    };
    const fail = (error) => ({ values, error });

    const problem = nameProblem(values.name) ?? hostProblem(values.host) ?? portProblem(values.port);
    if (problem) return fail(problem);
    if (!/^[^\s\p{Cc}]{1,64}$/u.test(values.username)) return fail('Enter the user name to log in with.');
    if (nameTaken(values.name, server?.id ?? 0)) return fail(NAME_TAKEN);

    // A blank secret field keeps the saved one, as long as the login method is the same.
    let saved = {};
    if (server?.auth_type === values.auth_type) {
      try {
        saved = JSON.parse(crypto.decrypt(server.secret_enc));
      } catch {
        // Unreadable: the admin has to type it again.
      }
    }
    let secret;
    if (values.auth_type === 'password') {
      secret = { password: field(req, 'password') || saved.password };
      if (!secret.password) return fail('Enter the password.');
    } else {
      const pasted = field(req, 'private_key').replace(/\r\n?/g, '\n').trim();
      secret = {
        privateKey: pasted ? `${pasted}\n` : saved.privateKey,
        passphrase: field(req, 'passphrase') || saved.passphrase || '',
        sudoPassword: field(req, 'sudo_password') || saved.sudoPassword || '',
      };
      if (!secret.privateKey) return fail('Paste the private key.');
    }

    const port = Number(values.port);
    const moved = Boolean(server) && (server.host !== values.host || server.port !== port);
    const row = {
      name: values.name,
      host: values.host,
      port,
      username: values.username,
      auth_type: values.auth_type,
      secret_enc: crypto.encrypt(JSON.stringify(secret)),
      host_key: server && !moved && !values.accept_key ? server.host_key : null,
    };
    try {
      const conn = await connect(row, { crypto, onHostKey: (key) => (row.host_key = key) });
      conn.end();
    } catch (error) {
      if (!(error instanceof SshError)) throw error;
      return fail(error.message);
    }
    return { values, row, moved };
  }

  /** Runs a write. Returns false when another server took the name meanwhile. */
  function write(work) {
    try {
      work();
      return true;
    } catch (error) {
      if (/UNIQUE/.test(error.message)) return false;
      throw error;
    }
  }

  router.get('/', (req, res) => res.redirect(303, '/servers'));

  router.get('/servers', (req, res) => {
    const servers = db
      .prepare('SELECT id, name, host, port, info, info_state FROM servers ORDER BY name')
      .all()
      .map((server) => ({
        ...server,
        os: parseInfo(server)?.os.name ?? null,
        status: STATUS[server.info_state],
      }));
    res.render('servers/index', { title: 'Servers', servers, mailProblem: mail.problem() });
  });

  router.get('/servers/new', (req, res) =>
    formPage(res, 200, null, prefill(req.query), null, backTo(req.query.back)),
  );

  router.post('/servers/new', async (req, res) => {
    const { values, row, error } = await check(req, null);
    const back = backTo(req.body?.back);
    if (error) return formPage(res, 400, null, values, error, back);
    let id;
    const saved = write(() => {
      id = Number(
        db
          .prepare(
            `INSERT INTO servers (name, host, port, username, auth_type, secret_enc, host_key, created_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
          )
          .run(row.name, row.host, row.port, row.username, row.auth_type, row.secret_enc, row.host_key, Date.now())
          .lastInsertRowid,
      );
    });
    if (!saved) return formPage(res, 400, null, values, NAME_TAKEN, back);
    discover(context, id);
    res.flash('success', 'Server added.');
    res.redirect(303, back ? '/import' : `/servers/${id}`);
  });

  router.get('/servers/:id', (req, res, next) => {
    const server = find(req.params.id);
    if (!server) return next();
    res.render('servers/show', {
      title: server.name,
      server,
      tab: 'overview',
      status: STATUS[server.info_state],
      busy: server.info_state === 'pending' || server.info_state === 'running',
      info: parseInfo(server),
      sshFingerprint: server.host_key ? fingerprint(server.host_key) : null,
      access: ACCESS,
      size,
      duration,
      percent,
    });
  });

  router.get('/servers/:id/state', (req, res, next) => {
    const server = find(req.params.id);
    if (!server) return next();
    res.json({ state: server.info_state });
  });

  router.post('/servers/:id/refresh', (req, res, next) => {
    const server = find(req.params.id);
    if (!server) return next();
    discover(context, server.id);
    res.redirect(303, `/servers/${server.id}`);
  });

  router.get('/servers/:id/edit', (req, res, next) => {
    const server = find(req.params.id);
    if (!server) return next();
    const { name, host, port, username, auth_type } = server;
    formPage(res, 200, server, { name, host, port: String(port), username, auth_type });
  });

  router.post('/servers/:id/edit', async (req, res, next) => {
    const server = find(req.params.id);
    if (!server) return next();
    const { values, row, moved, error } = await check(req, server);
    if (error) return formPage(res, 400, server, values, error);
    const saved = write(() => {
      db.prepare(
        `UPDATE servers SET name = ?, host = ?, port = ?, username = ?, auth_type = ?, secret_enc = ?,
         host_key = ?, info_state = 'pending', info_error = NULL WHERE id = ?`,
      ).run(row.name, row.host, row.port, row.username, row.auth_type, row.secret_enc, row.host_key, server.id);
      // Facts of the old address would be shown as facts of the new one.
      if (moved) db.prepare('UPDATE servers SET info = NULL, info_at = NULL WHERE id = ?').run(server.id);
    });
    if (!saved) return formPage(res, 400, server, values, NAME_TAKEN);
    // What the last backup check found may belong to the old login.
    context.preflight.removeServer(server.id);
    discover(context, server.id);
    res.flash('success', 'Server saved.');
    res.redirect(303, `/servers/${server.id}`);
  });

  router.post('/servers/:id/delete', async (req, res, next) => {
    const server = find(req.params.id);
    if (!server) return next();
    context.scheduler.remove(server.id);
    context.scheduler.checks.removeServer(server.id);
    context.preflight.removeServer(server.id);
    await context.restores.removeServer(server.id);
    await context.backups.removeServer(server.id);
    await context.scans.removeServer(server.id);
    db.prepare('DELETE FROM servers WHERE id = ?').run(server.id);
    res.flash('success', `${server.name} was deleted.`);
    res.redirect(303, '/servers');
  });

  return router;
}
