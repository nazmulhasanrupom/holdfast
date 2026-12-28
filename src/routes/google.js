import { createHash } from 'node:crypto';
import { isIP } from 'node:net';
import { Router } from 'express';
import { field, readCookie, useSecureCookie } from '../auth.js';
import { randomToken, sha256 } from '../crypto.js';
import { getSetting, setSetting, transaction } from '../db.js';
import { GoogleError, MAIL_SCOPE, SCOPE } from '../google.js';
import { emailAddress } from '../mail.js';
import { STATUS, findServer } from './servers.js';

const LINK_MS = 7 * 24 * 60 * 60 * 1000;
const STATE_MS = 10 * 60 * 1000;
const OAUTH_COOKIE = 'oauth';
const MAIL_COOKIE = 'oauth_mail';
const CALLBACK = '/oauth/google/callback';

/** Google only accepts an https domain name, or localhost, as redirect address. */
function refusedByGoogle(appUrl) {
  const { protocol, hostname } = new URL(appUrl);
  if (['localhost', '127.0.0.1', '[::1]'].includes(hostname)) return false;
  return protocol !== 'https:' || isIP(hostname.replace(/^\[|\]$/g, '')) !== 0;
}

/** A light limit for the pages that need no login. */
function publicLimit(max = 60, windowMs = 60_000) {
  let start = 0;
  const counts = new Map();
  return (req, res, next) => {
    if (Date.now() - start >= windowMs) {
      start = Date.now();
      counts.clear();
    }
    const count = (counts.get(req.socket.remoteAddress) ?? 0) + 1;
    counts.set(req.socket.remoteAddress, count);
    if (count <= max) return next();
    res.locals.user = null;
    res.status(429).render('google/result', {
      title: 'Too many requests',
      message: 'Wait a minute and try again.',
      retry: null,
      back: null,
    });
  };
}

export function googleRoutes({ db, crypto, google, imports, mail }) {
  const router = Router();
  const limit = publicLimit();

  const redirectUri = () => `${getSetting(db, 'app_url')}${CALLBACK}`;
  const connectUrl = (link) => `/connect/${crypto.decrypt(link.token_enc)}`;

  function cleanUp(now) {
    db.prepare('DELETE FROM oauth_states WHERE expires_at <= ?').run(now);
    db.prepare('DELETE FROM connect_links WHERE expires_at <= ?').run(now);
    db.prepare('DELETE FROM mail_states WHERE expires_at <= ?').run(now);
  }

  /** Makes the one-time values of a sign-in, sets its browser cookie and goes to Google. */
  function toGoogle(req, res, { cookie, scope, save }) {
    const state = randomToken();
    const verifier = randomToken();
    const browser = randomToken();
    const now = Date.now();
    cleanUp(now);
    save(sha256(state), crypto.encrypt(verifier), sha256(browser), now + STATE_MS);
    res.cookie(cookie, browser, {
      httpOnly: true,
      sameSite: 'lax',
      path: CALLBACK,
      maxAge: STATE_MS,
      secure: useSecureCookie(req, db),
    });
    res.redirect(
      303,
      google.authUrl({
        redirect_uri: redirectUri(),
        response_type: 'code',
        scope,
        access_type: 'offline',
        prompt: 'consent',
        include_granted_scopes: 'false',
        state,
        code_challenge: createHash('sha256').update(verifier).digest('base64url'),
        code_challenge_method: 'S256',
      }),
    );
  }

  // The admin's own connection for messages. Needs the login: this path is not public.
  router.post('/settings/messages/connect', (req, res) => {
    if (!google.configured()) {
      res.flash('error', 'Save the Google client ID and secret first: open a server, then its Google Drive page.');
      return res.redirect(303, '/settings');
    }
    toGoogle(req, res, {
      cookie: MAIL_COOKIE,
      scope: MAIL_SCOPE,
      save: (...values) =>
        db
          .prepare('INSERT INTO mail_states (state_hash, verifier_enc, browser_hash, expires_at, user_id) VALUES (?, ?, ?, ?, ?)')
          .run(...values, req.user.id),
    });
  });

  // Admin page

  function page(res, status, server, { error = null, clientId = google.clientId() } = {}) {
    const appUrl = getSetting(db, 'app_url');
    const link = db
      .prepare('SELECT * FROM connect_links WHERE server_id = ? AND used_at IS NULL AND expires_at > ?')
      .get(server.id, Date.now());
    res.status(status).render('google/manage', {
      title: server.name,
      server,
      tab: 'backups',
      status: STATUS[server.info_state],
      error,
      clientId: clientId ?? '',
      configured: google.configured(),
      connected: db.prepare("SELECT COUNT(*) AS count FROM drive_connections WHERE state = 'connected'").get().count,
      redirectUri: redirectUri(),
      urlProblem: refusedByGoogle(appUrl),
      link: link && {
        url: `${appUrl}${connectUrl(link)}`,
        expires: new Date(link.expires_at).toLocaleDateString('en-GB', {
          day: 'numeric',
          month: 'long',
          year: 'numeric',
          timeZone: 'UTC',
        }),
      },
      drive: google.connection(server.id) ?? null,
    });
  }

  const withServer = (handler) => (req, res, next) => {
    const server = findServer(db, req.params.id);
    return server ? handler(req, res, server) : next();
  };

  router.get('/servers/:id/google', withServer((req, res, server) => page(res, 200, server)));

  router.post(
    '/servers/:id/google/app',
    withServer((req, res, server) => {
      const clientId = field(req, 'client_id').trim();
      const secret = field(req, 'client_secret').trim();
      const old = google.clientId();
      const changed = Boolean(old) && clientId !== old;
      const fail = (error) => page(res, 400, server, { error, clientId });
      if (!/^\S{1,300}$/.test(clientId)) return fail('Enter the client ID, without spaces.');
      if (secret && !/^\S{1,300}$/.test(secret)) return fail('Enter the client secret, without spaces.');
      if (!secret && (changed || !google.configured())) return fail('Enter the client secret of this client ID.');
      const live = db.prepare("SELECT 1 FROM drive_connections WHERE state = 'connected'").get();
      if (changed && live && field(req, 'confirm') !== '1') {
        return fail('A new client ID ends the current Drive connections. Tick the box to confirm, then save again.');
      }
      transaction(db, () => {
        setSetting(db, 'google_client_id', clientId);
        if (secret) setSetting(db, 'google_client_secret', crypto.encrypt(secret));
        if (changed) google.expireAll();
      });
      res.flash('success', 'Google app saved.');
      res.redirect(303, `/servers/${server.id}/google`);
    }),
  );

  router.post(
    '/servers/:id/google/link',
    withServer((req, res, server) => {
      if (!google.configured()) return page(res, 400, server, { error: 'Save the Google app first.' });
      const token = randomToken();
      const now = Date.now();
      transaction(db, () => {
        cleanUp(now);
        db.prepare('DELETE FROM connect_links WHERE server_id = ?').run(server.id);
        db.prepare(
          'INSERT INTO connect_links (server_id, token_hash, token_enc, created_at, expires_at) VALUES (?, ?, ?, ?, ?)',
        ).run(server.id, sha256(token), crypto.encrypt(token), now, now + LINK_MS);
      });
      res.flash('success', 'New link ready.');
      res.redirect(303, `/servers/${server.id}/google`);
    }),
  );

  router.post(
    '/servers/:id/google/disconnect',
    withServer(async (req, res, server) => {
      await google.disconnect(server.id);
      res.flash('success', 'Google Drive disconnected.');
      res.redirect(303, `/servers/${server.id}/google`);
    }),
  );

  // Public pages: no login, no navigation, nothing about the server but its name.

  const open = (req, res, next) => {
    res.locals.user = null;
    res.set('Cache-Control', 'no-store, no-transform');
    next();
  };

  const result = (res, status, title, message, { retry = null, back = null } = {}) =>
    res.status(status).render('google/result', { title, message, retry, back });

  const badLink = (res) =>
    result(res, 404, 'This link does not work', 'It was already used, or it is too old. Ask for a new link.');

  const validLink = (column, value) =>
    db
      .prepare(
        `SELECT connect_links.*, servers.name FROM connect_links JOIN servers ON servers.id = connect_links.server_id
         WHERE connect_links.${column} = ? AND used_at IS NULL AND expires_at > ?`,
      )
      .get(value, Date.now());

  // "same-origin", not "no-referrer": with the latter the browser sends "Origin: null" on the POST,
  // which the CSRF check refuses. Google still gets no referrer.
  router.get('/connect/:token', limit, open, (req, res) => {
    res.set('Referrer-Policy', 'same-origin');
    const link = validLink('token_hash', sha256(req.params.token));
    if (!link || !google.configured()) return badLink(res);
    res.render('google/connect', { title: 'Connect Google Drive', name: link.name, action: req.path });
  });

  router.post('/connect/:token', limit, open, (req, res) => {
    res.set('Referrer-Policy', 'same-origin');
    const link = validLink('token_hash', sha256(req.params.token));
    if (!link || !google.configured()) return badLink(res);
    toGoogle(req, res, {
      cookie: OAUTH_COOKIE,
      scope: SCOPE,
      save: (stateHash, verifierEnc, browserHash, expires) =>
        db
          .prepare(
            'INSERT INTO oauth_states (state_hash, link_id, verifier_enc, browser_hash, expires_at) VALUES (?, ?, ?, ?, ?)',
          )
          .run(stateHash, link.id, verifierEnc, browserHash, expires),
    });
  });

  async function finishMail(req, res, state, text) {
    const cookie = readCookie(req, MAIL_COOKIE);
    const own = req.user?.id === state.user_id && state.expires_at > Date.now() && cookie && sha256(cookie) === state.browser_hash;
    if (!own) {
      return result(res, 400, 'This sign-in cannot be used', 'Log in, open Settings and connect again.');
    }
    res.clearCookie(MAIL_COOKIE, { path: CALLBACK });
    const back = (type, message) => {
      res.flash(type, message);
      res.redirect(303, '/settings');
    };
    if (text('error') === 'access_denied') return back('error', 'You did not allow access. Nothing was changed.');
    if (text('error') || !text('code')) return back('error', 'Google sign-in did not finish. Try again.');
    try {
      const granted = await google.exchangeCode({
        code: text('code'),
        verifier: crypto.decrypt(state.verifier_enc),
        redirectUri: redirectUri(),
      });
      const scopes = String(granted.scope).split(' ');
      if (!scopes.includes(MAIL_SCOPE.split(' ').at(-1))) {
        return back('error', 'The permission to send email was not ticked. Connect again and tick it.');
      }
      if (!granted.refresh_token) return back('error', 'Google did not give lasting access. Try again.');
      const email = emailAddress(google.idTokenEmail(granted.id_token));
      if (!email) return back('error', 'Google did not say which address this is. Try again.');
      mail.connected(email, granted.refresh_token);
      return back('success', `Google for messages is connected as ${email}.`);
    } catch (error) {
      if (!(error instanceof GoogleError)) throw error;
      back('error', error.message);
    }
  }

  router.get(CALLBACK, limit, open, async (req, res) => {
    res.set('Referrer-Policy', 'no-referrer');
    const text = (name) => (typeof req.query[name] === 'string' ? req.query[name] : '');
    // Deleted on first use, whatever happens next.
    const hash = sha256(text('state'));
    const forMail = db.prepare('DELETE FROM mail_states WHERE state_hash = ? RETURNING *').get(hash);
    if (forMail) return finishMail(req, res, forMail, text);
    const state = db.prepare('DELETE FROM oauth_states WHERE state_hash = ? RETURNING *').get(hash);
    const cookie = readCookie(req, OAUTH_COOKIE);
    const link =
      state && state.expires_at > Date.now() && cookie && sha256(cookie) === state.browser_hash
        ? validLink('id', state.link_id)
        : null;
    if (!link) {
      return result(res, 400, 'This sign-in cannot be used', 'Open your link again. If it does not work, ask for a new one.');
    }
    res.clearCookie(OAUTH_COOKIE, { path: CALLBACK });
    const retry = connectUrl(link);
    const failed = (status, message) => result(res, status, 'Not connected', message, { retry });
    if (text('error') === 'access_denied') return failed(200, 'You did not allow access. Nothing was changed.');
    if (text('error') || !text('code')) return failed(400, 'Google sign-in did not finish. Try again.');

    try {
      const granted = await google.exchangeCode({
        code: text('code'),
        verifier: crypto.decrypt(state.verifier_enc),
        redirectUri: redirectUri(),
      });
      if (!String(granted.scope).split(' ').includes(SCOPE)) {
        return failed(400, 'Google Drive access was not ticked. Try again and tick it.');
      }
      if (!granted.refresh_token) return failed(400, 'Google did not give lasting access. Try again.');
      const account = await google.account(granted.access_token);
      const previous = google.connection(link.server_id);
      // A folder of another account cannot be used.
      const oldFolder = previous?.account_id === account.permissionId ? previous.folder_id : null;
      const folder = await google.findFolder(granted.access_token, oldFolder, link.name);

      const won = transaction(db, () => {
        const now = Date.now();
        const claimed = db
          .prepare('UPDATE connect_links SET used_at = ? WHERE id = ? AND used_at IS NULL AND expires_at > ?')
          .run(now, link.id, now);
        if (!claimed.changes) return false;
        db.prepare(
          `INSERT OR REPLACE INTO drive_connections
             (server_id, state, account_id, account_email, refresh_token_enc, folder_id, folder_name, connected_at)
           VALUES (?, 'connected', ?, ?, ?, ?, ?, ?)`,
        ).run(
          link.server_id,
          account.permissionId,
          account.emailAddress,
          crypto.encrypt(granted.refresh_token),
          folder.id,
          folder.name,
          now,
        );
        return true;
      });
      if (!won) return badLink(res);
      // In the background, and it never fails the page: older backups in this account are found.
      imports.findOlder(link.server_id);
      result(
        res,
        200,
        'Connected',
        `Backups of ${link.name} will be stored in the folder ${folder.name}. You can close this page.`,
        { back: req.user ? `/servers/${link.server_id}/google` : null },
      );
    } catch (error) {
      if (!(error instanceof GoogleError)) throw error;
      failed(502, error.message);
    }
  });

  return router;
}
