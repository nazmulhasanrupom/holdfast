import { Router } from 'express';
import {
  createLoginLimiter,
  createSession,
  destroySession,
  field,
  hashPassword,
  hasAdmin,
  normalizeAppUrl,
  passwordProblem,
  verifyPassword,
} from '../auth.js';
import { setSetting, transaction } from '../db.js';

export function authRoutes({ db }) {
  const router = Router();
  const limiter = createLoginLimiter();

  const setupPage = (res, status, values = {}, error = null) =>
    res.status(status).render('setup', { title: 'Set up', values, error });
  const loginPage = (res, status, username = '', error = null) =>
    res.status(status).render('login', { title: 'Log in', username, error });

  router.get('/setup', (req, res) => setupPage(res, 200));

  router.post('/setup', async (req, res) => {
    const values = { username: field(req, 'username').trim(), app_url: field(req, 'app_url').trim() };
    const password = field(req, 'password');
    const appUrl = normalizeAppUrl(values.app_url);
    const problem =
      (!values.username || values.username.length > 64 ? 'Enter a username of 1 to 64 characters.' : null) ??
      passwordProblem(password, field(req, 'confirm')) ??
      (appUrl ? null : 'Enter the app URL, starting with http:// or https://.');
    if (problem) return setupPage(res, 400, values, problem);

    const passwordHash = await hashPassword(password);
    const userId = transaction(db, () => {
      if (hasAdmin(db)) return null;
      setSetting(db, 'app_url', appUrl);
      return db
        .prepare('INSERT INTO users (username, password_hash, created_at) VALUES (?, ?, ?)')
        .run(values.username, passwordHash, Date.now()).lastInsertRowid;
    });
    if (userId === null) return res.redirect(303, '/login');
    createSession(req, res, db, userId);
    res.flash('success', 'Your admin account is ready.');
    res.redirect(303, '/');
  });

  router.get('/login', (req, res) => (req.user ? res.redirect(303, '/') : loginPage(res, 200)));

  router.post('/login', async (req, res) => {
    const username = field(req, 'username').trim();
    const succeeded = limiter.take(req.socket.remoteAddress);
    if (!succeeded) {
      return loginPage(res, 429, username, 'Too many failed logins. Wait 15 minutes and try again.');
    }
    const user = db.prepare('SELECT id, password_hash FROM users WHERE username = ?').get(username);
    const password = field(req, 'password').slice(0, 1000);
    if (!(await verifyPassword(password, user?.password_hash))) {
      return loginPage(res, 401, username, 'Wrong username or password. Check both and try again.');
    }
    succeeded();
    destroySession(req, res, db);
    createSession(req, res, db, user.id);
    res.redirect(303, '/');
  });

  router.post('/logout', (req, res) => {
    destroySession(req, res, db);
    res.redirect(303, '/login');
  });

  return router;
}
