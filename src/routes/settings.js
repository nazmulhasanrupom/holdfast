import { Router } from 'express';
import { field, hashPassword, normalizeAppUrl, passwordProblem, verifyPassword } from '../auth.js';
import { getSetting, setSetting, transaction } from '../db.js';
import { emailAddress } from '../mail.js';
import { MAX_BACKUP_PASSWORD, MIN_BACKUP_PASSWORD } from '../passwords.js';

export function settingsRoutes({ db, passwords, google, mail, wp }) {
  const router = Router();

  const page = (res, status, errors = {}, appUrl = getSetting(db, 'app_url'), mailTo = mail.recipient()) =>
    res.status(status).render('settings', {
      title: 'Settings',
      errors,
      appUrl,
      locking: passwords.current() !== null,
      feed: wp.feed.status(),
      messages: {
        to: mailTo,
        on: mail.enabled(),
        configured: google.configured(),
        connection: google.mail() ?? null,
        problem: mail.problem(),
      },
    });

  const isAdmin = (req, typed) => {
    const user = db.prepare('SELECT password_hash FROM users WHERE id = ?').get(req.user.id);
    return verifyPassword(typed.slice(0, 1000), user.password_hash);
  };

  router.get('/settings', (req, res) => page(res, 200));

  router.post('/settings', async (req, res) => {
    const action = field(req, 'action');

    if (action === 'app_url') {
      const value = field(req, 'app_url');
      const appUrl = normalizeAppUrl(value);
      if (!appUrl) return page(res, 400, { appUrl: 'Enter a URL starting with http:// or https://.' }, value);
      setSetting(db, 'app_url', appUrl);
      res.flash('success', 'App URL saved.');
      return res.redirect(303, '/settings');
    }

    if (action === 'mail') {
      const value = field(req, 'mail_to');
      const to = emailAddress(value.trim());
      if (!to || /[\r\n]/.test(value)) {
        return page(res, 400, { messages: 'Enter one e-mail address, for example you@example.com.' }, undefined, value);
      }
      mail.save({ to, on: field(req, 'mail_on') === 'on' });
      res.flash('success', 'Messages saved.');
      return res.redirect(303, '/settings');
    }

    if (action === 'mail_test') {
      const { error } = await mail.sendTest();
      if (error) res.flash('error', `The test message was not sent: ${error}`);
      else res.flash('success', `Test message sent to ${mail.recipient()}.`);
      return res.redirect(303, '/settings');
    }

    if (action === 'mail_disconnect') {
      await mail.disconnect();
      res.flash('success', 'Google for messages disconnected.');
      return res.redirect(303, '/settings');
    }

    if (action === 'wp_key') {
      const { error, downloading } = await wp.feed.test(field(req, 'wp_key'));
      if (error) return page(res, 400, { wpKey: error });
      res.flash('success', downloading ? 'The key works. The list is being downloaded now.' : 'The key works.');
      return res.redirect(303, '/settings');
    }

    if (action === 'wp_key_remove') {
      wp.feed.remove();
      res.flash('success', 'Wordfence key removed.');
      return res.redirect(303, '/settings');
    }

    if (action === 'password') {
      const password = field(req, 'password');
      const user = db.prepare('SELECT password_hash FROM users WHERE id = ?').get(req.user.id);
      if (!(await verifyPassword(field(req, 'current').slice(0, 1000), user.password_hash))) {
        return page(res, 400, { password: 'The current password is wrong. Type it again.' });
      }
      const problem = passwordProblem(password, field(req, 'confirm'));
      if (problem) return page(res, 400, { password: problem });
      const passwordHash = await hashPassword(password);
      transaction(db, () => {
        db.prepare('UPDATE users SET password_hash = ? WHERE id = ?').run(passwordHash, req.user.id);
        db.prepare('DELETE FROM sessions WHERE user_id = ? AND token_hash != ?').run(req.user.id, req.sessionHash);
      });
      res.flash('success', 'Password changed. Other sessions are logged out.');
      return res.redirect(303, '/settings');
    }

    if (action === 'backup_password' || action === 'backup_password_off') {
      const refuse = (backupPassword) => page(res, 400, { backupPassword });
      if (!(await isAdmin(req, field(req, 'admin')))) return refuse('The current password is wrong. Type it again.');
      if (action === 'backup_password_off') {
        passwords.off();
        res.flash('success', 'Backup password switched off. New backups are not locked.');
        return res.redirect(303, '/settings');
      }
      const password = field(req, 'backup_password');
      if (password.length < MIN_BACKUP_PASSWORD) return refuse(`Use a backup password with at least ${MIN_BACKUP_PASSWORD} characters.`);
      if (password.length > MAX_BACKUP_PASSWORD) return refuse(`Use a backup password with at most ${MAX_BACKUP_PASSWORD} characters.`);
      if (password !== field(req, 'backup_confirm')) return refuse('The two backup passwords do not match. Type them again.');
      if (field(req, 'written') !== 'on') return refuse('Write the password down, then tick "I wrote the password down".');
      passwords.set(password);
      res.flash('success', 'Backup password saved. New backups are locked with it.');
      return res.redirect(303, '/settings');
    }

    page(res, 400);
  });

  return router;
}
