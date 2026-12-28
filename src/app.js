import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { setDefaultAutoSelectFamilyAttemptTimeout } from 'node:net';
import path from 'node:path';
import express from 'express';
import { createBackups } from './backup.js';
import { createDbLogins } from './db-logins.js';
import { csrf, flash, loadSession, requireAuth } from './auth.js';
import { loadCrypto } from './crypto.js';
import { openDb } from './db.js';
import { createGoogle } from './google.js';
import { createImports } from './imports.js';
import { createMail } from './mail.js';
import { createPasswords } from './passwords.js';
import { createPreflight } from './preflight.js';
import { createRestores } from './restore.js';
import { createRetention } from './retention.js';
import { createScannerClient } from './scan/client.js';
import { createScans } from './scan/engine.js';
import { createWp } from './scan/wp-software.js';
import { authRoutes } from './routes/auth.js';
import { backupsRoutes } from './routes/backups.js';
import { googleRoutes } from './routes/google.js';
import { importRoutes } from './routes/import.js';
import { restoresRoutes } from './routes/restores.js';
import { scansRoutes } from './routes/scans.js';
import { serversRoutes } from './routes/servers.js';
import { settingsRoutes } from './routes/settings.js';
import { createScheduler } from './scheduler.js';

const root = path.join(import.meta.dirname, '..');
const CSP = [
  "default-src 'self'",
  "script-src 'self'",
  "style-src 'self'",
  "base-uri 'none'",
  "object-src 'none'",
  "frame-ancestors 'none'",
  "form-action 'self' https://accounts.google.com",
].join('; ');

// Node gives each address of a host 250 ms to answer. A far host, such as wordpress.org or Google,
// can need longer and would then look as if it could not be reached.
setDefaultAutoSelectFamilyAttemptTimeout(3000);

// A new version of a file gets a new address, so a browser does not keep the old one after an update.
const versioned = (file) =>
  `/${file}?v=${createHash('sha256').update(readFileSync(path.join(root, 'public', file))).digest('hex').slice(0, 10)}`;
const ASSETS = { css: versioned('app.css'), js: versioned('app.js') };

// scanOptions is for tests: { adapters, limits, lookup } of the security check.
// scannerUrl and scannerTokenFile are for tests too: the defaults fit docker-compose.yml.
// wpEndpoints ({ feed, core, plugins, gapMs }) is for tests: Wordfence and wordpress.org.
export function createApp({ dataDir, googleEndpoints, googleOptions, scanOptions, scannerUrl, scannerTokenFile, wpEndpoints } = {}) {
  const db = openDb(dataDir);
  const context = { db, dataDir, googleEndpoints, scanOptions, crypto: loadCrypto(dataDir) };
  context.google = createGoogle(context, googleOptions);
  context.passwords = createPasswords(context);
  // Before the backups: a restart makes messages for the ones it cut.
  context.mail = createMail(context);
  context.logins = createDbLogins(context);
  context.backups = createBackups(context);
  context.retention = createRetention(context);
  context.restores = createRestores(context);
  context.imports = createImports(context);
  context.preflight = createPreflight(context);
  context.scanner = createScannerClient({ url: scannerUrl, tokenFile: scannerTokenFile });
  context.wp = createWp(context, wpEndpoints);
  context.scans = createScans(context);
  context.scheduler = createScheduler(context);

  const app = express();
  app.disable('x-powered-by');
  app.set('env', 'production');
  app.set('views', path.join(root, 'views'));
  app.set('view engine', 'ejs');
  app.locals.assets = ASSETS;

  app.use((req, res, next) => {
    res.set({
      'Content-Security-Policy': CSP,
      'X-Content-Type-Options': 'nosniff',
      'Referrer-Policy': 'same-origin',
    });
    Object.assign(res.locals, { user: null, flash: null, path: req.path });
    next();
  });
  app.get('/healthz', (req, res) => res.type('text').send('ok'));
  app.use(express.static(path.join(root, 'public'), { index: false }));
  for (const font of ['bricolage-grotesque', 'jetbrains-mono']) {
    app.use(`/fonts/${font}`, express.static(path.join(root, 'node_modules/@fontsource-variable', font)));
  }
  app.use((req, res, next) => {
    // no-transform: a proxy such as Cloudflare would turn "next@15.5.29" into a hidden mail address.
    res.set('Cache-Control', 'no-store, no-transform');
    next();
  });
  // The list of found backups can be long: every row sends its chosen server.
  app.use('/import/add', express.urlencoded({ extended: false, limit: '1mb', parameterLimit: 5000 }));
  app.use(express.urlencoded({ extended: false, limit: '64kb' }));
  app.use(csrf(db));
  app.use(flash());
  app.use(loadSession(db));
  app.use(requireAuth(db));

  app.use(authRoutes(context));
  app.use(settingsRoutes(context));
  app.use(serversRoutes(context));
  app.use(backupsRoutes(context));
  app.use(restoresRoutes(context));
  app.use(importRoutes(context));
  app.use(scansRoutes(context));
  app.use(googleRoutes(context));

  app.use((req, res) => {
    res.status(404).render('error', {
      title: 'Page not found',
      message: 'There is nothing at this address. Check the link or go back to your servers.',
    });
  });

  // Express recognizes an error handler by its four arguments.
  app.use((error, req, res, next) => {
    const status = error.status >= 400 && error.status < 500 ? error.status : 500;
    if (status === 500) console.error(error.stack);
    if (res.headersSent) return res.destroy();
    res.status(status).render('error', {
      title: status === 500 ? 'Something went wrong' : 'Request refused',
      message:
        status === 500
          ? 'The app could not finish that. Try again, and check the container log if it keeps happening.'
          : error.expose
            ? error.message
            : 'The app could not read that request. Go back and try again.',
    });
  });

  let open = true;
  function close() {
    if (!open) return Promise.resolve();
    open = false;
    context.scheduler.stop();
    context.preflight.close();
    context.restores.close();
    context.imports.close();
    context.backups.close();
    const stopped = context.scans.close();
    context.wp.feed.close();
    context.mail.close();
    db.close();
    return stopped;
  }

  Object.assign(app.locals, context);
  return { app, db, close };
}
