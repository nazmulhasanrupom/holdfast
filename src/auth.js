import { randomBytes, scrypt, timingSafeEqual } from 'node:crypto';
import { promisify } from 'node:util';
import { randomToken, sha256 } from './crypto.js';
import { getSetting } from './db.js';

const scryptAsync = promisify(scrypt);
const SCRYPT = { N: 2 ** 15, r: 8, p: 1, maxmem: 64 * 1024 * 1024 };
const KEY_LENGTH = 64;
const SESSION_COOKIE = 'sid';
const FLASH_COOKIE = 'flash';
const SESSION_MS = 30 * 24 * 60 * 60 * 1000;

export const MIN_PASSWORD = 10;
export const MAX_PASSWORD = 200;

function encodeHash(salt, key) {
  return ['scrypt', SCRYPT.N, SCRYPT.r, SCRYPT.p, salt.toString('base64'), key.toString('base64')].join('$');
}

export async function hashPassword(password) {
  const salt = randomBytes(16);
  return encodeHash(salt, await scryptAsync(password, salt, KEY_LENGTH, SCRYPT));
}

// Checked when the username does not exist, so both cases cost the same.
const DUMMY_HASH = encodeHash(randomBytes(16), randomBytes(KEY_LENGTH));

export async function verifyPassword(password, stored) {
  const [, N, r, p, salt, key] = (stored ?? DUMMY_HASH).split('$');
  const expected = Buffer.from(key, 'base64');
  const actual = await scryptAsync(password, Buffer.from(salt, 'base64'), expected.length, {
    N: Number(N),
    r: Number(r),
    p: Number(p),
    maxmem: SCRYPT.maxmem,
  });
  return timingSafeEqual(actual, expected) && stored != null;
}

export function passwordProblem(password, confirm) {
  if (password.length < MIN_PASSWORD) return `Use a password with at least ${MIN_PASSWORD} characters.`;
  if (password.length > MAX_PASSWORD) return `Use a password with at most ${MAX_PASSWORD} characters.`;
  if (password !== confirm) return 'The two passwords do not match. Type them again.';
  return null;
}

/** Returns the origin of an http or https URL, or null. */
export function normalizeAppUrl(value) {
  try {
    const url = new URL(value.trim());
    return url.protocol === 'http:' || url.protocol === 'https:' ? url.origin : null;
  } catch {
    return null;
  }
}

/** A form value as a string. Repeated or missing fields become ''. */
export function field(req, name) {
  const value = req.body?.[name];
  return typeof value === 'string' ? value : '';
}

export function readCookie(req, name) {
  for (const part of (req.headers.cookie ?? '').split(';')) {
    const at = part.indexOf('=');
    if (at > 0 && part.slice(0, at).trim() === name) return part.slice(at + 1).trim();
  }
  return null;
}

export function useSecureCookie(req, db) {
  if (!getSetting(db, 'app_url')?.startsWith('https://')) return false;
  const forwarded = String(req.headers['x-forwarded-proto'] ?? '').split(',')[0].trim();
  return req.secure || forwarded === 'https';
}

const cookieOptions = (secure) => ({ httpOnly: true, sameSite: 'lax', path: '/', secure });

export function createSession(req, res, db, userId) {
  const token = randomToken();
  const now = Date.now();
  db.prepare('DELETE FROM sessions WHERE expires_at <= ?').run(now);
  db.prepare('INSERT INTO sessions (token_hash, user_id, created_at, expires_at) VALUES (?, ?, ?, ?)').run(
    sha256(token),
    userId,
    now,
    now + SESSION_MS,
  );
  res.cookie(SESSION_COOKIE, token, { ...cookieOptions(useSecureCookie(req, db)), maxAge: SESSION_MS });
}

export function destroySession(req, res, db) {
  if (req.sessionHash) db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(req.sessionHash);
  res.clearCookie(SESSION_COOKIE, cookieOptions(useSecureCookie(req, db)));
}

export function loadSession(db) {
  return (req, res, next) => {
    const token = readCookie(req, SESSION_COOKIE);
    if (token) {
      const hash = sha256(token);
      const user = db
        .prepare(
          `SELECT users.id, users.username FROM sessions JOIN users ON users.id = sessions.user_id
           WHERE sessions.token_hash = ? AND sessions.expires_at > ?`,
        )
        .get(hash, Date.now());
      if (user) {
        req.user = user;
        req.sessionHash = hash;
        res.locals.user = user;
      }
    }
    next();
  };
}

export function hasAdmin(db) {
  return db.prepare('SELECT COUNT(*) AS count FROM users').get().count > 0;
}

const isPublic = (path) =>
  path === '/login' || path === '/oauth/google/callback' || /^\/connect\/[^/]+$/.test(path);

export function requireAuth(db) {
  return (req, res, next) => {
    if (!hasAdmin(db)) return req.path === '/setup' ? next() : res.redirect(303, '/setup');
    if (req.path === '/setup') return res.redirect(303, req.user ? '/' : '/login');
    if (req.user || isPublic(req.path)) return next();
    res.redirect(303, '/login');
  };
}

function hostOf(origin, hostHeader) {
  try {
    const url = new URL(origin);
    // Parsing the Host header with the same scheme drops default ports and case.
    return { origin: url.host, host: hostHeader ? new URL(`${url.protocol}//${hostHeader}`).host : null };
  } catch {
    return null;
  }
}

export function csrf(db) {
  return (req, res, next) => {
    if (req.method === 'GET' || req.method === 'HEAD') return next();
    const source = req.headers.origin ?? req.headers.referer;
    const parsed = source ? hostOf(source, req.headers.host) : null;
    if (parsed?.origin) {
      const appUrl = getSetting(db, 'app_url');
      if (parsed.origin === parsed.host || (appUrl && parsed.origin === new URL(appUrl).host)) return next();
    }
    const error = new Error('The request came from another address. Open the app at its own address and try again.');
    error.status = 403;
    error.expose = true;
    next(error);
  };
}

/** One-time message shown on the next rendered page. */
export function flash() {
  return (req, res, next) => {
    res.flash = (type, text) => {
      const value = Buffer.from(JSON.stringify({ type, text })).toString('base64url');
      res.cookie(FLASH_COOKIE, value, { ...cookieOptions(false), maxAge: 60_000 });
    };
    const raw = readCookie(req, FLASH_COOKIE);
    if (raw) {
      const render = res.render;
      res.render = (...args) => {
        try {
          const { type, text } = JSON.parse(Buffer.from(raw, 'base64url').toString('utf8'));
          if (['info', 'success', 'error'].includes(type)) res.locals.flash = { type, text: String(text) };
        } catch {
          // A damaged cookie is simply dropped.
        }
        res.clearCookie(FLASH_COOKIE, cookieOptions(false));
        render.apply(res, args);
      };
    }
    next();
  };
}

export function createLoginLimiter({ perAddress = 10, total = 50, windowMs = 15 * 60 * 1000 } = {}) {
  let attempts = [];
  return {
    /**
     * Counts an attempt before the password is checked, so parallel requests cannot slip past.
     * Returns null when blocked, else a function to call after a successful login.
     */
    take(address) {
      const now = Date.now();
      attempts = attempts.filter((attempt) => now - attempt.at < windowMs);
      if (attempts.length >= total || attempts.filter((a) => a.address === address).length >= perAddress) {
        return null;
      }
      const mine = { address, at: now };
      attempts.push(mine);
      return () => {
        attempts = attempts.filter((a) => a !== mine && a.address !== address);
      };
    },
  };
}
