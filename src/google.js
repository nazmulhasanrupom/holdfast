// Google OAuth and Drive over plain fetch. No error carries a token, a secret or a session URL.
import { setTimeout as delay } from 'node:timers/promises';
import { getSetting } from './db.js';

export const SCOPE = 'https://www.googleapis.com/auth/drive.file';
export const CHUNK_UNIT = 256 * 1024;

// The admin's own connection for messages. Client Drive links ask for SCOPE only.
const GMAIL_SEND = 'https://www.googleapis.com/auth/gmail.send';
export const MAIL_SCOPE = `openid email ${GMAIL_SEND}`;
const MAIL = 'mail';
const MAIL_ENDED = 'Google access ended. Connect Google for messages again.';

const ENDPOINTS = {
  auth: 'https://accounts.google.com/o/oauth2/v2/auth',
  token: 'https://oauth2.googleapis.com/token',
  revoke: 'https://oauth2.googleapis.com/revoke',
  api: 'https://www.googleapis.com/drive/v3',
  upload: 'https://www.googleapis.com/upload/drive/v3',
  gmail: 'https://gmail.googleapis.com/gmail/v1/users/me/messages/send',
};

const RETRIES = 5;
export const FOLDER_TYPE = 'application/vnd.google-apps.folder';
const JSON_TYPE = 'application/json; charset=UTF-8';
const EXPIRED = 'Google access ended. Generate a new link and connect again.';
const BAD_CLIENT = 'Google did not accept the client ID or secret. Check them in the Google app section.';
const UNREACHABLE = 'Could not reach Google. Check the network and try again.';
const FILE_GONE = 'This file is no longer in Google Drive, or the connected account changed.';
const FULL = 'The Google Drive is full. Free some space and try again.';

/** A text as a value in a Drive search. */
export const quote = (value) => `'${String(value).replace(/\\/g, '\\\\').replace(/'/g, "\\'")}'`;

export class GoogleError extends Error {
  constructor(message, { code, status } = {}) {
    super(message);
    this.name = 'GoogleError';
    this.code = code;
    this.status = status;
  }
}

const unreachable = () => new GoogleError(UNREACHABLE, { code: 'network' });

async function readJson(response) {
  try {
    return await response.json();
  } catch {
    throw unreachable();
  }
}

/** The short machine reason of a Drive error response. */
async function errorReason(response) {
  try {
    const { error } = await response.json();
    return error?.errors?.[0]?.reason ?? error?.status ?? '';
  } catch {
    return '';
  }
}

export const retryable = (status, reason) =>
  status === 429 ||
  status >= 500 ||
  (status === 403 && (reason === 'rateLimitExceeded' || reason === 'userRateLimitExceeded'));

function apiError(status, reason) {
  let message = `Google Drive answered with an error (status ${status}). Try again.`;
  if (reason === 'storageQuotaExceeded') message = FULL;
  else if (reason === 'accessNotConfigured') message = 'Enable the Google Drive API in your Google project, then try again.';
  else if (status === 401) message = 'Google did not accept the access. Connect Google Drive again.';
  return new GoogleError(message, { code: reason, status });
}

function mailError(status, reason) {
  let message = `Gmail refused the message (status ${status}).`;
  if (reason === 'accessNotConfigured' || reason === 'SERVICE_DISABLED') {
    message = 'The Gmail API is not enabled in your Google project. Enable it, then send a test message.';
  } else if (reason === 'insufficientPermissions') {
    message = 'The permission to send email is missing. Connect Google for messages again.';
  } else if (status === 401) {
    message = 'Google did not accept the access. Connect Google for messages again.';
  } else if (retryable(status, reason)) {
    message = `Gmail could not take the message now (status ${status}).`;
  }
  return new GoogleError(message, { code: reason, status });
}

/** The address in an id_token that came straight from Google over TLS, or null. */
function idTokenEmail(idToken, audience) {
  try {
    const claims = JSON.parse(Buffer.from(String(idToken).split('.')[1], 'base64url').toString('utf8'));
    return claims.aud === audience && typeof claims.email === 'string' ? claims.email : null;
  } catch {
    return null;
  }
}

export function createGoogle(context, { sleep = delay, timeoutMs = 30_000 } = {}) {
  const { db, crypto, googleEndpoints } = context;
  const urls = { ...ENDPOINTS, ...googleEndpoints };
  const tokens = new Map();
  const refreshes = new Map();
  const folders = new Map();

  const backoff = (attempt) => sleep(500 * 2 ** attempt + Math.floor(Math.random() * 250));

  /** Shares one running promise per key. */
  function single(map, key, work) {
    let running = map.get(key);
    if (!running) {
      running = work().finally(() => map.delete(key));
      map.set(key, running);
    }
    return running;
  }

  /** fetch with a time limit. With stream, the limit ends when the response headers arrive. */
  async function send(url, options, { ms = timeoutMs, stream = false } = {}) {
    const controller = stream ? new AbortController() : null;
    const timer = controller && setTimeout(() => controller.abort(), ms);
    try {
      return await fetch(url, { ...options, signal: controller?.signal ?? AbortSignal.timeout(ms) });
    } catch {
      throw unreachable();
    } finally {
      clearTimeout(timer);
    }
  }

  const clientId = () => getSetting(db, 'google_client_id');
  const configured = () => Boolean(clientId() && getSetting(db, 'google_client_secret'));
  const connection = (serverId) => db.prepare('SELECT * FROM drive_connections WHERE server_id = ?').get(serverId);

  async function tokenRequest(params) {
    if (!configured()) throw new GoogleError('Save the Google client ID and secret first.', { code: 'not_configured' });
    const response = await send(urls.token, {
      method: 'POST',
      body: new URLSearchParams({
        ...params,
        client_id: clientId(),
        client_secret: crypto.decrypt(getSetting(db, 'google_client_secret')),
      }),
    });
    if (response.ok) return readJson(response);
    const { error } = await response.json().catch(() => ({}));
    const code = typeof error === 'string' && /^[a-z_]{1,40}$/.test(error) ? error : 'unknown';
    const { status } = response;
    if (code === 'invalid_client' || code === 'unauthorized_client') {
      throw new GoogleError(BAD_CLIENT, { code, status });
    }
    throw new GoogleError(`Google refused the sign-in (status ${status}, ${code}). Try again.`, { code, status });
  }

  const mail = () => db.prepare('SELECT * FROM mail_connection WHERE id = 1').get();

  /** Shared by Drive and mail connections. `expire` marks the one that holds this token. */
  async function refresh(key, source, expire) {
    let body;
    try {
      body = await tokenRequest({ grant_type: 'refresh_token', refresh_token: crypto.decrypt(source) });
    } catch (error) {
      if (error.code !== 'invalid_grant') throw error;
      const message = expire(source);
      tokens.delete(key);
      throw new GoogleError(message, { code: 'expired' });
    }
    tokens.set(key, { source, token: body.access_token, until: Date.now() + (body.expires_in - 60) * 1000 });
    return body.access_token;
  }

  async function tokenFor(key, row, expire, ended) {
    if (row.state !== 'connected' || !row.refresh_token_enc) {
      throw new GoogleError(row.error ?? ended, { code: 'expired' });
    }
    const source = row.refresh_token_enc;
    const cached = tokens.get(key);
    if (cached?.source === source && Date.now() < cached.until) return cached.token;
    return single(refreshes, `${key} ${source}`, () => refresh(key, source, expire));
  }

  // Only this token: a newer connection made meanwhile stays.
  const expireDrive = (serverId) => (source) => {
    const { changes } = db
      .prepare(
        `UPDATE drive_connections SET state = 'expired', error = ?, refresh_token_enc = NULL
         WHERE server_id = ? AND refresh_token_enc = ?`,
      )
      .run(EXPIRED, serverId, source);
    if (changes) context.mail?.driveExpired(serverId);
    return EXPIRED;
  };

  const expireMail = (source) => {
    db.prepare(
      `UPDATE mail_connection SET state = 'expired', error = ?, refresh_token_enc = NULL WHERE refresh_token_enc = ?`,
    ).run(MAIL_ENDED, source);
    return MAIL_ENDED;
  };

  async function accessToken(serverId) {
    const row = connection(serverId);
    if (!row) throw new GoogleError('Google Drive is not connected for this server.', { code: 'not_connected' });
    return tokenFor(serverId, row, expireDrive(serverId), EXPIRED);
  }

  async function mailToken() {
    const row = mail();
    if (!row) throw new GoogleError('Google for messages is not connected.', { code: 'not_connected' });
    return tokenFor(MAIL, row, expireMail, MAIL_ENDED);
  }

  /** A fresh token from Google, to see whether the access still works. */
  const renew = async (serverId) => {
    tokens.delete(serverId);
    await accessToken(serverId);
  };
  const renewMail = async () => {
    tokens.delete(MAIL);
    await mailToken();
  };

  /** Sends one RFC 5322 message, base64url. One try: the outbox repeats it. */
  async function sendMail(raw) {
    let refreshed = false;
    for (;;) {
      const headers = { authorization: `Bearer ${await mailToken()}`, 'content-type': JSON_TYPE };
      const response = await send(urls.gmail, { method: 'POST', headers, body: JSON.stringify({ raw }) });
      if (response.ok) return void (await response.arrayBuffer().catch(() => {}));
      const reason = await errorReason(response);
      if (response.status !== 401 || refreshed) throw mailError(response.status, reason);
      refreshed = true;
      tokens.delete(MAIL);
    }
  }

  /** `who` is a server id, or an access token that is not saved yet. */
  async function api(who, url, options = {}, sending = {}) {
    let refreshed = false;
    let attempt = 0;
    for (;;) {
      const token = typeof who === 'string' ? who : await accessToken(who);
      const headers = { ...options.headers, authorization: `Bearer ${token}` };
      const response = await send(url, { ...options, headers }, sending);
      if (response.ok) return response;
      const reason = await errorReason(response);
      if (response.status === 401 && !refreshed && typeof who !== 'string') {
        refreshed = true;
        tokens.delete(who);
      } else if (retryable(response.status, reason) && attempt < RETRIES) {
        await backoff(attempt++);
      } else {
        throw apiError(response.status, reason);
      }
    }
  }

  const fileUrl = (id, query) => `${urls.api}/files/${encodeURIComponent(id)}${query}`;

  /** Free bytes in the Drive of this server's connection, or null when it has no limit. */
  async function freeSpace(serverId) {
    const body = await readJson(await api(serverId, `${urls.api}/about?fields=storageQuota`));
    const { limit, usage = 0 } = body.storageQuota ?? {};
    return limit === undefined ? null : Math.max(0, Number(limit) - Number(usage));
  }

  /** Metadata of a file or folder, or null when this account cannot see it. */
  async function getFile(who, fileId) {
    try {
      return await readJson(await api(who, fileUrl(fileId, '?fields=id,name,mimeType,size,trashed,modifiedTime,parents')));
    } catch (error) {
      if (error.status === 404) return null;
      throw error;
    }
  }

  /** One page of a search: {files, nextPageToken}. */
  async function listFiles(who, q, { pageToken, pageSize = 200, orderBy } = {}) {
    const params = new URLSearchParams({
      q,
      pageSize: String(pageSize),
      fields: 'nextPageToken,files(id,name,mimeType,size,modifiedTime,parents)',
    });
    if (pageToken) params.set('pageToken', pageToken);
    if (orderBy) params.set('orderBy', orderBy);
    const body = await readJson(await api(who, `${urls.api}/files?${params}`));
    return { files: body.files ?? [], nextPageToken: body.nextPageToken };
  }

  /**
   * Returns the saved folder when it is still there, else the newest folder of that name that
   * this app made (after a reinstall it is still there), else makes a new one.
   */
  async function findFolder(who, folderId, name) {
    if (folderId) {
      try {
        const file = await readJson(await api(who, fileUrl(folderId, '?fields=id,name,trashed')));
        if (!file.trashed) return { id: file.id, name: file.name };
      } catch (error) {
        if (error.status !== 404) throw error;
      }
    }
    const same = `mimeType = ${quote(FOLDER_TYPE)} and name = ${quote(name)} and trashed = false`;
    const { files } = await listFiles(who, same, { pageSize: 1, orderBy: 'createdTime desc' });
    if (files.length) return { id: files[0].id, name: files[0].name };
    const response = await api(who, `${urls.api}/files?fields=id,name`, {
      method: 'POST',
      headers: { 'content-type': JSON_TYPE },
      body: JSON.stringify({ name, mimeType: FOLDER_TYPE }),
    });
    const file = await readJson(response);
    return { id: file.id, name: file.name };
  }

  const ensureFolder = (serverId) =>
    single(folders, serverId, async () => {
      await accessToken(serverId);
      const row = connection(serverId);
      const { name } = db.prepare('SELECT name FROM servers WHERE id = ?').get(serverId);
      const folder = await findFolder(serverId, row.folder_id, name);
      db.prepare('UPDATE drive_connections SET folder_id = ?, folder_name = ? WHERE server_id = ? AND account_id = ?').run(
        folder.id,
        folder.name,
        serverId,
        row.account_id,
      );
      return folder;
    });

  async function startUpload(serverId, { name, mimeType }) {
    const folder = await ensureFolder(serverId);
    const response = await api(serverId, `${urls.upload}/files?uploadType=resumable&fields=id,size,md5Checksum`, {
      method: 'POST',
      headers: { 'content-type': JSON_TYPE, 'x-upload-content-type': mimeType },
      body: JSON.stringify({ name, parents: [folder.id] }),
    });
    const url = response.headers.get('location');
    if (!url) throw new GoogleError('Google did not start the upload. Try again.');
    return { serverId, url };
  }

  /**
   * Sends the bytes that start at `offset`. `total` is null until the last chunk.
   * Returns the Drive file when the upload is complete, else null.
   */
  async function uploadChunk(session, buffer, offset, total = null) {
    const end = offset + buffer.length;
    if ((total === null || end < total) && buffer.length % CHUNK_UNIT !== 0) {
      throw new Error('Only the last chunk may have another size than a multiple of 256 KiB');
    }
    let from = offset;
    let failures = 0;
    let ask = false;
    let refreshed = false;
    const giveUp = async (error) => {
      if (failures >= RETRIES) throw error;
      await backoff(failures++);
    };
    for (;;) {
      const body = ask ? buffer.subarray(0, 0) : buffer.subarray(from - offset);
      const span = body.length ? `${from}-${end - 1}` : '*';
      const headers = {
        authorization: `Bearer ${await accessToken(session.serverId)}`,
        'content-range': `bytes ${span}/${total ?? '*'}`,
      };
      let response;
      try {
        // Google answers 308 to mean "go on": it must not be treated as a redirect.
        response = await send(session.url, { method: 'PUT', headers, body, redirect: 'manual' }, { ms: 10 * 60_000 });
      } catch (error) {
        await giveUp(error);
        ask = true;
        continue;
      }
      const { status } = response;
      if (status === 200 || status === 201) return readJson(response);
      if (status === 308) {
        await response.arrayBuffer().catch(() => {});
        const range = /-(\d+)$/.exec(response.headers.get('range') ?? '');
        const kept = range ? Number(range[1]) + 1 : 0;
        if (kept >= end && (total === null || end < total)) return null;
        if (kept < offset) throw new GoogleError('Google lost part of the upload. Start the backup again.');
        if (kept > from) failures = 0;
        else if (!ask) await giveUp(new GoogleError('The upload to Google Drive stopped moving. Try again.'));
        from = kept;
        ask = false;
        continue;
      }
      const reason = await errorReason(response);
      if (status === 401 && !refreshed) {
        refreshed = true;
        tokens.delete(session.serverId);
      } else if (retryable(status, reason)) {
        await giveUp(apiError(status, reason));
      } else if (status === 404 || status === 410) {
        throw new GoogleError('The upload session ended. Start the backup again.', { status });
      } else {
        throw apiError(status, reason);
      }
      ask = true;
    }
  }

  /** Best effort: an unfinished session also ends by itself. */
  async function cancelUpload(session) {
    try {
      const headers = { authorization: `Bearer ${await accessToken(session.serverId)}` };
      const response = await send(session.url, { method: 'DELETE', headers });
      await response.arrayBuffer();
    } catch {
      // Nothing to do.
    }
  }

  async function deleteFile(serverId, fileId) {
    try {
      await api(serverId, fileUrl(fileId, ''), { method: 'DELETE' });
    } catch (error) {
      if (error.status !== 404) throw error;
    }
  }

  /**
   * The server whose connection can reach the Drive file of a backup: its own when that is the
   * same Google account, else any server connected to that account.
   */
  function serverFor({ server_id: serverId, account_id: accountId }) {
    const own = connection(serverId);
    if (own?.state === 'connected' && (!accountId || own.account_id === accountId)) return serverId;
    const other = db
      .prepare("SELECT server_id FROM drive_connections WHERE account_id = ? AND state = 'connected' ORDER BY connected_at DESC")
      .get(accountId);
    if (other) return other.server_id;
    if (own && own.state !== 'connected' && own.account_id === accountId) {
      throw new GoogleError(own.error ?? EXPIRED, { code: 'expired' });
    }
    const known = db.prepare('SELECT account_email FROM drive_connections WHERE account_id = ?').get(accountId);
    throw new GoogleError(
      `This backup is in Google Drive, and its account is not connected. Connect ${known?.account_email ?? 'the Google account that holds it'} on a server's Backups page, then try again.`,
      { code: 'not_connected' },
    );
  }

  /** The fetch Response. Its body is the file and may take as long as it needs. */
  async function downloadFile(serverId, fileId, { range } = {}) {
    const options = range ? { headers: { range } } : {};
    try {
      return await api(serverId, fileUrl(fileId, '?alt=media'), options, { stream: true });
    } catch (error) {
      if (error.status === 404) throw new GoogleError(FILE_GONE, { code: 'not_found', status: 404 });
      throw error;
    }
  }

  async function revoke(tokenEnc) {
    try {
      const body = new URLSearchParams({ token: crypto.decrypt(tokenEnc) });
      const response = await send(urls.revoke, { method: 'POST', body });
      await response.arrayBuffer();
    } catch {
      // The token is deleted here in any case.
    }
  }

  // Revoking ends all access of a Google account to this app, so nothing else may still use it.

  async function disconnect(serverId) {
    const row = connection(serverId);
    if (!row) return;
    const shared =
      db
        .prepare("SELECT 1 FROM drive_connections WHERE account_id = ? AND server_id != ? AND state = 'connected'")
        .get(row.account_id, serverId) ??
      db.prepare("SELECT 1 FROM mail_connection WHERE email = ? COLLATE NOCASE AND state = 'connected'").get(row.account_email);
    db.prepare('DELETE FROM drive_connections WHERE server_id = ?').run(serverId);
    tokens.delete(serverId);
    if (!shared && row.refresh_token_enc) await revoke(row.refresh_token_enc);
  }

  async function disconnectMail() {
    const row = mail();
    if (!row) return;
    const shared = db
      .prepare("SELECT 1 FROM drive_connections WHERE account_email = ? COLLATE NOCASE AND state = 'connected'")
      .get(row.email);
    db.prepare('DELETE FROM mail_connection').run();
    tokens.delete(MAIL);
    if (!shared && row.refresh_token_enc) await revoke(row.refresh_token_enc);
  }

  /** For a new client ID: the saved tokens belong to the old one. */
  function expireAll() {
    db.prepare(
      "UPDATE drive_connections SET state = 'expired', error = ?, refresh_token_enc = NULL WHERE state = 'connected'",
    ).run('The Google client ID changed. Generate a new link and connect again.');
    db.prepare(
      "UPDATE mail_connection SET state = 'expired', error = ?, refresh_token_enc = NULL WHERE state = 'connected'",
    ).run('The Google client ID changed. Connect Google for messages again.');
    db.prepare('DELETE FROM oauth_states').run();
    db.prepare('DELETE FROM mail_states').run();
    tokens.clear();
  }

  return {
    clientId,
    configured,
    connection,
    accessToken,
    mail,
    sendMail,
    renew,
    renewMail,
    disconnectMail,
    idTokenEmail: (idToken) => idTokenEmail(idToken, clientId()),
    authUrl: (params) => `${urls.auth}?${new URLSearchParams({ client_id: clientId(), ...params })}`,
    exchangeCode: ({ code, verifier, redirectUri }) =>
      tokenRequest({ grant_type: 'authorization_code', code, code_verifier: verifier, redirect_uri: redirectUri }),
    account: async (token) => (await readJson(await api(token, `${urls.api}/about?fields=user(permissionId,emailAddress)`))).user,
    freeSpace,
    findFolder,
    ensureFolder,
    getFile,
    listFiles,
    serverFor,
    startUpload,
    uploadChunk,
    cancelUpload,
    deleteFile,
    downloadFile,
    disconnect,
    expireAll,
  };
}
