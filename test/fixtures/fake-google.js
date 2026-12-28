// A small in-process stand-in for Google sign-in and Drive.
import { createHash, randomUUID } from 'node:crypto';
import http from 'node:http';

export const SCOPE = 'https://www.googleapis.com/auth/drive.file';
export const CLIENT_ID = 'fake-client-id';
export const CLIENT_SECRET = 'fake-client-secret-value';

export async function startFakeGoogle() {
  const codes = new Map();
  const refreshTokens = new Map();
  const accessTokens = new Map();
  const files = new Map();
  const sessions = new Map();
  let created = 0;
  const stamp = () => new Date(Date.UTC(2026, 0, 1) + (created += 1000)).toISOString();
  const fake = {
    account: { permissionId: 'acc-1', emailAddress: 'client@example.com' },
    /** What the user ticks; null means all that was asked. */
    scope: null,
    /** Every message that Gmail took: {to, subject, headers, body, raw, owner}. */
    sent: [],
    /** The audience of the next id_token. */
    audience: CLIENT_ID,
    /** Ends every refresh token of one account, as when the user removes the app. */
    dropTokens(permissionId) {
      for (const [key, value] of refreshTokens) if (value.permissionId === permissionId) refreshTokens.delete(key);
    },
    files,
    sessions,
    /** The storageQuota of about.get. Without a limit, the space is unlimited. */
    quota: { usage: '0' },
    revoked: [],
    refreshes: 0,
    log: [],
    /** Lists give at most this many files per page. */
    pageSize: 1000,
    queries: [],
    ranges: [],
    /** A file as the app would have made it: {id, name, content, parent, mimeType, owner}. */
    addFile({ id = `file-${randomUUID()}`, name, content = Buffer.alloc(0), parent, mimeType = 'application/gzip', owner = 'acc-1' }) {
      files.set(id, { id, name, content, mimeType, owner, parents: parent ? [parent] : [], trashed: false, createdTime: stamp() });
      return id;
    },
    /** One-shot faults: {match: 'PUT /upload', status, reason, keep, drop, times}. */
    faults: [],
    /** When set, every refresh fails with this OAuth error. */
    refreshError: null,
    clientSecret: CLIENT_SECRET,
    expireAccessTokens: () => accessTokens.clear(),
  };

  const issue = (account) => {
    const token = `access-${randomUUID()}`;
    accessTokens.set(token, account);
    return token;
  };

  /** What the user does on Google's page. Returns the query of the callback. */
  fake.consent = (authUrl) => {
    const params = new URL(authUrl).searchParams;
    const code = `code-${randomUUID()}`;
    codes.set(code, {
      challenge: params.get('code_challenge'),
      redirectUri: params.get('redirect_uri'),
      account: { ...fake.account },
      scope: fake.scope ?? params.get('scope'),
    });
    return { code, state: params.get('state') };
  };

  const server = http.createServer(async (req, res) => {
    const url = new URL(req.url, 'http://fake');
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    let body = Buffer.concat(chunks);
    const route = `${req.method} ${url.pathname}`;
    fake.log.push(route);
    const reply = (status, data, headers = {}) => {
      res.writeHead(status, { 'content-type': 'application/json', ...headers });
      res.end(data === undefined ? '' : JSON.stringify(data));
    };
    const fail = (status, reason) => reply(status, { error: { code: status, errors: [{ reason }] } });

    const fault = fake.faults.find((f) => route.startsWith(f.match));
    if (fault) {
      fault.times = (fault.times ?? 1) - 1;
      if (fault.times <= 0) fake.faults.splice(fake.faults.indexOf(fault), 1);
      if (fault.keep === undefined) {
        return fault.drop ? req.socket.destroy() : fail(fault.status, fault.reason);
      }
      // Keep only part of this chunk, then answer as told.
      body = body.subarray(0, fault.keep);
    }

    if (route === 'POST /token') {
      const form = new URLSearchParams(body.toString());
      if (form.get('client_id') !== CLIENT_ID || form.get('client_secret') !== fake.clientSecret) {
        return reply(401, { error: 'invalid_client' });
      }
      if (form.get('grant_type') === 'refresh_token') {
        fake.refreshes += 1;
        if (fake.refreshError) return reply(400, { error: fake.refreshError });
        const account = refreshTokens.get(form.get('refresh_token'));
        if (!account) return reply(400, { error: 'invalid_grant' });
        return reply(200, { access_token: issue(account), expires_in: 3600 });
      }
      const grant = codes.get(form.get('code'));
      codes.delete(form.get('code'));
      const challenge = createHash('sha256').update(form.get('code_verifier') ?? '').digest('base64url');
      if (!grant || grant.challenge !== challenge || grant.redirectUri !== form.get('redirect_uri')) {
        return reply(400, { error: 'invalid_grant' });
      }
      const refresh = `refresh-${randomUUID()}`;
      refreshTokens.set(refresh, grant.account);
      return reply(200, {
        access_token: issue(grant.account),
        refresh_token: refresh,
        expires_in: 3600,
        scope: grant.scope,
        ...(grant.scope.includes('gmail.send') && {
          id_token: `x.${Buffer.from(JSON.stringify({ aud: fake.audience, email: grant.account.emailAddress })).toString('base64url')}.x`,
        }),
      });
    }

    if (route === 'POST /revoke') {
      const token = new URLSearchParams(body.toString()).get('token');
      const account = refreshTokens.get(token);
      fake.revoked.push(account?.permissionId);
      for (const [key, value] of refreshTokens) {
        if (value.permissionId === account?.permissionId) refreshTokens.delete(key);
      }
      return reply(200, {});
    }

    const account = accessTokens.get((req.headers.authorization ?? '').replace('Bearer ', ''));
    if (!account) return fail(401, 'authError');
    const owner = account.permissionId;

    if (route === 'POST /gmail/send') {
      const raw = Buffer.from(JSON.parse(body.toString()).raw, 'base64url').toString();
      const [head, content] = raw.split('\r\n\r\n');
      const headers = Object.fromEntries(head.replace(/\r\n /g, ' ').split('\r\n').map((line) => line.split(/: (.*)/s, 2)));
      const subject = headers.Subject.replace(/(\?=) (?==\?)/g, '$1').replace(/=\?UTF-8\?B\?([^?]*)\?=/g, (_, word) =>
        Buffer.from(word, 'base64').toString(),
      );
      fake.sent.push({ to: headers.To, subject, headers, head, raw, owner, body: Buffer.from(content, 'base64').toString() });
      return reply(200, { id: 'sent' });
    }

    if (route === 'GET /drive/v3/about') return reply(200, { user: account, storageQuota: fake.quota });

    const meta = (file) => ({
      id: file.id,
      name: file.name,
      mimeType: file.mimeType,
      size: file.content && String(file.content.length),
      trashed: file.trashed,
      modifiedTime: file.createdTime,
      parents: file.parents,
    });

    if (route === 'GET /drive/v3/files') {
      const q = url.searchParams.get('q');
      fake.queries.push(q);
      // Quoted values may hold escaped quotes, so terms are read one by one.
      const term = /\s*(?:'((?:\\.|[^'\\])*)' in parents|(\w+) (=|!=) ('((?:\\.|[^'\\])*)'|true|false))(?: and |$)/y;
      const plain = (value) => value.replace(/\\(.)/g, '$1');
      const tests = [];
      while (term.lastIndex < q.length) {
        const found = term.exec(q);
        if (!found) return fail(400, 'invalid');
        const [, parent, key, operator, value, quoted] = found;
        if (parent !== undefined) tests.push((file) => file.parents?.includes(plain(parent)));
        else {
          const wanted = quoted === undefined ? value === 'true' : plain(quoted);
          tests.push((file) => (file[key] === wanted) === (operator === '='));
        }
      }
      let all = [...files.values()].filter((file) => file.owner === owner && tests.every((test) => test(file)));
      if (url.searchParams.get('orderBy') === 'createdTime desc') all.sort((a, b) => b.createdTime.localeCompare(a.createdTime));
      const size = Math.min(fake.pageSize, Number(url.searchParams.get('pageSize') ?? 100));
      const from = Number(url.searchParams.get('pageToken') ?? 0);
      return reply(200, {
        files: all.slice(from, from + size).map(meta),
        ...(from + size < all.length && { nextPageToken: String(from + size) }),
      });
    }

    if (route === 'POST /drive/v3/files') {
      const sent = JSON.parse(body.toString());
      const file = { id: `folder-${randomUUID()}`, trashed: false, owner, createdTime: stamp(), ...sent };
      files.set(file.id, file);
      return reply(200, { id: file.id, name: file.name });
    }

    const one = /^\/drive\/v3\/files\/([^/]+)$/.exec(url.pathname);
    if (one) {
      const file = files.get(decodeURIComponent(one[1]));
      if (!file || file.owner !== owner) return fail(404, 'notFound');
      if (req.method === 'DELETE') {
        files.delete(file.id);
        res.writeHead(204);
        return res.end();
      }
      if (url.searchParams.get('alt') === 'media') {
        const range = /^bytes=(\d+)-(\d+)$/.exec(req.headers.range ?? '');
        if (range) fake.ranges.push(req.headers.range);
        const part = range ? file.content.subarray(Number(range[1]), Number(range[2]) + 1) : file.content;
        res.writeHead(range ? 206 : 200, { 'content-type': 'application/octet-stream' });
        return res.end(part);
      }
      return reply(200, meta(file));
    }

    if (route === 'POST /upload/drive/v3/files') {
      const id = randomUUID();
      const type = req.headers['x-upload-content-type'];
      sessions.set(id, { meta: JSON.parse(body.toString()), type, data: Buffer.alloc(0), owner, ranges: [] });
      return reply(200, {}, { location: `${fake.base}/session/${id}` });
    }

    const upload = /^\/session\/(.+)$/.exec(url.pathname);
    const session = upload && sessions.get(upload[1]);
    if (session) {
      if (req.method === 'DELETE') {
        sessions.delete(upload[1]);
        return reply(499, {});
      }
      const header = req.headers['content-range'];
      session.ranges.push(header);
      const [, from, total] = /^bytes (?:(\d+)-\d+|\*)\/(\d+|\*)$/.exec(header);
      if (from !== undefined) {
        if (Number(from) !== session.data.length) return fail(400, 'badRange');
        session.data = Buffer.concat([session.data, body]);
      }
      if (fault?.keep !== undefined) {
        if (fault.drop) return req.socket.destroy();
        if (fault.status !== 308) return fail(fault.status, fault.reason);
      }
      if (total !== '*' && session.data.length === Number(total)) {
        const file = {
          id: `file-${randomUUID()}`,
          name: session.meta.name,
          parents: session.meta.parents,
          mimeType: session.type,
          createdTime: stamp(),
          trashed: false,
          owner: session.owner,
          content: session.data,
        };
        files.set(file.id, file);
        sessions.delete(upload[1]);
        const md5Checksum = createHash('md5').update(file.content).digest('hex');
        return reply(200, { id: file.id, size: String(file.content.length), md5Checksum });
      }
      res.writeHead(308, session.data.length ? { range: `bytes=0-${session.data.length - 1}` } : {});
      return res.end();
    }

    fail(404, 'notFound');
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  fake.base = `http://127.0.0.1:${server.address().port}`;
  fake.endpoints = {
    auth: `${fake.base}/auth`,
    token: `${fake.base}/token`,
    revoke: `${fake.base}/revoke`,
    api: `${fake.base}/drive/v3`,
    upload: `${fake.base}/upload/drive/v3`,
    gmail: `${fake.base}/gmail/send`,
  };
  fake.stop = () => {
    server.closeAllConnections();
    server.close();
  };
  return fake;
}
