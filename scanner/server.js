// The scanner service: it runs the scan tools for the app, and only those in its own table.
// It has no data of the app. Whoever calls must show the token from the shared volume.
import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import { chmod, mkdtemp, readFile, rename, rm, writeFile } from 'node:fs/promises';
import http from 'node:http';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { createJobs, Refused } from './jobs.js';
import { TOOLS } from './tools.js';
import { UPLOAD_LIMITS, receiveFiles, trivyTools } from './trivy.js';

const PORT = 8090;
const TOKEN_FILE = '/shared/token';
// The one file the app may fetch.
const LYNIS_FILE = '/opt/assets/lynis.tgz';
const MAX_BODY = 16 * 1024;

const digest = (text) => createHash('sha256').update(text).digest();

/** A new token on every start, in a file only this user can read, never half written. */
async function writeToken(file) {
  const token = randomBytes(32).toString('hex');
  const temp = `${file}.${randomBytes(6).toString('hex')}.tmp`;
  await writeFile(temp, token, { mode: 0o600, flag: 'wx' });
  await chmod(temp, 0o600);
  await rename(temp, file);
  return token;
}

async function readBody(req) {
  const chunks = [];
  let size = 0;
  for await (const chunk of req) {
    size += chunk.length;
    if (size <= MAX_BODY) chunks.push(chunk);
  }
  if (size > MAX_BODY) throw new Refused('The request is too large.', 413);
  try {
    return JSON.parse(Buffer.concat(chunks).toString('utf8'));
  } catch {
    throw new Refused('The request is not JSON.');
  }
}

/** tools, limits, lynisFile, trivy and uploadLimits are for tests. */
export async function startScanner({
  port = PORT,
  host = '0.0.0.0',
  tokenFile = TOKEN_FILE,
  tools = TOOLS,
  tmpRoot,
  limits,
  lynisFile = LYNIS_FILE,
  trivy,
  uploadLimits,
} = {}) {
  const jobs = createJobs({ tools, tmpRoot, limits });
  const expected = digest(`Bearer ${await writeToken(tokenFile)}`);
  const trivyJobs = trivyTools(trivy);
  const limitsOfUpload = { ...UPLOAD_LIMITS, ...uploadLimits };
  // One download of the database at a time: who asks while it runs waits for the same job.
  let database = null;
  let uploading = 0;
  const running = (id) => Boolean(id) && jobs.get(id)?.state === 'running';

  function refreshDatabase() {
    if (running(database?.id)) database.users += 1;
    else database = { id: jobs.add({ tool: trivyJobs.db }), users: 1 };
    return database.id;
  }

  async function scanPackages(req) {
    if (uploading >= limitsOfUpload.atOnce) {
      req.resume();
      throw new Refused('Too many uploads at once.', 429);
    }
    uploading += 1;
    let dir = null;
    try {
      dir = await mkdtemp(path.join(tmpRoot ?? tmpdir(), 'job-'));
      await receiveFiles(req, dir, limitsOfUpload);
      return jobs.add({ tool: trivyJobs.scan, dir });
    } catch (error) {
      if (dir) await rm(dir, { recursive: true, force: true }).catch(() => {});
      throw error;
    } finally {
      uploading -= 1;
    }
  }

  /** A download somebody else still waits for is not stopped. */
  function cancel(id) {
    if (database?.id === id && database.users > 1) {
      database.users -= 1;
      return true;
    }
    return jobs.cancel(id);
  }

  function answer(res, status, body) {
    res.writeHead(status, { 'content-type': 'application/json', 'cache-control': 'no-store' });
    res.end(JSON.stringify(body));
  }

  async function handle(req, res) {
    if (req.method === 'GET' && req.url === '/healthz') return res.writeHead(200, { 'content-type': 'text/plain' }).end('ok');
    if (!timingSafeEqual(digest(req.headers.authorization ?? ''), expected)) {
      return answer(res, 401, { error: 'A valid token is needed.' });
    }
    if (req.method === 'GET' && req.url === '/assets/lynis.tgz') {
      const data = await readFile(lynisFile).catch(() => null);
      if (!data) return answer(res, 404, { error: 'Not found.' });
      res.writeHead(200, { 'content-type': 'application/gzip', 'cache-control': 'no-store' });
      return res.end(data);
    }
    if (req.method === 'POST' && req.url === '/jobs') return answer(res, 201, { id: jobs.start(await readBody(req)) });
    if (req.method === 'POST' && req.url === '/trivy/db') return answer(res, 201, { id: refreshDatabase() });
    if (req.method === 'POST' && req.url === '/trivy/scan') return answer(res, 201, { id: await scanPackages(req) });
    const id = /^\/jobs\/([0-9a-f-]{36})$/.exec(req.url)?.[1];
    if (id && req.method === 'GET') {
      const job = jobs.get(id);
      if (job) return answer(res, 200, job);
    }
    if (id && req.method === 'DELETE' && cancel(id)) return answer(res, 200, { id });
    return answer(res, 404, { error: 'Not found.' });
  }

  const server = http.createServer((req, res) => {
    handle(req, res).catch((error) => {
      if (!(error instanceof Refused)) console.error(`Request failed (${error.code ?? error.name}).`);
      if (res.headersSent) return res.destroy();
      answer(res, error instanceof Refused ? error.status : 500, {
        error: error instanceof Refused ? error.message : 'The scanner failed.',
      });
    });
  });
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, host, resolve);
  });

  return {
    port: server.address().port,
    jobs,
    async close() {
      server.close();
      server.closeAllConnections();
      await jobs.close();
    },
  };
}

if (process.argv[1] === import.meta.filename) {
  const scanner = await startScanner();
  process.on('exit', () => scanner.jobs.kill());
  for (const signal of ['SIGTERM', 'SIGINT']) {
    process.once(signal, () => scanner.close().finally(() => process.exit(0)));
  }
  console.log(`Scanner listening on port ${scanner.port}`);
}
