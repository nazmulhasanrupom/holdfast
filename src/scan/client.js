// The app's side of the scanner container: is it there, and run one tool on one target.
import { readFile } from 'node:fs/promises';
import { setTimeout as sleep } from 'node:timers/promises';

export const NO_SCANNER = 'The scanner container is not running.';
const LOST = 'The scanner container stopped answering.';
const REFUSED = 'The scanner container refused the job.';
const BUSY = 'The scanner container was busy with other checks.';
const NO_LOGIN = 'The app could not log in to the scanner container.';
const NO_PACKAGE = 'The scanner container did not give the Lynis package.';
const MAX_PACKAGE = 5 * 1024 * 1024;

const REQUEST_MS = 10_000;
// A finished job can carry 20 MB of output.
const RESULT_MS = 60_000;
// Failed polls in a row before the job is given up.
const TRIES = 3;

/** Its message is plain enough to show to the admin. */
export class ScannerError extends Error {
  constructor(message) {
    super(message);
    this.name = 'ScannerError';
    this.expose = true;
  }
}

/** The four things the scanner accepts, taken from a target of the engine. */
function wireTarget({ host, ip, port, scheme }) {
  return {
    host: String(host).toLowerCase().replace(/^\[(.*)\]$/, '$1').replace(/\.$/, ''),
    ip: String(ip).toLowerCase(),
    port: port ?? (scheme === 'http' ? 80 : 443),
    scheme: scheme ?? null,
  };
}

export function createScannerClient({
  url = 'http://scanner:8090',
  tokenFile = '/shared/token',
  cacheMs = 10_000,
  probeMs = 2000,
  pollMs = 1000,
} = {}) {
  let token = null;
  let probe = null;

  async function readToken() {
    try {
      token = (await readFile(tokenFile, 'utf8')).trim();
    } catch {
      token = null;
      throw new ScannerError(NO_SCANNER);
    }
    return token;
  }

  async function check() {
    try {
      const response = await fetch(`${url}/healthz`, { redirect: 'error', signal: AbortSignal.timeout(probeMs) });
      await response.body?.cancel();
      if (!response.ok) return false;
      await readToken();
      return true;
    } catch {
      return false;
    }
  }

  /** True when the scanner answers and its token can be read. Asked again after a few seconds. */
  function available() {
    if (!probe || Date.now() - probe.at >= cacheMs) probe = { at: Date.now(), result: check() };
    return probe.result;
  }

  /** One request with the token. A new token after a restart of the scanner is read once. */
  async function call(method, path, body, ms = REQUEST_MS) {
    const raw = Buffer.isBuffer(body);
    const send = async () =>
      fetch(url + path, {
        method,
        redirect: 'error',
        signal: AbortSignal.timeout(ms),
        headers: {
          authorization: `Bearer ${token ?? (await readToken())}`,
          'content-type': raw ? 'application/octet-stream' : 'application/json',
        },
        body: raw ? body : body && JSON.stringify(body),
      });
    try {
      let response = await send();
      if (response.status === 401) {
        await response.body?.cancel();
        await readToken();
        response = await send();
      }
      return { status: response.status, data: await response.json() };
    } catch (error) {
      if (error instanceof ScannerError) throw error;
      probe = null;
      throw new ScannerError(LOST);
    }
  }

  const remove = (id) => call('DELETE', `/jobs/${id}`).catch(() => {});

  /** Asks about a job until it is done, or until the time is up (then null). */
  async function follow(id, { until, signal }) {
    let failures = 0;
    while (Date.now() < until) {
      await sleep(Math.min(pollMs, Math.max(0, until - Date.now())), undefined, { signal });
      let answer;
      try {
        answer = await call('GET', `/jobs/${id}`, undefined, RESULT_MS);
      } catch (error) {
        failures += 1;
        if (failures >= TRIES) throw error;
        continue;
      }
      signal?.throwIfAborted();
      // A scanner that restarted does not know the job any more.
      if (answer.status !== 200) throw new ScannerError(LOST);
      failures = 0;
      if (answer.data.state === 'done') return answer.data;
    }
    return null;
  }

  async function begin(path, request, { until, signal }) {
    for (;;) {
      signal?.throwIfAborted();
      // Not stopped half way: a job whose id is lost could only end by itself.
      const { status, data } = await call('POST', path, request, Buffer.isBuffer(request) ? RESULT_MS : REQUEST_MS);
      if (status === 201) return data.id;
      if (status === 401) throw new ScannerError(NO_LOGIN);
      if (status !== 429) throw new ScannerError(REFUSED);
      if (Date.now() >= until) throw new ScannerError(BUSY);
      await sleep(pollMs, undefined, { signal });
    }
  }

  const result = (job, timedOut) => ({
    code: job?.code ?? null,
    output: job?.output ?? '',
    stderr: job?.stderr ?? '',
    truncated: job?.truncated ?? false,
    timedOut: timedOut || Boolean(job?.timedOut),
  });

  /** Runs one job to its end. An aborted signal or limitMs stops it in the scanner. */
  async function runJob(path, body, { signal, limitMs = 10 * 60_000 }) {
    const until = Date.now() + limitMs;
    const id = await begin(path, body, { until, signal });
    try {
      const job = await follow(id, { until, signal });
      if (job) return result(job, false);
      // Out of time: stop it and take what it had found by then.
      await remove(id);
      return result(await follow(id, { until: Date.now() + REQUEST_MS, signal }), true);
    } catch (error) {
      await remove(id);
      throw signal?.aborted ? signal.reason : error;
    }
  }

  const runTool = ({ tool, target, rate, signal, limitMs }) =>
    runJob('/jobs', { tool, target: wireTarget(target), rate }, { signal, limitMs });

  /** Has the scanner bring Trivy's database up to date. */
  const trivyDatabase = (options) => runJob('/trivy/db', undefined, options);

  /** Sends package files ({ path, data }) to the scanner and has Trivy read them. */
  const trivyScan = (files, options) => {
    const parts = files.flatMap(({ path, data }) => [`${JSON.stringify({ path, size: data.length })}\n`, data]);
    return runJob('/trivy/scan', Buffer.concat(parts.map((part) => Buffer.from(part))), options);
  };

  /** The Lynis package the scanner holds. Whoever uses it checks what it is. */
  async function lynisPackage({ signal } = {}) {
    const send = async () =>
      fetch(`${url}/assets/lynis.tgz`, {
        redirect: 'error',
        signal: AbortSignal.any([AbortSignal.timeout(RESULT_MS), ...(signal ? [signal] : [])]),
        headers: { authorization: `Bearer ${token ?? (await readToken())}` },
      });
    try {
      let response = await send();
      if (response.status === 401) {
        await response.body?.cancel();
        await readToken();
        response = await send();
      }
      if (response.status !== 200) {
        await response.body?.cancel();
        throw new ScannerError(response.status === 401 ? NO_LOGIN : NO_PACKAGE);
      }
      const chunks = [];
      let size = 0;
      for await (const chunk of response.body) {
        size += chunk.length;
        if (size > MAX_PACKAGE) throw new ScannerError(NO_PACKAGE);
        chunks.push(chunk);
      }
      return Buffer.concat(chunks);
    } catch (error) {
      if (signal?.aborted) throw signal.reason;
      if (error instanceof ScannerError) throw error;
      probe = null;
      throw new ScannerError(LOST);
    }
  }

  return { available, runTool, trivyDatabase, trivyScan, lynisPackage };
}
