// Jobs: what may be asked for, and one process group per job that never outlives it.
import { spawn } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { constants } from 'node:fs';
import { mkdtemp, open, rm, writeFile } from 'node:fs/promises';
import { BlockList, isIP } from 'node:net';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';
import { startProxy } from './proxy.js';

export const LIMITS = {
  jobs: 4,
  outputBytes: 20 * 1024 * 1024,
  stderrBytes: 4096,
  // From SIGTERM to SIGKILL.
  killMs: 3000,
  // A job nobody asked about for this long has lost its client.
  idleMs: 60_000,
  // How long a finished job can still be read.
  keepMs: 5 * 60_000,
};

/** A request that is refused, with the HTTP status of the answer. */
export class Refused extends Error {
  constructor(message, status = 400) {
    super(message);
    this.status = status;
  }
}

// The same rule as in src/scan/scope.js of the app.
const HOST_NAME = /^(?!-)[a-z0-9_-]{1,63}(\.(?!-)[a-z0-9_-]{1,63})*$/;
const RATES = [5, 15];
const SCHEMES = ['http', 'https', null];

// The second lock: never a target, whatever the app sends.
const NEVER = new BlockList();
for (const [address, bits] of [
  ['0.0.0.0', 8],
  ['169.254.0.0', 16],
  ['100.100.100.200', 32],
  ['168.63.129.16', 32],
  ['192.0.0.192', 32],
  ['224.0.0.0', 4],
  ['240.0.0.0', 4],
]) {
  NEVER.addSubnet(address, bits, 'ipv4');
}
for (const [address, bits] of [
  ['::', 128],
  ['fe80::', 10],
  ['ff00::', 8],
  ['fd00:ec2::', 32],
  ['fd20:ce::254', 128],
]) {
  NEVER.addSubnet(address, bits, 'ipv6');
}

/** The IPv4 address carried inside an IPv6 one (mapped, compatible, NAT64, 6to4), or null. */
function embeddedIpv4(ip) {
  const [head, tail] = new URL(`http://[${ip}]`).hostname.slice(1, -1).split('::');
  const left = head ? head.split(':') : [];
  const right = tail ? tail.split(':') : [];
  const groups = [...left, ...Array(8 - left.length - right.length).fill('0'), ...right].map((g) => parseInt(g, 16));
  const dotted = (high, low) => [high >> 8, high & 255, low >> 8, low & 255].join('.');
  const zero = (from, to) => groups.slice(from, to).every((g) => g === 0);
  if (groups[0] === 0x2002) return dotted(groups[1], groups[2]);
  if (groups[0] === 0x64 && groups[1] === 0xff9b && zero(2, 6)) return dotted(groups[6], groups[7]);
  if (zero(0, 4) && groups[4] === 0xffff && groups[5] === 0) return dotted(groups[6], groups[7]);
  if (zero(0, 5) && groups[5] === 0xffff) return dotted(groups[6], groups[7]);
  if (zero(0, 6) && (groups[6] !== 0 || groups[7] > 1)) return dotted(groups[6], groups[7]);
  return null;
}

export function isNever(ip) {
  const family = isIP(ip);
  if (!family || ip.includes('%')) return true;
  const inner = family === 6 ? embeddedIpv4(ip) : null;
  return inner ? isNever(inner) : NEVER.check(ip, `ipv${family}`);
}

function exactKeys(value, keys, what) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Refused(`${what} must be an object.`);
  const given = Object.keys(value);
  if (given.length !== keys.length || !keys.every((key) => given.includes(key))) {
    throw new Refused(`${what} must have exactly these keys: ${keys.join(', ')}.`);
  }
}

/** Checks the body of a new job. Only what this returns ever reaches a tool. */
export function checkRequest(body, tools) {
  exactKeys(body, ['tool', 'target', 'rate'], 'The request');
  exactKeys(body.target, ['host', 'ip', 'port', 'scheme'], 'The target');
  const tool = tools.find((t) => t.id === body.tool);
  if (!tool) throw new Refused('Unknown tool.');
  const { host, ip, port, scheme } = body.target;
  if (typeof ip !== 'string' || !isIP(ip) || ip.includes('%')) throw new Refused('Bad address.');
  const hostIsIp = typeof host === 'string' && isIP(host) !== 0;
  if (typeof host !== 'string' || (hostIsIp ? host !== ip : host.length > 253 || !HOST_NAME.test(host))) {
    throw new Refused('Bad host name.');
  }
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Refused('Bad port.');
  if (!SCHEMES.includes(scheme)) throw new Refused('Bad scheme.');
  if (!RATES.includes(body.rate)) throw new Refused('Bad rate.');
  if (isNever(ip)) throw new Refused('That address is reserved and cannot be checked.');
  return { tool, host, ip, port, scheme, rate: body.rate };
}

/** The first max bytes of a file a tool wrote. No file is an empty result. */
async function readCapped(file, max) {
  let handle;
  try {
    handle = await open(file, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
    const info = await handle.stat();
    if (!info.isFile()) return { data: Buffer.alloc(0), truncated: false };
    const data = Buffer.alloc(Math.min(info.size, max));
    let length = 0;
    while (length < data.length) {
      const { bytesRead } = await handle.read(data, length, data.length - length, length);
      if (!bytesRead) break;
      length += bytesRead;
    }
    return { data: data.subarray(0, length), truncated: info.size > max };
  } catch {
    return { data: Buffer.alloc(0), truncated: false };
  } finally {
    await handle?.close();
  }
}

export function createJobs({ tools, tmpRoot = tmpdir(), limits: given } = {}) {
  const limits = { ...LIMITS, ...given };
  const jobs = new Map();
  let closed = false;

  /** Signals the whole process group. False when nothing of it is left. */
  function signalGroup(job, signal) {
    if (!job.child?.pid) return false;
    try {
      process.kill(-job.child.pid, signal);
      return true;
    } catch {
      return false;
    }
  }

  /** SIGTERM to the group now, SIGKILL a little later to whatever ignored it. */
  function stop(job, reason) {
    if (job.stopReason || job.state === 'done') return;
    job.stopReason = reason;
    if (job.child) terminate(job);
  }

  function terminate(job) {
    if (job.killTimer || !signalGroup(job, 'SIGTERM')) return;
    job.killTimer = setTimeout(() => signalGroup(job, 'SIGKILL'), limits.killMs);
  }

  /** Waits until the group is gone, so that nothing runs on when the job says it is done. */
  async function reap(job) {
    if (!signalGroup(job, 0)) return;
    terminate(job);
    const until = Date.now() + limits.killMs + 1000;
    while (signalGroup(job, 0) && Date.now() < until) await sleep(20);
  }

  /** The kill that was planned for later is not needed once the group is gone. */
  function disarm(job) {
    if (!signalGroup(job, 0)) clearTimeout(job.killTimer);
  }

  function run(job, tool, values) {
    return new Promise((resolve) => {
      const out = [];
      let size = 0;
      let errors = Buffer.alloc(0);
      let failed = false;
      const args = tool.args(values);
      const child = spawn(tool.command, args, {
        cwd: values.dir,
        detached: true,
        shell: false,
        env: { PATH: process.env.PATH, HOME: values.dir, LANG: 'C.UTF-8', ...tool.env?.(values) },
        stdio: ['ignore', 'pipe', 'pipe'],
      });
      job.child = child;
      child.stdout.on('data', (chunk) => {
        if (tool.output === 'file') return;
        const room = limits.outputBytes - size;
        if (chunk.length > room) job.truncated = true;
        if (room <= 0) return;
        out.push(chunk.subarray(0, room));
        size += Math.min(chunk.length, room);
      });
      child.stderr.on('data', (chunk) => {
        errors = Buffer.concat([errors, chunk.subarray(-limits.stderrBytes)]).subarray(-limits.stderrBytes);
      });
      let drain = null;
      child.on('error', (error) => {
        failed = true;
        errors = Buffer.from(`The tool could not be started (${error.code ?? error.name}).`);
      });
      child.on('exit', () => {
        // Whatever the tool left running goes with it.
        terminate(job);
        // Something that left the group could hold the pipes open for ever.
        drain = setTimeout(() => {
          child.stdout.destroy();
          child.stderr.destroy();
        }, limits.killMs + 500);
      });
      child.on('close', (code) => {
        clearTimeout(drain);
        resolve({ code: failed ? null : code, output: Buffer.concat(out), stderr: errors.toString('utf8') });
      });
    });
  }

  async function execute(job, request) {
    const { tool, ...values } = request;
    let dir = null;
    let proxy = null;
    let result = { code: null, output: Buffer.alloc(0), stderr: '' };
    let limit = null;
    try {
      dir = values.dir ?? (await mkdtemp(path.join(tmpRoot, 'job-')));
      if (tool.usesProxy) proxy = await startProxy(values);
      if (!job.stopReason) {
        limit = setTimeout(() => stop(job, 'timeout'), tool.limitMs);
        const full = { ...values, dir, proxy: proxy?.url ?? null, outputFile: path.join(dir, tool.outputName ?? 'output') };
        for (const [name, content] of Object.entries(tool.files?.(full) ?? {})) {
          await writeFile(path.join(dir, name), content, { mode: 0o600 });
        }
        result = await run(job, tool, full);
        await reap(job);
        disarm(job);
        if (tool.output === 'file') {
          const read = await readCapped(full.outputFile, limits.outputBytes);
          result.output = read.data;
          job.truncated ||= read.truncated;
        }
      }
    } catch (error) {
      result.stderr = `The job failed (${error.code ?? error.name}).`;
    } finally {
      clearTimeout(limit);
      clearTimeout(job.idleTimer);
      proxy?.close();
      if (dir) await rm(dir, { recursive: true, force: true }).catch(() => {});
    }
    if (tool.mustUseProxy && !proxy?.counts.requests) result = { ...result, code: null, output: Buffer.alloc(0) };
    job.result = {
      code: result.code,
      ok: !job.stopReason && (tool.okCodes ?? [0]).includes(result.code),
      output: result.output.toString('utf8'),
      stderr: result.stderr,
      truncated: job.truncated,
      timedOut: job.stopReason === 'timeout',
      stopped: job.stopReason,
      requests: proxy?.counts.requests ?? 0,
      refused: proxy?.counts.refused ?? 0,
    };
    job.state = 'done';
    job.keepTimer = setTimeout(() => jobs.delete(job.id), limits.keepMs);
    job.keepTimer.unref();
  }

  const running = () => [...jobs.values()].filter((job) => job.state === 'running');

  function add(request) {
    if (closed) throw new Refused('The scanner is stopping.', 503);
    if (running().length >= limits.jobs) throw new Refused('Too many jobs at once.', 429);
    if (request.tool.single && running().some((job) => job.tool === request.tool.id)) {
      throw new Refused('This tool is busy with another check.', 429);
    }
    const job = { id: randomUUID(), tool: request.tool.id, state: 'running', truncated: false, stopReason: null };
    jobs.set(job.id, job);
    job.idleTimer = setTimeout(() => stop(job, 'lost'), limits.idleMs);
    job.done = execute(job, request);
    return job.id;
  }

  return {
    /** Starts a job from the body of a request. Returns its id. Throws Refused. */
    start(body) {
      return add(checkRequest(body, tools));
    },
    /** Starts a job the scanner itself put together. values.dir is its folder, removed when it ends. */
    add,
    /** What a job is doing, or null. Asking also tells that the client is still there. */
    get(id) {
      const job = jobs.get(id);
      if (!job) return null;
      if (job.state === 'running') {
        job.idleTimer.refresh();
        return { id, state: 'running' };
      }
      return { id, state: 'done', ...job.result };
    },
    /** Returns false when there is no such job. */
    cancel(id) {
      const job = jobs.get(id);
      if (!job) return false;
      stop(job, 'cancelled');
      return true;
    },
    /** Stops everything and waits until it is gone. */
    async close() {
      closed = true;
      const left = running();
      for (const job of left) stop(job, 'shutdown');
      await Promise.all(left.map((job) => job.done));
      for (const job of jobs.values()) clearTimeout(job.keepTimer);
      jobs.clear();
    },
    /** The last resort when the process ends at once. */
    kill() {
      for (const job of running()) signalGroup(job, 'SIGKILL');
    },
  };
}
