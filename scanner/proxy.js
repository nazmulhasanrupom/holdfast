// The scope proxy, one per job: the only way out for an HTTP tool. It lets through the target and
// nothing else, always connects to the pinned address, and keeps to the job's rate.
import http from 'node:http';
import net, { isIP } from 'node:net';
import { setTimeout as sleep } from 'node:timers/promises';

const MAX_OPEN = 10;
const CONNECT_MS = 10_000;
const IDLE_MS = 30_000;
const METHODS = ['GET', 'HEAD', 'OPTIONS'];
const HOP_BY_HOP = [
  'connection',
  'keep-alive',
  'proxy-authenticate',
  'proxy-authorization',
  'proxy-connection',
  'te',
  'trailer',
  'transfer-encoding',
  'upgrade',
  'expect',
];
const REFUSED = 'HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n';
const BAD_GATEWAY = 'HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n';

/** One spelling per host: lower case, no brackets, no last dot, IPv6 written the short way. */
function canonical(host) {
  const name = String(host).toLowerCase().replace(/^\[(.*)\]$/, '$1').replace(/\.$/, '');
  return isIP(name) === 6 && !name.includes('%') ? new URL(`http://[${name}]`).hostname.slice(1, -1) : name;
}

/** The names of the hop-by-hop headers of one message, with the ones its Connection header adds. */
const hopByHop = (headers) =>
  new Set([...HOP_BY_HOP, ...String(headers.connection ?? '').toLowerCase().split(',').map((h) => h.trim())]);

export async function startProxy({ host, ip, port, rate, maxOpen = MAX_OPEN }) {
  const hosts = new Set([canonical(host), canonical(ip)]);
  const ports = new Set([port, 80, 443]);
  const counts = { requests: 0, refused: 0 };
  const sockets = new Set();
  const stopped = new AbortController();
  const waiting = [];
  let open = 0;
  let next = 0;

  const allowed = (name, to) => hosts.has(canonical(name)) && ports.has(to);

  /** A free connection slot. Resolves with the function that gives it back. */
  async function slot() {
    while (open >= maxOpen) await new Promise((resolve) => waiting.push(resolve));
    stopped.signal.throwIfAborted();
    open += 1;
    let held = true;
    return () => {
      if (!held) return;
      held = false;
      open -= 1;
      waiting.shift()?.();
    };
  }

  /** Waits for the next turn at the job's rate. Nothing is dropped. */
  async function turn() {
    const now = Date.now();
    const at = Math.max(now, next);
    next = at + 1000 / rate;
    if (at > now) await sleep(at - now, undefined, { signal: stopped.signal });
  }

  function refuse(res) {
    counts.refused += 1;
    res.writeHead(403, { 'content-length': 0, connection: 'close' }).end();
  }

  async function forward(req, res) {
    // Only the absolute form: http://host[:port]/path
    const match = /^http:\/\/[^/?#\\]+(.*)$/i.exec(req.url);
    let url = null;
    try {
      if (match) url = new URL(req.url);
    } catch {
      // Refused below.
    }
    if (!url || url.username || url.password || !allowed(url.hostname, Number(url.port || 80))) return refuse(res);
    // Look only. Inside a tunnel (https) the proxy cannot see this, so each tool keeps to it itself.
    if (!METHODS.includes(req.method)) return refuse(res);
    let release = null;
    let gone = false;
    res.on('close', () => {
      gone = true;
      release?.();
    });
    release = await slot();
    await turn();
    if (gone) return release();
    counts.requests += 1;
    const drop = hopByHop(req.headers);
    const headers = Object.fromEntries(Object.entries(req.headers).filter(([name]) => !drop.has(name)));
    headers.host = url.host;
    if (req.headers['transfer-encoding']) headers['transfer-encoding'] = 'chunked';
    // The path goes on as the tool wrote it.
    const path = match[1].startsWith('/') ? match[1] : `/${match[1]}`;
    const upstream = http.request({
      host: ip,
      port: Number(url.port || 80),
      method: req.method,
      path,
      headers,
      agent: false,
      timeout: IDLE_MS,
    });
    upstream.on('timeout', () => upstream.destroy());
    upstream.on('error', () => {
      if (!res.headersSent) res.writeHead(502, { 'content-length': 0 }).end();
      else res.destroy();
      release();
    });
    upstream.on('response', (answer) => {
      const skip = hopByHop(answer.headers);
      const raw = [];
      for (let i = 0; i < answer.rawHeaders.length; i += 2) {
        if (!skip.has(answer.rawHeaders[i].toLowerCase())) raw.push(answer.rawHeaders[i], answer.rawHeaders[i + 1]);
      }
      res.writeHead(answer.statusCode, answer.statusMessage, raw);
      answer.on('error', () => res.destroy());
      answer.pipe(res);
    });
    res.on('close', () => upstream.destroy());
    req.pipe(upstream);
  }

  async function tunnel(req, client, head) {
    client.on('error', () => client.destroy());
    const match = /^(?:\[([0-9a-f:.]+)\]|([^\s:/@[\]]+)):(\d{1,5})$/i.exec(req.url);
    if (!match || !allowed(match[1] ?? match[2], Number(match[3]))) {
      counts.refused += 1;
      return client.end(REFUSED);
    }
    const release = await slot();
    client.on('close', release);
    await turn();
    if (client.destroyed) return release();
    counts.requests += 1;
    const upstream = net.connect({ host: ip, port: Number(match[3]) });
    sockets.add(upstream);
    let joined = false;
    const limit = setTimeout(() => upstream.destroy(), CONNECT_MS);
    upstream.on('error', () => upstream.destroy());
    upstream.on('close', () => {
      clearTimeout(limit);
      sockets.delete(upstream);
      if (joined) client.destroy();
      else client.end(BAD_GATEWAY);
      release();
    });
    client.on('close', () => upstream.destroy());
    upstream.on('connect', () => {
      clearTimeout(limit);
      joined = true;
      // A forgotten tunnel must not hold its slot for ever.
      upstream.setTimeout(IDLE_MS, () => upstream.destroy());
      client.write('HTTP/1.1 200 Connection Established\r\n\r\n');
      if (head.length) upstream.write(head);
      upstream.pipe(client);
      client.pipe(upstream);
    });
  }

  const server = http.createServer((req, res) => {
    forward(req, res).catch(() => res.destroy());
  });
  server.on('connect', (req, client, head) => {
    tunnel(req, client, head).catch(() => client.destroy());
  });
  server.on('connection', (socket) => {
    sockets.add(socket);
    socket.on('close', () => sockets.delete(socket));
  });
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });

  return {
    url: `http://127.0.0.1:${server.address().port}`,
    counts,
    close() {
      stopped.abort();
      for (const resolve of waiting.splice(0)) resolve();
      server.close();
      for (const socket of sockets) socket.destroy();
    },
  };
}
