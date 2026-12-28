// Turns the XML nmap wrote into findings. Much of that text comes from the target, so it is not
// trusted: a small strict reader for just what is needed, and nothing is ever thrown.

import { redisConfig } from './parse-lynis.js';

const MAX_TEXT = 5 * 1024 * 1024;
const MAX_DEPTH = 30;
const MAX_ELEMENTS = 50_000;
const MAX_PORTS = 200;

const NAMED = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'" };
const NAME = '[A-Za-z_][\\w.:-]*';

/**
 * Elements and their attributes; text between them is not kept. No DTD and no entities beyond the
 * five standard ones and numeric ones. Returns what could be read, with broken when that is not all.
 */
export function readXml(input) {
  const all = typeof input === 'string' ? input : '';
  const text = all.slice(0, MAX_TEXT);
  const root = { name: '', attrs: {}, children: [] };
  const stack = [root];
  let broken = all.length > MAX_TEXT || typeof input !== 'string';
  let elements = 0;
  let at = 0;

  const decode = (value) =>
    value.replace(/&(?:(amp|lt|gt|quot|apos);|#x([0-9a-fA-F]{1,6});|#(\d{1,7});)?/g, (all_, named, hex, decimal) => {
      if (named) return NAMED[named];
      const code = hex ? parseInt(hex, 16) : decimal ? Number(decimal) : NaN;
      if (code <= 0x10ffff) return String.fromCodePoint(code);
      broken = true;
      return all_;
    });
  const match = (source) => {
    const regex = new RegExp(source, 'y');
    regex.lastIndex = at;
    const found = regex.exec(text);
    if (found) at = regex.lastIndex;
    return found;
  };
  const past = (end) => {
    const found = text.indexOf(end, at);
    at = found < 0 ? text.length : found + end.length;
    return found >= 0;
  };
  const tag = new RegExp(`<(${NAME})`, 'y').source;
  const attribute = `\\s+(${NAME})\\s*=\\s*(?:"([^"<]*)"|'([^'<]*)')`;

  for (;;) {
    at = text.indexOf('<', at);
    if (at < 0) break;
    let ok = true;
    if (text.startsWith('<!--', at)) ok = past('-->');
    else if (text.startsWith('<?', at)) ok = past('?>');
    else if (text.startsWith('<!', at)) ok = Boolean(match('<!DOCTYPE\\s+[\\w.-]+\\s*>'));
    else if (text.startsWith('</', at)) {
      const end = match(`</(${NAME})\\s*>`);
      ok = Boolean(end) && stack.length > 1 && stack.at(-1).name === end[1];
      if (ok) stack.pop();
    } else {
      const start = match(tag);
      const element = start && { name: start[1], attrs: Object.create(null), children: [] };
      let pair;
      while (element && (pair = match(attribute))) element.attrs[pair[1]] = decode(pair[2] ?? pair[3]);
      const close = element && match('\\s*(/?)>');
      ok = Boolean(close) && (elements += 1) <= MAX_ELEMENTS && stack.length <= MAX_DEPTH;
      if (ok) {
        stack.at(-1).children.push(element);
        if (!close[1]) stack.push(element);
      }
    }
    if (!ok) {
      broken = true;
      break;
    }
  }
  if (stack.length > 1) broken = true;
  return { root, broken };
}

const UFW = (port) => `Or close it in the firewall: ufw deny ${port}/tcp (and check the firewall of your provider).`;
const DOCKER = (port) =>
  `A port that Docker publishes passes by ufw: publish it for this server only, for example "127.0.0.1:${port}:${port}" in docker-compose.yml.`;
const lines = (...parts) => parts.join('\n');

// What should not be reachable from outside. open tells from a script that no login was asked for.
const EXPOSED = [
  {
    name: 'Redis', service: /^redis/i, ports: [6379, 6380],
    open: (scripts) => /Version:/i.test(scripts['redis-info'] ?? ''),
    bind: (scripts) => {
      const named = /config[_ ]file:?\s*(\S+)/i.exec(scripts['redis-info'] ?? '')?.[1];
      const file = redisConfig([named ?? '']) ?? 'the Redis config file (often /etc/redis/redis.conf)';
      return `In ${file} set "bind 127.0.0.1 -::1", keep "protected-mode yes" and set "requirepass". Then restart Redis.`;
    },
  },
  {
    name: 'MongoDB', service: /^mongo/i, ports: [27017, 27018, 27019],
    open: (scripts) => {
      const info = scripts['mongodb-info'] ?? '';
      return /Server status/i.test(info) && !/requires authentication|not authorized|unauthorized/i.test(info);
    },
    bind: 'In mongod.conf set "net.bindIp: 127.0.0.1" and "security.authorization: enabled". Then restart mongod.',
  },
  {
    name: 'Memcached', service: /^memcache/i, ports: [11211],
    open: (scripts) => /\S/.test(scripts['memcached-info'] ?? ''),
    bind: 'Start memcached with "-l 127.0.0.1" (in /etc/memcached.conf) and restart it.',
  },
  {
    name: 'MySQL', service: /^(mysql|mariadb)/i, ports: [3306, 33060],
    bind: 'In my.cnf set "bind-address = 127.0.0.1" under [mysqld] and restart MySQL or MariaDB.',
  },
  {
    name: 'PostgreSQL', service: /^postgres/i, ports: [5432, 5433],
    bind: "In postgresql.conf set \"listen_addresses = 'localhost'\", check pg_hba.conf, and restart PostgreSQL.",
  },
  {
    name: 'The Docker API', service: /^docker/i, ports: [2375, 2376],
    open: (scripts) => /Version/i.test(scripts['docker-version'] ?? ''),
    bind: 'Whoever reaches it controls the server. Remove "-H tcp://..." from the Docker service and "hosts" from daemon.json, and restart Docker.',
  },
  {
    name: 'Elasticsearch', service: /elasticsearch/i, ports: [9200, 9300],
    bind: 'In elasticsearch.yml set "network.host: 127.0.0.1", turn on its security, and restart it.',
  },
  { name: 'Microsoft SQL Server', service: /^ms-sql/i, ports: [1433] },
  { name: 'Oracle Database', service: /^oracle/i, ports: [1521] },
  { name: 'CouchDB', service: /couchdb/i, ports: [5984] },
  { name: 'Cassandra', service: /cassandra/i, ports: [9042] },
  { name: 'etcd', service: /^etcd/i, ports: [2379] },
  { name: 'The Kubernetes kubelet', service: /kubelet/i, ports: [10250] },
];

const REMOTE = [
  { name: 'Telnet', service: /^telnet/i, ports: [23], severity: 'high',
    why: 'Telnet sends passwords as plain text.', fix: 'Turn Telnet off and use SSH.' },
  { name: 'FTP', service: /^ftp/i, ports: [21], severity: 'medium',
    why: 'FTP sends passwords as plain text.', fix: 'Use SFTP over SSH and turn the FTP server off.' },
  { name: 'Remote Desktop (RDP)', service: /^(ms-wbt-server|rdp)/i, ports: [3389], severity: 'medium',
    why: 'Remote desktops are a common target for password guessing.', fix: 'Reach it through a VPN or an SSH tunnel only.' },
  { name: 'VNC', service: /^vnc/i, ports: [5900, 5901, 5902, 5903], severity: 'high',
    why: 'VNC often has a weak password and no encryption.', fix: 'Let it listen on 127.0.0.1 and use an SSH tunnel.' },
  { name: 'Windows file sharing (SMB)', service: /^(microsoft-ds|netbios-ssn|smb)/i, ports: [139, 445], severity: 'high',
    why: 'File sharing on the internet is a common way in.', fix: 'Do not offer it on a public address. Use a VPN.' },
];

// Versions below these are old. Distributions patch without changing the number, so it is only told.
const OLD = [
  [/^OpenSSH/i, '9.0'],
  [/^nginx/i, '1.24'],
  [/^Apache httpd/i, '2.4.60'],
  [/^Redis/i, '7.0'],
  [/^MySQL/i, '8.0'],
  [/^MariaDB/i, '10.6'],
  [/^PostgreSQL/i, '13'],
  [/^vsftpd/i, '3.0'],
];

const older = (version, than) => version.localeCompare(than, 'en', { numeric: true }) < 0;
const plain = (value, max = 100) => String(value ?? '').replace(/[^\x20-\x7e]+/g, ' ').trim().slice(0, max);
const children = (element, name) => element?.children.filter((child) => child.name === name) ?? [];

function openPorts(run) {
  const list = [];
  for (const host of children(run, 'host')) {
    const address = plain(children(host, 'address')[0]?.attrs.addr);
    for (const port of children(children(host, 'ports')[0], 'port')) {
      const number = Number(port.attrs.portid);
      if (children(port, 'state')[0]?.attrs.state !== 'open' || !Number.isInteger(number)) continue;
      if (number < 1 || number > 65535 || list.length >= MAX_PORTS) continue;
      const service = children(port, 'service')[0]?.attrs ?? {};
      const scripts = Object.create(null);
      for (const script of children(port, 'script')) scripts[script.attrs.id] = String(script.attrs.output ?? '');
      list.push({
        address,
        port: number,
        service: plain(service.name),
        product: plain(service.product),
        version: plain(service.version),
        scripts,
      });
    }
  }
  return list;
}

/** host is the name to show for the address. Returns { findings, ports, broken }. */
export function parseNmap(xml, { host } = {}) {
  const { root, broken } = readXml(xml);
  const run = children(root, 'nmaprun')[0];
  const open = openPorts(run);
  const findings = [];
  const add = (category, severity, title, whereAt, evidence, why, fix, key) =>
    findings.push({ category, severity, title, where_at: whereAt, evidence, why, fix, cve: null, dedupe_key: key });
  const label = ({ port, service, product, version }) => [`${port}/tcp`, service, product, version].filter(Boolean).join(' ');

  for (const found of open) {
    const { port, service, product, version, scripts } = found;
    const where = `${host ?? found.address}:${port}`;
    const is = (entry) => entry.service.test(service) || entry.service.test(product) || entry.ports.includes(port);
    const output = Object.entries(scripts).filter(([id]) => id !== 'ssl-cert');
    const evidence = [label(found), ...output.map(([id, out]) => `${id}: ${out.trim()}`)].join('\n').slice(0, 4000);
    const exposed = EXPOSED.find(is);
    const remote = !exposed && REMOTE.find(is);
    if (exposed) {
      const anyone = Boolean(exposed.open?.(scripts));
      add('exposed', anyone ? 'critical' : 'high',
        `${exposed.name} ${anyone ? 'answers without a login, and is' : 'is'} reachable from Holdfast`, where, evidence,
        anyone
          ? 'Anyone who reaches this port can read and change the data.'
          : 'Attackers can try passwords and known holes against it.',
        lines((typeof exposed.bind === 'function' ? exposed.bind(scripts) : exposed.bind) ?? 'Let it listen on 127.0.0.1 only and restart it.', UFW(port), DOCKER(port)),
        `exposed:${port}`);
    } else if (remote) {
      add('exposed', remote.severity, `${remote.name} is reachable from Holdfast`, where, evidence, remote.why,
        lines(remote.fix, UFW(port), DOCKER(port)), `exposed:${port}`);
    }
    const old = version && OLD.find(([name, than]) => name.test(product) && older(version, than));
    if (old) {
      add('versions', 'info', `Old software version: ${product} ${version}`, where, label(found),
        'Old versions can have known holes. Your distribution may have fixed them without changing the number.',
        'Install the updates of the system (apt update && apt upgrade), or a newer release of the software.',
        `version:${port}`);
    }
  }
  if (open.length) {
    add('ports', 'info', `Open ports: ${open.map((p) => p.port).join(', ')}`.slice(0, 300), host ?? open[0].address,
      open.map(label).join('\n').slice(0, 4000),
      'These ports are reachable from Holdfast. Each one is a way in that must be kept up to date.',
      lines('Close what nobody needs from outside: ufw deny <port>/tcp.', DOCKER('<port>')),
      'ports:open');
  }
  // nmap writes its closing part last: without it the output was cut.
  return { findings, ports: open.length, broken: broken || !children(run, 'runstats').length };
}
