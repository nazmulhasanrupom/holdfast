import { randomBytes } from 'node:crypto';
import { isIP } from 'node:net';
import { nameSites, saveFoundSites, siteRows, validFolder } from './sites.js';
import { SshError, asRoot, connect, detectSudo, run, sudoPassword } from './ssh.js';

export const FOLDERS = ['/etc', '/home', '/root', '/opt', '/srv', '/var/www', '/var/spool/cron'];
const RESTARTED = 'The app restarted. Refresh to try again.';

// POSIX sh for Debian, Ubuntu, the RHEL family and Alpine. It only reads.
const SCRIPT = String.raw`
PATH="$PATH:/usr/local/sbin:/usr/sbin:/sbin"; export PATH
have() { command -v "$1" >/dev/null 2>&1; }
TO=''
if have timeout && timeout 5 true >/dev/null 2>&1; then TO=1; fi
t() { if [ -n "$TO" ]; then timeout "$@"; else shift; "$@"; fi; }
s() { printf '\n%s %s\n' "$M" "$1"; }
start=$(date +%s)
s begin
s hostname; hostname 2>/dev/null || cat /proc/sys/kernel/hostname 2>/dev/null
# Only a hash of the machine id leaves the server.
s machine; id=$(cat /etc/machine-id 2>/dev/null); [ -z "$id" ] || printf '%s' "server-manager:$id" | sha256sum 2>/dev/null | cut -c 1-64
s os; cat /etc/os-release 2>/dev/null
s kernel; uname -r 2>/dev/null
s arch; uname -m 2>/dev/null
s virt; have systemd-detect-virt && systemd-detect-virt 2>/dev/null
s uptime; cat /proc/uptime 2>/dev/null
s load; cat /proc/loadavg 2>/dev/null
s cpu; grep -m1 '^model name' /proc/cpuinfo 2>/dev/null || { have lscpu && t 5 lscpu 2>/dev/null | grep -m1 '^Model name'; }
s cores; nproc 2>/dev/null || grep -c '^processor' /proc/cpuinfo 2>/dev/null
s memory; cat /proc/meminfo 2>/dev/null

s disks
out=$(t 10 df -PkT 2>/dev/null)
[ -n "$out" ] || out=$(t 10 df -Pk 2>/dev/null)
# Containers have files such as /etc/hosts mounted: those are not disks.
printf '%s\n' "$out" | while IFS= read -r line; do
  m=$(printf '%s\n' "$line" | sed 's/^.*% //')
  if [ -e "$m" ] && [ ! -d "$m" ]; then continue; fi
  printf '%s\n' "$line"
done

s ips
out=$(ip -o addr show 2>/dev/null | awk '$2 !~ /^(docker|br-|veth|virbr)/ && $3 ~ /^inet/ {print $4}')
[ -n "$out" ] || out=$(hostname -I 2>/dev/null | tr ' ' '\n')
[ -n "$out" ] || out=$(ifconfig 2>/dev/null | awk '$1 ~ /^inet/ {sub(/^addr:/, "", $2); print ($2 == "" ? $3 : $2)}')
printf '%s\n' "$out"

s timezone
tz=''
have timedatectl && tz=$(t 5 timedatectl show -p Timezone --value 2>/dev/null)
[ -n "$tz" ] || tz=$(cat /etc/timezone 2>/dev/null)
[ -n "$tz" ] || tz=$(readlink /etc/localtime 2>/dev/null | sed -n 's|.*zoneinfo/||p')
[ -n "$tz" ] || tz=$(date +%Z)
printf '%s\n' "$tz"

# Pending updates, counted from the package lists already on disk.
s packages
if have apt-get; then
  echo apt
  for f in /var/lib/apt/lists/*Packages*; do
    [ -e "$f" ] || break
    out=$(t 15 apt-get -s -o Debug::NoLocking=true upgrade 2>/dev/null) && printf '%s\n' "$out" | grep -c '^Inst '
    break
  done
elif have dnf || have yum; then
  pm=yum; have dnf && pm=dnf
  echo "$pm"
  out=$(t 15 "$pm" -C -q check-update 2>/dev/null); rc=$?
  case $rc in 0|100) printf '%s\n' "$out" | awk 'NF == 3' | wc -l ;; esac
elif have apk; then
  echo apk
  for f in /var/cache/apk/APKINDEX.* /etc/apk/cache/APKINDEX.*; do
    [ -e "$f" ] || continue
    t 15 apk version -l '<' 2>/dev/null | grep -c ' < '
    break
  done
elif have pacman; then
  echo pacman; t 15 pacman -Qu 2>/dev/null | wc -l
elif have zypper; then
  echo zypper
fi

s ports
out=$(t 10 ss -tlnp 2>/dev/null)
[ -n "$out" ] || out=$(t 10 netstat -tlnp 2>/dev/null)
printf '%s\n' "$out"

s services
have systemctl && t 10 systemctl list-units --type=service --state=running --no-legend --plain --no-pager 2>/dev/null | awk '{print $1}'
s nginx
grep -hE '^[[:space:]]*server_name[[:space:]]' /etc/nginx/nginx.conf /etc/nginx/conf.d/*.conf /etc/nginx/sites-enabled/* /etc/nginx/http.d/*.conf 2>/dev/null
s apache
grep -hiE '^[[:space:]]*ServerName[[:space:]]' /etc/apache2/sites-enabled/* /etc/apache2/conf.d/*.conf /etc/httpd/conf.d/*.conf /etc/httpd/conf/httpd.conf 2>/dev/null

if have docker; then
  s docker; t 10 docker version --format '{{.Server.Version}}' 2>/dev/null
  s containers; t 10 docker ps -a --format '{{.Names}}\t{{.Image}}\t{{.State}}\t{{.Ports}}' 2>/dev/null
  s volumes; t 10 docker volume ls --format '{{.Name}}\t{{.Mountpoint}}' 2>/dev/null
fi

s tar; tar --version 2>/dev/null | head -n 1

# Databases on the host itself: processes inside containers do not count.
s databases
self=$(readlink /proc/self/ns/pid 2>/dev/null)
running() {
  for p in /proc/[0-9]*; do
    name=''
    read -r name 2>/dev/null < "$p/comm"
    case " $1 " in *" $name "*) [ -n "$name" ] || continue ;; *) continue ;; esac
    ns=$(readlink "$p/ns/pid" 2>/dev/null)
    if [ -n "$ns" ]; then
      [ "$ns" = "$self" ] || continue
    elif grep -qE 'docker|containerd|kubepods|libpod' "$p/cgroup" 2>/dev/null; then
      continue
    fi
    return 0
  done
  return 1
}
if running 'mysqld mariadbd' && { have mysqldump || have mariadb-dump; }; then echo mysql; fi
if running 'postgres postmaster'; then
  for f in "$(command -v pg_dumpall)" /usr/lib/postgresql/*/bin/pg_dumpall /usr/pgsql-*/bin/pg_dumpall; do
    if [ -x "$f" ]; then echo postgres; break; fi
  done
fi

# Web roots of shared hosting, only for a login without root. wp-config.php is not read here.
if [ "$(id -u)" != 0 ]; then
  s webroots
  seen='|'
  for d in "$HOME"/www/*/public_html /home/customer/www/*/public_html "$HOME"/public_html "$HOME"/domains/*/public_html "$HOME"/htdocs; do
    [ -d "$d" ] && [ -r "$d" ] && [ -x "$d" ] || continue
    case $d in *[[:cntrl:]]*) continue ;; esac
    real=$(readlink -f "$d" 2>/dev/null)
    [ -n "$real" ] || real=$d
    case $seen in *"|$real|"*) continue ;; esac
    seen="$seen$real|"
    wp=''; above=''
    p=$(dirname "$d")/wp-config.php
    if [ -e "$d/wp-config.php" ] || [ -h "$d/wp-config.php" ]; then wp=1
    elif [ -h "$p" ]; then wp=1
    elif [ -f "$p" ]; then wp=1; above=$p
    fi
    size=''
    if [ -n "$TO" ] && [ $(($(date +%s) - start)) -lt 40 ]; then
      out=$(timeout 10 du -skx "$d/" 2>/dev/null) && size=$(printf '%s\n' "$out" | awk 'NR == 1 {print $1}')
    fi
    printf '%s\t%s\t%s\t%s\n' "$d" "$wp" "$above" "$size"
  done
fi

# Folder sizes come last: they get what is left of the time limit.
s folders
for d in __FOLDERS__; do
  [ -d "$d" ] || continue
  size=''
  left=$((60 - ($(date +%s) - start)))
  [ "$left" -gt 20 ] && left=20
  if [ -n "$TO" ] && [ "$left" -gt 0 ]; then
    out=$(timeout "$left" du -skx "$d/" 2>/dev/null) && size=$(printf '%s\n' "$out" | awk 'NR == 1 {print $1}')
  fi
  printf '%s\t%s\n' "$d" "$size"
done
s end
exit 0
`.replace('__FOLDERS__', FOLDERS.join(' '));

export const discoveryScript = (marker) => `M='${marker}'\n${SCRIPT}`;
export const newMarker = () => `@@SM-${randomBytes(12).toString('hex')}`;

function split(text, marker) {
  const sections = new Map();
  const found = marker ?? /^(@@SM-[0-9a-f]+) begin$/m.exec(text)?.[1];
  if (!found) return sections;
  let lines = null;
  for (const line of text.split('\n')) {
    if (line.startsWith(`${found} `)) {
      lines = [];
      sections.set(line.slice(found.length + 1), lines);
    } else if (lines && line.trim()) {
      lines.push(line.replace(/\r$/, ''));
    }
  }
  return sections;
}

const number = (value) => (/^\s*\d+\s*$/.test(value ?? '') ? Number(value) : null);
const unique = (items, key) => [...new Map(items.map((item) => [key(item), item])).values()];

function parseOs(lines) {
  const values = {};
  for (const line of lines) {
    const match = /^([A-Z_]+)=(.*)$/.exec(line);
    if (match) values[match[1]] = match[2].replace(/^(["'])(.*)\1$/, '$2');
  }
  return { name: values.PRETTY_NAME || values.NAME || null, version: values.VERSION_ID || null, id: values.ID || null };
}

function parseMemory(lines) {
  const kb = {};
  for (const line of lines) {
    const match = /^(\w+):\s+(\d+)/.exec(line);
    if (match) kb[match[1]] = Number(match[2]);
  }
  const free = kb.MemAvailable ?? (kb.MemFree ?? 0) + (kb.Buffers ?? 0) + (kb.Cached ?? 0);
  return {
    memory: kb.MemTotal ? { totalKb: kb.MemTotal, usedKb: Math.max(0, kb.MemTotal - free) } : null,
    swap: kb.SwapTotal ? { totalKb: kb.SwapTotal, usedKb: kb.SwapTotal - (kb.SwapFree ?? 0) } : null,
  };
}

const PSEUDO = new Set(['tmpfs', 'devtmpfs', 'overlay', 'squashfs', 'efivarfs', 'shm', 'udev', 'none', 'devfs']);

function parseDisks(lines) {
  const typed = /\sType\s/.test(lines[0] ?? '');
  const disks = [];
  for (const line of lines.slice(1)) {
    const columns = line.trim().split(/\s+/);
    const fs = columns.shift();
    const type = typed ? columns.shift() : null;
    const [size, used, avail, , ...mount] = columns;
    if (!mount.length || PSEUDO.has(type ?? fs) || (!typed && fs.startsWith('/dev/loop'))) continue;
    if (!number(size)) continue;
    disks.push({ fs, type, sizeKb: number(size), usedKb: number(used), availKb: number(avail), mount: mount.join(' ') });
  }
  // A device mounted in several places counts once, under its shortest mount ("/" wins).
  const device = (d) => (d.fs.startsWith('/dev/') ? d.fs : `${d.fs} ${d.sizeKb}`);
  const best = new Map();
  for (const disk of disks) {
    const current = best.get(device(disk));
    if (!current || disk.mount.length < current.mount.length) best.set(device(disk), disk);
  }
  return disks.filter((disk) => best.get(device(disk)) === disk);
}

function parsePorts(lines) {
  const ports = [];
  for (const line of lines) {
    const columns = line.trim().split(/\s+/);
    let process = null;
    if (columns[0] === 'LISTEN') process = /users:\(\("([^"]*)"/.exec(line)?.[1] ?? null;
    else if (/^tcp/.test(columns[0]) && columns[5] === 'LISTEN') {
      const program = columns.slice(6).join(' ');
      process = program.includes('/') ? program.slice(program.indexOf('/') + 1).replace(/:.*$/, '') : null;
    } else continue;
    const local = columns[3] ?? '';
    const at = local.lastIndexOf(':');
    const port = number(local.slice(at + 1));
    if (at < 0 || port === null) continue;
    ports.push({ address: local.slice(0, at).replace(/[[\]]/g, '').replace(/%.*$/, ''), port, process });
  }
  return unique(ports, (p) => `${p.address} ${p.port}`).sort((a, b) => a.port - b.port);
}

function parseSites(server, lines) {
  const sites = [];
  for (const line of lines) {
    const [, ...names] = line.replace(/#.*$/, '').split(';')[0].trim().split(/\s+/);
    for (const raw of server === 'apache' ? names.slice(0, 1) : names) {
      const name = raw.replace(/^(["'])(.*)\1$/, '$2');
      if (name && name !== '_') sites.push({ server, name });
    }
  }
  return sites;
}

const table = (lines, width) => lines.map((line) => line.split('\t')).filter((columns) => columns.length >= width);

const DATABASE_IMAGES = [
  ['mysql', /mysql|mariadb|percona/],
  ['postgres', /postgres|postgis|timescale|pgvector/],
];

function containerDatabases(containers) {
  const found = [];
  for (const { name, image, state } of containers) {
    if (state !== 'running') continue;
    // The repository without its tag or digest.
    const repository = image.toLowerCase().replace(/@.*$/, '').replace(/:[^/]*$/, '');
    const kind = DATABASE_IMAGES.find(([, pattern]) => pattern.test(repository))?.[0];
    if (kind) found.push({ kind, where: 'docker', container: name });
  }
  return found;
}

export function databaseId({ kind, where, container }) {
  return where === 'host' ? `${kind}:host` : `${kind}:${where}:${container}`;
}

function parseWebRoots(lines) {
  return table(lines, 4)
    .map(([root, wp, above, size]) => ({
      root: validFolder(root),
      config: above ? validFolder(above) : null,
      wordpress: wp === '1',
      sizeKb: number(size),
    }))
    .filter((site) => site.root && /\/(public_html|htdocs)$/.test(site.root));
}

/** Turns the output of the discovery script into facts. rows: the site databases saved before. Pure. */
export function parseDiscovery(text, marker, rows = []) {
  const sections = split(text, marker);
  const lines = (name) => sections.get(name) ?? [];
  const first = (name) => lines(name)[0]?.trim() || null;

  const load = (first('load') ?? '').split(/\s+/).slice(0, 3).map(Number);
  const uptime = Number.parseFloat(first('uptime') ?? '');
  const packages = lines('packages');
  const containers = table(lines('containers'), 3).map(([name, image, state, ports = '']) => ({
    name,
    image,
    state,
    ports,
  }));
  const volumes = table(lines('volumes'), 2).map(([name, path]) => ({ name, path }));
  const hostDatabases = lines('databases')
    .map((line) => line.trim())
    .filter((kind) => kind === 'mysql' || kind === 'postgres')
    .map((kind) => ({ kind, where: 'host', container: null }));
  const folders = table(lines('folders'), 2)
    .filter(([path]) => FOLDERS.includes(path))
    .map(([path, size]) => ({ path, sizeKb: number(size) }));
  const docker = /^\d[\w.+~-]*$/.test(first('docker') ?? '') ? first('docker') : null;
  const siteFolders = nameSites(parseWebRoots(lines('webroots')), rows);
  // Web roots, no root and no Docker: the rest of the machine belongs to the host.
  const shared = siteFolders.length > 0 && !docker;
  const own = siteFolders.flatMap((site) => [
    { path: site.root, sizeKb: site.sizeKb },
    ...(site.config ? [{ path: site.config, sizeKb: null }] : []),
  ]);
  // There, only the sites and their databases are ticked to begin with.
  const others = (list) => (shared ? list.map((item) => ({ ...item, tick: false })) : list);
  const siteDatabases = siteFolders
    .filter((site) => site.wordpress)
    .map((site) => ({ kind: 'mysql', where: 'site', container: site.name }));

  return {
    complete: sections.has('end'),
    hostname: first('hostname'),
    machineId: /^[0-9a-f]{64}$/.test(first('machine') ?? '') ? first('machine') : null,
    os: parseOs(lines('os')),
    kernel: first('kernel'),
    arch: first('arch'),
    virt: first('virt'),
    uptimeSeconds: Number.isFinite(uptime) ? Math.floor(uptime) : null,
    load: load.length === 3 && load.every(Number.isFinite) ? load : null,
    cpu: { model: first('cpu')?.replace(/^[^:]*:\s*/, '') ?? null, cores: number(first('cores')) },
    ...parseMemory(lines('memory')),
    disks: parseDisks(lines('disks')),
    ips: [...new Set(lines('ips').map((line) => line.trim().replace(/[/%].*$/, '')))].filter(
      (ip) => isIP(ip) && !/^(127\.|::1$|fe80:)/i.test(ip),
    ),
    timezone: first('timezone'),
    packages: packages.length ? { manager: packages[0].trim(), pending: number(packages[1]) } : null,
    ports: parsePorts(lines('ports')),
    services: lines('services')
      .map((line) => line.trim().replace(/\.service$/, ''))
      .filter(Boolean),
    sites: unique(
      [...parseSites('nginx', lines('nginx')), ...parseSites('apache', lines('apache'))],
      (s) => `${s.server} ${s.name}`,
    ),
    docker,
    containers,
    volumes,
    gnuTar: /GNU tar/.test(first('tar') ?? ''),
    shared,
    siteFolders,
    candidates: {
      folders: [...own, ...others(folders.filter((folder) => !own.some((o) => o.path === folder.path)))],
      volumes,
      databases: [...siteDatabases, ...others([...hostDatabases, ...containerDatabases(containers)])],
    },
  };
}

const jobsByDb = new WeakMap();

async function attempt({ db, crypto }, id, job) {
  const server = db.prepare('SELECT * FROM servers WHERE id = ?').get(id);
  if (!server) return;
  db.prepare("UPDATE servers SET info_state = 'running', info_error = NULL WHERE id = ?").run(id);
  let conn = null;
  try {
    conn = await connect(server, {
      crypto,
      onHostKey: (key) =>
        db
          .prepare('UPDATE servers SET host_key = ? WHERE id = ? AND host = ? AND port = ? AND host_key IS NULL')
          .run(key, id, server.host, server.port),
    });
    const access = await detectSudo(conn, server);
    const marker = newMarker();
    const command = asRoot(access, discoveryScript(marker), sudoPassword(conn));
    const result = await run(conn, command, { timeoutMs: 90_000, maxBytes: 2 * 1024 * 1024 });
    const { complete, ...info } = parseDiscovery(result.stdout, marker, siteRows(db, id));
    if (!complete) throw new SshError('The server did not return complete information. Refresh to try again.');
    // Settings changed while this ran: the next pass saves.
    if (job.again) return;
    saveFoundSites(db, id, info.siteFolders);
    db.prepare(
      "UPDATE servers SET info = ?, info_state = 'ready', info_error = NULL, info_at = ? WHERE id = ?",
    ).run(JSON.stringify({ ...info, access }), Date.now(), id);
  } catch (error) {
    if (job.again) return;
    const known = error instanceof SshError;
    if (!known) console.error(`Discovery of server ${id} failed: ${error.message}`);
    db.prepare("UPDATE servers SET info_state = 'error', info_error = ? WHERE id = ?").run(
      known ? error.message : 'Could not read the server information. Refresh to try again.',
      id,
    );
  } finally {
    conn?.end();
  }
}

/**
 * Reads a server in the background. Never rejects. A call while the same server
 * is being read makes it run once more afterwards, so new settings are used.
 */
export function discover(context, serverId) {
  let jobs = jobsByDb.get(context.db);
  if (!jobs) jobsByDb.set(context.db, (jobs = new Map()));
  const current = jobs.get(serverId);
  if (current) {
    current.again = true;
    return current.done;
  }
  const job = { again: false, done: null };
  jobs.set(serverId, job);
  job.done = (async () => {
    try {
      do {
        job.again = false;
        await attempt(context, serverId, job);
      } while (job.again);
    } catch (error) {
      console.error(`Discovery of server ${serverId} stopped: ${error.message}`);
    } finally {
      jobs.delete(serverId);
    }
  })();
  return job.done;
}

/** At app start nothing is running, whatever the table says. */
export function resetInterrupted(db) {
  db.prepare(
    "UPDATE servers SET info_state = 'error', info_error = ? WHERE info_state IN ('pending', 'running')",
  ).run(RESTARTED);
}
