// Reads the lists of installed packages of a server over SSH: of the system, of the apps (their lock
// files) and of the running containers. It only reads, and only the files named here. Nothing is
// written on the server, and no .env or other secret file is opened.
import { randomBytes } from 'node:crypto';
import path from 'node:path';
import { asRoot, detectSudo, stream, sudoPassword } from '../ssh.js';

export const COLLECT_SECONDS = 5 * 60;
// The search for lock files may take this long, so that a big folder cannot use up all the time.
const FIND_SECONDS = 60;
const MAX_FOUND = 500;

const MB = 1024 * 1024;
export const LIMITS = {
  // All files together. The same as in scanner/trivy.js.
  bytes: 80 * MB,
  files: 1500,
  // Lock files of apps on the server itself.
  apps: 200,
  appBytes: 10 * MB,
  containers: 60,
};

const RELEASES = [
  '/etc/os-release',
  '/usr/lib/os-release',
  '/etc/debian_version',
  '/etc/alpine-release',
  '/etc/redhat-release',
  '/etc/centos-release',
  '/etc/rocky-release',
  '/etc/almalinux-release',
  '/etc/oracle-release',
  '/etc/fedora-release',
  '/etc/system-release',
];
const RPM_FILES = ['rpmdb.sqlite', 'Packages', 'Packages.db'];
const DPKG_DIR = '/var/lib/dpkg/status.d';
export const LOCK_FILES = [
  'package-lock.json',
  'yarn.lock',
  'pnpm-lock.yaml',
  'composer.lock',
  'requirements.txt',
  'poetry.lock',
  'Gemfile.lock',
  'go.mod',
  'go.sum',
];
const APP_ROOTS = ['/var/www', '/srv', '/opt', '/home', '/root'];
const APP_DIRS = ['/app', '/usr/src/app', '/var/www/html', '/srv/app'];
const CONTAINER_OS = [
  ...RELEASES,
  '/var/lib/dpkg/status',
  DPKG_DIR,
  '/lib/apk/db/installed',
  ...['/var/lib/rpm', '/usr/lib/sysimage/rpm'].flatMap((dir) => RPM_FILES.map((name) => `${dir}/${name}`)),
];
// What a list of packages is in. Without one, a system has nothing to check.
const DATABASE = /^\/(var\/lib\/dpkg\/status|lib\/apk\/db\/installed$|(var\/lib|usr\/lib\/sysimage)\/rpm\/)/;
const STATUS_NAME = /^[A-Za-z0-9][A-Za-z0-9+._-]{0,200}$/;

const failed = (message) => Object.assign(new Error(message), { expose: true });

// Folders of data, not of programs: they can hold millions of files.
const SKIPPED_DIRS = ['node_modules', 'vendor', 'uploads', 'cache', 'sessions', '.*'];

/**
 * The shell of one run. It holds no value from outside. Each file follows a line with the mark, as
 * base64. A symbolic link is never followed: it could point at a secret file.
 */
export function collectScript({ mark, seconds, limits = LIMITS, findSeconds = FIND_SECONDS }) {
  const skipped = SKIPPED_DIRS.map((name) => `-name '${name}'`).join(' -o ');
  const names = LOCK_FILES.map((name) => `-name ${name}`).join(' -o ');
  return `renice -n 19 -p $$ >/dev/null 2>&1
ionice -c 3 -p $$ >/dev/null 2>&1
END=$(($(date +%s) + ${Number(seconds)}))
LEFT=${Number(limits.bytes)}
late() { [ "$(date +%s)" -ge "$END" ]; }
# Not "$*": in the loop over the lock files it would join with a new line, and the note would be lost.
part() { printf '\\n${mark}'; printf ' %s' "$@"; printf '\\n'; }
# give <kind> <file> <most bytes>
give() {
  [ -f "$2" ] && [ ! -L "$2" ] && [ -r "$2" ] || return 1
  s=$(($(wc -c <"$2") + 0))
  if [ "$s" -gt "$LEFT" ]; then part note cut; return 1; fi
  if [ "$s" -gt "$3" ]; then part note big "$2"; return 1; fi
  LEFT=$((LEFT - s))
  part "$1 $2"
  head -c "$s" "$2" | base64
}
for f in ${RELEASES.join(' ')}; do give os "$f" 65536; done
R=/var/lib/rpm
[ -L "$R" ] && R=/usr/lib/sysimage/rpm
for f in /var/lib/dpkg/status ${DPKG_DIR}/* /lib/apk/db/installed ${RPM_FILES.map((name) => `"$R/${name}"`).join(' ')}; do
  give os "$f" "$LEFT"
done
T=
command -v timeout >/dev/null 2>&1 && T="timeout ${Number(findSeconds)}"
FOUND=$({ $T find ${APP_ROOTS.join(' ')} -maxdepth 6 \\( ${skipped} -o -name '*
*' \\) -prune -o -type f \\( ${names} \\) -print 2>/dev/null; [ "$?" -lt 124 ] || echo /dev/null/late; } | head -n ${MAX_FOUND + 1})
n=0
c=0
all=0
set -f
IFS='
'
for f in $FOUND; do
  if [ "$f" = /dev/null/late ]; then part note find; continue; fi
  all=$((all + 1))
  if late; then part note late; break; fi
  if [ "$n" -ge ${Number(limits.apps)} ]; then c=$((c + 1)); continue; fi
  give app "$f" ${Number(limits.appBytes)} && n=$((n + 1))
done
unset IFS
[ "$c" -eq 0 ] || part note apps "$c"
[ "$all" -le ${MAX_FOUND} ] || part note many
# docker cp only reads the container. One image is read once.
if command -v docker >/dev/null 2>&1; then
  if IDS=$(docker ps -q 2>/dev/null); then
    seen=' '
    n=0
    c=0
    set -- $IDS
    total=$#
    for id in $IDS; do
      c=$((c + 1))
      if [ "$c" -gt ${Number(limits.containers)} ]; then part note containers "$total"; break; fi
      if late; then part note late; break; fi
      set -- $(docker inspect -f '{{.Image}} {{.Name}} {{.Config.Image}}' "$id" 2>/dev/null)
      [ "$#" -ge 3 ] || continue
      image=$1
      name=\${2#/}
      case "$seen" in
        *" $image="*) k=\${seen#*" $image="}; part "also \${k%% *} $name"; continue ;;
      esac
      seen="$seen$image=$n "
      part "image $n $name $3"
      for p in ${CONTAINER_OS.join(' ')}; do
        late && break
        part "ctos $n $p"
        docker cp "$id:$p" - 2>/dev/null | head -c "$LEFT" | base64
      done
      w=$(docker inspect -f '{{.Config.WorkingDir}}' "$id" 2>/dev/null)
      did=' '
      for d in "$w" ${APP_DIRS.join(' ')}; do
        [ -n "$d" ] || continue
        d=\${d%/}
        case "$did" in *" $d "*) continue ;; esac
        did="$did$d "
        for f in ${LOCK_FILES.join(' ')}; do
          late && break
          part "ctapp $n $d/$f"
          docker cp "$id:$d/$f" - 2>/dev/null | head -c ${Number(limits.appBytes) + 4096} | base64
        done
      done
      n=$((n + 1))
    done
    late && part note late
  else
    part note docker
  fi
fi
part done
`;
}

/** The regular files of a tar stream. Links and anything cut off are left out. */
export function tarFiles(data) {
  const files = [];
  const text = (from, length) => {
    const field = data.subarray(from, from + length);
    const end = field.indexOf(0);
    return field.toString('utf8', 0, end < 0 ? field.length : end);
  };
  for (let at = 0; at + 512 <= data.length && data[at]; ) {
    const size = parseInt(text(at + 124, 12).trim() || '0', 8);
    if (!Number.isSafeInteger(size) || size < 0 || at + 512 + size > data.length) break;
    const type = data[at + 156];
    // '0' or NUL: a regular file.
    if (type === 0x30 || type === 0) files.push({ name: text(at, 100), data: data.subarray(at + 512, at + 512 + size) });
    at += 512 + Math.ceil(size / 512) * 512;
  }
  return files;
}

/**
 * Turns the output of collectScript into the files for the scanner, named os/<n>/<path> or
 * apps/<n>/<lock file>, and what each source is. The part that was not ended is left out.
 */
export function readParts(output, mark, limits = LIMITS) {
  const systems = new Map([[0, { kind: 'host', files: new Map() }]]);
  const apps = new Map();
  const notes = new Set();
  // What was left out: paths of files that are too big, how many lock files and containers.
  const left = { big: new Set(), apps: 0, containers: 0, images: [] };
  let total = 0;
  let count = 0;
  let done = false;

  const keep = (map, name, data) => {
    if (map.has(name) || !data.length) return;
    if (count >= limits.files || total + data.length > limits.bytes) return notes.add('cut');
    map.set(name, data);
    count += 1;
    total += data.length;
  };
  const tooBig = (file) => {
    notes.add('big');
    if (left.big.size < 20) left.big.add(file.replace(/\p{Cc}+/gu, ' ').slice(0, 300));
  };
  const appFile = (folder, container, name, data) => {
    if (!LOCK_FILES.includes(name)) return;
    if (data.length > limits.appBytes) return tooBig(`${folder}/${name}`);
    const id = `${container ?? ''}\n${folder}`;
    if (!apps.has(id)) apps.set(id, { folder, container, files: new Map() });
    keep(apps.get(id).files, name, data);
  };

  const marker = Buffer.from(`\n${mark} `);
  let at = output.indexOf(marker);
  while (at >= 0) {
    const start = at + marker.length;
    const eol = output.indexOf(10, start);
    if (eol < 0) break;
    const line = output.toString('utf8', start, eol);
    if (line === 'done') done = true;
    at = output.indexOf(marker, eol);
    const [kind] = line.split(' ', 1);
    const rest = line.slice(kind.length + 1);
    if (kind === 'note') {
      const [, note = '', detail = ''] = /^(\S+) ?(.*)$/.exec(rest) ?? [];
      if (note === 'big') tooBig(detail);
      else {
        notes.add(note);
        if (note === 'apps' || note === 'containers') left[note] = Number(detail) || 0;
      }
    }
    const image = kind === 'image' && /^(\d+) (\S+) (\S+)$/.exec(rest);
    if (image) systems.set(Number(image[1]) + 1, { kind: 'container', names: [image[2]], image: image[3], files: new Map() });
    const also = kind === 'also' && /^(\d+) (\S+)$/.exec(rest);
    if (also) systems.get(Number(also[1]) + 1)?.names.push(also[2]);
    // A file is complete only when the next mark follows it.
    if (at < 0 || !['os', 'app', 'ctos', 'ctapp'].includes(kind)) continue;
    const data = Buffer.from(output.toString('latin1', eol + 1, at), 'base64');
    if (!data.length) continue;
    if (kind === 'os') keep(systems.get(0).files, rest, data);
    else if (kind === 'app') appFile(path.posix.dirname(rest), null, path.posix.basename(rest), data);
    else {
      const [, n, where] = /^(\d+) (\/.*)$/.exec(rest) ?? [];
      const system = systems.get(Number(n) + 1);
      if (!system) continue;
      for (const file of tarFiles(data)) {
        if (kind === 'ctapp') appFile(path.posix.dirname(where), Number(n) + 1, path.posix.basename(where), file.data);
        else if (where !== DPKG_DIR) keep(system.files, where, file.data);
        else {
          const name = path.posix.basename(file.name);
          if (STATUS_NAME.test(name)) keep(system.files, `${DPKG_DIR}/${name}`, file.data);
        }
      }
    }
  }

  const files = [];
  const sources = {};
  const add = (id, source, held) => {
    sources[id] = source;
    for (const [name, data] of held) files.push({ path: `${id}${name.startsWith('/') ? '' : '/'}${name}`, data });
  };
  for (const [n, { files: held, ...source }] of systems) {
    const known = [...held.keys()].some((name) => DATABASE.test(name));
    const taken = [...held].filter(
      ([name]) => RELEASES.includes(name) || DATABASE.test(name) && (!name.startsWith(`${DPKG_DIR}/`) || STATUS_NAME.test(path.posix.basename(name))),
    );
    if (known) add(`os/${n}`, source, taken);
    else if (source.kind === 'host') notes.add('system');
    else {
      notes.add('image');
      left.images.push(...source.names);
    }
  }
  let n = 0;
  for (const { folder, container, files: held } of apps.values()) {
    if (n > 999) break;
    const from = container === null ? null : systems.get(container);
    add(`apps/${n}`, { kind: 'app', folder, names: from?.names ?? null, image: from?.image ?? null }, held);
    n += 1;
  }
  return { files, sources, notes, left, done };
}

/**
 * Reads the package files over an open connection, as root when the login can be, else as the login
 * user. Returns { files, sources, notes, root }. An aborted signal closes the channel.
 */
export async function collectPackages(conn, server, { signal, seconds = COLLECT_SECONDS, limits = LIMITS } = {}) {
  const access = await detectSudo(conn, server);
  signal?.throwIfAborted();
  const mark = `holdfast-${randomBytes(12).toString('hex')}`;
  // The script stops reading a little before the connection is cut.
  const script = collectScript({ mark, seconds: Math.max(1, seconds - 15), limits });
  const job = await stream(conn, asRoot(access, script, sudoPassword(conn)));
  const stop = () => job.abort();
  signal?.addEventListener('abort', stop, { once: true });
  const timer = setTimeout(stop, seconds * 1000);
  try {
    if (signal?.aborted) stop();
    const chunks = [];
    let size = 0;
    // Base64, the tar headers and the lines between the files, on top of the files themselves.
    const most = limits.bytes * 1.6 + MB;
    job.stdout.on('data', (chunk) => {
      size += chunk.length;
      if (size > most) stop();
      else chunks.push(chunk);
    });
    try {
      await job.exit;
    } catch (error) {
      // Out of time or too much: what is complete is used.
      if (error.kind !== 'aborted') throw failed(error.message);
    }
    signal?.throwIfAborted();
    const read = readParts(Buffer.concat(chunks), mark, limits);
    if (!read.done) read.notes.add(size > most ? 'cut' : 'late');
    if (!read.done && !read.files.length) throw failed('The package lists could not be read from the server.');
    return { ...read, root: access !== 'none' };
  } finally {
    clearTimeout(timer);
    signal?.removeEventListener('abort', stop);
  }
}
