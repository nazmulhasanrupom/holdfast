// Runs Lynis on a server over SSH. Its package is sent into a temporary folder, everything it writes
// stays in that folder, and the folder is always removed. Nothing else on the server is changed.
import { createHash, randomBytes } from 'node:crypto';
import { asRoot, detectSudo, stream, sudoPassword } from '../ssh.js';

/** Lynis 3.1.7 from downloads.cisofy.com. The same hash as in scanner/Dockerfile. */
export const LYNIS_SHA256 = 'b5314a07fd85fa3ffc7da57b508f0108ec3280d84e4af823f805d95cbbc2428c';

/**
 * Every Lynis test that is left out, and why: it changes something on the server, or it asks something
 * over the network. This is the only place that decides it.
 */
export const SKIPPED_TESTS = {
  // Package managers: these refresh package lists, write caches or take the package lock.
  'PKGS-7312': 'checkupdates downloads the package database',
  'PKGS-7322': 'arch-audit asks a server on the internet',
  'PKGS-7328': 'zypper may refresh its repositories',
  'PKGS-7330': 'zypper may refresh its repositories',
  'PKGS-7350': 'dnf may download metadata and writes its cache and log',
  'PKGS-7352': 'dnf may download metadata and writes its cache and log',
  'PKGS-7354': 'dnf may download metadata and writes its cache and log',
  'PKGS-7381': 'pkg audit downloads the list of vulnerable packages',
  'PKGS-7383': 'yum may download metadata and writes its cache',
  'PKGS-7386': 'yum may download metadata and writes its cache',
  'PKGS-7387': 'loads yum, which writes its cache',
  'PKGS-7390': 'apt-get check takes the package lock and can rebuild the apt cache',
  'PKGS-7392': 'runs apt-get update',
  'PKGS-7393': 'glsa-check asks a server on the internet',
  'PKGS-7394': 'apt-show-versions writes its cache',
  'PKGS-7395': 'runs apk update',
  'PKGS-7398': 'only says whether the tests above found an audit tool',
  // Network queries.
  'NAME-4210': 'sends a DNS query',
  'NETW-2704': 'sends DNS queries to the name servers',
  'NETW-2705': 'judges the result of the name server queries',
  'NETW-2706': 'asks systemd-resolved, which may start it',
  'STRG-1902': 'calls rpcbind, which may start it',
  'STRG-1904': 'calls rpcbind, which may start it',
  'STRG-1906': 'calls rpcbind, which may start it',
  'STRG-1930': 'asks the NFS server for its exports',
  'TIME-3106': 'timedatectl starts the time service of systemd',
  'TIME-3112': 'asks the time daemon over the network',
  'TIME-3116': 'asks the time daemon over the network',
  'TIME-3120': 'asks the time daemon over the network',
  'TIME-3124': 'asks the time daemon over the network',
  'TIME-3128': 'asks the time daemon over the network',
  'TIME-3132': 'asks the time daemon over the network',
  'TIME-3136': 'asks the time daemon over the network',
  // Logins and databases.
  'DBS-1816': 'tries to log in to MySQL without a password',
  'KRB-1000': 'opens and locks the Kerberos database',
  'KRB-1010': 'opens and locks the Kerberos database',
  'KRB-1020': 'opens and locks the Kerberos database',
  'KRB-1050': 'opens and locks the Kerberos database',
};

export const LYNIS_SECONDS = 8 * 60;
const MAX_REPORT = 4 * 1024 * 1024;
const MAX_OUTPUT = MAX_REPORT + 64 * 1024;
// The way there, the unpacking and the report, on top of the time of Lynis.
const EXTRA_MS = 60_000;

const WRONG_PACKAGE = 'The Lynis package from the scanner is not the expected one. It was not used.';
const EXITS = {
  90: 'No temporary folder could be made in /var/tmp on the server.',
  91: 'No temporary folder could be made in /var/tmp on the server.',
  92: 'Lynis could not be unpacked on the server. It needs tar, gzip and base64, and space in /var/tmp.',
  93: 'Lynis could not be told to stay in its temporary folder, so it was not started.',
};

const failed = (message) => Object.assign(new Error(message), { expose: true });

/** Refuses anything but the package this code was written for. */
export function checkPackage(data) {
  if (createHash('sha256').update(data).digest('hex') !== LYNIS_SHA256) throw failed(WRONG_PACKAGE);
  return data;
}

/**
 * The shell of one run. It holds no value from outside. It reads the package from stdin as `length`
 * characters of base64. While Lynis runs it writes a dot each second: once nobody reads them any
 * more, the run is stopped and the folder removed.
 */
export function remoteScript({ length, mark, seconds }) {
  const profile = [
    'skip-upgrade-test=yes',
    'upload=no',
    'skip-plugins=yes',
    ...Object.keys(SKIPPED_TESTS).map((id) => `skip-test=${id}`),
  ];
  return `umask 077
D=$(mktemp -d /var/tmp/holdfast-check.XXXXXXXXXX) || exit 90
P=''
stop() {
  [ -n "$P" ] || return 0
  kill -TERM -"$P" 2>/dev/null || kill -TERM "$P" 2>/dev/null
  n=0
  while kill -0 -"$P" 2>/dev/null && [ "$n" -lt 3 ]; do sleep 1; n=$((n + 1)); done
  kill -KILL -"$P" 2>/dev/null
  P=''
}
trap 'trap "" HUP INT TERM PIPE; stop; cd /; rm -rf "$D"' EXIT
trap 'exit 1' HUP INT TERM PIPE
cd "$D" && mkdir lynis tmp || exit 91
head -c ${Number(length)} >lynis.b64 && base64 -d lynis.b64 >lynis.tgz || exit 92
exec </dev/null
tar -xzf lynis.tgz -C lynis --strip-components=1 && rm -f lynis.b64 lynis.tgz || exit 92
# Lynis only runs files that belong to whoever runs it and that nobody else can write.
chown -R "$(id -u):$(id -g)" lynis && find lynis -type d -exec chmod 700 {} + && find lynis -type f -exec chmod 600 {} + || exit 92
# Its temporary files and its pid file would go to /tmp and /var/run.
sed -i "s|/tmp/lynis|$D/tmp/lynis|g" lynis/include/functions
sed -i "s|/var/run/lynis\\.pid|$D/lynis.pid|g" lynis/lynis
grep -qF "mktemp $D/tmp/lynis" lynis/include/functions && grep -qF "$D/lynis.pid" lynis/lynis || exit 93
if grep -qF /var/run/lynis.pid lynis/lynis; then exit 93; fi
printf '%s\\n' ${profile.map((line) => `'${line}'`).join(' ')} >lynis/custom.prf || exit 92
# Keeps apt-cache from writing its cache files.
printf '%s\\n' 'Dir::Cache::pkgcache "";' 'Dir::Cache::srcpkgcache "";' >apt.conf || exit 92
N=''
command -v nice >/dev/null 2>&1 && N='nice -n 19'
ionice -c 3 true >/dev/null 2>&1 && N="$N ionice -c 3"
S=''
command -v setsid >/dev/null 2>&1 && S=setsid
cd lynis || exit 91
HOME="$D" TMPDIR="$D/tmp" APT_CONFIG="$D/apt.conf" $S $N /bin/sh ./lynis audit system --usecwd --quick --no-colors --quiet --no-plugins --plugindir "$D/lynis/plugins" --logfile "$D/lynis.log" --report-file "$D/report.dat" </dev/null >"$D/out.txt" 2>&1 &
P=$!
T=0
L=0
C=0
while kill -0 "$P" 2>/dev/null; do
  if [ "$T" -ge ${Number(seconds)} ]; then L=1; stop; break; fi
  printf . || exit 1
  sleep 1
  T=$((T + 1))
done
if [ "$L" = 0 ]; then wait "$P"; C=$?; kill -KILL -"$P" 2>/dev/null; P=''; fi
printf '\\n${mark} report %s %s\\n' "$C" "$L"
head -c ${MAX_REPORT} "$D/report.dat" 2>/dev/null
printf '\\n${mark} end\\n'
`;
}

/**
 * Runs Lynis on an open connection, as root when the login can be, else as the login user.
 * Returns { report, late, root }. An aborted signal closes the channel, which stops the run.
 */
export async function runLynis(conn, server, data, { signal, seconds = LYNIS_SECONDS } = {}) {
  checkPackage(data);
  const access = await detectSudo(conn, server);
  signal?.throwIfAborted();
  const packed = data.toString('base64');
  const mark = `holdfast-${randomBytes(12).toString('hex')}`;
  const script = remoteScript({ length: packed.length, mark, seconds });
  const job = await stream(conn, asRoot(access, script, sudoPassword(conn), packed));
  const stop = () => job.abort();
  signal?.addEventListener('abort', stop, { once: true });
  const timer = setTimeout(stop, seconds * 1000 + EXTRA_MS);
  try {
    if (signal?.aborted) stop();
    const chunks = [];
    let size = 0;
    job.stdout.on('data', (chunk) => {
      size += chunk.length;
      if (size > MAX_OUTPUT) stop();
      else chunks.push(chunk);
    });
    let code;
    try {
      ({ code } = await job.exit);
    } catch (error) {
      signal?.throwIfAborted();
      throw failed(error.kind === 'aborted' ? 'Lynis did not finish in time and was stopped.' : error.message);
    }
    const output = Buffer.concat(chunks).toString('utf8');
    const head = new RegExp(`\\n${mark} report (\\d+) ([01])\\n`).exec(output);
    const end = output.lastIndexOf(`\n${mark} end\n`);
    if (!head || end < 0) throw failed(EXITS[code] ?? 'Lynis could not be run on the server.');
    return { report: output.slice(head.index + head[0].length, end), late: head[2] === '1', root: access !== 'none' };
  } finally {
    clearTimeout(timer);
    signal?.removeEventListener('abort', stop);
  }
}
