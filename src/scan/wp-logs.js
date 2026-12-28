// The access logs of the last days. awk counts them on the server, so no log line leaves it: only the
// address, the number of "not found" answers, the PHP files in uploads that answered, and the times.
import { BlockList, isIP } from 'node:net';

export const LOG_DAYS = 7;
export const LOG_BYTES = 1024 ** 3;
const MANY = 1000;
const MAX_PATHS = 10;
const MAX_ADDRESSES = 10;

// The addresses of Cloudflare, from https://www.cloudflare.com/ips/.
const CLOUDFLARE = [
  '173.245.48.0/20',
  '103.21.244.0/22',
  '103.22.200.0/22',
  '103.31.4.0/22',
  '141.101.64.0/18',
  '108.162.192.0/18',
  '190.93.240.0/20',
  '188.114.96.0/20',
  '197.234.240.0/22',
  '198.41.128.0/17',
  '162.158.0.0/15',
  '104.16.0.0/13',
  '104.24.0.0/14',
  '172.64.0.0/13',
  '131.0.72.0/22',
  '2400:cb00::/32',
  '2606:4700::/32',
  '2803:f800::/32',
  '2405:b500::/32',
  '2405:8100::/32',
  '2a06:98c0::/29',
  '2c0f:f248::/32',
];
const cloudflare = new BlockList();
for (const range of CLOUDFLARE) {
  const [address, bits] = range.split('/');
  cloudflare.addSubnet(address, Number(bits), address.includes(':') ? 'ipv6' : 'ipv4');
}
const plain = (ip) => String(ip).toLowerCase().replace(/^::ffff:(?=\d+\.)/, '');
export const isCloudflare = (ip) => Boolean(isIP(plain(ip))) && cloudflare.check(plain(ip), isIP(plain(ip)) === 6 ? 'ipv6' : 'ipv4');

// The combined format of nginx and Apache, also with a host name before it or more fields after it.
// HF_DIRS: the addresses of the uploads folders, one per line. HF_CUTOFF: the first day, yyyymmdd.
export const LOG_AWK = String.raw`function isip(x) { return x ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/ || (x ~ /^[0-9A-Fa-f:.]+$/ && x ~ /:.*:/) }
function hex(c) { return index("0123456789abcdef", c) - 1 }
function decode(s,    out, i, h) {
  while ((i = index(s, "%")) > 0) {
    h = tolower(substr(s, i + 1, 2))
    if (h ~ /^[0-9a-f][0-9a-f]$/) { out = out substr(s, 1, i - 1) sprintf("%c", hex(substr(h, 1, 1)) * 16 + hex(substr(h, 2, 1))); s = substr(s, i + 3) }
    else { out = out substr(s, 1, i); s = substr(s, i + 1) }
  }
  return out s
}
BEGIN {
  nd = split(ENVIRON["HF_DIRS"], dirs, "\n"); cutoff = ENVIRON["HF_CUTOFF"] + 0
  split("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec", names, " ")
  for (i = 1; i <= 12; i++) month[names[i]] = i
}
{
  bytes += length($0) + 1
  if ($0 == "") next
  lines++
  if (!match($0, /\[[0-9][0-9]\/[A-Z][a-z][a-z]\/[0-9][0-9][0-9][0-9]:[0-9][0-9]:[0-9][0-9]:[0-9][0-9] [-+][0-9][0-9][0-9][0-9]\] "/)) next
  t = substr($0, RSTART + 1, 26); rest = substr($0, RSTART + RLENGTH)
  nh = split(substr($0, 1, RSTART - 1), h, " ")
  ip = h[1]
  if (nh > 1 && h[1] ~ /:[0-9]+$/ && isip(h[2])) ip = h[2]
  if (!isip(ip)) next
  # The quote that ends the request. One with a backslash before it belongs to the request.
  from = 1; q = 0
  while (match(substr(rest, from), /" [0-9][0-9][0-9] /)) {
    at = from + RSTART - 1
    if (at > 1 && substr(rest, at - 1, 1) == "\\") { from = at + 1; continue }
    q = at; break
  }
  if (!q) next
  parsed++
  day = substr(t, 8, 4) * 10000 + month[substr(t, 4, 3)] * 100 + substr(t, 1, 2)
  if (day < cutoff) next
  status = substr(rest, q + 2, 3)
  stamp = day substr(t, 13, 2) substr(t, 16, 2) substr(t, 19, 2)
  if (status == "404") {
    if (!(ip in missing)) { if (addresses >= 100000) next; addresses++ }
    missing[ip]++
    if (!(ip in first) || stamp < first[ip]) { first[ip] = stamp; firstat[ip] = t }
    if (!(ip in last) || stamp > last[ip]) { last[ip] = stamp; lastat[ip] = t }
  } else if (status == "200") {
    split(substr(rest, 1, q - 1), r, " ")
    uri = r[2]; sub(/[?#].*/, "", uri); uri = decode(uri); gsub(/\/\/+/, "/", uri)
    low = tolower(uri)
    for (i = 1; i <= nd; i++) {
      if (dirs[i] == "" || !(at = index(low, tolower(dirs[i])))) continue
      if (substr(low, at + length(dirs[i])) !~ /\.(php[3-8]?|phtml|phar|pht)(\/|$)/) continue
      gsub(/[^A-Za-z0-9._~\/ ()+@=,-]/, "?", uri); uri = substr(uri, 1, 200)
      k = ip "\t" uri
      if (!(k in hit)) { if (pairs >= 500) break; pairs++; hfirst[k] = stamp; hfirstat[k] = t; hlast[k] = stamp; hlastat[k] = t }
      hit[k]++
      if (stamp < hfirst[k]) { hfirst[k] = stamp; hfirstat[k] = t }
      if (stamp > hlast[k]) { hlast[k] = stamp; hlastat[k] = t }
      break
    }
  }
}
END {
  printf "N %d %d %d\n", lines, parsed, bytes
  for (ip in missing) if (missing[ip] > ${MANY} && shown++ < 50) printf "F\t%s\t%d\t%s\t%s\n", ip, missing[ip], firstat[ip], lastat[ip]
  for (k in hit) { split(k, p, "\t"); printf "H\t%s\t%d\t%s\t%s\t%s\n", p[1], hit[k], hfirstat[k], hlastat[k], p[2] }
}`;

/** The file a log belongs to, without what rotation adds to its name. */
export const logBase = (file) => file.replace(/([.-]\d+)*(\.(gz|bz2|xz|zip))?$/, '');

/** The first day that is still read, as a number such as 20261221. */
export const cutoffDay = (now = Date.now()) => Number(new Date(now - LOG_DAYS * 86_400_000).toISOString().slice(0, 10).replaceAll('-', ''));

/** The counts of one log as LOG_AWK printed them. */
export function parseCounts(text) {
  const out = { lines: 0, parsed: 0, missing: [], hits: [] };
  for (const line of String(text).split('\n')) {
    const count = /^N (\d+) (\d+) \d+$/.exec(line);
    if (count) [out.lines, out.parsed] = [Number(count[1]), Number(count[2])];
    const [kind, ip, number, first, last, ...rest] = line.split('\t');
    if ((kind !== 'F' && kind !== 'H') || !isIP(plain(ip))) continue;
    const entry = { ip: plain(ip), count: Number(number), first, last };
    if (kind === 'F') out.missing.push(entry);
    else out.hits.push({ ...entry, path: rest.join(' ') });
  }
  return out;
}

const OWN = 'This is the address of Holdfast itself';
const CF_HINT =
  'This is an address of Cloudflare: the log does not show the real visitor. In nginx, set "set_real_ip_from" for the Cloudflare ranges and "real_ip_header CF-Connecting-IP".';

const span = (entry) => `${entry.first} to ${entry.last}`;

/** The part of a request path under an uploads folder: "2026/01/a.php" of "/wp-content/uploads/2026/01/a.php/b". */
function underUploads(requestPath, dirs) {
  const low = requestPath.toLowerCase();
  for (const dir of dirs) {
    const at = low.indexOf(dir.toLowerCase());
    if (at < 0) continue;
    const rest = requestPath.slice(at + dir.length);
    return rest.replace(/(\.(php[3-8]?|phtml|phar|pht))\/.*$/i, '$1');
  }
  return null;
}

/**
 * The findings of all logs. logs: [{ file, sites, dirs, counts }], where sites are
 * { folder, files, harmless, complete } with the paths under the uploads folder. own is the address
 * Holdfast logged in from.
 */
export function logFindings(logs, own) {
  const mine = plain(own);
  const out = [];
  const missing = new Map();
  const hits = new Map();
  for (const { file, sites, dirs, counts } of logs) {
    const only = sites.length === 1 ? sites[0].folder : file;
    for (const entry of counts.missing) {
      const key = `${only}:${entry.ip}`;
      const known = missing.get(key);
      if (!known || known.count < entry.count) missing.set(key, { ...entry, file, where: only });
    }
    for (const entry of counts.hits) {
      const rel = underUploads(entry.path, dirs);
      if (rel === null || sites.some((site) => site.harmless.has(rel))) continue;
      const site = sites.find((s) => s.files.has(rel)) ?? (sites.length === 1 ? sites[0] : null);
      const where = site?.folder ?? file;
      const key = `${where}:${entry.path}`;
      if (!hits.has(key)) {
        let now = 'Whether the file is still there is not known.';
        if (site?.files.has(rel)) now = 'The file is there now.';
        else if (site?.complete) now = 'It answered then and is gone now.';
        hits.set(key, { where, path: entry.path, now, file, from: [] });
      }
      hits.get(key).from.push(entry);
    }
  }
  const shown = new Map();
  for (const { where, path, now, file, from } of hits.values()) {
    shown.set(where, (shown.get(where) ?? 0) + 1);
    if (shown.get(where) > MAX_PATHS) continue;
    const ours = from.every((entry) => entry.ip === mine);
    const lines = from
      .slice(0, MAX_ADDRESSES)
      .map((e) => `${e.ip}: ${e.count} answer${e.count === 1 ? '' : 's'} 200, ${span(e)}${e.ip === mine ? ` (${OWN})` : ''}`);
    const hint = from.some((e) => isCloudflare(e.ip)) ? [CF_HINT] : [];
    out.push({
      category: ours ? 'wordpress' : 'compromise',
      severity: ours ? 'info' : 'critical',
      title: ours ? OWN : 'A PHP file in uploads answered a request',
      where_at: `${where}: ${path}`,
      evidence: [`Log: ${file}`, `Path: ${path}`, now, ...lines, ...hint].join('\n'),
      why: ours ? 'The request came from this check.' : 'Somebody called PHP in the uploads folder and the server answered. This is how a back door is used.',
      fix: 'Treat the site as broken into: keep a copy of the logs, look what else this address did, update everything, change all passwords and the keys in wp-config.php, and restore a backup from before the first call if in doubt.',
      dedupe_key: `wp:ran:${where}:${path}`,
    });
  }
  for (const { ip, count, file, where, first, last } of missing.values()) {
    const ours = ip === mine;
    out.push({
      category: 'wordpress',
      severity: ours ? 'info' : 'medium',
      title: ours ? OWN : 'One address asked for many pages that do not exist',
      where_at: `${where}: ${ip}`,
      evidence: [`Log: ${file}`, `${ip}: ${count} answers 404, ${span({ first, last })}`, ...(isCloudflare(ip) ? [CF_HINT] : [])].join('\n'),
      why: ours ? 'The requests came from a check.' : 'Somebody is trying many addresses to find a weak point. This alone is no break-in.',
      fix: ours ? 'Nothing to do.' : 'Block the address in the firewall, or let fail2ban block addresses with many such answers.',
      dedupe_key: `wp:404:${where}:${ip}`,
    });
  }
  return out;
}
