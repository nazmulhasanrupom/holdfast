// Scope lock: what may be checked, and the one address a check may connect to.
import { lookup as dnsLookup } from 'node:dns/promises';
import { BlockList, isIP } from 'node:net';

/** An error whose message is safe and plain enough to show to the admin. */
export class ScopeError extends Error {
  constructor(message) {
    super(message);
    this.name = 'ScopeError';
  }
}

const NOT_A_TARGET = 'Enter a web address such as https://example.com, or a host name.';
const BLOCKED = 'That address is reserved and cannot be checked.';
const PRIVATE = 'That name points to a private address. Add it as a server to check it.';
const HOST_NAME = /^(?!-)[a-z0-9_-]{1,63}(\.(?!-)[a-z0-9_-]{1,63})*$/;

function blockList(ipv4, ipv6) {
  const list = new BlockList();
  for (const [address, bits] of ipv4) list.addSubnet(address, bits, 'ipv4');
  for (const [address, bits] of ipv6) list.addSubnet(address, bits, 'ipv6');
  return list;
}

// Never checked: cloud metadata, link-local, multicast, "this network" and reserved addresses.
const NEVER = blockList(
  [
    ['0.0.0.0', 8],
    ['169.254.0.0', 16],
    ['100.100.100.200', 32],
    ['168.63.129.16', 32],
    ['192.0.0.192', 32],
    ['224.0.0.0', 4],
    ['240.0.0.0', 4],
  ],
  [
    ['::', 128],
    ['fe80::', 10],
    ['ff00::', 8],
    ['fd00:ec2::', 32],
    ['fd20:ce::254', 128],
  ],
);

// Only for a server the admin added.
const INSIDE = blockList(
  [
    ['127.0.0.0', 8],
    ['10.0.0.0', 8],
    ['172.16.0.0', 12],
    ['192.168.0.0', 16],
    ['100.64.0.0', 10],
    ['192.0.0.0', 24],
    ['198.18.0.0', 15],
  ],
  [
    ['::1', 128],
    ['fc00::', 7],
    ['fec0::', 10],
    ['64:ff9b:1::', 48],
  ],
);

const bare = (host) => String(host).replace(/^\[(.*)\]$/, '$1');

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
  // :: and ::1 are addresses of their own.
  if (zero(0, 6) && (groups[6] !== 0 || groups[7] > 1)) return dotted(groups[6], groups[7]);
  return null;
}

/** True when this address must not be connected to. Anything that is not an IP address is blocked. */
export function isBlockedAddress(ip, { allowPrivate = false } = {}) {
  const address = String(ip).split('%')[0];
  const family = isIP(address);
  if (!family) return true;
  if (family === 6) {
    const inner = embeddedIpv4(address);
    if (inner) return isBlockedAddress(inner, { allowPrivate });
  }
  const type = `ipv${family}`;
  return NEVER.check(address, type) || (!allowPrivate && INSIDE.check(address, type));
}

/**
 * Reads what the admin typed: an http or https address, or a bare host name.
 * Returns { scheme, host, port, url }. The path is dropped: a check is of the whole site.
 */
export function parseTarget(text) {
  if (typeof text !== 'string' || !text || text.length > 2000 || /[\s\p{C}\\]/u.test(text)) {
    throw new ScopeError(NOT_A_TARGET);
  }
  const scheme = /^([a-z][a-z0-9+.-]*):\/\//i.exec(text)?.[1].toLowerCase();
  if (scheme && scheme !== 'http' && scheme !== 'https') throw new ScopeError('Only http and https addresses can be checked.');
  const rest = scheme ? text.slice(scheme.length + 3) : text;
  const authority = rest.split(/[/?#]/)[0];
  if (authority.includes('@')) throw new ScopeError('Remove the user name and password from the address.');
  if (!authority || authority.startsWith('-') || /[%*]/.test(authority)) throw new ScopeError(NOT_A_TARGET);
  // A bare name has nothing after it: no path, no port, and so no network range.
  if (!scheme && (authority !== rest || (rest.includes(':') && isIP(bare(rest)) !== 6))) throw new ScopeError(NOT_A_TARGET);
  let url;
  try {
    url = new URL(scheme ? text : `https://${isIP(text) === 6 ? `[${text}]` : text}`);
  } catch {
    throw new ScopeError(NOT_A_TARGET);
  }
  const host = bare(url.hostname).replace(/\.$/, '');
  if (!isIP(host) && (host.length > 253 || !HOST_NAME.test(host))) throw new ScopeError(NOT_A_TARGET);
  if (isIP(host) && /^\/\d{1,3}$/.test(url.pathname)) throw new ScopeError('Enter one host, not a network range.');
  const protocol = url.protocol.slice(0, -1);
  const port = url.port ? Number(url.port) : protocol === 'https' ? 443 : 80;
  if (port === 0) throw new ScopeError(NOT_A_TARGET);
  return { scheme: protocol, host, port, url: url.origin };
}

/**
 * Looks the name up once and returns the address the whole check is pinned to.
 * One blocked address among several refuses the name. allowPrivate is for added servers only.
 */
export async function resolveTarget(host, { allowPrivate = false, lookup = dnsLookup } = {}) {
  const name = bare(host);
  if (!name || name.startsWith('-')) throw new ScopeError(NOT_A_TARGET);
  let addresses;
  if (isIP(name)) {
    addresses = [{ address: name, family: isIP(name) }];
  } else {
    try {
      addresses = await lookup(name, { all: true, verbatim: true });
    } catch {
      addresses = [];
    }
  }
  if (!addresses.length) throw new ScopeError('That name could not be found.');
  for (const { address } of addresses) {
    if (!isBlockedAddress(address, { allowPrivate })) continue;
    throw new ScopeError(isBlockedAddress(address, { allowPrivate: true }) ? BLOCKED : PRIVATE);
  }
  // IPv4 first: a container often has no IPv6 route.
  return (addresses.find((a) => isIP(a.address) === 4) ?? addresses[0]).address;
}

/** True when an address, full or relative, stays on the target's host. */
export function sameHost(url, target) {
  const host = bare(target.host).toLowerCase();
  let next;
  try {
    next = new URL(url, `${target.scheme ?? 'https'}://${isIP(host) === 6 ? `[${host}]` : host}/`);
  } catch {
    return false;
  }
  if (next.protocol !== 'http:' && next.protocol !== 'https:') return false;
  if (next.username || next.password) return false;
  return bare(next.hostname).replace(/\.$/, '') === host.replace(/\.$/, '');
}
