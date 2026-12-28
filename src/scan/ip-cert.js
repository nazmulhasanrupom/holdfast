// A certificate is made for names. When an IP address was checked, "another name" says nothing about
// the site: it is information only, with the names to check instead.
import { isIP } from 'node:net';

const MAX_DOMAINS = 5;
const DOMAIN = /^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}$/i;
const NAME_PROBLEM = /(certificate|ssl|hostname).{0,80}(mismatch|does not match|another name|wrong host)|mismatched[- ]ssl/i;

/** Up to five domains of the names of a certificate. A wildcard gives its base domain. */
export function domainsOf(names) {
  const found = new Set();
  for (const name of names) {
    const domain = String(name).trim().replace(/^DNS:/i, '').replace(/^\*\./, '').toLowerCase();
    if (domain.length <= 253 && DOMAIN.test(domain)) found.add(domain);
    if (found.size >= MAX_DOMAINS) break;
  }
  return [...found];
}

/** finding as it is told for a check of an IP address. */
export function forIp(finding, names = []) {
  const domains = domainsOf(names);
  return {
    ...finding,
    category: 'certificate',
    severity: 'info',
    title: 'The certificate is for another name',
    why: 'You checked an IP address, and a certificate is made for names, so this says nothing about the site.',
    fix: domains.length
      ? `Check the domain instead: ${domains.join(', ')}. Add it as a website under Security check.`
      : 'Check the site by its domain name instead, as a website under Security check.',
    dedupe_key: 'certificate:name',
  };
}

/** A finding of any tool: a certificate name problem of a check of an IP address becomes information. */
export function ipFinding(finding, host) {
  if (!isIP(host) || finding.severity === 'info') return finding;
  return NAME_PROBLEM.test(`${finding.title} ${finding.dedupe_key}`) || finding.dedupe_key === 'certificate:name'
    ? forIp(finding)
    : finding;
}
