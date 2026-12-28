// Turns the JSON of ssh-audit into findings, one for each kind of problem. The text holds what the
// server sent, so it is not trusted, and nothing is ever thrown.

const MAX_TEXT = 1024 * 1024;
const MAX_ALGORITHMS = 200;
// Only such a name is put into a line for sshd_config.
const NAME = /^[A-Za-z0-9][A-Za-z0-9@._+=/-]{0,100}$/;

const list = (value) => (Array.isArray(value) ? value.slice(0, MAX_ALGORITHMS) : []);
const texts = (value) => list(value).filter((t) => typeof t === 'string').map((t) => t.slice(0, 300));
// No server can offer such a host key yet, and every one would be told about it.
const real = (note) => !/post-quantum/i.test(note);

const apply = (option, names) =>
  `Put into /etc/ssh/sshd_config.d/00-hardening.conf (the leading "-" takes these away from the defaults):
${option} -${names.join(',')}
Keep a second SSH session open while you do this, and test with: sudo sshd -t
Then: sudo systemctl reload ssh    (sshd on RHEL)`;

const KINDS = [
  { field: 'kex', key: 'ssh:kex', option: 'KexAlgorithms', weak: 'Weak SSH key exchange is offered', note: 'SSH key exchange could be stronger', why: 'It sets up the keys of a connection. A weak one can let someone who records it read it.' },
  { field: 'key', key: 'ssh:hostkey', option: 'HostKeyAlgorithms', weak: 'Weak SSH host key types are offered', note: 'SSH host key types could be stronger', why: 'The host key proves it is your server. A weak one can be faked.' },
  { field: 'enc', key: 'ssh:cipher', option: 'Ciphers', weak: 'Weak SSH ciphers are accepted', note: 'SSH ciphers could be stronger', why: 'The cipher hides what is sent. A weak one can be broken.' },
  { field: 'mac', key: 'ssh:mac', option: 'MACs', weak: 'Weak SSH message checks (MACs) are accepted', note: 'SSH message checks (MACs) could be stronger', why: 'They make sure nobody changed the data on the way. A weak one can be fooled.' },
];

function parse(json) {
  try {
    const data = JSON.parse(typeof json === 'string' ? json.slice(0, MAX_TEXT) : '');
    return data && typeof data === 'object' && !Array.isArray(data) ? data : null;
  } catch {
    return null;
  }
}

/** where is what is shown as the place. Returns { findings, broken, banner }. */
export function parseSshAudit(json, { where = '' } = {}) {
  const data = parse(json);
  const findings = [];
  const broken = !data || !Array.isArray(data.kex);
  if (!data) return { findings, broken, banner: '' };
  const add = (key, severity, title, evidence, why, fix, cve = null) =>
    findings.push({
      category: 'ssh',
      severity,
      title,
      where_at: where,
      evidence: evidence.join('\n').slice(0, 4000),
      why,
      fix,
      cve,
      dedupe_key: key,
    });
  const banner = typeof data.banner?.raw === 'string' ? data.banner.raw.slice(0, 200) : '';

  if (typeof data.banner?.protocol === 'string' && data.banner.protocol.startsWith('1.')) {
    add('ssh:protocol', 'high', 'The old SSH protocol 1 is accepted', [banner], 'Protocol 1 is broken: connections can be read and changed.',
      'Update OpenSSH, and remove any "Protocol" line that names 1 from /etc/ssh/sshd_config.\nKeep a second SSH session open while you do this, and test with: sudo sshd -t');
  }

  const terrapin = [];
  for (const kind of KINDS) {
    const failed = [];
    const warned = [];
    const evidence = [];
    for (const entry of list(data[kind.field])) {
      const name = typeof entry?.algorithm === 'string' ? entry.algorithm.slice(0, 100) : '';
      if (!name) continue;
      const fails = texts(entry.notes?.fail);
      const warns = texts(entry.notes?.warn).filter(real);
      if (warns.some((note) => note.includes('CVE-2023-48795'))) terrapin.push(name);
      const others = warns.filter((note) => !note.includes('CVE-2023-48795'));
      if (fails.length) failed.push(name);
      else if (others.length) warned.push(name);
      else continue;
      evidence.push(`${name}: ${[...fails, ...others].join('; ')}`);
    }
    const names = [...failed, ...warned].filter((name) => NAME.test(name));
    if (!evidence.length) continue;
    add(kind.key, failed.length ? 'medium' : 'info', failed.length ? kind.weak : kind.note, evidence, kind.why,
      apply(kind.option, failed.length ? failed.filter((name) => NAME.test(name)) : names));
  }

  if (terrapin.length) {
    add('ssh:terrapin', 'medium', 'Open to the Terrapin attack', terrapin,
      'Someone in the middle can cut messages out of the start of a connection.',
      'Update OpenSSH to 9.6 or a fixed package of your system. Both sides need the update.', 'CVE-2023-48795');
  }

  // ssh-audit 4 lists none itself any more; a list is still read when there is one.
  const cves = list(data.cves).filter((c) => /^CVE-\d{4}-\d{4,7}$/.test(c?.name));
  if (cves.length) {
    add('ssh:cves', 'medium', 'The SSH server version has known holes',
      cves.map((c) => `${c.name}: ${String(c.description ?? '').slice(0, 200)}`),
      'Judged by the version number. Your system may have the fix already without a new number.',
      'Install the updates of your system: sudo apt-get update && sudo apt-get upgrade', cves[0].name);
  }
  return { findings, broken, banner };
}
