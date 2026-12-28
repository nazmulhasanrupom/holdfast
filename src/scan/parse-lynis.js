// Turns the report file of Lynis into findings, one for each test that said something. The text comes
// from the server, so it is not trusted, and nothing is ever thrown.

const MAX_TEXT = 4 * 1024 * 1024;
const MAX_LINES = 50_000;
const MAX_TESTS = 300;
const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];

const REDIS_CONFIG = 'the Redis config file (often /etc/redis/redis.conf)';
// A whole, plain path of a .conf file: it is shown in a command, so nothing else is taken.
const CONF_PATH = /(?:^|[\s:;=,|'"(])(\/(?:[A-Za-z0-9._-]{1,80}\/){1,8}[A-Za-z0-9._-]{1,80}\.conf)(?=$|[\s:;,|'")])/;

/** The Redis config file that the given texts name, or null. */
export function redisConfig(texts) {
  for (const text of texts) {
    const path = CONF_PATH.exec(String(text))?.[1];
    if (path && !path.includes('/..')) return path;
  }
  return null;
}

const APT = (name) => `sudo apt-get install ${name}    (on RHEL and similar: dnf)`;
const AUTO_UPDATES = 'Debian and Ubuntu:\nsudo apt-get install unattended-upgrades\nsudo dpkg-reconfigure -plow unattended-upgrades\nRHEL and similar: sudo dnf install dnf-automatic, then enable dnf-automatic.timer.';
const FIREWALL = 'Allow SSH first, or you lock yourself out:\nsudo ufw allow OpenSSH\nsudo ufw allow 80,443/tcp\nsudo ufw enable\nA firewall of your provider in front of the server is also fine; Lynis cannot see that one.';

// The tests that matter most, in plain words: severity, title, why, fix. The rest keeps the words of
// Lynis, as info when it is a suggestion and as medium when it is a warning.
const TESTS = {
  'AUTH-9204': ['high', 'An account besides root has full rights', 'It is user number 0, so it can do everything. Attackers add such accounts to get back in.', 'Find them: awk -F: \'$3 == 0\' /etc/passwd\nGive the account its own user number, or remove it if you did not make it.'],
  'AUTH-9208': ['medium', 'Two accounts share one user number', 'They can read and change each other\'s files.', 'Give each account its own number with usermod -u.'],
  'AUTH-9216': ['low', 'The group files are not consistent', 'Broken entries can give wrong rights.', 'Run sudo grpck and correct what it names.'],
  'AUTH-9228': ['low', 'The password files are not consistent', 'Broken entries can give wrong rights.', 'Run sudo pwck and correct what it names.'],
  'AUTH-9262': ['low', 'Weak passwords are not refused', 'Nothing stops a user from picking a password that is easy to guess.', APT('libpam-pwquality')],
  'AUTH-9282': ['info', 'Some accounts have passwords that never expire', 'A leaked password stays good for ever.', 'sudo chage -E YYYY-MM-DD <user> for accounts that are only needed for a time.'],
  'AUTH-9283': ['high', 'An account has no password', 'Anyone who reaches a login can use it.', 'sudo passwd -l <user>    (locks it)'],
  'AUTH-9286': ['info', 'No age limit for passwords', 'A leaked password stays good for a long time.', 'Set PASS_MIN_DAYS and PASS_MAX_DAYS in /etc/login.defs.'],
  'AUTH-9328': ['info', 'New files can be read by other users', 'The default umask is open.', 'Set UMASK 027 in /etc/login.defs.'],
  'BANN-7126': ['info', 'No legal notice at the login', 'In some countries it helps in court.', 'Write a short notice to /etc/issue.'],
  'BANN-7130': ['info', 'No legal notice for network logins', 'In some countries it helps in court.', 'Write a short notice to /etc/issue.net.'],
  'BOOT-5122': ['info', 'The boot menu has no password', 'Someone at the console can change how the server starts.', 'Set a GRUB password if others can reach the console.'],
  'BOOT-5184': ['high', 'A startup script can be changed by everyone', 'Any user could put commands in it that run as root.', 'sudo chmod o-w <file> for each file named in the evidence.'],
  'BOOT-5264': ['info', 'Services could be boxed in more', 'A hacked service can reach more than it needs.', 'systemd-analyze security <service> shows what can be tightened.'],
  'DBS-1820': ['high', 'MongoDB does not ask for a login', 'Anyone who reaches it can read and change the data.', 'In /etc/mongod.conf set security.authorization: enabled, after making an admin user. Then restart MongoDB.'],
  'DBS-1828': ['medium', 'PostgreSQL settings can be read by everyone', 'They can hold passwords and show how to get in.', 'sudo chmod 600 <file> for each file named in the evidence.'],
  'DBS-1882': ['medium', 'Redis settings can be read by everyone', 'They can hold the Redis password.', (file) => (file ? `sudo chmod 640 ${file}` : `Take the rights of other users away from ${REDIS_CONFIG}: sudo chmod 640 <that file>`)],
  'DBS-1884': ['medium', 'Redis does not ask for a password', 'Any program on the server, or a tricked website, can read and change the data.', (file) => `Set requirepass <long password> in ${file ?? REDIS_CONFIG}, keep bind 127.0.0.1, then restart Redis.`],
  'DEB-0810': ['info', 'apt-listbugs is not installed', 'It warns about serious bugs before an upgrade.', APT('apt-listbugs')],
  'DEB-0880': ['low', 'Nothing blocks repeated wrong logins', 'Passwords can be guessed without limit.', 'sudo apt-get install fail2ban    (on RHEL: dnf install fail2ban)\nThen enable its sshd jail.'],
  'FILE-6310': ['info', 'Everything is on one disk partition', 'A full /tmp, /var or /home can stop the whole server.', 'For a new server: give /tmp, /var and /home their own partition. Not worth changing on a running one.'],
  'FILE-7524': ['low', 'Some system files are open to more users than needed', 'Other users can read settings they do not need.', 'Run sudo lynis audit system on the server to see which files, then chmod them.'],
  'FINT-4350': ['info', 'Nothing watches important files for changes', 'A change by an intruder goes unnoticed.', APT('aide')],
  'FIRE-4512': ['medium', 'The firewall has no rules', 'Every service that listens can be reached.', FIREWALL],
  'FIRE-4590': ['medium', 'No firewall is active', 'Every service that listens can be reached, also those meant for this server only.', FIREWALL],
  'HRDN-7222': ['low', 'Every user can use the compiler', 'An intruder can build attack programs on the server.', 'Remove the compiler if it is not needed, or: sudo chmod o-rx /usr/bin/gcc*'],
  'HRDN-7230': ['info', 'No malware scanner', 'Malicious files are not found on their own.', APT('rkhunter')],
  'HTTP-6640': ['info', 'Apache has no protection against request floods', 'Many requests at once can stop the site.', APT('libapache2-mod-evasive')],
  'HTTP-6643': ['info', 'No web application firewall in Apache', 'Common attacks on the site are not filtered.', APT('libapache2-mod-security2')],
  'KRNL-5788': ['info', 'The installed kernel was not found', 'Lynis could not tell whether the kernel is up to date.', 'Normal in containers. Else check that /boot holds the kernel.'],
  'KRNL-5820': ['low', 'Crashed programs can write their memory to disk', 'Such a file can hold passwords and keys.', 'Add to /etc/security/limits.conf:\n* hard core 0\nAnd set fs.suid_dumpable = 0.'],
  'KRNL-5830': ['medium', 'The server needs a restart to finish an update', 'The running kernel is older than the installed one, so its fixes are not active.', 'Plan a restart: sudo reboot'],
  'KRNL-6000': ['low', 'Some kernel settings could be stricter', 'They make a few network and local attacks easier.', null],
  'LOGG-2130': ['low', 'No system log service was found', 'Without logs you cannot see what happened.', 'Check that journald or rsyslog runs: systemctl status systemd-journald rsyslog'],
  'LOGG-2138': ['info', 'Kernel messages are not logged by klogd', 'Normal where journald does this.', 'Check journalctl -k. If it shows messages, nothing is needed.'],
  'LOGG-2154': ['info', 'Logs are kept only on this server', 'An intruder can delete them.', 'Send logs to a second server, for example with rsyslog.'],
  'LOGG-2190': ['info', 'Deleted files are still in use', 'Old versions of programs may still run after an update.', 'Restart the services named in the evidence.'],
  'NAME-4028': ['info', 'No domain name is set for this server', 'Some programs expect one.', 'Set a full host name in /etc/hosts.'],
  'NETW-3015': ['medium', 'A network card listens to all traffic', 'It can be a sign that someone records the network.', 'Check which program uses it: sudo ss -0 -p. Stop it if you did not start it.'],
  'NETW-3200': ['info', 'Rare network protocols can be loaded', 'Holes in code nobody uses still count.', 'In /etc/modprobe.d/blacklist-rare.conf, one line each:\ninstall dccp /bin/true\ninstall sctp /bin/true\ninstall rds /bin/true\ninstall tipc /bin/true'],
  'PHP-2320': ['info', 'PHP allows risky functions', 'A hole in a site can lead to commands on the server.', 'In php.ini list what the sites do not need in disable_functions.'],
  'PHP-2372': ['low', 'PHP tells its version', 'It helps an attacker pick an exploit.', 'In php.ini set expose_php = Off, then restart PHP.'],
  'PHP-2376': ['low', 'PHP can open web addresses as files', 'A hole in a site can be used to load code from elsewhere.', 'In php.ini set allow_url_fopen = Off, if the sites do not need it.'],
  'PKGS-7346': ['info', 'Removed packages left their settings behind', 'Old settings can come back into use later.', 'sudo apt-get purge <package> for each package named.'],
  'PKGS-7370': ['info', 'Installed files cannot be verified', 'A changed program file goes unnoticed.', APT('debsums')],
  'PKGS-7392': ['medium', 'Packages with known security holes', 'Fixes exist but are not installed.', 'sudo apt-get update && sudo apt-get upgrade'],
  'PKGS-7420': ['low', 'Security updates are not installed on their own', 'Known holes stay open until someone updates by hand.', AUTO_UPDATES],
  'SHLL-6220': ['info', 'Open shells never time out', 'A forgotten session can be used by someone else.', 'Set TMOUT=900 in /etc/profile.d/timeout.sh.'],
  'SSH-7408': ['low', 'SSH server settings could be stricter', 'Each open option gives an intruder a little more room.', null],
  'STRG-1846': ['info', 'Firewire storage is not switched off', 'A plugged in device can read the server.', 'echo "install firewire-ohci /bin/true" in /etc/modprobe.d/'],
  'TIME-3104': ['low', 'The clock is not kept in sync', 'Wrong times break certificates and confuse logs.', 'sudo timedatectl set-ntp true, or install chrony.'],
  'TOOL-5002': ['info', 'No automation tool is used', 'Settings are easy to forget when done by hand.', 'Nothing to do for a single server.'],
  'USB-1000': ['info', 'USB storage is not switched off', 'A plugged in stick can copy data.', 'echo "install usb-storage /bin/true" in /etc/modprobe.d/'],
};

// Only these lines are ever offered for sshd_config.
const SSHD = {
  allowagentforwarding: 'AllowAgentForwarding no',
  allowtcpforwarding: 'AllowTcpForwarding no    # leave out if you use SSH tunnels',
  clientalivecountmax: 'ClientAliveCountMax 2',
  clientaliveinterval: 'ClientAliveInterval 300',
  compression: 'Compression no',
  loglevel: 'LogLevel VERBOSE',
  maxauthtries: 'MaxAuthTries 3',
  maxsessions: 'MaxSessions 4',
  permitemptypasswords: 'PermitEmptyPasswords no',
  permitrootlogin: 'PermitRootLogin prohibit-password    # only after a key login works, also the one saved in Holdfast',
  permituserenvironment: 'PermitUserEnvironment no',
  tcpkeepalive: 'TCPKeepAlive no',
  usedns: 'UseDNS no',
  x11forwarding: 'X11Forwarding no',
};
// Setting these breaks Docker, routing or the loading of drivers.
const RISKY_SYSCTL = /forwarding|modules_disabled/;

const TEST_AGAIN = 'Keep a second SSH session open while you do this, and test with: sudo sshd -t';

/** key=value lines. A key that ends in [] may come many times. */
function read(input) {
  const values = new Map();
  const lists = new Map();
  const lines = (typeof input === 'string' ? input.slice(0, MAX_TEXT) : '').split('\n', MAX_LINES);
  for (const line of lines) {
    const at = line.indexOf('=');
    if (at < 1 || line[0] === '#') continue;
    const key = line.slice(0, at);
    const value = line.slice(at + 1, at + 1001).replace(/[\x00-\x1f\x7f]/g, ' ');
    if (!key.endsWith('[]')) values.set(key, value);
    else if (lists.has(key)) lists.get(key).push(value);
    else lists.set(key, [value]);
  }
  return { values, list: (key) => lists.get(`${key}[]`) ?? [] };
}

/** The field, the value and the wanted value of the details lines of one test. */
function settings(details) {
  return details.map((line) => ({
    field: /(?:^|;)field:([A-Za-z0-9._]{1,80});/.exec(line)?.[1],
    want: /(?:^|;)prefval:([^;]{0,100});/.exec(line)?.[1] ?? '',
    value: /(?:^|;)value:([^;]{0,100});/.exec(line)?.[1] ?? '',
  })).filter((s) => s.field);
}

function fixOf(id, found) {
  if (id === 'SSH-7408') {
    const lines = [...new Set(found.map((s) => SSHD[s.field.toLowerCase()]).filter(Boolean))];
    if (!lines.length) return `Set the options named in the evidence in /etc/ssh/sshd_config.d/00-hardening.conf.\n${TEST_AGAIN}`;
    return `Put into /etc/ssh/sshd_config.d/00-hardening.conf:\n${lines.join('\n')}\n${TEST_AGAIN}\nThen: sudo systemctl reload ssh    (sshd on RHEL)`;
  }
  const lines = found
    .filter((s) => /^[a-z0-9._]+$/.test(s.field) && /^-?\d{1,10}$/.test(s.want) && !RISKY_SYSCTL.test(s.field))
    .map((s) => `${s.field} = ${s.want}`);
  return `Put into /etc/sysctl.d/90-hardening.conf:\n${lines.join('\n')}\nThen: sudo sysctl --system\nTry it on a test server first.`;
}

/**
 * where is what is shown as the place. Returns { findings, complete, hardeningIndex }. complete: the
 * report was written to its end.
 */
export function parseLynis(report, { where = '' } = {}) {
  const { values, list } = read(report);
  const tests = new Map();
  const testOf = (id) => {
    if (!/^([A-Z]{3,5}-\d{4}|LYNIS)$/.test(id)) return null;
    if (!tests.has(id)) {
      if (tests.size >= MAX_TESTS) return null;
      tests.set(id, { warning: false, texts: new Set(), solutions: new Set(), details: [] });
    }
    return tests.get(id);
  };
  for (const kind of ['warning', 'suggestion']) {
    for (const line of list(kind)) {
      const [id, message = '', details = '', solution = ''] = line.split('|');
      const test = testOf(id);
      if (!test || !message) continue;
      // Says nothing: any port but 22 would do.
      if (id === 'SSH-7408' && details.startsWith('Port ')) continue;
      test.warning ||= kind === 'warning';
      test.texts.add(details && details !== '-' ? `${message}: ${details}` : message);
      if (solution && solution !== '-') test.solutions.add(solution.replace(/^text:/, ''));
    }
  }
  for (const line of list('details')) {
    const [id, , detail = ''] = line.split('|');
    tests.get(id)?.details.push(detail);
  }
  // Facts the report notes without a warning of their own.
  const fact = (id, when, message) => {
    const test = when && !tests.has(id) ? testOf(id) : null;
    test?.texts.add(message);
  };
  fact('FIRE-4590', values.get('firewall_active') === '0', 'firewall_active=0');
  fact('KRNL-5830', values.get('reboot_needed') === '1', 'reboot_needed=1');
  const vulnerable = list('vulnerable_package').slice(0, 100);
  fact('PKGS-7392', vulnerable.length > 0, vulnerable.join('\n'));

  const findings = [];
  for (const [id, test] of tests) {
    if (!test.texts.size) continue;
    const known = Object.hasOwn(TESTS, id) ? TESTS[id] : null;
    const [severity, title, why, fix] = known ?? [
      test.warning ? 'medium' : 'info',
      [...test.texts][0].slice(0, 200),
      `Lynis ${test.warning ? 'warns about' : 'suggests'} this.`,
      [...test.solutions].join('\n') || `See https://cisofy.com/lynis/controls/${id}/`,
    ];
    const found = settings(test.details);
    const changes = found.map((s) => `${s.field}: ${s.value} (better: ${s.want})`);
    findings.push({
      // The small things share a category, so that many of them cannot sink the score.
      category: severity === 'low' || severity === 'info' ? 'hardening' : 'server',
      severity,
      title,
      where_at: where,
      evidence: [`Lynis test ${id}`, ...test.texts, ...changes].join('\n').slice(0, 4000),
      why,
      fix: typeof fix === 'function' ? fix(redisConfig([...test.texts, ...test.details])) : (fix ?? fixOf(id, found)),
      cve: null,
      dedupe_key: `lynis:${id}`,
    });
  }
  findings.sort((a, b) => SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity));
  const index = Number(values.get('hardening_index'));
  return {
    findings,
    complete: values.get('finish') === 'true',
    hardeningIndex: Number.isInteger(index) && index >= 0 && index <= 100 ? index : null,
  };
}
