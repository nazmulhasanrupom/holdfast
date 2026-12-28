import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { describe, test } from 'node:test';
import { niktoAdapter, nucleiAdapter } from '../src/scan/adapters.js';
import { keyNames, maskSecrets } from '../src/scan/mask.js';
import { parseLynis } from '../src/scan/parse-lynis.js';
import { parseNikto } from '../src/scan/parse-nikto.js';
import { parseNmap, readXml } from '../src/scan/parse-nmap.js';
import { parseNuclei } from '../src/scan/parse-nuclei.js';
import { parseSshAudit } from '../src/scan/parse-ssh-audit.js';
import { score } from '../src/scan/score.js';
import { domainsOf, ipFinding } from '../src/scan/ip-cert.js';
import { parseTestssl } from '../src/scan/parse-testssl.js';

// Saved from the built scanner image run against test/fixtures/scan/weak, then cut down.
const saved = (name) => readFileSync(path.join(import.meta.dirname, 'fixtures', 'scan', name), 'utf8');
const keys = (result) => result.findings.map((f) => `${f.severity} ${f.dedupe_key}`);

const port = (number, service, product = '', version = '', scripts = {}) =>
  `<port protocol="tcp" portid="${number}"><state state="open"/><service name="${service}" product="${product}" version="${version}"/>` +
  Object.entries(scripts).map(([id, output]) => `<script id="${id}" output="${output}"/>`).join('') +
  '</port>';
const scan = (...ports) =>
  `<?xml version="1.0"?><!DOCTYPE nmaprun><nmaprun><host><address addr="10.0.0.5"/><ports>${ports.join('')}</ports></host><runstats/></nmaprun>`;

describe('nmap', () => {
  test('the saved run against the weak server', () => {
    const result = parseNmap(saved('nmap-weak.xml'), { host: 'weak.test' });
    assert.equal(result.broken, false);
    assert.equal(result.ports, 3);
    assert.deepEqual(keys(result), [
      'info version:80',
      'info version:443',
      'critical exposed:6379',
      'info ports:open',
    ]);
    const redis = result.findings.find((f) => f.dedupe_key === 'exposed:6379');
    assert.equal(redis.title, 'Redis answers without a login, and is reachable from Holdfast');
    assert.equal(redis.where_at, 'weak.test:6379');
    assert.match(redis.evidence, /redis-info: Version: 7\.0\.15/);
    assert.match(redis.fix, /bind 127\.0\.0\.1[\s\S]*ufw deny 6379\/tcp[\s\S]*Docker publishes passes by ufw/);
    assert.equal(result.findings.at(-1).title, 'Open ports: 80, 443, 6379');
  });

  test('a login, a telnet server and the usual ports', () => {
    const result = parseNmap(
      scan(
        port(22, 'ssh', 'OpenSSH', '9.6'),
        port(23, 'telnet'),
        port(2375, 'docker', 'Docker', '27.0', { 'docker-version': 'Version: 27.0' }),
        port(3306, 'mysql', 'MySQL', '8.4', { 'mysql-info': 'Protocol: 10' }),
        port(6379, 'redis', 'Redis key-value store'),
        port(7777, 'mongodb', 'MongoDB', '7.0', { 'mongodb-info': 'Server status&#xa;errmsg = command requires authentication' }),
        port(11211, 'memcached', 'Memcached', '1.6', { 'memcached-info': 'Uptime: 5' }),
      ),
    );
    assert.deepEqual(keys(result), [
      'high exposed:23',
      'critical exposed:2375',
      'high exposed:3306',
      'high exposed:6379',
      'high exposed:7777',
      'critical exposed:11211',
      'info ports:open',
    ]);
    assert.ok(!keys(result).some((key) => key.includes(':22')));
  });

  test('keeps what it can read of a cut off file', () => {
    const xml = saved('nmap-weak.xml');
    const cut = parseNmap(xml.slice(0, xml.indexOf('portid="6379"') + 400));
    assert.equal(cut.broken, true);
    assert.ok(cut.findings.length > 0);
    for (let at = 0; at < xml.length; at += 97) assert.equal(parseNmap(xml.slice(0, at)).broken, true);
  });

  test('reads hostile input without throwing or growing', () => {
    for (const input of ['', 'no xml', '<', '<a', '</a>', '<a></b>', '<a b=>', '<!-- ', '<?x', null, undefined, 5, {}]) {
      assert.deepEqual(parseNmap(input).findings, [], String(input));
    }
    // No DTD with its own entities, and no entities but the standard ones.
    const bomb = '<!DOCTYPE x [<!ENTITY a "aaaa">]><nmaprun/>';
    assert.equal(readXml(bomb).broken, true);
    assert.equal(readXml(bomb).root.children.length, 0);
    assert.equal(readXml('<a b="&xxe; &amp; &#45;&#x41; &#1114112;"/>').root.children[0].attrs.b, '&xxe; & -A &#1114112;');
    assert.equal(readXml('<a __proto__="x" constructor="y"/>').root.children[0].attrs.constructor, 'y');
    assert.equal(readXml('<a>'.repeat(100_000)).broken, true);
    assert.equal(readXml('<a/>'.repeat(60_000)).root.children.length, 50_000);
    assert.equal(readXml(`<a/>${' '.repeat(6 * 1024 * 1024)}`).broken, true);
    const start = Date.now();
    readXml(`<a ${'b="1" '.repeat(100_000)}`);
    readXml('&'.repeat(1_000_000) + '<a b="'.repeat(100_000));
    assert.ok(Date.now() - start < 2000);

    const many = parseNmap(scan(...Array.from({ length: 500 }, (_, i) => port(1000 + i, 'x'))));
    assert.equal(many.ports, 200);
    const nasty = parseNmap(scan(port(6379, '&lt;script&gt;', 'x'.repeat(5000), '1', { __proto__: 'y', 'redis-info': 'z'.repeat(9000) })));
    assert.ok(nasty.findings.every((f) => f.evidence.length <= 4000 && f.title.length <= 300));
  });
});

describe('testssl', () => {
  test('the saved run against the weak server', () => {
    const result = parseTestssl(saved('testssl-weak.json'), { where: 'old.weak.test:443' });
    assert.equal(result.broken, false);
    assert.equal(result.noHttps, false);
    assert.deepEqual(keys(result), [
      'medium tls:old-versions',
      'low tls:weak-ciphers',
      'low tls:cipher-order',
      'high certificate:expired',
      'medium certificate:san',
      'medium certificate:trust',
    ]);
    for (const finding of result.findings) {
      assert.equal(finding.where_at, 'old.weak.test:443');
      assert.ok(finding.why && finding.fix && finding.evidence);
    }
    assert.match(result.findings[0].evidence, /TLS1: offered/);
  });

  test('another name, SSL 3 and no modern TLS', () => {
    const entry = (id, severity, finding) => ({ id, severity, finding });
    const result = parseTestssl(
      JSON.stringify([
        entry('SSLv3', 'HIGH', 'offered'),
        entry('TLS1_2', 'MEDIUM', 'not offered'),
        entry('TLS1_3', 'LOW', 'not offered'),
        entry('cipherlist_NULL', 'CRITICAL', 'offered'),
        entry('cert_trust <cert#1>', 'HIGH', 'certificate does not match supplied URI'),
        entry('cert_trust <cert#2>', 'HIGH', 'certificate does not match supplied URI'),
        entry('cert_expirationStatus', 'HIGH', 'expires < 30 days (12)'),
        entry('scanTime', 'INFO', '3'),
      ]),
    );
    assert.deepEqual(keys(result), [
      'high tls:ssl',
      'high tls:weak-ciphers',
      'medium certificate:soon',
      'high certificate:name',
      'high tls:no-modern',
    ]);
  });

  test('tells that there is no HTTPS', () => {
    for (const name of ['testssl-closed.json', 'testssl-plain.json']) {
      const result = parseTestssl(saved(name));
      assert.equal(result.noHttps, true, name);
      assert.deepEqual(result.findings, [], name);
      assert.ok(result.entries > 0);
    }
  });

  test('keeps what it can read of broken input', () => {
    const json = saved('testssl-weak.json');
    const cut = parseTestssl(json.slice(0, json.indexOf('cert_notAfter')));
    assert.equal(cut.broken, true);
    assert.ok(keys(cut).includes('high certificate:expired'));
    for (let at = 0; at < json.length; at += 101) assert.equal(parseTestssl(json.slice(0, at)).broken, true);
    for (const input of ['', 'x', '{', '[{]', '{}', '[null,1,"a",{}]', '{"id":1}', null, undefined, 7]) {
      assert.deepEqual(parseTestssl(input).findings, [], String(input));
    }
    const start = Date.now();
    parseTestssl('{'.repeat(1_000_000));
    parseTestssl('"'.repeat(1_000_001));
    parseTestssl(`[${'['.repeat(100_000)}`);
    assert.ok(Date.now() - start < 2000);
    const long = parseTestssl(JSON.stringify(Array(100).fill({ id: 'TLS1', severity: 'LOW', finding: `offered ${'x'.repeat(9000)}` })));
    assert.ok(long.findings[0].evidence.length <= 4000);
  });
});

const hit = (extra = {}) =>
  JSON.stringify({
    'template-id': 'some-check',
    'template-path': '/opt/nuclei-templates/http/misconfiguration/some-check.yaml',
    info: { name: 'Some check', severity: 'unknown' },
    'matched-at': 'http://site.test/x?token=abc123',
    ...extra,
  });

describe('nuclei', () => {
  test('the saved run against the weak server', () => {
    const result = parseNuclei(saved('nuclei-weak.jsonl'));
    assert.equal(result.broken, false);
    assert.deepEqual(keys(result).sort(), ['info headers:hsts', 'info headers:x-frame-options', 'medium exposure:git']);
    const git = result.findings.find((f) => f.dedupe_key === 'exposure:git');
    assert.equal(git.where_at, 'http://weak.test/.git/config');
    assert.match(git.evidence, /\[remote "origin"\]\nurl=\*{5}/);
    assert.ok(!JSON.stringify(result).includes('FAKE-git-pass'));
  });

  test('severity, CVE, fix text and versions', () => {
    const [plain, cve, old] = parseNuclei(
      [
        hit(),
        hit({
          'template-id': 'CVE-2024-1',
          'template-path': '/opt/nuclei-templates/http/cves/2024/CVE-2024-1.yaml',
          info: { name: 'Hole', severity: 'critical', remediation: 'Update to 2.0.', classification: { 'cve-id': ['cve-2024-0001'] } },
        }),
        hit({
          'template-path': '/opt/nuclei-templates/http/technologies/wordpress/plugins/akismet.yaml',
          'matcher-name': 'outdated_version',
          'extracted-results': ['4.0'],
          meta: { last_version: '5.7.2' },
        }),
      ].join('\n'),
    ).findings;
    assert.equal(plain.severity, 'info');
    assert.equal(plain.category, 'misconfiguration');
    assert.equal(plain.where_at, 'http://site.test/x?*****');
    assert.match(plain.fix, /firewall/);
    assert.deepEqual([cve.severity, cve.cve, cve.fix, cve.category], ['critical', 'CVE-2024-0001', 'Update to 2.0.', 'cve']);
    assert.equal(old.title, 'Outdated: Some check');
    assert.match(old.evidence, /Found: 4\.0\nNewest version: 5\.7\.2/);
  });

  test('uses the keys of our own checks, and drops the other headers', () => {
    const at = (url, extra) => parseNuclei(hit({ 'matched-at': url, ...extra })).findings[0]?.dedupe_key;
    assert.equal(at('http://s.test/.env'), 'exposure:env');
    assert.equal(at('http://s.test/.git/HEAD'), 'exposure:git');
    assert.equal(at('http://s.test/backup.sql'), 'exposure:dump:/backup.sql');
    assert.equal(at('http://s.test/server-status'), 'exposure:server-status');
    assert.equal(at('http://s.test/uploads/', { response: 'HTTP/1.1 200 OK\r\n\r\n<title>Index of /uploads</title>' }), 'exposure:listing:/uploads');
    const header = { 'template-id': 'http-missing-security-headers', 'matcher-name': 'permissions-policy' };
    assert.equal(at('http://s.test', header), undefined);
  });

  test('broken and hostile input', () => {
    for (const input of ['', 'x', '{', '[]', 'null', '{"info":{}}', '{"template-id":1}', null, undefined, 7]) {
      assert.deepEqual(parseNuclei(input).findings, [], String(input));
    }
    const jsonl = saved('nuclei-weak.jsonl');
    for (let at = 0; at < jsonl.length; at += 97) assert.ok(parseNuclei(jsonl.slice(0, at)).findings.length <= 3);
    const mixed = parseNuclei(`[INF] noise\n${hit()}\n{"template-id":"half`);
    assert.equal(mixed.broken, true);
    assert.equal(mixed.findings.length, 1);
    const long = parseNuclei(
      hit({
        info: { name: `\u0000${'n'.repeat(5000)}`, severity: 'HIGH', description: 'd'.repeat(9000), classification: 5 },
        'extracted-results': Array(500).fill('e'.repeat(500)),
        response: `HTTP/1.1 200 OK\r\n\r\n${'<p>'.repeat(50_000)}`,
      }),
    ).findings[0];
    assert.ok(long.title.length <= 200 && long.evidence.length <= 4096 && long.why.length <= 1000);
    assert.equal(long.severity, 'high');
    assert.equal(parseNuclei(Array(5000).fill(hit()).join('\n')).broken, true);
    const start = Date.now();
    parseNuclei(hit({ response: `HTTP/1.1 200 OK\n\n${'password='.repeat(900)}${'a1'.repeat(4000)}${'x://'.repeat(2000)}` }));
    assert.ok(Date.now() - start < 2000);
  });
});

describe('nikto', () => {
  test('the saved run against the weak server', () => {
    const result = parseNikto(saved('nikto-weak.json'), { origin: 'http://weak.test' });
    assert.deepEqual([result.broken, result.stoppedEarly], [false, false]);
    assert.deepEqual(keys(result), ['low nikto:600575:/', 'medium exposure:git', 'medium exposure:env']);
    assert.equal(result.findings[1].where_at, 'http://weak.test/.git/HEAD');
  });

  const report = (vulnerabilities, seconds = 60) =>
    JSON.stringify([
      {
        start_time: '2026-12-28 10:00:00 +0200',
        end_time: `2026-12-28 10:0${Math.floor(seconds / 60)}:00 +0200`,
        vulnerabilities,
      },
    ]);

  test('noise is left out, and a run that was cut off says so', () => {
    const noise = [
      'Suggested security header missing: content-security-policy.',
      'Server: nginx/1.22.1',
      'Cookie PHPSESSID created without the httponly flag.',
      'Server may leak inodes via ETags.',
      'Allowed HTTP Methods: GET, HEAD .',
      "Entry '/a/' in robots.txt returned a non-forbidden or redirect HTTP code.",
    ];
    const result = parseNikto(
      report(
        [
          ...noise.map((msg) => ({ id: '1', method: 'GET', url: '/', msg })),
          { id: '2', method: 'GET', url: '/uploads/', msg: 'Directory indexing found.', references: 'CVE-1999-0678' },
          { id: '3', method: 'GET', url: '/admin/?x=1', msg: 'This might be interesting. password=hunter2hunter2' },
        ],
        600,
      ),
      { origin: 'https://s.test' },
    );
    assert.equal(result.stoppedEarly, true);
    assert.deepEqual(keys(result), ['medium exposure:listing:/uploads/', 'info nikto:3:/admin/?*****']);
    assert.equal(result.findings[0].cve, 'CVE-1999-0678');
    assert.ok(!JSON.stringify(result).includes('hunter2'));
    assert.equal(parseNikto(report([], 60)).stoppedEarly, false);
  });

  test('broken and hostile input', () => {
    for (const input of ['', 'x', '{', '{}', '[', null, undefined, 7]) assert.equal(parseNikto(input).broken, true, String(input));
    for (const input of ['[]', '[null]', '[{"vulnerabilities":[null,1,"a",{}]}]', '[{"vulnerabilities":5}]']) {
      assert.deepEqual(parseNikto(input).findings, [], input);
    }
    const many = parseNikto(report(Array.from({ length: 2000 }, (_, i) => ({ id: i, url: `/${'p'.repeat(900)}${i}`, msg: 'm'.repeat(9000) }))));
    assert.ok(many.findings.length <= 500);
    assert.ok(many.findings.every((f) => f.title.length <= 200 && f.where_at.length <= 500));
  });
});

describe('Redis config file', () => {
  const lynis = (details) => parseLynis(`suggestion[]=DBS-1884|Set a password|${details}|-|\nwarning[]=DBS-1882|Readable by all|-|-|\ndetails[]=DBS-1882|redis|${details}|\nfinish=true`);
  const fix = (result, id) => result.findings.find((f) => f.dedupe_key === `lynis:${id}`).fix;

  test('the fix names the file of the evidence, else says where it often is', () => {
    const named = lynis('/etc/redis/local.conf');
    assert.match(fix(named, 'DBS-1884'), /in \/etc\/redis\/local\.conf, keep/);
    assert.equal(fix(named, 'DBS-1882'), 'sudo chmod 640 /etc/redis/local.conf');
    for (const bad of ['-', '/etc/../x.conf', '/etc/redis/a;rm.conf', '$(id).conf']) {
      assert.match(fix(lynis(bad), 'DBS-1884'), /in the Redis config file \(often \/etc\/redis\/redis\.conf\)/, bad);
    }
    const bind = (info) => parseNmap(scan(port(6379, 'redis', 'Redis', '7', { 'redis-info': info })), { host: 'h' }).findings.find((f) => f.dedupe_key === 'exposed:6379').fix;
    assert.match(bind('Version: 7 config_file:/srv/redis/local.conf'), /^In \/srv\/redis\/local\.conf set "bind/);
    assert.match(bind('Version: 7'), /^In the Redis config file \(often \/etc\/redis\/redis\.conf\) set/);
  });
});

describe('an IP address as target', () => {
  const entries = JSON.stringify([
    { id: 'TLS1_2', severity: 'OK', finding: 'offered' },
    { id: 'cert_trust', severity: 'HIGH', finding: 'certificate does not match supplied URI' },
    { id: 'cert_subjectAltName', severity: 'INFO', finding: '*.site.test site.test www.site.test a.test b.test c.test d.test 10.0.0.1' },
    { id: 'cert_keySize', severity: 'MEDIUM', finding: 'RSA 1024 bits' },
    { id: 'scanTime', severity: 'INFO', finding: '3' },
  ]);

  test('another name in the certificate is information, with the domains to check', () => {
    const of = (ip) => parseTestssl(entries, { ip }).findings;
    const name = of(true).find((f) => f.dedupe_key === 'certificate:name');
    assert.equal(name.severity, 'info');
    assert.match(name.fix, /^Check the domain instead: site\.test, www\.site\.test, a\.test, b\.test, c\.test\./);
    assert.equal(of(true).find((f) => f.dedupe_key === 'certificate:key').severity, 'medium');
    assert.equal(of(false).find((f) => f.dedupe_key === 'certificate:name').severity, 'high');
    assert.deepEqual(domainsOf(['DNS:*.x.test', 'DNS:x.test', 'IP Address:1.2.3.4', '<b>.test']), ['x.test']);
  });

  test('the same for what another tool reports', () => {
    const given = { severity: 'high', title: 'Mismatched SSL Certificate', dedupe_key: 'nuclei:mismatched-ssl::/', category: 'web' };
    assert.deepEqual(
      [ipFinding(given, '10.0.0.5').severity, ipFinding(given, '10.0.0.5').dedupe_key, ipFinding(given, 'site.test').severity],
      ['info', 'certificate:name', 'high'],
    );
    const expired = { severity: 'high', title: 'The certificate has expired', dedupe_key: 'certificate:expired' };
    assert.equal(ipFinding(expired, '10.0.0.5'), expired);
  });
});

describe('a Nikto run that was cut off', () => {
  test('says how many requests ran', async () => {
    const scanner = {
      available: async () => true,
      runTool: async () => ({ output: '', timedOut: true, stderr: 'holdfast-sent 800\nholdfast-sent 810\n' }),
    };
    const target = { host: 'site.test', scheme: 'http', port: 80 };
    await assert.rejects(niktoAdapter.run({ target, scanner, onFinding: () => {} }), (error) => {
      assert.deepEqual(error.missed, ['Nikto: about 810 of about 1200 requests ran before its time was up. The site answers slowly.']);
      return true;
    });
  });
});

describe('masking', () => {
  test('passwords, keys and tokens are hidden', () => {
    const secrets = [
      'DB_PASSWORD=Sup3rSecret!',
      "define('DB_PASSWORD', 'Sup3rSecret!');",
      '{"api_key": "Sup3rSecret!"}',
      'mysql://root:Sup3rSecret!@db/app',
      'Authorization: Basic Sup3rSecret!',
      'Set-Cookie: sid=Sup3rSecret!; path=/',
      'aws AKIAIOSFODNN7EXAMPLE',
      'value 9fKq2LmZp8XcVb3NrTy6WsDg4HjA',
      '-----BEGIN RSA PRIVATE KEY-----\nSup3rSecret!\n-----END RSA PRIVATE KEY-----',
      '<input type="password" value="Sup3rSecret!">',
    ];
    for (const text of secrets) assert.doesNotMatch(maskSecrets(text), /Sup3rSecret|AKIAIOSF|9fKq2LmZ/, text);
    assert.equal(maskSecrets('nginx/1.22.1 and PHP 8.2'), 'nginx/1.22.1 and PHP 8.2');
  });

  test('of a file that should not be readable only the names are shown', () => {
    const shown = keyNames("[core]\n  url = https://a:b@c\nINSERT INTO users VALUES ('bob','Sup3rSecret!');\npassword: hunter2");
    assert.equal(shown, '[core]\nurl=*****\npassword=*****\n(1 other lines not shown)');
  });
});

describe('the web scan tools in a check', () => {
  const scanner = (result) => ({
    available: async () => true,
    runTool: async ({ target }) => ({ code: 0, output: '', timedOut: false, target, ...result }),
  });
  const target = { host: 'weak.test', ip: '10.0.0.5', scheme: null, port: null, found: { scheme: 'http', port: 80 } };

  test('out of time: what was found is kept, and the tool says it stopped early', async () => {
    for (const [adapter, output, expected] of [
      [nucleiAdapter, saved('nuclei-weak.jsonl'), 3],
      [niktoAdapter, saved('nikto-weak.json'), 3],
    ]) {
      const found = [];
      await assert.rejects(
        adapter.run({ target, rate: 5, onFinding: (f) => found.push(f), scanner: scanner({ output, timedOut: true, code: null }) }),
        { expose: true, message: /^Stopped early/ },
      );
      assert.equal(found.length, expected, adapter.id);
    }
  });

  test('skipped when no website answered', async () => {
    for (const adapter of [nucleiAdapter, niktoAdapter]) {
      const result = await adapter.run({ target: { ...target, found: undefined }, scanner: scanner({}), onFinding: assert.fail });
      assert.deepEqual(result, { skipped: 'No website answered on this host.' });
    }
  });
});

describe('ssh-audit', () => {
  // A Debian 13 sshd with a few weak algorithms switched on.
  const weak = () => saved('ssh-audit-weak.json');

  test('one finding for each kind, with a line for sshd_config', () => {
    const result = parseSshAudit(weak(), { where: 'box.test:22' });
    assert.equal(result.broken, false);
    assert.match(result.banner, /^SSH-2\.0-OpenSSH/);
    assert.deepEqual(keys(result), ['medium ssh:kex', 'info ssh:hostkey', 'medium ssh:cipher', 'medium ssh:mac']);
    const [kex, , cipher, mac] = result.findings;
    assert.match(kex.fix, /^KexAlgorithms -diffie-hellman-group14-sha1$/m);
    assert.match(cipher.fix, /^Ciphers -3des-cbc$/m);
    assert.match(cipher.fix, /second SSH session[\s\S]*sshd -t/);
    assert.match(cipher.evidence, /3des-cbc: /);
    assert.match(mac.fix, /hmac-md5/);
    assert.equal(mac.where_at, 'box.test:22');
    assert.doesNotMatch(JSON.stringify(result.findings), /post-quantum/);
  });

  test('old protocol, Terrapin and listed holes', () => {
    const result = parseSshAudit(
      JSON.stringify({
        banner: { raw: 'SSH-1.99-old', protocol: '1.99' },
        kex: [],
        enc: [{ algorithm: 'chacha', notes: { warn: ['vulnerable to the Terrapin attack (CVE-2023-48795)'] } }],
        cves: [{ name: 'CVE-2024-6387', description: 'x' }, { name: '<script>' }],
      }),
    );
    assert.deepEqual(keys(result), ['high ssh:protocol', 'medium ssh:terrapin', 'medium ssh:cves']);
  });

  test('broken and hostile input', () => {
    for (const input of ['', 'x', '[1]', 'null', weak().slice(0, 500), undefined]) {
      assert.deepEqual(parseSshAudit(input).findings, []);
      assert.equal(parseSshAudit(input).broken, true);
    }
    const hostile = parseSshAudit(
      JSON.stringify({
        banner: 7,
        kex: [null, 'x', { algorithm: 'a\nPermitRootLogin yes', notes: { fail: ['bad'] } }, { algorithm: 3 }],
        enc: 'no',
        mac: [{ algorithm: 'm', notes: { fail: 'not a list' } }],
        cves: {},
      }),
    );
    assert.deepEqual(keys(hostile), ['medium ssh:kex']);
    assert.doesNotMatch(hostile.findings[0].fix, /PermitRootLogin/);
  });
});

describe('Lynis', () => {
  // The report of a fresh Debian 13, cut down.
  const fresh = () => saved('lynis-debian.dat');

  test('the saved report of a fresh Debian does not fail the grade', () => {
    const result = parseLynis(fresh(), { where: 'box.test' });
    assert.equal(result.complete, true);
    assert.equal(result.hardeningIndex, 57);
    const by = (id) => result.findings.find((f) => f.dedupe_key === `lynis:${id}`);
    assert.equal(by('FIRE-4590').severity, 'medium');
    assert.equal(by('FIRE-4590').category, 'server');
    assert.equal(by('PKGS-7420').title, 'Security updates are not installed on their own');
    assert.equal(by('SSH-7408').severity, 'low');
    assert.match(by('SSH-7408').fix, /^X11Forwarding no$/m);
    assert.doesNotMatch(by('SSH-7408').evidence, /Port \(set/);
    assert.match(by('KRNL-6000').fix, /^kernel\.kptr_restrict = 2$/m);
    assert.doesNotMatch(by('KRNL-6000').fix, /forwarding|modules_disabled/);
    // Not in the table: the words of Lynis, as info.
    assert.deepEqual([by('BOOT-5180').severity, by('BOOT-5180').title], ['info', 'Determine runlevel and services at startup']);
    assert.ok(['A', 'B'].includes(score(result.findings).grade));
  });

  test('warnings, restart and vulnerable packages', () => {
    const report = [
      'warning[]=AUTH-9204|Multiple users with UID 0|-|-|',
      'warning[]=ZZZZ-1234|Something new|-|-|',
      'reboot_needed=1',
      'vulnerable_package[]=openssl',
      'firewall_active=1',
      'finish=true',
    ].join('\n');
    assert.deepEqual(keys(parseLynis(report)), [
      'high lynis:AUTH-9204',
      'medium lynis:ZZZZ-1234',
      'medium lynis:KRNL-5830',
      'medium lynis:PKGS-7392',
    ]);
  });

  test('many suggestions alone cannot sink the grade', () => {
    const many = Array.from({ length: 60 }, (_, n) => ({ category: 'hardening', severity: 'low', dedupe_key: `k${n}` }));
    assert.deepEqual([score(many).grade, score(many).number], ['B', 85]);
  });

  test('broken and hostile input', () => {
    for (const input of ['', 'x', '=\n==', 'warning[]=', 'warning[]=|||', 'suggestion[]=$(id)|x|-|-|', undefined]) {
      assert.deepEqual(parseLynis(input).findings, []);
      assert.equal(parseLynis(input).complete, false);
    }
    assert.equal(parseLynis(fresh().slice(0, 3000)).complete, false);
    const flood = Array.from({ length: 2000 }, (_, n) => `suggestion[]=AAAA-${String(n).padStart(4, '0')}|${'t'.repeat(5000)}|-|-|`);
    const result = parseLynis([...flood, 'hardening_index=1e9', 'details[]=__proto__|x|field:a;'].join('\n'));
    assert.equal(result.findings.length, 300);
    assert.equal(result.findings[0].title.length, 200);
    assert.equal(result.hardeningIndex, null);
    const hostile = parseLynis('suggestion[]=KRNL-6000|x|-|-|\ndetails[]=KRNL-6000|sysctl|field:a$(id);prefval:1;value:0;|');
    assert.doesNotMatch(hostile.findings[0].fix, /\$\(/);
  });
});
