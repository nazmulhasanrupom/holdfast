// The script that picks, while the scanner image is built, what nuclei and Nikto may run.
import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import {
  BANNED_TAGS, GROUPS, MAX_REQUESTS, NIKTO_PLUGINS, checkTemplate, filterNiktoDb, niktoConfig, parseYaml, patchLw2, secondCheck, select,
} from '../scanner/filter-templates.js';

const template = ({ tags = 'exposure,config', severity = 'medium', top = '', request = null } = {}) => `id: a-check

info:
  name: A Config File - Detect
  author: someone
  severity: ${severity}
  description: |
    Two lines
    of text.
  reference:
    - https://example.com/advisory
  tags: ${tags}
${top}
http:
${
  request ??
  `  - method: GET
    path:
      - "{{BaseURL}}/.config"
      - '{{RootURL}}/config'
    matchers:
      - type: word
        words:
          - "secret: it's # here"
`
}
# digest: 4b0a0048304602210
`;

const raw = (...lines) => `  - raw:\n      - |\n${lines.map((l) => `        ${l}\n`).join('')}`;
const get = (path, extra = '') => `  - method: GET\n    path:\n      - "${path}"\n${extra}`;
const reason = (options, helper) => checkTemplate(template(options), { helper }).reason ?? 'ok';

describe('the YAML reader', () => {
  test('reads what templates use', () => {
    const doc = parseYaml("a: 1\nb: [x, \"y z\"] # c\nc:\n- d: |\n    e\n     f\n  g: >-\n    h\n    i\nj: k\n  l\nm: 'n''o'\n");
    assert.deepEqual(JSON.parse(JSON.stringify(doc)), { a: '1', b: ['x', 'y z'], c: [{ d: 'e\n f\n', g: 'h i' }], j: 'k l', m: "n'o" });
  });

  test('refuses what it does not know', () => {
    for (const text of ['a: &x 1', 'a: *x', 'a: !!str 1', 'a: {b: 1}', 'a: 1\na: 2', 'a:\n\tb: 1', 'a: "open', '- a\n- b\nc: 1', 'a: [b']) {
      assert.throws(() => parseYaml(text), Error, text);
    }
  });
});

describe('which templates may run', () => {
  test('a plain GET of an exposed file', () => {
    const result = checkTemplate(template());
    assert.deepEqual([result.ok, result.requests, result.severity, result.tags], [true, 2, 'medium', ['exposure', 'config']]);
    assert.deepEqual(secondCheck(template()), []);
    for (const method of ['HEAD', 'OPTIONS']) {
      assert.equal(reason({ request: `  - method: ${method}\n    path:\n      - "{{BaseURL}}"\n` }), 'ok', method);
    }
    assert.equal(reason({ request: raw('GET /a HTTP/1.1', 'Host: {{Hostname}}', 'Accept: text/html;q=0.9') }), 'ok');
  });

  test('no other method, also not in a raw request', () => {
    for (const method of ['POST', 'PUT', 'DELETE', 'PATCH', 'TRACE', 'PURGE', 'get', '"{{m}}"']) {
      const request = `  - method: ${method}\n    path:\n      - "{{BaseURL}}/"\n`;
      assert.equal(reason({ request }), 'method', method);
      if (/^[A-Z]+$/.test(method)) assert.ok(secondCheck(template({ request })).includes('method'), method);
      const sent = raw(`${method} /a HTTP/1.1`, 'Host: {{Hostname}}');
      assert.notEqual(reason({ request: sent }), 'ok', `raw ${method}`);
      if (/^[A-Z]+$/.test(method)) assert.ok(secondCheck(template({ request: sent })).includes('raw method'), method);
    }
    const two = raw('GET /a HTTP/1.1', 'Host: {{Hostname}}', '', 'POST /b HTTP/1.1');
    assert.equal(reason({ request: two }), 'body');
    assert.equal(reason({ request: raw('@timeout: 20s', 'GET /a HTTP/1.1') }), 'raw request');
    assert.equal(reason({ request: raw('GET /a HTTP/1.1', 'X-HTTP-Method-Override: PUT') }), 'header');
  });

  test('no banned tag, no other protocol, nothing that calls out or runs itself', () => {
    for (const tag of BANNED_TAGS) {
      assert.equal(reason({ tags: `exposure,${tag}` }), `tag ${tag}`);
      assert.ok(secondCheck(template({ tags: `exposure,${tag}` })).includes('tag'), tag);
    }
    for (const tag of ['intrusive', 'dos', 'fuzz', 'bruteforce', 'default-login', 'oast', 'rce', 'sqli', 'ssrf', 'xxe', 'file-upload']) {
      assert.ok(BANNED_TAGS.includes(tag), tag);
    }
    for (const top of ['self-contained: true', 'headless:\n  - steps: x', 'code:\n  - x: 1', 'javascript:\n  - x: 1', 'network:\n  - x: 1', 'dns:\n  - x: 1', 'file:\n  - x: 1', 'ssl:\n  - x: 1']) {
      assert.match(reason({ top }), /^has /, top);
      assert.notDeepEqual(secondCheck(template({ top })), [], top);
    }
    const oob = get('{{BaseURL}}/?u={{interactsh-url}}');
    assert.notEqual(reason({ request: oob }), 'ok');
    assert.ok(secondCheck(template({ request: oob })).includes('interactsh'));
    assert.equal(reason({ top: 'flow: http(1) && http(2)' }), 'ok');
    assert.equal(reason({ top: 'flow: dns() && http(1)' }), 'flow');
    assert.equal(reason({ top: 'flow: |\n  for (let x of template.y) http(1)' }), 'flow');
    for (const key of ['unsafe: true', 'race: true', 'fuzzing: []', 'body: x', 'threads: 50', 'iterate-all: true']) {
      assert.match(reason({ request: get('{{BaseURL}}', `    ${key}\n`) }), /^has /, key);
    }
  });

  test('nothing to another host', () => {
    for (const path of ['https://evil.test/', '{{BaseURL}}.evil.test/', '{{BaseURL}}@evil.test', '{{Hostname}}/', '/a', '{{x}}']) {
      assert.equal(reason({ request: get(path) }), 'another host', path);
    }
    assert.ok(secondCheck(template({ request: get('https://evil.test/') })).includes('path'));
    for (const line of ['GET http://evil.test/ HTTP/1.1', 'GET //evil.test/ HTTP/1.1']) {
      assert.equal(reason({ request: raw(line) }), 'another host', line);
      assert.ok(secondCheck(template({ request: raw(line) })).includes('request line'), line);
    }
    const host = raw('GET / HTTP/1.1', 'Host: evil.test');
    assert.equal(reason({ request: host }), 'another host');
    assert.ok(secondCheck(template({ request: host })).includes('another host'));
    assert.equal(reason({ request: get('{{BaseURL}}', '    headers:\n      Host: evil.test\n') }), 'another host');
  });

  test('no attack in an address, a header or a variable', () => {
    for (const path of ['{{BaseURL}}/../../etc/passwd', "{{BaseURL}}/?id=1'", '{{BaseURL}}/?q=%3Cscript', '{{BaseURL}}/?cmd=id', '{{BaseURL}}/?url=http://x.test', '{{BaseURL}}/a;/admin']) {
      assert.equal(reason({ request: get(path) }), 'payload', path);
    }
    assert.equal(reason({ request: get('{{BaseURL}}', '    headers:\n      X-Api: "${jndi:ldap://x}"\n') }), 'payload');
    assert.equal(reason({ top: 'variables:\n  p: "../../etc/passwd"' }), 'payload');
    assert.equal(reason({ top: 'variables:\n  p: "{{rand_base(6)}}"' }), 'ok');
  });

  test('no list to guess from; only the one newest version of a plugin', () => {
    const file = 'helpers/wordpress/plugins/akismet.txt';
    const version = get('{{BaseURL}}/wp-content/plugins/akismet/readme.txt', `    payloads:\n      last_version: ${file}\n`);
    const result = checkTemplate(template({ request: version }), { helper: () => '5.7.2\n' });
    assert.deepEqual([result.ok, result.helpers, result.cluster], [true, [file], null]);
    assert.equal(reason({ request: version }, () => 'admin\nroot\n'), 'payloads');
    assert.equal(reason({ request: version }, () => null), 'payloads');
    const list = get('{{BaseURL}}/{{p}}', '    payloads:\n      p:\n        - a\n        - b\n');
    assert.equal(reason({ request: list }, () => '1'), 'payloads');
    const used = get('{{BaseURL}}/{{last_version}}', `    payloads:\n      last_version: ${file}\n`);
    assert.equal(reason({ request: used }, () => '1'), 'payloads');
  });

  test('a name that tells of an attack is enough', () => {
    const text = template().replace('A Config File - Detect', 'Plugin < 2 - SQL Injection');
    assert.equal(checkTemplate(text).reason, 'name');
  });
});

describe('the choice within the budget', () => {
  const one = (file, extra) => ({ file, severity: 'medium', tags: [], kev: false, requests: 1, cluster: null, ...extra });

  test('groups in order, the worst first, shared requests are free, the rest is dropped', () => {
    const groups = [
      { share: 2, name: 'a', take: (t) => t.file.startsWith('http/exposures/') },
      { share: 2, name: 'b', take: (t) => t.file.startsWith('http/cves/') },
    ];
    const list = [
      one('http/exposures/low', { severity: 'low' }),
      one('http/exposures/high', { severity: 'high' }),
      one('http/exposures/root1', { severity: 'high', cluster: 'root' }),
      one('http/exposures/root2', { severity: 'info', cluster: 'root' }),
      one('http/cves/2020/old', {}),
      one('http/cves/2025/new', {}),
      one('http/cves/2019/used', { kev: true }),
      one('http/cves/2025/big', { requests: 13 }),
      one('http/iot/other', { severity: 'critical' }),
    ];
    const result = select(list, { max: 4, groups });
    assert.deepEqual(result.chosen.map((t) => t.file.slice(5)), [
      'exposures/high', 'exposures/root1', 'exposures/root2', 'cves/2019/used', 'cves/2025/new',
    ]);
    assert.equal(result.requests, 4);
  });

  test('never more than the budget', () => {
    assert.equal(GROUPS.reduce((sum, group) => sum + group.share, 0), MAX_REQUESTS);
    assert.ok(MAX_REQUESTS <= 2500);
    const many = ['exposures', 'misconfiguration', 'takeovers', 'exposed-panels', 'cves/2025', 'technologies/wordpress/plugins']
      .flatMap((folder) => Array.from({ length: 2000 }, (_, i) => one(`http/${folder}/${i}`, { severity: folder === 'exposed-panels' ? 'info' : 'high' })));
    assert.equal(select(many).requests, MAX_REQUESTS);
  });
});

describe('Nikto', () => {
  const row = (tuning, uri, method = 'GET', data = '', headers = '') =>
    `"000001","","${tuning}","${uri}","${method}","200","A \\"quoted\\" text.","${data}","${headers}"`;

  test('keeps only tests that look', () => {
    const good = [row('2', '/admin/'), row('13b', '/server-info'), row('b', '@WORDPRESSreadme.html', 'HEAD')];
    const bad = [
      row('2', '/x', 'POST'), row('2', '/x', 'PUT'), row('2', '/x', 'DEBUG'), row('2', '/x', 'GET', 'a=1'),
      row('2', '/x', 'GET', '', 'X: 1'), row('1', '/x'), row('28', '/x'), row('09', '/x'), row('6b', '/x'),
      row('a2', '/x'), row('4', '/x'), row('7b', '/x'), row('2', '/x?a=1'), row('2', '@PASSWORDDIRSpasswd'),
      row('2', '/../../etc/passwd'), row('2', '/x.cgi'), '# comment', '"broken","2"',
    ];
    assert.deepEqual(filterNiktoDb([...good, ...bad].join('\n')), good);
  });

  test('settings without update checks, the method guard, and only quiet plugins', () => {
    const config = niktoConfig('UPDATES=yes\nCIRT=cirt.net\n@@DEFAULT=@@ALL;-@@EXTRAS\nFAILURES=20\n');
    assert.equal(config, 'FAILURES=20\n\nUPDATES=no\nVERSION_API=\nCIRT=\nRFIURL=\nCHECKMETHODS=GET\n@@DEFAULT=@@ALL;tests(report:500)\n');
    const library = "sub http_req2line {\n    my ( $S, $hin, $UO ) = ( '', @_ );\n    $UO ||= 0;\nsub _http_do_request_ex {\n    # all data is wrangled...actually send it now\n    if ( !$stream->{'write'}->() ) {\n";
    // Each request waits for its turn just before it is written.
    assert.match(patchLw2(library), /sub holdfast_pace \{[\s\S]*sub _http_do_request_ex \{\n.*send it now\n {4}holdfast_pace\(\);\n {4}if/);
    assert.match(patchLw2(library), /\{'method'\} = 'OPTIONS'\n.*GET\|HEAD\|OPTIONS/);
    assert.throws(() => patchLw2('something else'), /not the one/);
    for (const plugin of ['auth', 'apacheusers', 'cgi', 'options', 'put_del_test', 'shellshock', 'sitefiles', 'optionsbleed', 'ms10_070']) {
      assert.ok(!NIKTO_PLUGINS.includes(plugin), plugin);
    }
  });
});
