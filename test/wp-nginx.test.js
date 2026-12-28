import assert from 'node:assert/strict';
import { execFile, spawnSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import http from 'node:http';
import { after, before, describe, test } from 'node:test';
import { promisify } from 'node:util';
import { judge, nginxFinding, parseApache, parseDump, regexTester, serversOf, serving, tokenize } from '../src/scan/wp-nginx.js';
import { dockerMissing } from './fixtures/sshd/container.js';

const exec = promisify(execFile);
const URI = '/wp-content/uploads';
const PHP = 'fastcgi_pass 127.0.0.1:1;';
const SITE = { folder: '/srv/site', uploads: '/srv/site/wp-content/uploads' };

/** A location that says in a header of its answer that it was the one. */
// Each location has its own line, so that a line says which header is meant.
const at = (match, id, body = '') => `location ${match} { add_header X-Loc ${id} always;\n    ${body} }`;
const php = (match = '~ \\.php$', body = PHP) => at(match, 'php', body);
const deny = (match = '~* /uploads/.*\\.php$') => at(match, 'deny', 'deny all;');

// What goes into a server block, and whether real nginx runs x.php and x.php/y.jpg.
const CASES = {
  'the classic mistake: the deny rule comes too late': [[php(), deny()], [true, false]],
  'the deny rule first': [[deny(), php()], [false, false]],
  'a ^~ location with a nested deny': [[php(), at(`^~ ${URI}/`, 'up', deny('~* \\.php'))], [false, false]],
  'a ^~ location without PHP': [[php(), at(`^~ ${URI}/`, 'up')], [false, false]],
  'a prefix without ^~ loses to the pattern': [[at(`${URI}/`, 'up', 'deny all;'), php()], [true, false]],
  'an exact location for one file says nothing about others': [[at(`= ${URI}/index.php`, 'one', 'deny all;'), php()], [true, false]],
  'path info gets past a rule that ends with php': [[deny('~* /uploads/.*\\.php$'), php('~ \\.php(/|$)')], [false, true]],
  'a pattern beats a ^~ inside a plain location': [[at('/', 'root', at(`^~ ${URI}/`, 'up')), php()], [true, false]],
  'a nested pattern comes before the outer one': [[php(), at('/wp-content/', 'content', deny('~ \\.php$'))], [false, false]],
  'return 403': [[at('~* /uploads/.*\\.php', 'deny', 'return 403;'), php('~ \\.php(/|$)')], [false, false]],
  'try_files that never tries the file': [[php('~ \\.php$', `try_files "" =404; ${PHP}`)], [false, false]],
  'try_files $uri stops path info': [[php('~ \\.php(/|$)', `try_files $uri =404; ${PHP}`)], [true, false]],
  'an included snippet with split path info': [[php('~ \\.php(/|$)', 'include snip/php.conf;')], [true, true]],
  'a pattern without case': [[deny('~* \\.PHP'), php()], [false, false]],
  'a ^~ above the whole content folder': [[at('^~ /wp-content/', 'content'), php()], [false, false]],
  'internal': [[at('~ /uploads/', 'deny', 'internal;'), php()], [false, false]],
  'a quoted pattern with braces': [[at('~ "\\.ph(p[3-8]?|tml){1}$"', 'php', PHP), deny()], [true, false]],
  'deny in the server block, allow in the location': [['deny all;', php('~ \\.php$', `allow all; ${PHP}`)], [true, false]],
};

const SNIPPET = `fastcgi_split_path_info ^(.+?\\.php)(/.*)$;
try_files $fastcgi_script_name =404;
${PHP}
`;

const block = (parts, name = 'site.test') => `server {
  listen 80;
  server_name ${name};
  root /srv/site;
  ${parts.join('\n  ')}
}
`;
/** The output of "nginx -T" for some files. */
const dump = (files) =>
  Object.entries(files)
    .map(([name, text]) => `# configuration file ${name}:\n${text}`)
    .join('\n');
const read = (server, more = {}) =>
  serversOf(parseDump(dump({ '/etc/nginx/nginx.conf': `events {}\nhttp {\n  include conf.d/*.conf;\n}\n`, '/etc/nginx/conf.d/a.conf': server, ...more })));
const check = (server, more) => {
  const [match] = serving(read(server, more), SITE);
  return match && { match, ...judge(match.server, match.uri) };
};
const snippet = { '/etc/nginx/snip/php.conf': SNIPPET };

describe('reading nginx settings', () => {
  for (const [name, [parts, runs]] of Object.entries(CASES)) {
    test(name, () => {
      const result = check(block(parts), snippet);
      assert.deepEqual(result.results.map((r) => r.verdict === 'runs'), runs);
    });
  }

  test('the finding says which rule wins and which one is never used, and how to fix it', () => {
    const result = check(block([php(), deny()]));
    assert.equal(result.verdict, 'runs');
    assert.match(result.winner, /a\.conf:5: location ~ \\\.php\$$/);
    assert.equal(result.unused.length, 1);
    assert.match(result.unused[0], /a\.conf:\d+: location ~\* \/uploads\//);
    const finding = nginxFinding('/srv/site', result.match, result);
    assert.equal(finding.severity, 'high');
    assert.equal(finding.dedupe_key, 'wp:nginx:/srv/site:site.test');
    assert.match(finding.evidence, /Never used for it: \/etc\/nginx\/conf\.d\/a\.conf:\d+/);
    assert.match(finding.fix, /^location \^~ \/wp-content\/uploads\/ \{$/m);
    assert.match(finding.fix, /nginx -t/);
    // Only location lines, nothing else of the settings.
    assert.doesNotMatch(finding.evidence, /fastcgi_pass|add_header/);
  });

  test('what cannot be known is not called safe', () => {
    for (const parts of [
      [php('~ \\.php$', `rewrite ^ /other last; ${PHP}`)],
      [php('~ \\.php$', `if ($arg_x) { set $y 1; } ${PHP}`)],
      [php('~ \\.php$', 'proxy_pass http://127.0.0.1:8080;')],
      [deny('~ "(?>/uploads/).*\\.php$"'), php()],
      ['location ~ "[[:alpha:]]+\\.php$" { deny all; }', php()],
      [php('~ \\.php$', `auth_basic x; ${PHP}`)],
      [at(`^~ ${URI}/`, 'up', 'satisfy any; deny all; auth_basic x;')],
      [`rewrite ^/wp-content/(.*)$ /x/$1 last;`, php()],
    ]) {
      assert.equal(check(block(parts)).verdict, 'unknown', parts.join(' '));
    }
  });

  test('a pattern that would run for ever is stopped', () => {
    const start = Date.now();
    assert.equal(regexTester()('^/(\\w+\\w+\\w*)+$', `/${'a'.repeat(60)}!`), null);
    assert.ok(Date.now() - start < 2000);
    assert.equal(check(block([deny('~ "^/(.*/?)*(a|a)*(\\w|w)*!$"'), php()])).verdict === 'blocked', false);
  });

  test('includes, comments, quotes, subfolders, alias and redirect-only servers', () => {
    assert.deepEqual(
      tokenize('a "b;{}\\" c" # d;\n e\\.f ${g};').map((t) => t.word ?? t.sign),
      ['a', 'b;{}" c', 'e\\.f', '${g}', ';'],
    );
    // A server with no root of its own serves a site only through an alias.
    const alias = read(`server { listen 80; location /blog/ { alias /srv/site/; } ${php()} }`);
    assert.deepEqual(serving(alias, SITE).map((m) => m.uri), ['/blog/wp-content/uploads']);
    // The WordPress folder below the root.
    const below = read(`server { root /srv; ${php()} }`);
    assert.deepEqual(serving(below, SITE).map((m) => m.uri), ['/site/wp-content/uploads']);
    assert.equal(judge(below[0], '/site/wp-content/uploads').verdict, 'runs');
    // A root through a link.
    const linked = read(`server { root /var/www/current; ${php()} }`);
    assert.equal(serving(linked, SITE).length, 0);
    assert.equal(serving(linked, SITE, { '/var/www/current': '/srv/site' }).length, 1);
    // Sends everything elsewhere, or serves another folder.
    assert.equal(serving(read('server { root /srv/site; return 301 https://x; }'), SITE).length, 0);
    assert.equal(serving(read('server { root /srv/other; }'), SITE).length, 0);
  });

  test('Apache: virtual hosts and uploads folders where PHP is clearly off', () => {
    const { hosts, off } = parseApache(
      [
        '<VirtualHost *:80>', 'ServerName Shop.example', 'ServerAlias www.shop.example', 'DocumentRoot "/srv/site"',
        'CustomLog ${APACHE_LOG_DIR}/shop.log combined', '</VirtualHost>',
        '<Directory /srv/site/wp-content/uploads/>', '<FilesMatch \\.php$>', 'Require all denied', '</FilesMatch>', '</Directory>',
        '<Directory /srv/other/wp-content/uploads>', '<IfModule mod_php.c>', 'php_flag engine off', '</IfModule>', '</Directory>',
      ].join('\n'),
    );
    assert.deepEqual(hosts, [{ names: ['shop.example', 'www.shop.example'], root: '/srv/site', log: '${APACHE_LOG_DIR}/shop.log' }]);
    assert.deepEqual(off, ['/srv/site/wp-content/uploads']);
  });
});

describe('against a real nginx', { skip: dockerMissing }, () => {
  const name = `smtest-${randomBytes(6).toString('hex')}`;
  const remove = () => spawnSync('docker', ['rm', '-f', name], { timeout: 60_000 });
  const names = Object.keys(CASES);
  let port;

  const inside = async (script, input) => {
    const run = exec('docker', ['exec', '-i', name, 'sh', '-c', script], { maxBuffer: 1e7 });
    run.child.stdin.end(input ?? '');
    return (await run).stdout;
  };
  const ask = (host, path) =>
    new Promise((resolve, reject) => {
      http
        .get({ host: '127.0.0.1', port, path, headers: { host }, agent: false }, (res) => {
          res.resume();
          resolve({ status: res.statusCode, location: res.headers['x-loc'] ?? null });
        })
        .on('error', reject);
    });

  before(async () => {
    process.on('exit', remove);
    await exec('docker', ['run', '-d', '--rm', '--name', name, '-p', '127.0.0.1::80', 'nginx:alpine'], { timeout: 300_000 });
    port = Number((await exec('docker', ['port', name, '80/tcp'])).stdout.split('\n')[0].split(':').at(-1));
    await inside('mkdir -p /srv/site/wp-content/uploads/2026/01 /etc/nginx/snip; cd /srv/site/wp-content/uploads; echo x > x.php; echo x > 2026/01/x.php');
    await inside('cat > /etc/nginx/snip/php.conf', SNIPPET);
    const servers = names.map((key, n) => block(CASES[key][0], `case${n}.test`));
    // The fix that a finding offers, put into the server block with the mistake.
    const fix = check(block([php(), deny()]));
    const advice = nginxFinding('/srv/site', fix.match, fix).fix.split('\n').slice(1, -1).join('\n');
    servers.push(block([advice, php(), deny()], 'fixed.test'));
    await inside('cat > /etc/nginx/conf.d/default.conf', servers.join('\n'));
    await inside('nginx -t -q && nginx -s reload');
    for (let i = 0; i < 100 && (await ask('fixed.test', `${URI}/x.php`)).status !== 403; i += 1) {
      await new Promise((resolve) => setTimeout(resolve, 100));
    }
  });
  after(() => {
    remove();
    process.removeListener('exit', remove);
  });

  test('the same location answers, and PHP runs exactly when we say so', async () => {
    const servers = serversOf(parseDump(await inside('nginx -T 2>/dev/null')));
    for (const [n, key] of names.entries()) {
      const server = servers.find((s) => s.names.includes(`case${n}.test`));
      const [match] = serving([server], SITE);
      const { results } = judge(match.server, match.uri);
      for (const [i, ours] of results.entries()) {
        const real = await ask(`case${n}.test`, ours.request);
        // 502: handed to PHP, where nothing listens.
        assert.equal(real.status === 502, CASES[key][1][i], `${key}: ${ours.request} gave ${real.status}`);
        assert.equal(ours.verdict === 'runs', real.status === 502, `${key}: ${ours.request}`);
        if (!ours.winner) continue;
        const [, , line] = /^(.+?):(\d+):/.exec(ours.winner);
        const text = (await inside('cat /etc/nginx/conf.d/default.conf')).split('\n')[Number(line) - 1];
        assert.equal(/add_header X-Loc (\w+)/.exec(text)?.[1], real.location, `${key}: ${ours.request} was answered by ${real.location}`);
      }
    }
  });

  test('the fix that is offered closes the hole', async () => {
    for (const path of [`${URI}/x.php`, `${URI}/2026/01/x.php`, `${URI}/x.php/y.jpg`, `${URI}/2026/01/X.PHP`]) {
      assert.notEqual((await ask('fixed.test', path)).status, 502, path);
    }
  });
});
