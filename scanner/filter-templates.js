// Run while the image is built: picks the nuclei templates and the Nikto tests that only look.
// Everything here is an allow-list: what is not understood is left out.
//
//   node filter-templates.js <nuclei-templates source> <output folder> <nikto program folder>
import { mkdirSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import path from 'node:path';

// ---------------------------------------------------------------------------------------------------
// THE CHOICE. All of it is here.
//
// One check of one site must end in about 10 minutes at 5 requests a second, so nuclei may make at
// most MAX_REQUESTS requests. Each group below gets a share, in this order; what one does not use goes
// to the next. Inside a group the worst severity comes first (for CVEs then the ones known to be used
// in attacks and the newest), then the cheapest. A request nuclei has to make anyway costs nothing.
// Everything outside these groups is dropped.
export const MAX_REQUESTS = 2500;
export const MAX_PER_TEMPLATE = 12;
const WORDPRESS = ['wordpress', 'wp-plugin', 'wp-theme', 'wp'];
const isWordpress = (t) => t.tags.some((tag) => WORDPRESS.includes(tag));
const urgent = (t) => t.severity === 'critical' || t.severity === 'high';
export const GROUPS = [
  // Exposed files, settings, backups, logs and keys.
  { name: 'exposures', share: 800, take: (t) => t.file.startsWith('http/exposures/') },
  { name: 'misconfiguration', share: 650, take: (t) => t.file.startsWith('http/misconfiguration/') },
  { name: 'takeovers', share: 50, take: (t) => t.file.startsWith('http/takeovers/') },
  {
    name: 'panels',
    share: 350,
    take: (t) => t.file.startsWith('http/exposed-panels/') && ['info', 'low'].includes(t.severity),
  },
  { name: 'wordpress-cves', share: 300, take: (t) => t.file.startsWith('http/cves/') && urgent(t) && isWordpress(t) },
  { name: 'cves', share: 250, take: (t) => t.file.startsWith('http/cves/') && urgent(t) },
  // Is an installed WordPress plugin or theme behind its newest version?
  { name: 'wordpress-versions', share: 100, take: (t) => /^http\/technologies\/wordpress\/(plugins|themes)\//.test(t.file) },
];

// A template with one of these tags is left out. The second half is more careful than the plan asks.
export const BANNED_TAGS = [
  'intrusive', 'dos', 'fuzz', 'fuzzing', 'bruteforce', 'brute-force', 'default-login', 'oob', 'oast',
  'rce', 'cmdi', 'sqli', 'ssti', 'xxe', 'ssrf', 'injection', 'deserialization', 'fileupload', 'file-upload',
  'xss', 'csti', 'lfi', 'lfr', 'rfi', 'traversal', 'file-read', 'upload', 'exploit', 'backdoor',
  'auth-bypass', 'authentication-bypass', 'redirect', 'open-redirect', 'crlf', 'smuggling',
  'cache-poisoning', 'prototype-pollution', 'race', 'creds-stuffing', 'token-spray', 'default-logins',
  'headless', 'code', 'interactsh',
];
// And one whose name says it does one of these, whatever its tags say.
const BANNED_NAME =
  /injection|remote (code|command)|command execution|code execution|\brce\b|\bxss\b|cross[- ]site|\bssrf\b|\bxxe\b|deserialization|upload|traversal|\blfi\b|file (inclusion|read|disclosure|download|deletion|write)|arbitrary|auth\w* bypass|privilege escalation|open redirect|denial of service|password reset|account takeover|smuggling|poisoning/i;

// ---------------------------------------------------------------------------------------------------
// A reader for the part of YAML the templates are written in. Anything else is an error.

const KEY = /^("(?:[^"\\]|\\.)*"|'(?:[^']|'')*'|[^\s"'?:#[\]{}&*!|>%@`,-][^:]*?|-[^\s:][^:]*?):(?:[ ]+(.*))?$/;

const bad = () => {
  throw new Error('not understood');
};

function unquote(text) {
  if (text[0] === "'") return text.slice(1, -1).replaceAll("''", "'");
  const escapes = { n: '\n', t: '\t', r: '\r', '"': '"', '\\': '\\', '/': '/' };
  return text.slice(1, -1).replace(/\\(.)/g, (whole, c) => escapes[c] ?? whole);
}

/** Where the quoted text that starts at 0 ends (the index after the quote), or -1. */
function closing(text) {
  const quote = text[0];
  for (let i = 1; i < text.length; i += 1) {
    if (quote === '"' && text[i] === '\\') i += 1;
    else if (text[i] === quote) {
      if (quote === "'" && text[i + 1] === "'") i += 1;
      else return i + 1;
    }
  }
  return -1;
}

const onlyComment = (rest) => /^\s*$|^\s+#/.test(rest);
const uncomment = (text) => text.replace(/(^|\s)#.*$/, '').trimEnd();

function flowList(text) {
  const items = [];
  let rest = text.slice(1).trimStart();
  for (;;) {
    if (rest[0] === ']') return onlyComment(rest.slice(1)) ? items : bad();
    if (rest[0] === '"' || rest[0] === "'") {
      const end = closing(rest);
      if (end < 0) bad();
      items.push(unquote(rest.slice(0, end)));
      rest = rest.slice(end).trimStart();
    } else {
      const match = /^[^,[\]{}"'&*!#]+/.exec(rest) ?? bad();
      items.push(match[0].trim());
      rest = rest.slice(match[0].length);
    }
    if (rest[0] === ',') rest = rest.slice(1).trimStart();
    else if (rest[0] !== ']') bad();
  }
}

export function parseYaml(source) {
  const lines = source.replace(/\r\n/g, '\n').split('\n');
  let at = 0;

  const indentOf = (line) => line.length - line.trimStart().length;
  const skippable = (line) => /^\s*(#.*)?$/.test(line);
  /** The indent of the next line with content, or -1 at the end. */
  function peek() {
    while (at < lines.length && skippable(lines[at])) at += 1;
    if (at >= lines.length) return -1;
    if (/^\s*\t/.test(lines[at])) bad();
    return indentOf(lines[at]);
  }
  const isItem = (line) => /^ *-( |$)/.test(line);

  function blockScalar(header, parent) {
    const match = /^([|>])([+-]?)([1-9]?)\s*(#.*)?$/.exec(header) ?? bad();
    const [, style, chomp, given] = match;
    let indent = given ? parent + Number(given) : 0;
    const out = [];
    for (; at < lines.length; at += 1) {
      const line = lines[at];
      if (/^\s*$/.test(line)) {
        out.push(line.slice(indent || line.length));
        continue;
      }
      indent ||= indentOf(line);
      if (indentOf(line) < indent || indent <= parent) break;
      out.push(line.slice(indent));
    }
    let end = out.length;
    while (end > 0 && !out[end - 1].trim()) end -= 1;
    const body = out.slice(0, end).join(style === '|' ? '\n' : ' ');
    return chomp === '-' ? body : `${body}\n`;
  }

  /** The value written after "key:" or "-". parent is the indent of the key or of the dash. */
  function value(text, parent, inMap) {
    if (!text || text.startsWith('#')) {
      const next = peek();
      if (next > parent) return block(next);
      if (inMap && next === parent && isItem(lines[at])) return block(next);
      return null;
    }
    const first = text[0];
    if (first === '|' || first === '>') return blockScalar(text, parent);
    if (first === '[') {
      let all = text;
      while (!/\]\s*(#.*)?$/.test(all) && at < lines.length) all += ` ${lines[at++].trim()}`;
      return flowList(all);
    }
    if (first === '{') return uncomment(text) === '{}' ? {} : bad();
    if (first === '"' || first === "'") {
      let all = text;
      while (closing(all) < 0 && at < lines.length) all += ` ${lines[at++].trim()}`;
      const end = closing(all);
      if (end < 0 || !onlyComment(all.slice(end))) bad();
      return unquote(all.slice(0, end));
    }
    if ('&*!%@`'.includes(first)) bad();
    let all = uncomment(text);
    // A plain value may go on in lines that are indented further.
    while (peek() > parent) all += ` ${uncomment(lines[at++].trim())}`;
    return all;
  }

  function block(indent) {
    if (isItem(lines[at])) {
      const list = [];
      while (peek() === indent && isItem(lines[at])) {
        const rest = lines[at].slice(indent + 1);
        const text = rest.trimStart();
        const column = indent + 1 + rest.length - text.length;
        if (KEY.test(text) || isItem(text)) {
          // "- key: value" starts a block at the column of the key.
          lines[at] = ' '.repeat(column) + text;
          list.push(block(column));
        } else {
          at += 1;
          list.push(value(text, indent, false));
        }
      }
      return list;
    }
    const map = Object.create(null);
    while (peek() === indent && !isItem(lines[at])) {
      const match = KEY.exec(lines[at].slice(indent).trimEnd()) ?? bad();
      const key = match[1][0] === '"' || match[1][0] === "'" ? unquote(match[1]) : match[1];
      if (key in map) bad();
      at += 1;
      map[key] = value(match[2]?.trim() ?? '', indent, true);
    }
    if (peek() > indent) bad();
    return map;
  }

  if (peek() !== 0) bad();
  const result = block(0);
  if (peek() !== -1) bad();
  return result;
}

// ---------------------------------------------------------------------------------------------------
// Is a template one that only looks?

const METHODS = ['GET', 'HEAD', 'OPTIONS'];
const TOP_KEYS = ['id', 'info', 'http', 'variables', 'flow'];
const REQUEST_KEYS = [
  'method', 'path', 'raw', 'name', 'id', 'matchers', 'matchers-condition', 'extractors', 'stop-at-first-match',
  'redirects', 'host-redirects', 'max-redirects', 'cookie-reuse', 'disable-cookie', 'headers', 'max-size',
  'payloads', 'attack', 'req-condition', 'disable-path-automerge',
];
// Where a request goes: on the site itself, never to a host written in the template.
const ON_TARGET = /^(\{\{(BaseURL|RootURL)\}\}(?=$|[/?#])|\/(?!\/))/;
// What an attack looks like in an address.
const PAYLOAD =
  /\.\.|%2e%2e|%252e|[<>'"`\\;|]|%3c|%3e|%27|%22|%60|%00|%5c|%7c|%3b|\$\{|%24%7b|\/etc\/|etc%2f|win\.ini|\bunion\b|select(%20|\+| )|sleep(\(|%28)|[?&](cmd|exec|command)=|=(https?(:|%3a)|\/\/|%2f%2f)|interactsh/i;
const HEADER_PAYLOAD = /\$\{|\(\)\s*\{|<|\.\.\/|interactsh|\bunion\b|select |sleep\(/i;
// Headers that change what a request is, or where it goes.
const HEADER_NAMES = /^(x-http-method|x-method|x-original|x-rewrite|x-forwarded|transfer-encoding|content-length|forwarded)/i;
const HELPER = /^helpers\/wordpress\/(plugins|themes)\/[\w.-]+\.txt$/;

const isMap = (value) => value !== null && typeof value === 'object' && !Array.isArray(value);
const strings = (value) => Array.isArray(value) && value.length > 0 && value.every((v) => typeof v === 'string');
const no = (reason) => ({ ok: false, reason });

function headerProblem(name, value) {
  if (typeof value !== 'string') return 'header';
  if (HEADER_NAMES.test(name)) return 'header';
  if (name.toLowerCase() === 'host') return value === '{{Hostname}}' ? null : 'another host';
  return HEADER_PAYLOAD.test(value) ? 'payload' : null;
}

function rawProblem(raw) {
  const lines = raw.replace(/\r/g, '').split('\n');
  while (lines.length && !lines[0].trim()) lines.shift();
  const first = /^([A-Z]+) (\S+) HTTP\/(1\.[01]|2)$/.exec((lines.shift() ?? '').trim());
  if (!first) return 'raw request';
  if (!METHODS.includes(first[1])) return 'method';
  if (!ON_TARGET.test(first[2])) return 'another host';
  if (PAYLOAD.test(first[2])) return 'payload';
  let body = false;
  for (const line of lines) {
    if (!line.trim()) body = true;
    else if (body) return 'body';
    else {
      const header = /^([\w-]+):\s*(.*?)\s*$/.exec(line);
      if (!header) return 'raw request';
      const problem = headerProblem(header[1], header[2]);
      if (problem) return problem;
    }
  }
  return null;
}

/**
 * One template. helper(path) gives the text of a file of the templates, or null.
 * Returns { ok: false, reason } or { ok: true, id, severity, tags, kev, helpers, cluster, requests }.
 */
export function checkTemplate(text, { helper = () => null } = {}) {
  let doc;
  try {
    doc = parseYaml(text);
  } catch {
    return no('not understood');
  }
  if (!isMap(doc) || !isMap(doc.info) || typeof doc.id !== 'string') return no('not a template');
  for (const key of Object.keys(doc)) if (!TOP_KEYS.includes(key)) return no(`has ${key}`);
  const { info } = doc;
  const tags = (Array.isArray(info.tags) ? info.tags : String(info.tags ?? '').split(','))
    .map((tag) => String(tag).trim().toLowerCase())
    .filter(Boolean);
  const banned = tags.find((tag) => BANNED_TAGS.includes(tag));
  if (banned) return no(`tag ${banned}`);
  if (BANNED_NAME.test(String(info.name ?? ''))) return no('name');
  if ('flow' in doc && !/^\s*http\(\d+\)(\s*&&\s*http\(\d+\))*\s*;?\s*$/.test(doc.flow)) return no('flow');
  if ('variables' in doc) {
    if (!isMap(doc.variables)) return no('variables');
    for (const value of Object.values(doc.variables)) {
      if (typeof value !== 'string' || PAYLOAD.test(value.replace(/\{\{[^{}]*\}\}/g, ''))) return no('payload');
    }
  }
  if (!Array.isArray(doc.http) || !doc.http.length) return no('no http');

  const helpers = [];
  let requests = 0;
  for (const block of doc.http) {
    if (!isMap(block)) return no('request');
    for (const key of Object.keys(block)) if (!REQUEST_KEYS.includes(key)) return no(`has ${key}`);
    const { method, path: paths, raw, headers, payloads } = block;
    if (headers !== undefined) {
      if (!isMap(headers)) return no('header');
      for (const [name, value] of Object.entries(headers)) {
        const problem = headerProblem(name, value);
        if (problem) return no(problem);
      }
    }
    const names = [];
    if (payloads !== undefined) {
      // Only the one file that holds the newest version of a WordPress plugin. Never a list to try.
      if (!isMap(payloads)) return no('payloads');
      for (const [name, file] of Object.entries(payloads)) {
        const content = typeof file === 'string' && HELPER.test(file) ? helper(file) : null;
        if (!content || !/^[\w.+-]{1,40}$/.test(content.trim())) return no('payloads');
        names.push(name);
        helpers.push(file);
      }
    }
    let sent = [];
    if (raw !== undefined) {
      if (method !== undefined || paths !== undefined || !strings(raw)) return no('request');
      for (const one of raw) {
        const problem = rawProblem(one);
        if (problem) return no(problem);
      }
      sent = raw;
    } else {
      if (!METHODS.includes(method)) return no('method');
      if (!strings(paths)) return no('request');
      for (const one of paths) {
        if (!ON_TARGET.test(one) || one.startsWith('/')) return no('another host');
        if (PAYLOAD.test(one) || /\s/.test(one)) return no('payload');
      }
      sent = paths;
    }
    const used = [...sent, ...Object.values(headers ?? {})].join('\n');
    if (names.some((name) => used.includes(`{{${name}}}`))) return no('payloads');
    requests += sent.length;
  }

  // Templates that ask for the same thing in the same way share one request.
  const [only] = doc.http;
  const alone =
    doc.http.length === 1 && !('flow' in doc) && only.raw === undefined && only.payloads === undefined &&
    only.name === undefined && only['req-condition'] === undefined && !/\b(body|status_code|header)_\d\b/.test(text);
  return {
    ok: true,
    id: doc.id,
    severity: String(info.severity ?? 'unknown').toLowerCase(),
    tags,
    kev: tags.includes('kev') || tags.includes('vkev'),
    helpers,
    requests,
    cluster: alone
      ? JSON.stringify([only.method, only.path, only.headers ?? null, only.redirects, only['host-redirects']])
      : null,
  };
}

const RANK = ['critical', 'high', 'medium', 'low', 'info', 'unknown'];
const year = (file) => Number(/^http\/cves\/(\d{4})\//.exec(file)?.[1] ?? 0);

/** templates are results of checkTemplate with their file. Returns { chosen, requests, groups }. */
export function select(templates, { max = MAX_REQUESTS, perTemplate = MAX_PER_TEMPLATE, groups = GROUPS } = {}) {
  const chosen = [];
  const counts = {};
  const sent = new Set();
  const left = new Set(templates.filter((t) => t.requests <= perTemplate));
  let requests = 0;
  let budget = 0;
  for (const group of groups) {
    budget = Math.min(max, budget + group.share);
    const list = [...left].filter(group.take).sort(
      (a, b) =>
        RANK.indexOf(a.severity) - RANK.indexOf(b.severity) ||
        Number(b.kev) - Number(a.kev) ||
        year(b.file) - year(a.file) ||
        a.requests - b.requests ||
        (a.file < b.file ? -1 : 1),
    );
    counts[group.name] = 0;
    for (const template of list) {
      const cost = template.cluster !== null && sent.has(template.cluster) ? 0 : template.requests;
      if (requests + cost > budget) continue;
      requests += cost;
      if (template.cluster !== null) sent.add(template.cluster);
      left.delete(template);
      chosen.push(template);
      counts[group.name] += 1;
    }
  }
  return { chosen, requests, groups: counts };
}

// ---------------------------------------------------------------------------------------------------
// A second look at the chosen files, as plain text and apart from the reader above. It fails the build.

const FORBIDDEN = [
  ['interactsh', /interactsh/i],
  ['method', /^[ \t]*(-[ \t]+)?method:(?![ \t]*(GET|HEAD|OPTIONS)[ \t]*$)/m],
  ['raw method', /^[ \t]*(-[ \t]+)?["']?(POST|PUT|DELETE|PATCH|TRACE|CONNECT|DEBUG|PURGE|PROPFIND|PROPPATCH|MKCOL|COPY|MOVE|LOCK|UNLOCK|SEARCH)[ \t]+\S+[ \t]+HTTP\//m],
  ['protocol', /^(headless|code|javascript|network|tcp|dns|file|ssl|websocket|whois|workflows|dast|requests|self-contained):/m],
  ['key', /^[ \t]*(-[ \t]+)?(fuzzing|unsafe|race|pipeline|body|self-contained):/m],
  ['tag', new RegExp(`^[ \\t]*tags:(.*[ \\t,\\["'])?[ \\t]*(${BANNED_TAGS.join('|')})[ \\t"'\\]]*(,|$)`, 'm')],
  ['another host', /^[ \t]*Host:(?![ \t]*\{\{Hostname\}\}[ \t]*$)/im],
  // A request line or an item under "path:" that does not start on the target.
  ['request line', /^[ \t]*(-[ \t]+)?["']?(GET|HEAD|OPTIONS)[ \t]+(?!\/(?!\/)|\{\{(BaseURL|RootURL)\}\})\S+[ \t]+HTTP\//m],
  ['path', /^[ \t]*(-[ \t]+)?path:[ \t]*\n(?:[ \t]*-[ \t]+["']?\{\{(?:BaseURL|RootURL)\}\}.*\n|[ \t]*(?:#.*)?\n)*[ \t]*-[ \t]+(?!["']?\{\{(?:BaseURL|RootURL)\}\})/m],
];

/** What the plain text of a chosen template holds that it must not. */
export function secondCheck(text) {
  const clean = text.replace(/\r\n/g, '\n');
  return FORBIDDEN.filter(([, pattern]) => pattern.test(clean)).map(([name]) => name);
}

// ---------------------------------------------------------------------------------------------------
// Nikto's database of tests. Columns: id, references, tuning, address, method, match, message, data, headers.

// 2 misconfiguration, 3 information, b software, d web service, e admin console. Never 0 upload,
// 4 injection, 5 and 7 file reading, 6 denial of service, 8 command execution, 9 SQL, a login bypass,
// c remote inclusion. Tests that are only 1 ("interesting file") are mostly for dead software and do
// not fit in the 5 minutes.
const NIKTO_TUNING = /^[123bde]*[23bde][123bde]*$/;
const NIKTO_OLD = /\.(pl|cgi|exe|dll|nsf|cfm|ida|idq|htr|htw|asp|aspx|jsp|shtml|shtm|pwl|mdb|cnf|idc)\b/i;

function csv(line) {
  const fields = [];
  const field = /"((?:[^"\\]|\\.)*)"(,|$)/y;
  while (field.lastIndex < line.length) {
    const match = field.exec(line);
    if (!match) return null;
    fields.push(match[1]);
    if (!match[2]) break;
  }
  return fields;
}

export function niktoTestAllowed(line) {
  const row = csv(line.trimEnd());
  if (row?.length !== 9) return false;
  const [, , tuning, uri, method, , , data, headers] = row;
  if (!NIKTO_TUNING.test(tuning) || !METHODS.includes(method) || data || headers) return false;
  // No addresses with a query, no variable that expands into a list of guesses (WordPress has two).
  if (uri.includes('?') || uri.replaceAll('@WORDPRESS', '').includes('@')) return false;
  return !PAYLOAD.test(uri) && !NIKTO_OLD.test(uri);
}

export const filterNiktoDb = (text) => text.split('\n').filter((line) => line.startsWith('"') && niktoTestAllowed(line));

// The only plugins that stay; the rest are deleted. Gone for good: apacheusers (guesses user names),
// auth (guesses passwords), cgi, dictionary, ms10_070, optionsbleed, options (odd methods),
// put_del_test, shellshock, siebel, sitefiles (guesses file names) and the other reports.
export const NIKTO_PLUGINS = [
  'content_search', 'cookies', 'core', 'favicon', 'headers', 'msgs', 'multiple_index', 'negotiate', 'outdated',
  'paths', 'report_json', 'robots', 'springboot', 'ssl', 'tests',
];

// No update check, nothing sent to the maker of Nikto, no address of a third party.
const NIKTO_SETTINGS = {
  UPDATES: 'no', VERSION_API: '', CIRT: '', RFIURL: '', CHECKMETHODS: 'GET', '@@DEFAULT': '@@ALL;tests(report:500)',
};

export function niktoConfig(text) {
  const kept = text.split('\n').filter((line) => !Object.keys(NIKTO_SETTINGS).includes(line.split('=')[0].trim()));
  return `${[...kept, ...Object.entries(NIKTO_SETTINGS).map(([key, value]) => `${key}=${value}`)].join('\n')}\n`;
}

// Every request line of Nikto is built in this one function of its HTTP library. Whatever a plugin or
// a test asks for, only these methods leave it.
const REQUEST_LINE = 'sub http_req2line {\n    my ( $S, $hin, $UO ) = ( \'\', @_ );\n';
const GUARD = [
  '    # Holdfast: look only.',
  '    delete $$hin{whisker}->{\'full_request_override\'};',
  '    $$hin{whisker}->{\'method\'} = \'OPTIONS\'',
  '        if $$hin{whisker}->{\'method\'} !~ /\\A(?:GET|HEAD|OPTIONS)\\z/;',
  '',
].join('\n');

// The one place where a request is sent, with http and with https. Nikto's own pause is added to the
// answer time of the site, so a far site takes many times as long as needed. Here the next request
// waits only until its turn: never more than one in HOLDFAST_GAP seconds, whatever the site does.
// How many were sent is written to stderr, so that a run that was cut off can say how far it got.
const SEND = '    # all data is wrangled...actually send it now\n';
const PACE = '    holdfast_pace();\n';
const PACER = [
  '# Holdfast: one request at a time, at the rate of the check.',
  'my ( $holdfast_next, $holdfast_sent ) = ( 0, 0 );',
  '',
  'sub holdfast_pace {',
  '    require Time::HiRes;',
  '    my $gap  = $ENV{HOLDFAST_GAP} || 0.2;',
  '    my $wait = $holdfast_next - Time::HiRes::time();',
  '    Time::HiRes::sleep($wait) if $wait > 0;',
  '    $holdfast_next = Time::HiRes::time() + $gap;',
  '    print STDERR "holdfast-sent $holdfast_sent\\n" if ++$holdfast_sent % 10 == 0;',
  '}',
  '',
  '',
].join('\n');
const SENDER = 'sub _http_do_request_ex {\n';

export function patchLw2(text) {
  const once = (part) => text.split(part).length === 2;
  if (![REQUEST_LINE, SENDER, SEND].every(once)) throw new Error('LW2.pm is not the one the patch was written for.');
  return text
    .replace(REQUEST_LINE, () => REQUEST_LINE + GUARD)
    .replace(SENDER, () => PACER + SENDER)
    .replace(SEND, () => SEND + PACE);
}

function prepareNikto(dir) {
  const file = (name) => path.join(dir, name);
  const rewrite = (name, change) => writeFileSync(file(name), change(readFileSync(file(name), 'utf8')));
  let tests = [];
  rewrite('databases/db_tests', (text) => {
    tests = filterNiktoDb(text);
    if (!tests.length) throw new Error('No Nikto test is left.');
    return `${tests.join('\n')}\n`;
  });
  rewrite('plugins/LW2.pm', patchLw2);
  writeFileSync(file('nikto.conf'), niktoConfig(readFileSync(file('nikto.conf.default'), 'utf8')));
  for (const name of readdirSync(file('plugins'))) {
    const plugin = /^nikto_(\w+)\.plugin$/.exec(name)?.[1];
    if (plugin && !NIKTO_PLUGINS.includes(plugin)) rmSync(file(`plugins/${name}`));
  }
  console.log(`nikto: ${tests.length} tests`);
}

// ---------------------------------------------------------------------------------------------------

function main([source, out, nikto]) {
  const read = (file) => {
    try {
      return readFileSync(path.join(source, file), 'utf8');
    } catch {
      return null;
    }
  };
  const write = (file, text) => {
    const to = path.join(out, file);
    mkdirSync(path.dirname(to), { recursive: true });
    writeFileSync(to, text);
  };
  const templates = [];
  for (const name of readdirSync(path.join(source, 'http'), { recursive: true }).sort()) {
    if (!name.endsWith('.yaml')) continue;
    const file = `http/${name}`;
    const text = read(file);
    const result = checkTemplate(text, { helper: read });
    if (result.ok) templates.push({ ...result, file, text });
  }
  const { chosen, requests, groups } = select(templates);
  if (!chosen.length) throw new Error('No template is left.');
  for (const template of chosen) {
    const problems = secondCheck(template.text);
    if (problems.length) throw new Error(`${template.file} has: ${problems.join(', ')}`);
    write(template.file, template.text);
    for (const file of template.helpers) write(file, read(file));
  }
  write('LICENSE.md', read('LICENSE.md') ?? '');
  console.log(`nuclei: ${chosen.length} templates, about ${requests} requests`, JSON.stringify(groups));

  prepareNikto(nikto);
}

if (process.argv[1] === import.meta.filename) main(process.argv.slice(2));
