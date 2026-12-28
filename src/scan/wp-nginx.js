// Reads the output of "nginx -T" as nginx does, to answer one question: does a PHP file in the
// uploads folder of a WordPress site run? The output can hold secrets: it is only read in memory, and
// only location lines are told. The text comes from the server, so it is not trusted.
import path from 'node:path';
import vm from 'node:vm';

const MAX_DEPTH = 20;
const MAX_NODES = 100_000;
const MAX_REGEX = 1000;
const REGEX_MS = 100;
// All patterns of one configuration together.
const REGEX_TOTAL_MS = 5000;

/** Words and the signs { } ; with their lines. # starts a comment only where a word could start. */
export function tokenize(text) {
  const out = [];
  let line = 1;
  let i = 0;
  const n = text.length;
  while (i < n) {
    const c = text[i];
    if (c === '\n') line += 1;
    if (/\s/.test(c)) {
      i += 1;
    } else if (c === '#') {
      while (i < n && text[i] !== '\n') i += 1;
    } else if (c === '{' || c === '}' || c === ';') {
      out.push({ sign: c, line });
      i += 1;
    } else {
      const quote = c === '"' || c === "'" ? c : null;
      const start = line;
      let word = '';
      if (quote) i += 1;
      while (i < n) {
        const d = text[i];
        if (quote ? d === quote : /[\s;{]/.test(d)) break;
        if (d === '\\' && i + 1 < n) {
          const next = text[i + 1];
          // As nginx: a backslash before these is taken away, else both stay (\. in a pattern).
          word += /["'\\ ;{}]/.test(next) ? next : d + next;
          i += 2;
          continue;
        }
        if (d === '$' && text[i + 1] === '{') {
          const end = text.indexOf('}', i);
          if (end > 0) {
            word += text.slice(i, end + 1);
            i = end + 1;
            continue;
          }
        }
        if (d === '\n') line += 1;
        word += d;
        i += 1;
      }
      if (quote) i += 1;
      out.push({ word, line: start });
    }
  }
  return out;
}

/** The directives of one file: {name, args, block, file, line}. */
export function parseBlocks(text, file = '') {
  const tokens = tokenize(text);
  let at = 0;
  const block = (depth) => {
    const list = [];
    let words = [];
    let line = 0;
    while (at < tokens.length) {
      const token = tokens[at++];
      if (token.word !== undefined) {
        if (!words.length) line = token.line;
        words.push(token.word);
        continue;
      }
      if (token.sign === '}') return list;
      const inner = token.sign === '{' && depth < MAX_DEPTH ? block(depth + 1) : null;
      if (words.length) list.push({ name: words[0], args: words.slice(1), block: inner, file, line });
      words = [];
    }
    return list;
  };
  return block(0);
}

const MARK = /^# configuration file (.+):$/;

function globPattern(glob) {
  const source = glob.replace(/\[[^\]/]*\]|\*|\?|[.+^${}()|\\[\]]/g, (part) => {
    if (part === '*') return '[^/]*';
    if (part === '?') return '[^/]';
    return part.length > 1 ? part : `\\${part}`;
  });
  try {
    return new RegExp(`^${source}$`);
  } catch {
    return /(?!)/;
  }
}

/** The whole configuration as one tree: "nginx -T" prints each file once, so includes are put in. */
export function parseDump(text) {
  const files = new Map();
  let name = null;
  let lines = [];
  const keep = () => name && !files.has(name) && files.set(name, lines.join('\n'));
  for (const line of text.split('\n')) {
    const found = MARK.exec(line);
    if (found) {
      keep();
      name = found[1];
      lines = [];
    } else lines.push(line);
  }
  keep();
  const main = files.keys().next().value;
  if (!main) return [];
  const prefix = path.posix.dirname(main);
  const names = [...files.keys()].sort();
  const parsed = new Map();
  const tree = (file) => {
    if (!parsed.has(file)) parsed.set(file, parseBlocks(files.get(file), file));
    return parsed.get(file);
  };
  let count = 0;
  const expand = (nodes, depth) =>
    nodes.flatMap((node) => {
      if ((count += 1) > MAX_NODES || depth > MAX_DEPTH) return [];
      if (node.name === 'include' && node.args.length === 1) {
        const pattern = globPattern(path.posix.resolve(prefix, node.args[0]));
        return names.filter((file) => pattern.test(file)).flatMap((file) => expand(tree(file), depth + 1));
      }
      return [node.block ? { ...node, block: expand(node.block, depth + 1) } : node];
    });
  return expand(tree(main), 0);
}

/**
 * Tests patterns of the server, which could be made to run for ever: each one runs with a time limit.
 * Returns true, false or null when the pattern cannot be read the way nginx reads it.
 */
export function regexTester() {
  const context = vm.createContext({});
  const script = new vm.Script('new RegExp(source, flags).test(text)');
  const done = new Map();
  let spent = 0;
  return (pattern, text, insensitive = false) => {
    const id = JSON.stringify([pattern, text, insensitive]);
    if (done.has(id)) return done.get(id);
    let source = pattern;
    let flags = insensitive ? 'i' : '';
    if (source.startsWith('(?i)')) [source, flags] = [source.slice(4), 'i'];
    source = source.replaceAll('(?P<', '(?<');
    let result = null;
    // Signs that PCRE and JavaScript read differently.
    if (source.length <= MAX_REGEX && spent < REGEX_TOTAL_MS && !/\\[AzZGQEKRXhHvVpPx]|\[\[[:.=]|\(\*/.test(source)) {
      const start = Date.now();
      Object.assign(context, { source, flags, text });
      try {
        result = script.runInContext(context, { timeout: REGEX_MS });
      } catch {
        // Not a JavaScript pattern, or it ran too long.
      }
      spent += Date.now() - start;
    }
    done.set(id, result);
    return result;
  };
}

const MODIFIERS = ['=', '^~', '~*', '~'];

function locationOf(node) {
  const [first = '', second] = node.args;
  if (MODIFIERS.includes(first)) return { mod: first, path: second ?? '' };
  const mod = MODIFIERS.find((m) => first.startsWith(m));
  return mod ? { mod, path: first.slice(mod.length) } : { mod: '', path: first };
}

const children = (node) => (node?.block ?? []).filter((d) => d.name === 'location' && d.block);
const all = (node, name) => (node?.block ?? []).filter((d) => d.name === name);
const one = (node, name) => all(node, name)[0];
/** Every location in a block, the nested ones too. */
const allLocations = (node) => children(node).flatMap((child) => [child, ...allLocations(child)]);

/**
 * The location that answers a request, as nginx picks it: exact, else the longest prefix with its
 * nested ones, and unless that one is ^~, the first pattern that fits. done: nothing outside counts.
 */
function findLocation(parent, uri, test) {
  const list = children(parent).map((node) => ({ node, ...locationOf(node) }));
  const exact = list.find((l) => l.mod === '=' && l.path === uri);
  if (exact) return { done: true, node: exact.node };
  let best = null;
  for (const l of list) {
    if ((l.mod === '' || l.mod === '^~') && uri.startsWith(l.path) && (!best || l.path.length > best.path.length)) best = l;
  }
  let node = null;
  if (best) {
    const inner = findLocation(best.node, uri, test);
    if (inner.done) return inner;
    node = inner.node ?? best.node;
  }
  if (best?.mod === '^~') return { done: false, node };
  for (const l of list) {
    if (l.mod !== '~' && l.mod !== '~*') continue;
    const match = test(l.path, uri, l.mod === '~*');
    if (match === null) return { done: true, node: l.node, unread: true };
    if (!match) continue;
    const inner = findLocation(l.node, uri, test);
    return inner.node || inner.done ? { ...inner, done: true } : { done: true, node: l.node };
  }
  return { done: false, node };
}

const PASS = ['fastcgi_pass', 'uwsgi_pass', 'scgi_pass'];

/** What happens to a request in the location that answers it: 'runs', 'blocked', 'static' or 'unknown'. */
function verdictOf(node, inherited, uri) {
  const answer = (verdict, reason = '') => ({ verdict, reason });
  if (node) {
    if (one(node, 'internal')) return answer('blocked');
    const stop = one(node, 'return');
    if (stop) return answer(stop.args[0] === '200' ? 'static' : 'blocked');
    const inIf = all(node, 'if').flatMap((d) => d.block ?? []);
    if (one(node, 'rewrite') || inIf.some((d) => d.name === 'rewrite')) return answer('unknown', 'a rewrite rule');
  }
  const scopes = [node, ...inherited].filter(Boolean);
  const rules = scopes.map((s) => s.block.filter((d) => d.name === 'allow' || d.name === 'deny')).find((list) => list.length) ?? [];
  if (rules.find((d) => d.args[0] === 'all')?.name === 'deny') {
    const any = scopes.some((s) => one(s, 'satisfy')?.args[0] === 'any');
    return any ? answer('unknown', 'a "satisfy any" rule') : answer('blocked');
  }
  const password = scopes.map((s) => one(s, 'auth_basic')).find(Boolean);
  if (password && password.args[0] !== 'off') return answer('unknown', 'a password rule');
  const tried = one(node, 'try_files') ?? inherited.map((s) => one(s, 'try_files')).find(Boolean);
  if (tried && tried.args.length > 1) {
    // The file is there only when the request names it: not so for x.php/y.jpg.
    const named = uri.endsWith('.php');
    const passes = tried.args
      .slice(0, -1)
      .some((a) => a.includes('$fastcgi_script_name') || (named && /\$(uri|request_filename)/.test(a)));
    if (!passes) {
      const fallback = tried.args.at(-1);
      if (!fallback.startsWith('=')) return answer('unknown', 'a try_files rule');
      return answer(fallback === '=200' ? 'static' : 'blocked');
    }
  }
  if (!node) return answer('static');
  let verdict = 'static';
  if (node.block.some((d) => PASS.includes(d.name))) verdict = 'runs';
  else if (node.block.some((d) => /_pass$|^content_by_|^passenger_|^js_content$/.test(d.name))) {
    return answer('unknown', 'it is passed to another server');
  }
  if (one(node, 'if') && verdict !== 'blocked') return answer('unknown', 'an "if" rule');
  return answer(verdict);
}

/** The server blocks of the web server, with what they inherit. */
export function serversOf(tree) {
  return tree
    .filter((node) => node.name === 'http' && node.block)
    .flatMap((http) =>
      http.block
        .filter((node) => node.name === 'server' && node.block)
        .map((node) => ({
          node,
          http,
          names: all(node, 'server_name').flatMap((d) => d.args),
          listen: all(node, 'listen').map((d) => d.args[0]),
          file: node.file,
          line: node.line,
        })),
    );
}

/** The folders a server block answers from: a request for uri + rest reads dir/rest. */
function foldersOf({ node, http }, real) {
  const out = [];
  const add = (dir, uri) => {
    if (!dir?.startsWith('/') || dir.includes('$')) return;
    const plain = path.posix.normalize(dir).replace(/(.)\/$/, '$1');
    out.push({ dir: plain, uri });
    if (real[dir] && real[dir] !== plain) out.push({ dir: real[dir], uri });
  };
  add((one(node, 'root') ?? one(http, 'root'))?.args[0], '');
  for (const location of allLocations(node)) {
    add(one(location, 'root')?.args[0], '');
    const alias = one(location, 'alias')?.args[0];
    const { mod, path: at } = locationOf(location);
    if (alias && mod !== '~' && mod !== '~*') add(alias, at.replace(/\/$/, ''));
  }
  return out;
}

export const within = (folder, dir) => folder === dir || folder.startsWith(dir === '/' ? dir : `${dir}/`);

/** The server blocks that serve the uploads folder of a site, each with the address of that folder. */
export function serving(servers, { folder, uploads }, real = {}) {
  return servers.flatMap((server) => {
    if (one(server.node, 'return')) return [];
    const found = foldersOf(server, real).find(
      ({ dir }) => dir !== '/' && within(uploads, dir) && (within(folder, dir) || within(dir, folder)),
    );
    return found ? [{ server, uri: `${found.uri}${uploads.slice(found.dir.length)}` }] : [];
  });
}

/** The access log files of a server block, as its configuration names them. */
export function logsOf({ node, http }) {
  const places = [node, ...allLocations(node)];
  const own = places.flatMap((place) => all(place, 'access_log'));
  return (own.length ? own : all(http, 'access_log'))
    .map((d) => d.args[0])
    .filter((file) => file?.startsWith('/') && !file.includes('$') && file !== '/dev/null');
}

const lineOf = (node) =>
  `${node.file}:${node.line}: location ${node.args.join(' ')}`.replace(/\p{Cc}+/gu, ' ').slice(0, 300);

/**
 * How a server block answers the two requests of a stranger for PHP in the uploads folder at uri.
 * Returns {verdict, reason, request, winner, unused}, the worst of the two, and both as results.
 * winner and unused are location lines only.
 */
export function judge(server, uri, test = regexTester()) {
  const { node, http } = server;
  const base = uri.replace(/\/$/, '');
  const results = [`${base}/2026/01/x.php`, `${base}/x.php/y.jpg`].map((request) => {
    const rewrites = all(node, 'rewrite').concat(all(node, 'if').flatMap((d) => all(d, 'rewrite')));
    if (rewrites.some((d) => test(d.args[0] ?? '', request) !== false)) {
      return { verdict: 'unknown', reason: 'a rewrite rule of the server block', request, winner: null, unused: [] };
    }
    const found = findLocation(node, request, test);
    const winner = found.node;
    const answer = found.unread
      ? { verdict: 'unknown', reason: 'a pattern that cannot be read here' }
      : verdictOf(winner, [node, http], request);
    // The rules that would stop the request if nginx ever came to them.
    const unused =
      answer.verdict !== 'runs'
        ? []
        : allLocations(node).filter((other) => {
            const { mod, path: at } = locationOf(other);
            const fits =
              mod === '~' || mod === '~*' ? test(at, request, mod === '~*') === true : mod !== '=' && request.startsWith(at);
            return fits && other !== winner && verdictOf(other, [], request).verdict === 'blocked';
          });
    return { ...answer, request, winner: winner && lineOf(winner), unused: unused.map(lineOf) };
  });
  const by = (verdict) => results.find((r) => r.verdict === verdict);
  return { ...(by('runs') ?? by('unknown') ?? results[0]), results };
}

/** The folders a server block answers from. */
export const rootsOf = (server, real = {}) => foldersOf(server, real).map((f) => f.dir);

/** The lines of an Apache configuration that are read, as a pattern for grep. */
export const APACHE_LINES =
  '^[[:space:]]*(</?(VirtualHost|Directory|DirectoryMatch|Files|FilesMatch|IfModule)|(ServerName|ServerAlias|DocumentRoot|CustomLog|php_flag|php_admin_flag|Require|Deny)[[:space:]])';

/** Virtual hosts, and the uploads folders whose <Directory> clearly stops PHP, from those lines. */
export function parseApache(text) {
  const hosts = [];
  const off = [];
  let host = null;
  let dir = null;
  let files = false;
  let php = false;
  let modules = 0;
  for (const line of text.split('\n').map((l) => l.trim())) {
    const [first = '', ...rest] = line.split(/\s+/);
    const word = first.toLowerCase();
    const value = (rest[0] ?? '').replace(/^"|">?$|>$/g, '');
    if (word.startsWith('<virtualhost')) host = { names: [], root: null, log: null };
    else if (word.startsWith('</virtualhost')) {
      if (host) hosts.push(host);
      host = null;
    } else if (host && (word === 'servername' || word === 'serveralias')) host.names.push(...rest.map((n) => n.toLowerCase()));
    else if (word === 'documentroot') {
      if (host) host.root = value;
      else hosts.push({ names: [], root: value, log: null });
    } else if (host && word === 'customlog') host.log = value;
    else if (word.startsWith('<directory')) dir = value.startsWith('/') ? value.replace(/(.)\/$/, '$1') : null;
    else if (word.startsWith('</directory')) dir = null;
    else if (word.startsWith('<files')) [files, php] = [true, /php|\.ph/i.test(line)];
    else if (word.startsWith('</files')) [files, php] = [false, false];
    else if (word.startsWith('<ifmodule')) modules += 1;
    else if (word.startsWith('</ifmodule')) modules -= 1;
    else if (dir && /uploads/i.test(dir)) {
      const engine = !modules && /^php(_admin)?_flag\s+engine\s+(off|0)\b/i.test(line);
      if (engine || ((!files || php) && /^(require\s+all\s+denied|deny\s+from\s+all)\b/i.test(line))) off.push(dir);
    }
  }
  return { hosts, off };
}

const fixText = (uri) =>
  [
    'Put this into the server block, or move your deny rule above the PHP rule:',
    `location ^~ ${uri.replace(/\/$/, '')}/ {`,
    '    location ~* \\.(php[3-8]?|phtml|phar|pht)(/|$) { deny all; }',
    '}',
    'Then run nginx -t, and only when it says ok: systemctl reload nginx',
  ].join('\n');

/** The finding for a server block that runs PHP in the uploads folder of a site. */
export function nginxFinding(folder, { server, uri }, result) {
  const name = server.names.filter((n) => n !== '_').join(' ') || `${server.file} ${server.listen.join(' ')}`;
  const evidence = [
    `Request: ${result.request}`,
    `Answered by: ${result.winner}`,
    ...result.unused.map((line) => `Never used for it: ${line}`),
  ].join('\n');
  return {
    category: 'wordpress',
    severity: 'high',
    title: 'The web server may run PHP files in uploads',
    where_at: `${folder} (server ${name})`,
    evidence: evidence.replace(/\p{Cc}(?<!\n)/gu, ' '),
    why: result.unused.length
      ? 'nginx uses the first pattern that fits, so the rule that should stop PHP there is never used.'
      : 'A file that an intruder gets into uploads would run.',
    fix: fixText(uri),
    dedupe_key: `wp:nginx:${folder}:${name}`,
  };
}
