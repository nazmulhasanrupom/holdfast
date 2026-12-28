// Keeps secrets out of evidence. A finding shows that something is readable, never what is in it.

const HIDDEN = '*****';

/** name=value becomes name=*****, the attributes stay. */
export const maskCookie = (cookie) => {
  const [pair, ...attributes] = cookie.split(';');
  const at = pair.indexOf('=');
  return [at > 0 ? `${pair.slice(0, at)}=${HIDDEN}` : HIDDEN, ...attributes].join(';');
};

/** Only the key names of a .env file, never a value. */
export function envKeys(body) {
  const keys = [];
  let hidden = 0;
  let quote = null;
  let pem = false;
  for (const line of body.split(/\r?\n/)) {
    if (quote || pem) {
      if (quote && line.includes(quote)) quote = null;
      if (line.includes('-----END')) pem = false;
      continue;
    }
    if (!line.trim() || line.trimStart().startsWith('#')) continue;
    const match = /^\s*(?:export\s+)?([A-Z][A-Z0-9_]{0,63})\s*=(.*)$/.exec(line);
    if (!match) {
      hidden += 1;
      if (line.includes('-----BEGIN')) pem = true;
      continue;
    }
    keys.push(match[1]);
    const value = match[2].trim();
    if ((value[0] === '"' || value[0] === "'") && !value.slice(1).includes(value[0])) quote = value[0];
    else if (value.includes('-----BEGIN') && !value.includes('-----END')) pem = true;
  }
  return { keys, hidden };
}

/** The lines of envKeys as evidence. */
export function envEvidence(body) {
  const { keys, hidden } = envKeys(body);
  return [...keys.map((key) => `${key}=${HIDDEN}`), hidden ? `(${hidden} other lines not shown)` : ''].join('\n');
}

/**
 * For a file that should not be readable at all: the names of its settings and its section titles.
 * Everything else is left out.
 */
export function keyNames(body) {
  const shown = [];
  let hidden = 0;
  for (const line of body.split(/\r?\n/).slice(0, 200)) {
    if (!line.trim()) continue;
    const section = /^\s*(\[[A-Za-z][\w .-]{0,40}(?: "[\w.-]{0,40}")?\])\s*$/.exec(line);
    const setting = /^\s*(?:export\s+)?["']?([A-Za-z_$][\w.$-]{0,40})["']?\s*(?:=|:(?!\/\/))/.exec(line);
    // A long run of letters and digits may be the secret itself.
    if (section) shown.push(section[1]);
    else if (setting && !/(?=[A-Za-z]*\d)[A-Za-z0-9]{20}/.test(setting[1])) shown.push(`${setting[1]}=${HIDDEN}`);
    else hidden += 1;
  }
  return [...shown.slice(0, 20), hidden ? `(${hidden} other lines not shown)` : ''].filter(Boolean).join('\n');
}

const SECRET_NAME = '(?:pass(?:word|wd|phrase)?|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|key|auth(?:orization)?|credentials?|session(?:[_-]?id)?|sid|cookie|dsn|salt|signature|jwt|bearer|database[_-]?url)';

const RULES = [
  [/-----BEGIN [A-Z ]*-----[\s\S]*?(-----END [A-Z ]*-----|$)/g, HIDDEN],
  // user:password@ in an address.
  [/(\b[a-z][a-z0-9+.-]{1,20}:\/\/)[^\s/"'<>@]+@/gi, `$1${HIDDEN}@`],
  [/\b(authorization|proxy-authorization)(\s*[:=]\s*)[^\r\n]+/gi, `$1$2${HIDDEN}`],
  [/^(set-cookie|cookie)(\s*:\s*)([^\r\n]+)$/gim, (all, name, colon, value) => `${name}${colon}${maskCookie(value)}`],
  // "password": "x", DB_PASSWORD=x, api_key: x, define('DB_PASSWORD', 'x')
  [new RegExp(`([\\w.-]*${SECRET_NAME}[\\w.-]*["']?\\s*(?:=>|=|:|,)\\s*)(?!\\*{5})("[^"\\r\\n]*"?|'[^'\\r\\n]*'?|[^\\s,;&<>"']+)`, 'gi'), `$1${HIDDEN}`],
  [/(<input[^>]*type=["']?(?:password|hidden)["']?[^>]*value=)("[^"]*"|'[^']*')/gi, `$1"${HIDDEN}"`],
  // Keys that can be told by how they start.
  [/\b(AKIA|ASIA|ghp_|gho_|ghs_|github_pat_|glpat-|sk_live_|rk_live_|sk-|xox[abprs]-|AIza|ya29\.|eyJ)[\w.+/=-]{8,}/g, HIDDEN],
  // Any long run of letters and digits together.
  [/\b(?=[A-Za-z+/_-]*\d)(?=[\d+/_-]*[A-Za-z])[A-Za-z0-9+/_-]{24,}={0,2}/g, HIDDEN],
];

/** Text with what looks like a password, a key or a token replaced by *****. */
export const maskSecrets = (text) => RULES.reduce((out, [pattern, by]) => out.replace(pattern, by), String(text));
