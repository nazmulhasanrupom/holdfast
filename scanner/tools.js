// The tools a job may run. Nothing outside this table can be started.
//
// { id, command, args(job) -> array, limitMs, okCodes, usesProxy, output: 'stdout' | 'file',
//   env(job) -> more variables, files(job) -> { name: content } written into the job's folder first,
//   outputName: the name of outputFile when the tool insists on one,
//   single: only one job of this tool at a time, mustUseProxy: fails when nothing went through it }
//
// job holds only checked values: host, ip, port, scheme, rate, proxy (the scope proxy's address, when
// usesProxy), dir (the job's own folder) and outputFile (where a tool with output 'file' writes).
import { PORTS } from './ports.js';
import { zapArgs, zapPlan } from './zap.js';

// Only scripts that read what a service says about itself. Never a category of scripts.
const SCRIPTS = [
  'ssl-cert',
  'ssh2-enum-algos',
  'redis-info',
  'mongodb-info',
  'memcached-info',
  'mysql-info',
  'docker-version',
].join(',');

const v6 = (job) => (job.ip.includes(':') ? ['-6'] : []);

/** The address of the site. The usual port is left out, as a browser does. */
function siteUrl({ host, port, scheme }) {
  const to = scheme ?? (port === 80 ? 'http' : 'https');
  const usual = port === (to === 'https' ? 443 : 80);
  return `${to}://${host.includes(':') ? `[${host}]` : host}${usual ? '' : `:${port}`}`;
}

export const NIKTO_SECONDS = 600;

export const TEMPLATES = '/opt/nuclei-templates';

export const TOOLS = [
  {
    id: 'nmap',
    command: 'nmap',
    // A plain connect scan: the container may not use raw sockets.
    args: (job) => [
      '-sT', '-Pn', '-n', '--unprivileged',
      '-p', PORTS,
      '--max-rate', String(job.rate),
      '--max-retries', '1',
      '-sV', '--version-light',
      '--script', SCRIPTS,
      '-oX', '-',
      ...v6(job),
      job.ip,
    ],
    limitMs: 12 * 60_000,
    okCodes: [0],
    usesProxy: false,
    output: 'stdout',
  },
  {
    id: 'ssh-audit',
    command: 'python3',
    // The standard audit of one server, and nothing else: the connection rate test is switched off,
    // and no DHEat, connection rate test, policy or group size option is ever given.
    args: (job) => [
      '-I', '-B', '/opt/ssh-audit/paced.py', String(job.rate),
      '-j', '-n', '--skip-rate-test',
      '-t', '10',
      '-p', String(job.port),
      ...v6(job),
      job.ip,
    ],
    limitMs: 3 * 60_000,
    // 2 and 3: it found something.
    okCodes: [0, 2, 3],
    usesProxy: false,
    output: 'stdout',
  },
  {
    id: 'testssl',
    command: '/opt/testssl/testssl.sh',
    // Protocols, cipher groups, forward secrecy, the certificate and the cipher order. No tests for
    // holes and no client simulation. Every connection goes through the scope proxy, at its rate.
    args: (job) => [
      '--ip', job.ip,
      '-n', 'none',
      '--proxy', new URL(job.proxy).host,
      '--warnings', 'off',
      '--quiet',
      '--color', '0',
      '--connect-timeout', '10',
      '--openssl-timeout', '10',
      '-p', '-s', '-f', '-S', '-P',
      '--jsonfile', job.outputFile,
      ...v6(job),
      `${job.host.includes(':') ? `[${job.host}]` : job.host}:${job.port}`,
    ],
    limitMs: 10 * 60_000,
    okCodes: [0],
    usesProxy: true,
    output: 'file',
  },
  {
    id: 'nuclei',
    command: 'nuclei',
    // Only the filtered templates (filter-templates.js), only signed ones, only http. Nothing is
    // looked up or sent anywhere else: no interactsh, no update check, no cloud, no redirects.
    args: (job) => [
      '-u', siteUrl(job),
      '-t', TEMPLATES,
      '-ud', TEMPLATES,
      '-pt', 'http',
      '-p', job.proxy,
      '-ni', '-duc', '-dut', '-dr', '-nh', '-no-stdin',
      // One request at a time, evenly spaced: "-rl 5" alone would send five at once each second.
      '-rl', '1',
      '-rld', `${Math.ceil(1000 / job.rate)}ms`,
      '-c', '5',
      '-bs', '1',
      '-pc', '1',
      '-timeout', '10',
      '-retries', '0',
      '-jsonl', '-silent', '-nc', '-ot',
      '-rss', '4096',
    ],
    // nuclei would ask public DNS servers for the name. With this it reads the pinned address instead.
    files: (job) => ({ hosts: `${job.ip} ${job.host}\n` }),
    env: (job) => ({ HOSTS_PATH: `${job.dir}/hosts`, DISABLE_CLOUD_UPLOAD: 'true' }),
    limitMs: 12 * 60_000,
    okCodes: [0],
    usesProxy: true,
    output: 'stdout',
  },
  {
    id: 'nikto',
    command: '/opt/nikto/nikto.pl',
    // Its database, plugins and settings are cut down when the image is built (filter-templates.js).
    // No mutation, no evasion, no update check, no user names.
    args: (job) => {
      const url = siteUrl(job);
      return [
        '-config', '/opt/nikto/nikto.conf',
        '-host', url,
        url.startsWith('https:') ? '-ssl' : '-nossl',
        '-useproxy', job.proxy,
        '-Tuning', '23bde',
        '-Cgidirs', 'none',
        // No -Pause: the patched library keeps the rate (patchLw2), also inside an https tunnel.
        '-maxtime', `${NIKTO_SECONDS}s`,
        '-timeout', '10',
        '-nocheck', '-nointeractive',
        '-ask', 'no',
        '-Format', 'json',
        '-output', job.outputFile,
      ];
    },
    env: (job) => ({ HOLDFAST_GAP: (1 / job.rate).toFixed(3) }),
    // About 1200 requests: 4 minutes at the gentle rate, 8 when each answer takes 0.4 s.
    limitMs: 12 * 60_000,
    okCodes: [0, 1],
    usesProxy: true,
    output: 'file',
    // Nikto adds the ending itself when it is not there.
    outputName: 'output.json',
  },
  {
    id: 'zap',
    command: '/opt/jre/bin/java',
    args: zapArgs,
    // Java reads names only from this file. The target is not in it, so only the proxy can reach it.
    files: (job) => ({ 'plan.yaml': zapPlan(siteUrl(job), job.dir), hosts: '127.0.0.1 localhost\n' }),
    limitMs: 9 * 60_000,
    // 2: it ran, with warnings.
    okCodes: [0, 2],
    usesProxy: true,
    // A run of which the proxy saw nothing did not do what it should: it counts as failed.
    mustUseProxy: true,
    output: 'file',
    outputName: 'report.json',
    // Two Java programs do not fit in the memory of the container.
    single: true,
  },
];
