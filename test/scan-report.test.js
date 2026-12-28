import assert from 'node:assert/strict';
import { after, before, describe, test } from 'node:test';
import { NO_SIGNS, breakIn, buildReport, compare, fixFirst, fixList, htmlReport, notChecked, reportName, shortFix, toolReport, trend } from '../src/scan/report.js';
import { startApp } from './fixtures/app.js';

const EVIL = `"'><script>alert(1)</script></style></textarea><img src=x onerror=alert(2)>`;

const finding = (over) => ({
  tool: 'http',
  category: 'headers',
  severity: 'high',
  title: 'Title',
  where_at: 'https://site.test/',
  why: 'Why',
  fix: 'Fix it',
  cve: null,
  evidence: null,
  dedupe_key: over.title ?? 'k',
  ...over,
});

const scanRow = (over) => ({
  id: 2,
  state: 'done',
  scope: JSON.stringify({ host: 'site.test', ip: '93.184.216.34', groups: ['web'] }),
  score_grade: 'B',
  score_number: 88,
  counts: JSON.stringify({ critical: 0, high: 1, medium: 0, low: 0, info: 0 }),
  started_at: 1000,
  finished_at: 61_000,
  error: null,
  ...over,
});

const OFFERED = [
  { id: 'web', label: 'Website checks', tools: ['Web checks', 'nuclei'] },
  { id: 'tls', label: 'HTTPS', tools: ['testssl.sh'] },
];
const label = (id) => ({ http: 'Web checks' })[id] ?? id;

describe('report functions', () => {
  test('fix first has the next step and the other serious ones, once each', () => {
    const list = [
      finding({ severity: 'critical', title: 'A' }),
      finding({ severity: 'critical', title: 'A', tool: 'nikto' }),
      finding({ severity: 'high', title: 'B' }),
      finding({ severity: 'info', title: 'C' }),
    ];
    const { next, other } = fixFirst(list);
    const titles = [...next, ...other].map((f) => f.title).sort();
    assert.deepEqual(titles, ['A', 'B']);
    const text = fixList([...list, finding({ severity: 'low', title: 'D', evidence: 'SECRET-EVIDENCE' })]);
    assert.match(text, /1\. \[Critical\] A\n {3}Where: https:\/\/site\.test\/\n {3}Fix: Fix it/);
    assert.match(text, /\[Low\] D/);
    assert.ok(!text.includes('[Information]') && !text.includes('SECRET-EVIDENCE'));
    assert.equal(shortFix('one\n\ntwo'), 'one');
    assert.ok(shortFix('x'.repeat(1000)).length < 250);
  });

  test('a finding is only fixed when the tool that found it ran to its end', () => {
    const previous = {
      findings: [
        finding({ title: 'gone' }),
        finding({ title: 'unsure', tool: 'nuclei' }),
        finding({ title: 'both' }),
        finding({ title: 'both', tool: 'nuclei' }),
        finding({ title: 'stays' }),
      ],
      tools: [{ tool: 'http', state: 'done' }, { tool: 'nuclei', state: 'done' }],
      groups: ['web'],
    };
    const current = {
      findings: [finding({ title: 'stays' }), finding({ title: 'new' })],
      tools: [{ tool: 'http', state: 'done' }, { tool: 'nuclei', state: 'failed' }],
      groups: ['web'],
    };
    const result = compare(current, previous);
    assert.deepEqual(result.added.map((f) => f.title), ['new']);
    assert.deepEqual(result.fixed.map((f) => f.title), ['gone']);
    assert.equal(result.otherGroups, false);
    assert.equal(compare({ ...current, groups: ['tls'] }, previous).otherGroups, true);
  });

  test('only tools that ran to their end both times are compared, and the others are named', () => {
    const previous = {
      findings: [finding({ title: 'gone' }), finding({ title: 'half', tool: 'nikto' })],
      tools: [{ tool: 'http', state: 'done' }, { tool: 'nikto', state: 'failed' }, { tool: 'nuclei', state: 'timeout' }],
      groups: ['web'],
    };
    const current = {
      findings: [finding({ title: 'new' }), finding({ title: 'seen late', tool: 'nuclei' })],
      tools: [
        { tool: 'http', state: 'done' },
        { tool: 'nikto', state: 'done' },
        { tool: 'nuclei', state: 'done' },
        { tool: 'testssl', state: 'skipped' },
      ],
      groups: ['web'],
    };
    const result = compare(current, previous, (id) => label(id));
    assert.deepEqual(result.added.map((f) => f.title), ['new']);
    assert.deepEqual(result.fixed.map((f) => f.title), ['gone']);
    assert.deepEqual(result.leftOut, ['nikto', 'nuclei']);
  });

  test('the trend and the tools', () => {
    assert.deepEqual(trend([scanRow({})]), [
      { id: 2, state: 'done', at: '1970-01-01T00:01:01.000Z', grade: 'B', number: 88, counts: { critical: 0, high: 1, medium: 0, low: 0, info: 0 } },
    ]);
    assert.equal(trend([scanRow({ finished_at: null, counts: null })])[0].at, null);
    const rows = [{ tool: 'http', state: 'skipped', started_at: 1000, finished_at: 3000, summary: 'No site.', error: null }];
    assert.deepEqual(toolReport(rows, { offered: OFFERED, picked: ['web'], label }), [
      { label: 'Web checks', state: 'skipped', seconds: 2, note: 'No site.', missed: [] },
      { label: 'nuclei', state: 'unused', seconds: null, note: 'Not for this kind of target.', missed: [] },
      { label: 'testssl.sh', state: 'unpicked', seconds: null, note: '', missed: [] },
    ]);
  });

  test('the report has its shape, and hostile text stays text', () => {
    const hostile = finding({ title: EVIL, where_at: EVIL, why: EVIL, fix: EVIL, cve: EVIL, evidence: EVIL, category: EVIL });
    const report = buildReport({
      target: { name: EVIL },
      scan: scanRow({ error: EVIL, scope: JSON.stringify({ host: EVIL, ip: EVIL, groups: ['web'], sshLost: true }) }),
      findings: [hostile],
      rows: [{ tool: 'http', state: 'done', started_at: 1, finished_at: 2, summary: EVIL, error: null }],
      offered: OFFERED,
      label,
      previous: { scan: scanRow({ id: 1 }), findings: [finding({ title: `old ${EVIL}` })], tools: [{ tool: 'http', state: 'done' }], groups: ['tls'] },
    });
    assert.deepEqual(Object.keys(report), ['report', 'private', 'target', 'check', 'fixFirst', 'whatToDo', 'changes', 'notChecked', 'tools', 'findings']);
    assert.deepEqual(Object.keys(report.findings[0]), ['severity', 'title', 'where', 'fix', 'category', 'tool', 'why', 'cve', 'evidence']);
    assert.match(report.check.warning, /ignoreip/);
    assert.equal(report.changes.fixed.length, 1);
    assert.deepEqual(JSON.parse(JSON.stringify(report)), report);
    const html = htmlReport(report);
    assert.doesNotMatch(html, /<script|<img|<a\s|<\/textarea/i);
    assert.equal(html.match(/<\/style>/g).length, 1);
    assert.match(html, /This report is private/);
    assert.match(html, /http-equiv="Content-Security-Policy"/);
  });

  test('not checked: what each tool left out, the skipped ones and why', () => {
    const tool = (label, state, note = '', missed = []) => ({ label, state, note, missed });
    assert.deepEqual(
      notChecked([
        tool('Web checks', 'done'),
        tool('Trivy', 'done', '', ['Trivy: Containers after the 60th: 2 of 62.']),
        tool('nuclei', 'skipped', 'No website answered on this host.'),
        tool('ZAP', 'failed', 'ZAP did not finish.'),
        tool('Lynis', 'unpicked'),
      ]),
      [
        'Trivy: Containers after the 60th: 2 of 62.',
        'nuclei: No website answered on this host.',
        'ZAP: ZAP did not finish.',
        'Not picked for this check: Lynis.',
      ],
    );
  });

  test('what to do now for a break-in; no signs is only said when the WordPress check ran', () => {
    const ran = { tool: 'wordpress', state: 'done', missed: JSON.stringify(['WordPress: the logs.']) };
    const found = finding({ category: 'compromise' });
    assert.equal(breakIn([found], []).steps.length, 7);
    assert.match(breakIn([found], [ran]).steps.join(' '), /backup[\s\S]*does not prove/);
    assert.deepEqual(breakIn([finding({})], [ran]), { note: NO_SIGNS, missed: ['WordPress: the logs.'] });
    assert.equal(breakIn([], []), null);
    for (const state of ['skipped', 'failed', 'cancelled']) assert.equal(breakIn([], [{ ...ran, state }]), null);
    const report = (findings, rows) =>
      htmlReport(buildReport({ target: { name: 'x' }, scan: scanRow({}), findings, rows, offered: OFFERED, label }));
    assert.match(report([found], []), /<h2>What to do now<\/h2>\n<ol><li>Make a backup now/);
    assert.match(report([], [ran]), /<h2>Break-in check<\/h2>\n<p>No signs[^<]*not a proof\.<\/p>\n<p>Not checked:<\/p>\n<ul><li>WordPress: the logs\./);
    assert.doesNotMatch(report([], []), /No signs|What to do now/);
  });

  test('the file name is safe', () => {
    assert.equal(reportName('https://Site.test/"\r\n../x', 0, 'html'), 'holdfast-https-site-test-x-1970-01-01.html');
    assert.equal(reportName('***', 0, 'json'), 'holdfast-check-1970-01-01.json');
  });
});

describe('report pages', () => {
  let web;
  let run = 0;
  let answers = [];
  const adapter = {
    id: 'fake',
    label: 'Fake checks',
    group: 'web',
    applies: () => true,
    async run({ onFinding }) {
      run += 1;
      const base = { category: 'exposure', severity: 'critical', where_at: EVIL, evidence: EVIL, fix: 'Block it.' };
      if (run === 1) onFinding({ ...base, title: 'The .env file is public', dedupe_key: 'exposure:env' });
      else onFinding({ ...base, title: EVIL, dedupe_key: 'other' });
      onFinding({ category: 'x', severity: 'info', title: 'A note', fix: 'npm install next@15.5.29' });
      return { summary: 'ok', missed: ['Fake: lock file too big: /srv/big/package-lock.json.'] };
    },
  };
  before(async () => {
    const lookup = async () => [{ address: '93.184.216.34', family: 4 }];
    web = await startApp({ scanOptions: { adapters: [adapter], lookup, probe: async () => answers.shift() ?? false } });
  });
  after(() => web.stop());

  async function check(form) {
    const response = await web.post('/checks', { groups: 'web', rate: 'gentle', attested: 'yes', ...form });
    const url = response.headers.get('location');
    await web.app.locals.scans.wait(Number(url.split('/').pop()));
    return url;
  }

  test('the page compares, the downloads are locked down and need a login', async () => {
    const form = { pick: '', url: 'https://site.test' };
    const first = await check(form);
    const before_ = await (await web.get(first)).text();
    assert.match(before_, /Fix these first/);
    assert.match(before_, /Close it first, then change every password and key in it\./);
    assert.match(before_, /<details class="folded">\s*<summary>Information \(1\)/);
    assert.match(before_, /data-copy="#fix-list"/);
    assert.doesNotMatch(before_, /Since the last check/);

    const second = await check(form);
    const page = await (await web.get(second)).text();
    assert.match(page, /New since the last check \(1\)/);
    assert.match(page, /Fixed since the last check \(1\)/);
    assert.match(page, /<meter /);
    assert.ok(!page.includes('<script>alert'));

    const html = await web.get(`${second}/report.html`);
    assert.equal(html.status, 200);
    assert.match(html.headers.get('content-disposition'), /^attachment; filename="?holdfast-https-site-test-[\d-]+\.html"?$/);
    assert.equal(html.headers.get('cache-control'), 'no-store, no-transform');
    assert.equal(html.headers.get('x-content-type-options'), 'nosniff');
    assert.match(html.headers.get('content-security-policy'), /^default-src 'none'; style-src 'sha256-[^']+';.*sandbox$/);
    const file = await html.text();
    assert.ok(!file.includes('<script'));
    // Nothing that a proxy could take for a mail address.
    assert.match(file, /<!--email_off-->[\s\S]*npm install next&#64;15\.5\.29[\s\S]*<!--\/email_off-->/);
    assert.ok(!file.includes('next@15'));
    assert.match(file, /<h2>Not checked<\/h2>\n<ul><li>Fake: lock file too big/);
    assert.match(page, /<h2>Not checked<\/h2>[\s\S]*Fake: lock file too big/);
    assert.match(page, /Not checked:\n- Fake: lock file too big/);
    assert.match(page, /Done, not everything/);

    const json = await web.get(`${second}/report.json`);
    assert.match(json.headers.get('content-disposition'), /\.json"?$/);
    assert.match(json.headers.get('content-type'), /^application\/json/);
    const report = await json.json();
    assert.equal(report.findings[0].evidence, EVIL);
    assert.equal(report.changes.fixed[0].title, 'The .env file is public');
    assert.deepEqual(report.notChecked, ['Fake: lock file too big: /srv/big/package-lock.json.']);

    for (const url of [`${second}/report.html`, `${second}/report.json`]) {
      const response = await fetch(web.base + url, { redirect: 'manual' });
      assert.equal(response.headers.get('location'), '/login', url);
    }
    assert.equal((await web.get(`${second}/report.pdf`)).status, 404);
  });

  test('an SSH port that stops answering is said', async () => {
    const id = web.addServer({ name: 'box' });
    answers = [true, false];
    const lost = await check({ pick: `${id}`, url: '' });
    assert.match(await (await web.get(lost)).text(), /stopped answering during the check/);
    answers = [true, true];
    const fine = await check({ pick: `${id}`, url: '' });
    assert.doesNotMatch(await (await web.get(fine)).text(), /stopped answering/);
    assert.match(await (await web.get('/checks/new')).text(), /ignoreip/);
  });
});
