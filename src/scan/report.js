// What the result page and the downloaded report say about one check. Pure functions: the rows go
// in, plain objects or text come out. Every value here may come from a tool, so it is not trusted.
import { createHash } from 'node:crypto';
import { dedupe, score } from './score.js';

export const SEVERITIES = [
  ['critical', 'Critical'],
  ['high', 'High'],
  ['medium', 'Medium'],
  ['low', 'Low'],
  ['info', 'Information'],
];

const LABELS = Object.fromEntries(SEVERITIES);
const ORDER = Object.keys(LABELS);
const bySeverity = (a, b) => ORDER.indexOf(a.severity) - ORDER.indexOf(b.severity);
const FINISHED = ['done', 'partial'];
const SHORT = 240;

export const PRIVATE_NOTE =
  'This report is private. It shows weak points of your system. Share it only with people who may fix them.';
export const SSH_LOST =
  'The SSH port of this server stopped answering during the check. fail2ban or a firewall may have blocked the address of Holdfast, so backups over SSH can fail for a while. Add that address to "ignoreip".';

/** The first paragraph of a fix, cut to a few lines. */
export function shortFix(fix) {
  const [first] = String(fix ?? '').split(/\n\s*\n/);
  return first.length > SHORT ? `${first.slice(0, SHORT).trimEnd()}…` : first;
}

/** next is what brings the next grade, other the rest of the critical and high ones. No repeats. */
export function fixFirst(findings) {
  const step = score(findings).next;
  const next = step?.findings ?? [];
  const taken = new Set(next.map((f) => f.dedupe_key || f));
  const other = dedupe(findings)
    .filter((f) => (f.severity === 'critical' || f.severity === 'high') && !taken.has(f.dedupe_key || f))
    .sort(bySeverity);
  return { grade: step?.grade ?? null, next, other };
}

/** Titles, places and fixes of everything that has something to do, as plain text. No evidence. */
export function fixList(findings) {
  const { next, other } = fixFirst(findings);
  const first = [...next, ...other];
  const taken = new Set(first.map((f) => f.dedupe_key || f));
  const rest = dedupe(findings)
    .filter((f) => f.severity !== 'info' && !taken.has(f.dedupe_key || f))
    .sort(bySeverity);
  return [...first, ...rest]
    .map((f, i) =>
      [
        `${i + 1}. [${LABELS[f.severity] ?? f.severity}] ${f.title}`,
        f.where_at ? `   Where: ${f.where_at}` : '',
        f.fix ? `   Fix: ${f.fix.replace(/\n/g, '\n   ')}` : '',
      ]
        .filter(Boolean)
        .join('\n'),
    )
    .join('\n\n');
}

const GRADES = 'ABCDF';
const serious = (finding) => finding.severity === 'critical' || finding.severity === 'high';
const doneTools = (check) => new Set(check.tools.filter((t) => t.state === 'done').map((t) => t.tool));

/**
 * Did a check get worse? current is { findings, tools }, earlier the finished checks before it,
 * newest first. Each tool that ran to its end is compared with the last time it did so, so that a
 * tool that did not run looks neither like a fix nor like a new problem. added are the new critical
 * and high findings; before and after are the grades of what could be compared, or null.
 */
export function changeSince(current, earlier) {
  const none = { before: null, after: null, worse: false, trend: null };
  if (!earlier.length) return { ...none, added: dedupe(current.findings.filter(serious)) };
  const tools = doneTools(current);
  const known = new Set();
  const know = (check) => {
    const ran = doneTools(check);
    for (const f of check.findings) if (ran.has(f.tool)) known.add(f.dedupe_key);
  };
  know(earlier[0]);
  const compared = new Set();
  const old = [];
  for (const tool of tools) {
    const base = earlier.find((check) => doneTools(check).has(tool));
    if (!base) continue;
    know(base);
    compared.add(tool);
    old.push(...base.findings.filter((f) => f.tool === tool));
  }
  const mine = current.findings.filter((f) => tools.has(f.tool));
  const added = dedupe(mine.filter((f) => serious(f) && !known.has(f.dedupe_key)));
  if (!compared.size) return { ...none, added };
  const before = score(old).grade;
  const after = score(mine.filter((f) => compared.has(f.tool))).grade;
  const step = GRADES.indexOf(after) - GRADES.indexOf(before);
  let trend = step < 0 ? 'better' : 'same';
  if (step > 0 || (!step && added.length)) trend = 'worse';
  return { before, after, worse: step > 0, trend, added };
}

/**
 * What changed since an earlier check. current and previous are { findings, tools, groups }.
 * As in changeSince, only tools that ran to their end are compared, here in both of the two checks.
 * leftOut names the other tools. A finding only counts as fixed when every tool that found it ran to
 * its end this time.
 */
export function compare(current, previous, label = (id) => id) {
  const done = doneTools(current);
  const compared = new Set([...doneTools(previous)].filter((tool) => done.has(tool)));
  const now = new Set(current.findings.map((f) => f.dedupe_key));
  const before = new Set(previous.findings.map((f) => f.dedupe_key));
  const unsure = new Set(previous.findings.filter((f) => !compared.has(f.tool)).map((f) => f.dedupe_key));
  const mine = (check) => check.findings.filter((f) => compared.has(f.tool));
  // A tool that was skipped in both checks has nothing that could be missing here.
  const ran = [...current.tools, ...previous.tools].filter((t) => t.state !== 'skipped');
  const same = [...current.groups].sort().join() === [...previous.groups].sort().join();
  return {
    added: dedupe(mine(current).filter((f) => !before.has(f.dedupe_key))).sort(bySeverity),
    fixed: dedupe(mine(previous).filter((f) => !now.has(f.dedupe_key) && !unsure.has(f.dedupe_key))).sort(bySeverity),
    leftOut: [...new Set(ran.map((t) => t.tool))].filter((tool) => !compared.has(tool)).map(label),
    otherGroups: !same,
  };
}

/** The checks of a target, newest first, as the rows of the trend table. */
export function trend(scans) {
  return scans.map((scan) => ({
    id: scan.id,
    state: scan.state,
    at: scan.finished_at ? new Date(scan.finished_at).toISOString() : null,
    grade: scan.score_grade,
    number: scan.score_number,
    counts: scan.counts ? JSON.parse(scan.counts) : null,
  }));
}

/**
 * Every tool: what ran and for how long, what did not and why, and the tools of groups that were not
 * picked. rows are scan_tools, offered is groups() of the engine, picked the group ids of the check.
 */
export function toolReport(rows, { offered, picked, label }) {
  const ran = rows.map((row) => ({
    label: label(row.tool),
    state: row.state,
    seconds: row.started_at && row.finished_at ? Math.round((row.finished_at - row.started_at) / 1000) : null,
    note: row.error ?? row.summary ?? '',
    missed: row.missed ? JSON.parse(row.missed) : [],
  }));
  const known = new Set(ran.map((tool) => tool.label));
  const rest = offered.flatMap((group) =>
    group.tools
      .filter((name) => !known.has(name))
      .map((name) => ({
        label: name,
        state: picked.includes(group.id) ? 'unused' : 'unpicked',
        seconds: null,
        note: picked.includes(group.id) ? 'Not for this kind of target.' : '',
        missed: [],
      })),
  );
  return [...ran, ...rest];
}

const NOT_RUN = { skipped: 'Skipped.', failed: 'Did not finish.', cancelled: 'Stopped before it was done.', pending: 'Did not run.' };

/** Everything that was not looked at, one plain line each, from what each tool reported. */
export function notChecked(tools) {
  const lines = tools.flatMap((tool) => {
    if (tool.missed.length) return tool.missed;
    if (tool.state === 'unused') return [`${tool.label}: ${tool.note}`];
    return Object.hasOwn(NOT_RUN, tool.state) ? [`${tool.label}: ${tool.note || NOT_RUN[tool.state]}`] : [];
  });
  const unpicked = tools.filter((tool) => tool.state === 'unpicked').map((tool) => tool.label);
  if (unpicked.length) lines.push(`Not picked for this check: ${unpicked.join(', ')}.`);
  return lines;
}

const STEPS = [
  'Make a backup now and keep it apart from the others. It shows what happened.',
  'Do not only delete the file or account that was found. There are often more.',
  'Find out when it came: look at its date, and check the web logs around that time.',
  'Update WordPress, all plugins and all themes.',
  'Change all passwords (WordPress, database, SSH, hosting) and the keys in wp-config.php. New keys end all sessions.',
  'Restore a clean backup from before that date, or install WordPress and the plugins again.',
  'Check again. A check that finds nothing does not prove that the site is clean.',
];
export const NO_SIGNS = 'No signs of a break-in were found by these checks. That is not a proof.';

/**
 * What the reader should do about a break-in: { steps } when a finding points to one, { note, missed }
 * when the WordPress check ran and found none, or null. rows are scan_tools.
 */
export function breakIn(findings, rows) {
  if (findings.some((f) => f.category === 'compromise' && f.severity !== 'info')) return { steps: STEPS };
  const tool = rows.find((row) => row.tool === 'wordpress');
  if (tool?.state !== 'done') return null;
  return { note: NO_SIGNS, missed: tool.missed ? JSON.parse(tool.missed) : [] };
}

/** The fix list to copy, with what was not checked under it. */
export function copyText(findings, missed) {
  const gaps = missed.length ? `Not checked:\n${missed.map((line) => `- ${line}`).join('\n')}` : '';
  return [fixList(findings), gaps].filter(Boolean).join('\n\n');
}

const iso = (time) => (time ? new Date(time).toISOString() : null);

const item = (f) => ({ severity: f.severity, title: f.title, where: f.where_at ?? '', fix: f.fix ?? '' });

/**
 * The whole report. findings carry their evidence as text, as it is stored (already masked).
 * previous is null or { scan, findings, tools, groups }.
 */
export function buildReport({ target, scan, findings, rows, offered, label, previous = null }) {
  const scope = JSON.parse(scan.scope);
  const scored = scan.score_grade !== null;
  const first = fixFirst(findings);
  const changes =
    previous && FINISHED.includes(scan.state)
      ? compare({ findings, tools: rows, groups: scope.groups }, previous, label)
      : null;
  const tools = toolReport(rows, { offered, picked: scope.groups, label });
  return {
    report: 'Holdfast security check',
    private: PRIVATE_NOTE,
    target: { name: target.name, host: scope.host, ip: scope.ip },
    check: {
      id: scan.id,
      state: scan.state,
      startedAt: iso(scan.started_at),
      finishedAt: iso(scan.finished_at),
      grade: scan.score_grade,
      number: scan.score_number,
      counts: scored ? JSON.parse(scan.counts) : null,
      error: scan.error,
      warning: scope.sshLost ? SSH_LOST : null,
    },
    fixFirst: scored ? [...first.next, ...first.other].map(item) : [],
    whatToDo: breakIn(findings, rows),
    changes: changes && {
      since: iso(previous.scan.finished_at),
      otherGroups: changes.otherGroups,
      leftOut: changes.leftOut,
      new: changes.added.map(item),
      fixed: changes.fixed.map(item),
    },
    notChecked: notChecked(tools),
    tools,
    findings: [...findings].sort(bySeverity).map((f) => ({
      ...item(f),
      category: f.category,
      tool: label(f.tool),
      why: f.why ?? '',
      cve: f.cve ?? null,
      evidence: f.evidence ?? null,
    })),
  };
}

// "@" too, so that a proxy does not take "next@15.5.29" for a mail address when the file goes through one.
const ENTITIES = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;', '@': '&#64;' };
const esc = (value) => String(value ?? '').replace(/[&<>"'@]/g, (c) => ENTITIES[c]);

const STYLE = `
body { margin: 0 auto; max-width: 52rem; padding: 1.5rem; font: 1rem/1.5 system-ui, sans-serif; color: #161715; overflow-wrap: anywhere; }
h1, h2, h3 { line-height: 1.2; }
article { border-top: 1px solid #999; padding-top: 0.5rem; }
pre { white-space: pre-wrap; overflow-wrap: anywhere; background: #f1efe9; padding: 0.6rem; font-size: 0.85rem; }
.private { border: 2px solid #a63a1b; padding: 0.75rem; }
@media print { body { padding: 0; max-width: none; } h2, h3 { break-after: avoid; } }
`;

const styleHash = createHash('sha256').update(STYLE).digest('base64');
const POLICY = `default-src 'none'; style-src 'sha256-${styleHash}'; base-uri 'none'; form-action 'none'`;
/** The header of the download: nothing in the page may run or load. */
export const REPORT_CSP = `${POLICY}; frame-ancestors 'none'; sandbox`;

const STATE_WORDS = {
  queued: 'Waiting',
  running: 'Running',
  pending: 'Waiting',
  done: 'Done',
  partial: 'Partly done',
  failed: 'Failed',
  skipped: 'Skipped',
  cancelled: 'Stopped',
  unused: 'Not run',
  unpicked: 'Not picked',
};

const when = (value) => (value ? `${value.slice(0, 16).replace('T', ' ')} UTC` : '');

const titles = (items) =>
  items.length
    ? `<ul>${items.map((f) => `<li>[${esc(LABELS[f.severity])}] ${esc(f.title)}${f.where ? ` (${esc(f.where)})` : ''}</li>`).join('')}</ul>`
    : '<p>None.</p>';

function whatToDo(advice) {
  if (!advice) return '';
  const list = advice.steps
    ? `<ol>${advice.steps.map((line) => `<li>${esc(line)}</li>`).join('')}</ol>`
    : `<p>${esc(advice.note)}</p>${advice.missed.length ? `\n<p>Not checked:</p>\n<ul>${advice.missed.map((line) => `<li>${esc(line)}</li>`).join('')}</ul>` : ''}`;
  return `<h2>${advice.steps ? 'What to do now' : 'Break-in check'}</h2>\n${list}`;
}

/** One self-contained file: its own style, no scripts, no links, everything escaped. */
export function htmlReport(report) {
  const { target, check, changes } = report;
  const counts = check.counts
    ? SEVERITIES.map(([id, name]) => `${name}: ${Number(check.counts[id])}`).join(', ')
    : '';
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="${esc(POLICY)}">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Security check of ${esc(target.name)}</title>
<style>${STYLE}</style>
</head>
<body>
<!--email_off-->
<p class="private">${esc(report.private)}</p>
<h1>Security check of ${esc(target.name)}</h1>
<p>${esc(target.host)} (${esc(target.ip)}), ${esc(STATE_WORDS[check.state])} ${esc(when(check.finishedAt))}</p>
${check.grade ? `<h2>Grade ${esc(check.grade)}, ${Number(check.number)} of 100</h2>\n<p>${esc(counts)}</p>` : ''}
${check.error ? `<p>${esc(check.error)}</p>` : ''}
${check.warning ? `<p>${esc(check.warning)}</p>` : ''}
${whatToDo(report.whatToDo)}
${report.fixFirst.length ? `<h2>Fix these first</h2>\n<ol>${report.fixFirst.map((f) => `<li>${esc(f.title)}${f.where ? `<br>${esc(f.where)}` : ''}<br>${esc(shortFix(f.fix))}</li>`).join('')}</ol>` : ''}
${changes ? `<h2>Since the check of ${esc(when(changes.since))}</h2>${changes.otherGroups ? '\n<p>The two checks ran other tool groups.</p>' : ''}${changes.leftOut.length ? `\n<p>Not compared, because they did not run to their end both times: ${esc(changes.leftOut.join(', '))}.</p>` : ''}\n<h3>New</h3>\n${titles(changes.new)}\n<h3>Fixed</h3>\n${titles(changes.fixed)}` : ''}
${report.notChecked.length ? `<h2>Not checked</h2>\n<ul>${report.notChecked.map((line) => `<li>${esc(line)}</li>`).join('')}</ul>` : ''}
<h2>Tools</h2>
<ul>${report.tools.map((t) => `<li>${esc(t.label)}: ${esc(STATE_WORDS[t.state])}${t.seconds === null ? '' : `, ${Number(t.seconds)} s`}${t.note ? `. ${esc(t.note)}` : ''}</li>`).join('')}</ul>
<h2>Findings (${report.findings.length})</h2>
${report.findings
  .map(
    (f) => `<article>
<h3>[${esc(LABELS[f.severity])}] ${esc(f.title)}</h3>
${f.where ? `<p>${esc(f.where)}</p>\n` : ''}${f.why ? `<p>${esc(f.why)}</p>\n` : ''}${f.fix ? `<h4>How to fix it</h4>\n<pre>${esc(f.fix)}</pre>\n` : ''}${f.cve ? `<p>${esc(f.cve)}</p>\n` : ''}${f.evidence ? `<h4>Evidence</h4>\n<pre>${esc(f.evidence)}</pre>\n` : ''}</article>`,
  )
  .join('\n')}
<!--/email_off-->
</body>
</html>
`;
}

/** A file name that is safe in a header and on every system. */
export function reportName(name, time, extension) {
  const slug = String(name)
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .slice(0, 60)
    .replace(/^-+|-+$/g, '');
  return `holdfast-${slug || 'check'}-${new Date(time ?? 0).toISOString().slice(0, 10)}.${extension}`;
}
