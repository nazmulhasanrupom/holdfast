// The security score: a grade from A to F and a number from 0 to 100, from the findings.

/** Every knob of the score is here. */
export const SCORING = {
  // Points taken off 100 for one finding.
  weights: { critical: 25, high: 12, medium: 5, low: 1, info: 0 },
  // The most one category can take off, so many small things of one kind cannot sink the score alone.
  categoryCap: 40,
  // Categories with less than that. "hardening" is the many small suggestions about a server.
  // "software" is known holes in programs: more, so that several critical ones with a fix end at F.
  // "compromise" is signs of a break-in: one is a D at best, several end at F.
  categoryCaps: { hardening: 15, software: 60, compromise: 60 },
  // The lowest number of each grade, best first.
  grades: [['A', 90], ['B', 80], ['C', 65], ['D', 50], ['F', 0]],
  // The best grade that is possible while a finding of this severity is open.
  ceilings: { critical: 'D', high: 'B' },
};

const SEVERITIES = Object.keys(SCORING.weights);

const worseThan = (a, b) => SEVERITIES.indexOf(a) < SEVERITIES.indexOf(b);
const severityOf = (finding) => (SEVERITIES.includes(finding.severity) ? finding.severity : 'info');
const rankOf = (grade) => SCORING.grades.findIndex(([name]) => name === grade);
const capOf = (category) => SCORING.categoryCaps[category] ?? SCORING.categoryCap;

/** The same issue found twice counts once, at its worst. */
export function dedupe(findings) {
  const byKey = new Map();
  for (const [index, finding] of findings.entries()) {
    const key = finding.dedupe_key || index;
    const kept = byKey.get(key);
    if (!kept || worseThan(severityOf(finding), severityOf(kept))) byKey.set(key, finding);
  }
  return [...byKey.values()];
}

function rate(findings) {
  const sums = new Map();
  for (const finding of findings) {
    const category = finding.category || 'other';
    sums.set(category, (sums.get(category) ?? 0) + SCORING.weights[severityOf(finding)]);
  }
  let number = 100;
  for (const [category, sum] of sums) number -= Math.min(sum, capOf(category));
  number = Math.max(0, number);
  // The number never says more than the grade allows.
  for (const [severity, ceiling] of Object.entries(SCORING.ceilings)) {
    const above = SCORING.grades[rankOf(ceiling) - 1];
    if (above && findings.some((f) => severityOf(f) === severity)) number = Math.min(number, above[1] - 1);
  }
  return { number, grade: SCORING.grades.find(([, lowest]) => number >= lowest)[0] };
}

/** The fewest findings to fix that lift the grade by at least one step. */
function nextStep(findings, grade) {
  const rank = rankOf(grade);
  if (rank === 0) return null;
  const [target, lowest] = SCORING.grades[rank - 1];
  const categories = new Map();
  for (const finding of findings) {
    if (SCORING.weights[severityOf(finding)] === 0) continue;
    const category = finding.category || 'other';
    if (!categories.has(category)) categories.set(category, []);
    categories.get(category).push(finding);
  }
  // best[n] = the most points won back by fixing n findings, and which ones.
  let best = [{ gain: 0, fix: [] }];
  for (const [category, list] of categories) {
    const cap = capOf(category);
    list.sort((a, b) => SCORING.weights[severityOf(b)] - SCORING.weights[severityOf(a)]);
    // These must be fixed, whatever the points say: they hold the grade down.
    const must = list.filter((f) => {
      const ceiling = SCORING.ceilings[severityOf(f)];
      return ceiling && rankOf(ceiling) > rankOf(target);
    }).length;
    const sum = list.reduce((total, f) => total + SCORING.weights[severityOf(f)], 0);
    const options = [];
    let left = sum;
    for (let count = 0; count <= list.length; count += 1) {
      if (count > 0) left -= SCORING.weights[severityOf(list[count - 1])];
      if (count < must) continue;
      const gain = Math.min(sum, cap) - Math.min(left, cap);
      options.push({ count, gain });
    }
    const merged = [];
    for (const [n, done] of best.entries()) {
      // Holes are counts that no choice adds up to.
      if (!done) continue;
      for (const { count, gain } of options) {
        const total = done.gain + gain;
        if (!merged[n + count] || total > merged[n + count].gain) {
          merged[n + count] = { gain: total, fix: [...done.fix, ...list.slice(0, count)] };
        }
      }
    }
    best = merged;
  }
  const current = [...categories].reduce(
    (total, [category, list]) =>
      total + Math.min(list.reduce((sum, f) => sum + SCORING.weights[severityOf(f)], 0), capOf(category)),
    0,
  );
  const found = best.find((entry) => entry && 100 - (current - entry.gain) >= lowest);
  if (!found) return null;
  const fix = found.fix.sort((a, b) => SCORING.weights[severityOf(b)] - SCORING.weights[severityOf(a)]);
  const fixed = new Set(fix);
  return { grade: rate(findings.filter((f) => !fixed.has(f))).grade, findings: fix };
}

/** Returns { grade, number, counts, next }. next is null, or { grade, findings } to fix to get there. */
export function score(findings) {
  const unique = dedupe(findings);
  const counts = Object.fromEntries(SEVERITIES.map((severity) => [severity, 0]));
  for (const finding of unique) counts[severityOf(finding)] += 1;
  const { number, grade } = rate(unique);
  return { grade, number, counts, next: nextStep(unique, grade) };
}
