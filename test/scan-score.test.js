import assert from 'node:assert/strict';
import { test } from 'node:test';
import { score } from '../src/scan/score.js';

let n = 0;
const finding = (severity, category = 'c', key = `k${(n += 1)}`) => ({ severity, category, dedupe_key: key });

test('nothing found is a full score', () => {
  assert.deepEqual(score([]), {
    grade: 'A',
    number: 100,
    counts: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
    next: null,
  });
});

test('points come off per severity, info costs nothing', () => {
  const result = score([finding('medium'), finding('low'), finding('info')]);
  assert.equal(result.number, 94);
  assert.equal(result.grade, 'A');
});

test('one category can only take so much', () => {
  const result = score(Array.from({ length: 30 }, () => finding('medium')));
  assert.equal(result.number, 60);
  assert.equal(result.grade, 'D');
});

test('a critical finding caps the grade at D, a high one at B', () => {
  const critical = score([finding('critical')]);
  assert.equal(critical.grade, 'D');
  assert.equal(critical.number, 64);
  const high = score([finding('high')]);
  assert.equal(high.grade, 'B');
  assert.equal(high.number, 88);
});

test('the same issue counts once, at its worst', () => {
  const result = score([finding('low', 'a', 'same'), finding('high', 'b', 'same'), finding('medium', 'c', 'same')]);
  assert.deepEqual(result.counts, { critical: 0, high: 1, medium: 0, low: 0, info: 0 });
  assert.equal(result.number, 88);
});

test('next is the smallest set of fixes for a better grade', () => {
  const high = finding('high', 'a');
  const result = score([finding('low', 'b'), high, finding('medium', 'c')]);
  assert.equal(result.grade, 'B');
  assert.equal(result.next.grade, 'A');
  assert.deepEqual(result.next.findings, [high]);
});

test('next fixes what holds the grade down', () => {
  const critical = finding('critical', 'a');
  const result = score([critical, finding('low', 'b')]);
  assert.deepEqual(result.next, { grade: 'A', findings: [critical] });
});

test('next sees that a full category gives nothing back for one fix', () => {
  const full = Array.from({ length: 12 }, () => finding('medium', 'full'));
  const high = finding('high', 'other');
  const result = score([...full, high]);
  assert.equal(result.number, 48);
  assert.equal(result.grade, 'F');
  assert.deepEqual(result.next, { grade: 'D', findings: [high] });
});
