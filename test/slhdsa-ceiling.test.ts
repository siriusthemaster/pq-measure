import { strict as assert } from 'node:assert';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';

import { ceiling, results, SETS, stepsForC, wotsDigits, wotsVerifySteps, worstCase128sVector } from '../measure/worst-case/slhdsa-ceiling.ts';

test('SHA2-128s worst case: C = 480 = 0x1E0, checksum [1, 14, 0], 510 steps per layer', () => {
  const v = worstCase128sVector();
  assert.equal(v.C, 480);
  assert.equal(v.cHex, '0x1e0');
  assert.deepEqual(v.checksumDigits, [1, 14, 0]);
  assert.equal(v.stepsPerLayer, 510);
  assert.equal(stepsForC(480), 510);
});

test('C = 480 is the argmax over every C in [0, 480]', () => {
  const c = ceiling(SETS[0]!);
  assert.equal(c.argmaxC, 480);
  assert.equal(c.maxStepsPerLayer, 510);
});

test('128s ceiling is 3,825 hash calls (183 FORS + 70 hypertree + 2 H_msg + 7 x 510)', () => {
  const c = ceiling(SETS[0]!);
  assert.deepEqual(c.fixedCalls, { fors: 183, hypertreePerLayer: 10, hMsg: 2 });
  assert.equal(c.ceilingCalls, 3825);
});

test('128s expected calls: 2,092.5 with a uniform checksum (t/26443), 2,124.9 exact', () => {
  const c = ceiling(SETS[0]!);
  assert.equal(c.expectedCallsUniformChecksum, 2092.5);
  assert.equal(c.expectedCalls, 2124.9);
});

test('ceilings match the per-set table in t/26443 post 3', () => {
  const want: Record<string, number> = { '128s': 3825, '192s': 5578, '256s': 8325, '128f': 11542, '192f': 16888, '256f': 17268 };
  for (const s of SETS) assert.equal(ceiling(s).ceilingCalls, want[s.name], s.name);
});

test('a random-looking layer message walks fewer steps than the all-zero one', () => {
  const msg = Uint8Array.from({ length: 16 }, (_, i) => (i * 37 + 11) & 255);
  assert.ok(wotsVerifySteps(msg) < 510);
  assert.equal(wotsDigits(msg).digits.length, 35);
});

test('committed results file is up to date', () => {
  const file = JSON.parse(readFileSync(new URL('../measure/worst-case/results.json', import.meta.url), 'utf8'));
  assert.deepEqual(file, results());
});
