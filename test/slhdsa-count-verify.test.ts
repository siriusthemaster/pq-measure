import { strict as assert } from 'node:assert';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';

import { slh_dsa_sha2_128s } from 'noble-pq/slh-dsa.js';

import { countLayer, countVerify, keyFor, msgFor } from '../measure/worst-case/count-verify.ts';
import { ceiling, SETS, stepsForC } from '../measure/worst-case/slhdsa-ceiling.ts';

const CEILING_128S = ceiling(SETS[0]!).ceilingCalls; // 3,825

test('counting verifier agrees with noble slh_dsa_sha2_128s.verify, valid and invalid', () => {
  const { secretKey, publicKey } = keyFor(0);
  const msg = msgFor(0);
  const sig = slh_dsa_sha2_128s.sign(msg, secretKey, { extraEntropy: false });
  const good = countVerify(sig, msg, publicKey);
  assert.equal(good.ok, true);
  assert.equal(slh_dsa_sha2_128s.verify(sig, msg, publicKey), true);

  const bad = sig.slice();
  bad[bad.length - 44 * 16] ^= 1; // first byte of the top-layer WOTS+ signature
  const r = countVerify(bad, msg, publicKey);
  assert.equal(r.ok, false);
  assert.equal(slh_dsa_sha2_128s.verify(bad, msg, publicKey), false);
  // an invalid signature walks every layer: same calls as the valid one here
  assert.equal(r.counts.total, good.counts.total);

  const other = msgFor(1);
  assert.equal(countVerify(sig, other, publicKey).ok, slh_dsa_sha2_128s.verify(sig, other, publicKey));
});

test('call breakdown: 2 H_msg, 183 FORS, 7 x (T_len + 9 H), steps per layer from the ceiling model', () => {
  const { secretKey, publicKey } = keyFor(1);
  const msg = msgFor(1);
  const { counts: c } = countVerify(slh_dsa_sha2_128s.sign(msg, secretKey, { extraEntropy: false }), msg, publicKey);
  assert.equal(c.Hmsg, 2);
  assert.equal(c.H, 14 * 12 + 7 * 9);
  assert.equal(c.T, 1 + 7);
  assert.equal(c.F, 14 + c.layerSteps.reduce((s, v) => s + v, 0));
  c.layerC.forEach((C, j) => assert.equal(c.layerSteps[j], stepsForC(C)));
  assert.equal(c.total, 2 + 183 + 70 + c.layerSteps.reduce((s, v) => s + v, 0));
  assert.ok(c.total <= CEILING_128S);
});

test('the all-zero layer message makes the verifier walk 510 chain steps (C = 480): 7 such layers give 3,825', () => {
  const z = countLayer(new Uint8Array(16));
  assert.deepEqual(z, { F: 510, T: 1, C: 480 });
  assert.equal(2 + 183 + 7 * (z.F + z.T + 9), CEILING_128S);
});

test('wrong lengths reject with no hash calls', () => {
  const { publicKey } = keyFor(0);
  const r = countVerify(new Uint8Array(7855), msgFor(0), publicKey);
  assert.equal(r.ok, false);
  assert.equal(r.counts.total, 0);
});

test('committed verify-counts.json: full agreement, every row under the 3,825 ceiling', () => {
  const f = JSON.parse(readFileSync(new URL('../measure/worst-case/verify-counts.json', import.meta.url), 'utf8'));
  const [a, b] = f.agreeWithNoble.split('/').map(Number);
  assert.equal(a, b);
  assert.equal(f.perLayerStepsMatchCeilingModel, true);
  assert.deepEqual(f.allZeroLayerMessage, { C: 480, chainSteps: 510, tLen: 1 });
  for (const row of Object.values<any>(f.rows)) assert.ok(row.max <= CEILING_128S);
});
