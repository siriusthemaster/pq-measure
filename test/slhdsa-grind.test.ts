import { strict as assert } from 'node:assert';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';

import { sha256 } from '@noble/hashes/sha256';
import { slh_dsa_sha2_128s } from 'noble-pq/slh-dsa.js';

import { countVerify } from '../measure/worst-case/count-verify.ts';
import { exactCDist, grind, selfCheck } from '../measure/worst-case/grind.ts';
import { ceiling, SETS, stepsForC } from '../measure/worst-case/slhdsa-ceiling.ts';

const CEILING_128S = ceiling(SETS[0]!).ceilingCalls; // 3,825
const fromHex = (h: string) => Uint8Array.from(Buffer.from(h, 'hex'));

test('fast SHA-256 compression in the grinder equals @noble/hashes', () => {
  selfCheck();
});

test('a small grind is deterministic and its per-layer C equals the counting verifier', async () => {
  const a = await grind(7, 20000, 1);
  assert.equal(a.fastMatchesSlow, true);
  assert.equal(a.verify.ok, false);
  assert.equal(a.nobleOk, false);
  const b = await grind(7, 20000, 1);
  assert.deepEqual(b.sig, a.sig);
  assert.equal(a.verify.counts.total, 2 + 183 + 70 + a.layers.reduce((s, l) => s + stepsForC(l.C), 0));
});

test('exact distribution of C sums to 1 with mean 240', () => {
  const d = exactCDist();
  assert.ok(Math.abs(d.reduce((s, v) => s + v, 0) - 1) < 1e-12);
  assert.ok(Math.abs(d.reduce((s, v, i) => s + v * i, 0) - 240) < 1e-9);
});

test('committed grind-result.json: the fixture signature re-verifies to the recorded count and is rejected', () => {
  const f = JSON.parse(readFileSync(new URL('../measure/worst-case/grind-result.json', import.meta.url), 'utf8'));
  const sig = fromHex(f.fixture.sig), pk = fromHex(f.fixture.pk), msg = fromHex(f.fixture.msg);
  assert.equal(sig.length, 7856);
  const r = countVerify(sig, msg, pk);
  assert.equal(r.ok, false);
  assert.equal(slh_dsa_sha2_128s.verify(sig, msg, pk), false);
  assert.equal(r.counts.total, f.result.totalHashCalls);
  assert.deepEqual(r.counts.layerC, f.result.layerC);
  assert.deepEqual(r.counts.layerSteps, f.result.layerSteps);
  assert.ok(r.counts.total <= CEILING_128S);
  // every ground node is the seeded prefix followed by the recorded counter
  for (const l of f.layers) {
    const want = new Uint8Array(16);
    want.set(sha256(new TextEncoder().encode(`pq-measure C-024 grind seed ${f.seed} layer ${l.layer}`)).subarray(0, 8));
    new DataView(want.buffer).setBigUint64(8, BigInt(l.bestCounter), false);
    assert.deepEqual(sig.subarray(l.sigOffset, l.sigOffset + 16), want);
    assert.equal(l.C, f.result.layerC[l.layer]);
  }
});
