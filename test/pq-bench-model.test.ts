// Unit tests for the pure arithmetic of the C-218 precompile vs EVM benchmark (no anvil needed).
// Author: Sirius (@siriusthemaster)
import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  SIZES, RULES, C001, countBytes, addCounts, calldataGas, codeStateGas, sweepCost, bootstrapCost, breakEvenPrecompileGas, summarize,
} from '../measure/scripts/pq-bench-model.ts';

const z = (n: number, zero: number) => { const b = new Uint8Array(n).fill(1); for (let i = 0; i < zero; i++) b[i] = 0; return b; };

test('byte counts and calldata gas', () => {
  const c = countBytes(z(10, 3));
  assert.deepEqual(c, { bytes: 10, zero: 3, nonzero: 7 });
  assert.deepEqual(calldataGas(c), { std: 3 * 4 + 7 * 16, floor7976: 640 });
  assert.deepEqual(addCounts(c, c), { bytes: 20, zero: 6, nonzero: 14 });
});

test('FIPS sizes and CPSB state gas', () => {
  assert.equal(SIZES['ML-DSA-65'].pk, 1952);
  assert.equal(SIZES['ML-DSA-65'].sig, 3309);
  assert.equal(SIZES['SLH-DSA-SHA2-128s'].sig, 7856);
  assert.equal(codeStateGas(C001.accountRuntimeBytes), 345780); // matches the C-001 devnet deploy frame
  assert.equal(RULES.newAccountStateGas, 183600);
});

const cd = (s: keyof typeof SIZES) => ({ pk: countBytes(z(SIZES[s].pk, 0)), msg: countBytes(z(32, 0)), sig: countBytes(z(SIZES[s].sig, 0)) });

test('sweep: unmeasured verify gas stays null, pk in calldata adds exactly the key bytes at the floor rate', () => {
  const s = 'ML-DSA-65';
  const nul = sweepCost({ scheme: s, verifyExec: null, callPath: 131 }, cd(s), false);
  assert.equal(nul.pathDependentTotal, null);
  const a = sweepCost({ scheme: s, verifyExec: 1000, callPath: 131 }, cd(s), false);
  const b = sweepCost({ scheme: s, verifyExec: 1000, callPath: 131 }, cd(s), true);
  assert.equal(a.pathDependentTotal, 1131 + 64 * (32 + 3309));
  assert.equal(b.calldataGasFloor7976 - a.calldataGasFloor7976, 64 * 1952);
});

test('bootstrap: key stored in code costs CPSB per byte, deploy carries the key bytes', () => {
  const s = 'SLH-DSA-SHA2-128s';
  const r = bootstrapCost({ scheme: s, verifyExec: 800000, callPath: 2631 }, cd(s));
  assert.equal(r.pkStateGas, 32 * 1530);
  assert.equal(r.deployCalldataBytes, 32);
  assert.equal(r.verifyCalldataBytes, 32 + 7856);
  assert.equal(r.pathDependentTotal, 802631 + 64 * (32 + 32 + 7856) + 32 * 1530);
  assert.equal(r.pathIndependentExec, C001.deployFrameExec);
});

test('break-even is evm total minus precompile call path, null without an EVM number', () => {
  assert.equal(breakEvenPrecompileGas({ scheme: 'SLH-DSA-SHA2-128s', verifyExec: 830812, callPath: 2631 }, 131), 833312);
  assert.equal(breakEvenPrecompileGas({ scheme: 'ML-DSA-65', verifyExec: null, callPath: null }, 131), null);
});

test('summarize', () => {
  assert.deepEqual(summarize([3, 1, 2, 10]), { n: 4, min: 1, median: 2.5, max: 10 });
});
