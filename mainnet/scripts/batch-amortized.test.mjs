import { test } from "node:test";
import assert from "node:assert/strict";
import { compute, N } from "./batch-amortized.mjs";

const r = compute();

test("receipt: success, block 26,640,928, the tx from the EIP-8288 thread", () => {
  assert.equal(r.status, 1);
  assert.equal(r.block, 26640928);
  assert.equal(r.txHash, "0x7cd002451fa8a1f11860d078981096d83e86a76acc7f07d5939ed9c300690a32");
});

test("batch header opCount is 128", () => {
  assert.equal(r.opCount, N);
});

test("submitBatch gasUsed 4,899,342 and verifyProof 3,097,972", () => {
  assert.equal(r.gasUsed, 4899342);
  assert.equal(r.verifyProofGas, 3097972);
});

test("signed RLP is 105,842 B", () => {
  assert.equal(r.signedRlpBytes, 105842);
});

test("per signature: 38,276.109375 exact, 38,276 rounded, 38,277 rounded up", () => {
  assert.equal(r.perSigExact, 38276.109375);
  assert.equal(r.perSigRounded, 38276);
  assert.equal(r.perSigCeil, 38277);
});

test("the batch tx only staticcalls the verifier, no account execution", () => {
  assert.equal(r.accountCallsInTrace, 0);
});

test("1,088 B ML-KEM ciphertext at the 64 gas floor is 69,632", () => {
  assert.equal(r.mlKemCiphertextFloorGas, 69632);
});
