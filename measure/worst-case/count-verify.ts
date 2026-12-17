/**
 * Counting SLH-DSA-SHA2-128s verifier (FIPS 205 Algorithms 5, 8, 11, 13, 17, 20; SHA2 instantiation of
 * section 11.2.1, compressed ADRS). Same result as the verifier the repo pins (noble-pq, @noble/post-quantum
 * 0.5.4, slh_dsa_sha2_128s.verify); this copy only adds counters, so the hash calls of a verification can be
 * read off. The test checks that both verifiers agree on valid and invalid signatures.
 *
 * Counting convention (same as slhdsa-ceiling.ts and t/26443): one call per F, H and T_l, and 2 calls for
 * H_msg (the inner SHA-256 and one MGF1-SHA-256 block, m = 30 bytes). These are calls, not SHA-256 compression
 * blocks (T_len hashes 35 x 16 bytes and needs several blocks).
 *
 * run: npx tsx measure/worst-case/count-verify.ts > measure/worst-case/verify-counts.json
 * Local only: keys come from fixed seeds, nothing is sent anywhere.
 */
import { sha256 } from '@noble/hashes/sha256';
import { slh_dsa_sha2_128s } from 'noble-pq/slh-dsa.js';

import { stepsForC, wotsDigits } from './slhdsa-ceiling.ts';

const N = 16, HP = 9, D = 7, A = 12, K = 14, W = 16, LEN = 35, M_BYTES = 30;
const SIG_BYTES = N + K * (1 + A) * N + D * (LEN + HP) * N; // 7,856

export type Counts = { F: number; H: number; T: number; Hmsg: number; total: number; layerC: number[]; layerSteps: number[] };

// Compressed ADRS (22 bytes): layer [0], tree [1..9), type [9], keypair [10..14), chain/height [14..18), hash/index [18..22).
export const WOTS_HASH = 0, WOTS_PK = 1, TREE = 2, FORS_TREE = 3, FORS_ROOTS = 4;
export class Adrs {
  b = new Uint8Array(22);
  private v = new DataView(this.b.buffer);
  setLayer(l: number) { this.b[0] = l; }
  setTree(t: bigint) { this.v.setBigUint64(1, t, false); }
  setTypeAndClear(t: number) { this.b[9] = t; this.b.fill(0, 10); }
  setKeyPair(i: number) { this.v.setUint32(10, i, false); }
  getKeyPair() { return this.v.getUint32(10, false); }
  setChain(i: number) { this.v.setUint32(14, i, false); }
  setTreeHeight(i: number) { this.v.setUint32(14, i, false); }
  setHash(i: number) { this.v.setUint32(18, i, false); }
  setTreeIndex(i: number) { this.v.setUint32(18, i, false); }
  getTreeIndex() { return this.v.getUint32(18, false); }
  copy() { const a = new Adrs(); a.b.set(this.b); return a; }
}

export const cat = (...xs: Uint8Array[]) => {
  const out = new Uint8Array(xs.reduce((s, x) => s + x.length, 0));
  let o = 0;
  for (const x of xs) { out.set(x, o); o += x.length; }
  return out;
};
const eq = (a: Uint8Array, b: Uint8Array) => a.length === b.length && a.every((v, i) => v === b[i]);

function base2b(x: Uint8Array, b: number, outLen: number): number[] {
  let i = 0, bits = 0, total = 0;
  const out: number[] = [];
  for (let o = 0; o < outLen; o++) {
    while (bits < b) { total = (total << 8) | x[i++]!; bits += 8; }
    bits -= b;
    out.push((total >>> bits) & ((1 << b) - 1));
    total &= (1 << bits) - 1;
  }
  return out;
}

export function mkHashes(pkSeed: Uint8Array, c: Counts) {
  const pad = cat(pkSeed, new Uint8Array(64 - N)); // PK.seed || toByte(0, 64 - n)
  const tl = (a: Adrs, m: Uint8Array) => sha256(cat(pad, a.b, m)).subarray(0, N);
  return {
    F: (a: Adrs, m: Uint8Array) => { c.F++; return tl(a, m); },
    H: (a: Adrs, m: Uint8Array) => { c.H++; return tl(a, m); },
    T: (a: Adrs, m: Uint8Array) => { c.T++; return tl(a, m); },
  };
}

export type Hs = ReturnType<typeof mkHashes>;

/** FIPS 205 Algorithm 8 (with Algorithm 5 inlined). Records C and the chain steps walked. */
export function wotsPkFromSig(sig: Uint8Array, msg: Uint8Array, adrs: Adrs, h: Hs, c: Counts): Uint8Array {
  const { digits, C } = wotsDigits(msg);
  let steps = 0;
  const tmp: Uint8Array[] = [];
  for (let i = 0; i < LEN; i++) {
    adrs.setChain(i);
    let x = sig.subarray(i * N, (i + 1) * N);
    for (let j = digits[i]!; j < W - 1; j++) { adrs.setHash(j); x = h.F(adrs, x); steps++; }
    tmp.push(x);
  }
  c.layerC.push(C);
  c.layerSteps.push(steps);
  const pkAdrs = adrs.copy();
  pkAdrs.setTypeAndClear(WOTS_PK);
  pkAdrs.setKeyPair(adrs.getKeyPair());
  return h.T(pkAdrs, cat(...tmp));
}

/** Walk an authentication path (shared by Algorithm 11 and Algorithm 17). */
export function climb(node: Uint8Array, idx: number, auth: Uint8Array, height: number, adrs: Adrs, h: Hs): Uint8Array {
  for (let k = 0; k < height; k++) {
    adrs.setTreeHeight(k + 1);
    const a = auth.subarray(k * N, (k + 1) * N);
    if (((idx >>> k) & 1) === 0) { adrs.setTreeIndex(adrs.getTreeIndex() / 2); node = h.H(adrs, cat(node, a)); }
    else { adrs.setTreeIndex((adrs.getTreeIndex() - 1) / 2); node = h.H(adrs, cat(a, node)); }
  }
  return node;
}

/** H_msg and the indices it selects: MGF1-SHA-256(R || PK.seed || SHA-256(R || PK.seed || PK.root || M'), m), one MGF1 block for m = 30. */
export function hmsgIndices(R: Uint8Array, pk: Uint8Array, msg: Uint8Array) {
  const pkSeed = pk.subarray(0, N), pkRoot = pk.subarray(N);
  const M = cat(Uint8Array.of(0, 0), msg); // M' = toByte(0,1) || toByte(|ctx|,1) || ctx || M
  const seed = cat(R, pkSeed, sha256(cat(R, pkSeed, pkRoot, M)));
  const digest = sha256(cat(seed, new Uint8Array(4))).subarray(0, M_BYTES);
  let idxTree = 0n;
  for (const v of digest.subarray(21, 28)) idxTree = (idxTree << 8n) | BigInt(v);
  idxTree &= (1n << 54n) - 1n;
  const idxLeaf = ((digest[28]! << 8) | digest[29]!) & ((1 << HP) - 1);
  return { idxTree, idxLeaf, indices: base2b(digest.subarray(0, 21), A, K) };
}

/** Pure SLH-DSA verify (FIPS 205 Algorithm 24 with Algorithm 20), empty context, with hash-call counts. */
export function countVerify(sig: Uint8Array, msg: Uint8Array, pk: Uint8Array): { ok: boolean; counts: Counts } {
  const c: Counts = { F: 0, H: 0, T: 0, Hmsg: 0, total: 0, layerC: [], layerSteps: [] };
  const done = (ok: boolean) => { c.total = c.F + c.H + c.T + c.Hmsg; return { ok, counts: c }; };
  if (sig.length !== SIG_BYTES || pk.length !== 2 * N) return done(false);
  const pkSeed = pk.subarray(0, N), pkRoot = pk.subarray(N);
  const h = mkHashes(pkSeed, c);
  c.Hmsg += 2;
  let { idxTree, idxLeaf, indices } = hmsgIndices(sig.subarray(0, N), pk, msg);
  // FORS (Algorithm 17)
  const adrs = new Adrs();
  adrs.setTree(idxTree);
  adrs.setTypeAndClear(FORS_TREE);
  adrs.setKeyPair(idxLeaf);
  const roots: Uint8Array[] = [];
  let off = N;
  for (let i = 0; i < K; i++) {
    const sk = sig.subarray(off, off + N);
    const auth = sig.subarray(off + N, off + N * (1 + A));
    off += N * (1 + A);
    adrs.setTreeHeight(0);
    adrs.setTreeIndex(i * (1 << A) + indices[i]!);
    roots.push(climb(h.F(adrs, sk), indices[i]!, auth, A, adrs, h));
  }
  const forsPk = adrs.copy();
  forsPk.setTypeAndClear(FORS_ROOTS);
  forsPk.setKeyPair(adrs.getKeyPair());
  let node = h.T(forsPk, cat(...roots));
  // Hypertree (Algorithms 13 and 11): every layer is walked before the one compare with PK.root
  const ht = new Adrs();
  for (let j = 0; j < D; j++) {
    if (j > 0) { idxLeaf = Number(idxTree & BigInt((1 << HP) - 1)); idxTree >>= BigInt(HP); }
    ht.setLayer(j);
    ht.setTree(idxTree);
    const wsig = sig.subarray(off, off + LEN * N);
    const auth = sig.subarray(off + LEN * N, off + (LEN + HP) * N);
    off += (LEN + HP) * N;
    ht.setTypeAndClear(WOTS_HASH);
    ht.setKeyPair(idxLeaf);
    const leaf = wotsPkFromSig(wsig, node, ht, h, c);
    ht.setTypeAndClear(TREE);
    ht.setTreeIndex(idxLeaf);
    node = climb(leaf, idxLeaf, auth, HP, ht, h);
  }
  return done(eq(node, pkRoot));
}

/** One WOTS+ layer walk of the verifier on a chosen layer message (used for the all-zero worst-case vector). */
export function countLayer(layerMsg: Uint8Array): { F: number; T: number; C: number } {
  const c: Counts = { F: 0, H: 0, T: 0, Hmsg: 0, total: 0, layerC: [], layerSteps: [] };
  const h = mkHashes(new Uint8Array(N), c);
  const a = new Adrs();
  a.setTypeAndClear(WOTS_HASH);
  wotsPkFromSig(new Uint8Array(LEN * N), layerMsg, a, h, c);
  return { F: c.F, T: c.T, C: c.layerC[0]! };
}

// ---- measurement ----

/** Deterministic PRNG (xorshift32) for the random-bytes signatures. */
function rng(seed: number) {
  let s = seed >>> 0 || 1;
  return (n: number) => {
    const out = new Uint8Array(n);
    for (let i = 0; i < n; i++) { s ^= s << 13; s >>>= 0; s ^= s >>> 17; s ^= s << 5; s >>>= 0; out[i] = s & 255; }
    return out;
  };
}

const enc = new TextEncoder();
/** Throwaway test key from a fixed public seed (48 bytes: two SHA-256 outputs, truncated). */
export const keyFor = (i: number) =>
  slh_dsa_sha2_128s.keygen(cat(sha256(enc.encode(`pq-measure C-014 slh key ${i}`)), sha256(enc.encode(`pq-measure C-014 slh key ${i} b`))).subarray(0, 48));
export const msgFor = (i: number) => sha256(enc.encode(`pq-measure C-014 msg ${i}`));

const summary = (xs: number[]) => {
  const s = [...xs].sort((a, b) => a - b);
  return { n: s.length, min: s[0]!, median: s.length % 2 ? s[(s.length - 1) >> 1]! : (s[s.length / 2 - 1]! + s[s.length / 2]!) / 2, max: s[s.length - 1]! };
};

export function measure(nValid = 8, nRandom = 1000) {
  const valid: number[] = [], flipped: number[] = [], randomSig: number[] = [];
  let agree = 0, checked = 0, stepsMatchModel = true, maxLayerSteps = 0;
  const check = (sig: Uint8Array, msg: Uint8Array, pk: Uint8Array, want: boolean) => {
    const r = countVerify(sig, msg, pk);
    checked++;
    if (r.ok === slh_dsa_sha2_128s.verify(sig, msg, pk) && r.ok === want) agree++;
    r.counts.layerC.forEach((C, j) => { if (stepsForC(C) !== r.counts.layerSteps[j]) stepsMatchModel = false; });
    maxLayerSteps = Math.max(maxLayerSteps, ...r.counts.layerSteps);
    return r.counts.total;
  };
  for (let i = 0; i < nValid; i++) {
    const { secretKey, publicKey } = keyFor(i);
    const msg = msgFor(i);
    const sig = slh_dsa_sha2_128s.sign(msg, secretKey, { extraEntropy: false });
    valid.push(check(sig, msg, publicKey, true));
    // constructed invalid: one bit flipped in the top-layer WOTS+ signature (every layer is still walked)
    const bad = sig.slice();
    bad[SIG_BYTES - (LEN + HP) * N] ^= 1;
    flipped.push(check(bad, msg, publicKey, false));
  }
  const rand = rng(20261217);
  const { publicKey } = keyFor(0);
  for (let i = 0; i < nRandom; i++) randomSig.push(check(rand(SIG_BYTES), msgFor(0), publicKey, false));
  const zero = countLayer(new Uint8Array(N));
  return {
    version: 'slhdsa-count-verify/v1',
    set: 'SLH-DSA-SHA2-128s',
    verifier: 'measure/worst-case/count-verify.ts, FIPS 205 with counters; accept/reject checked against noble-pq (@noble/post-quantum 0.5.4) slh_dsa_sha2_128s.verify on every case',
    convention: 'calls of F, H, T_l, plus 2 for H_msg (inner SHA-256 and one MGF1 block)',
    agreeWithNoble: `${agree}/${checked}`,
    perLayerStepsMatchCeilingModel: stepsMatchModel,
    maxLayerStepsSeen: maxLayerSteps,
    allZeroLayerMessage: { C: zero.C, chainSteps: zero.F, tLen: zero.T },
    rows: {
      validSignatures: summary(valid),
      bitFlipTopLayerWots: summary(flipped),
      randomBytesSignatures: summary(randomSig),
    },
  };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  console.log(JSON.stringify(measure(), null, 2));
}
