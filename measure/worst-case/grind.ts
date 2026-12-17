/**
 * Grind an invalid SLH-DSA-SHA2-128s signature toward a high verifier hash-call count (C-024).
 *
 * What the signer of an invalid signature controls: every byte of the 7,856-byte signature. The verifier's
 * work is fixed except for the WOTS+ chain steps, 15 - digit per chain, so per layer it depends only on that
 * layer's 16-byte message M_j (steps = stepsForC(C), C = sum of 15 - nibble over the 32 nibbles of M_j):
 *   - M_0 is the FORS public key T_k(roots). The top auth node of the last FORS tree changes root 13 and so M_0.
 *   - M_j (j >= 1) is the XMSS root of layer j-1. Its top auth node (height 9) changes M_j and nothing before it.
 * So the seven layer messages can be ground one after the other, each by its own free 16-byte value, and
 * the sum is separable: maximising each layer greedily maximises the total. R, the other FORS values and the
 * WOTS+ signature values stay as seeded random bytes (they change addresses and leaves, not the call count).
 * Each attempt for layer j >= 1 costs one SHA-256 compression (H with a precomputed PK.seed block), layer 0 two
 * (H, then the last block of T_k). Every M_j is a hash output, so this is plain search, no shortcut.
 *
 * Reproducible: the candidate is 8 bytes from SHA-256(seed, layer) followed by a 64-bit big-endian counter.
 * Each layer tries counters 0 .. attempts-1 and keeps the largest C, ties to the smallest counter, so the
 * result depends on seed and attempts only, not on the number of workers or the timing.
 *
 * run: npx tsx measure/worst-case/grind.ts [seed] [attemptsPerLayer] [workers] > measure/worst-case/grind-result.json
 * Local only: the key is the throwaway test key from count-verify.ts, nothing is sent anywhere.
 */
import { availableParallelism } from 'node:os';
import { isMainThread, parentPort, Worker, workerData } from 'node:worker_threads';

import { sha256 } from '@noble/hashes/sha256';
import { slh_dsa_sha2_128s } from 'noble-pq/slh-dsa.js';

import { Adrs, cat, climb, countVerify, FORS_ROOTS, FORS_TREE, hmsgIndices, keyFor, mkHashes, msgFor, TREE, WOTS_HASH, wotsPkFromSig, type Counts } from './count-verify.ts';
import { ceiling, SETS, stepsForC } from './slhdsa-ceiling.ts';

const N = 16, HP = 9, D = 7, A = 12, K = 14, LEN = 35;
const SIG_BYTES = N + K * (1 + A) * N + D * (LEN + HP) * N; // 7,856

// ---- SHA-256 compression (FIPS 180-4), for the hot loop only; checked against @noble/hashes below ----
const K256 = Uint32Array.from([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
  0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
  0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
  0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);
const IV = Uint32Array.from([0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]);
const Wbuf = new Int32Array(64);

/** One compression: out = compress(st, block of 16 big-endian words). out may alias st. */
export function compress(st: Uint32Array, w: Uint32Array, out: Uint32Array) {
  const W = Wbuf;
  for (let i = 0; i < 16; i++) W[i] = w[i]! | 0;
  for (let i = 16; i < 64; i++) {
    const x = W[i - 15]!, y = W[i - 2]!;
    const s0 = ((x >>> 7) | (x << 25)) ^ ((x >>> 18) | (x << 14)) ^ (x >>> 3);
    const s1 = ((y >>> 17) | (y << 15)) ^ ((y >>> 19) | (y << 13)) ^ (y >>> 10);
    W[i] = (W[i - 16]! + s0 + W[i - 7]! + s1) | 0;
  }
  let a = st[0]! | 0, b = st[1]! | 0, c = st[2]! | 0, d = st[3]! | 0, e = st[4]! | 0, f = st[5]! | 0, g = st[6]! | 0, h = st[7]! | 0;
  for (let i = 0; i < 64; i++) {
    const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
    const t1 = (h + S1 + ((e & f) ^ (~e & g)) + K256[i]! + W[i]!) | 0;
    const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
    const t2 = (S0 + ((a & b) ^ (a & c) ^ (b & c))) | 0;
    h = g; g = f; f = e; e = (d + t1) | 0; d = c; c = b; b = a; a = (t1 + t2) | 0;
  }
  out[0] = st[0]! + a; out[1] = st[1]! + b; out[2] = st[2]! + c; out[3] = st[3]! + d;
  out[4] = st[4]! + e; out[5] = st[5]! + f; out[6] = st[6]! + g; out[7] = st[7]! + h;
}

const words = (b: Uint8Array) => {
  const v = new DataView(b.buffer, b.byteOffset, b.byteLength);
  return Uint32Array.from({ length: b.length / 4 }, (_, i) => v.getUint32(4 * i, false));
};

/** State after the full 64-byte blocks of `prefix`, and the padded last block of prefix || tail (tail <= 55 bytes after them). */
function midAndLast(full: Uint8Array): { mid: Uint32Array; last: Uint8Array } {
  const nFull = Math.floor(full.length / 64);
  const st = IV.slice();
  for (let i = 0; i < nFull; i++) compress(st, words(full.subarray(64 * i, 64 * i + 64)), st);
  const rest = full.subarray(64 * nFull);
  if (rest.length > 55) throw new Error('last block does not fit');
  const last = new Uint8Array(64);
  last.set(rest);
  last[rest.length] = 0x80;
  new DataView(last.buffer).setBigUint64(56, BigInt(full.length * 8), false);
  return { mid: st, last };
}

/** Nibble sum of a 32-bit word. */
const nib = (x: number) => {
  const s = (x & 0x0f0f0f0f) + ((x >>> 4) & 0x0f0f0f0f);
  return Math.imul(s, 0x01010101) >>> 24;
};

// ---- the hot loop (runs in workers) ----

type Job = {
  midH: Uint32Array; lastH: Uint8Array; ctrOff: number; // counter bytes (low 4 of the 64-bit counter) at lastH[ctrOff..ctrOff+4]
  midT?: Uint32Array; lastT?: Uint8Array; rootOff?: number; // layer 0: H output goes into lastT at rootOff, M_0 = T_k
  start: number; end: number;
};
type JobResult = { bestC: number; bestCtr: number; hist: number[] };

export function runJob(j: Job): JobResult {
  const hb = j.lastH.slice(), hv = new DataView(hb.buffer), hw = words(hb);
  const tb = j.lastT?.slice(), tv = tb && new DataView(tb.buffer), tw = tb && words(tb);
  const wi = j.ctrOff >> 2; // the counter spans words wi and wi+1 (offset is 2 mod 4)
  const out = new Uint32Array(8), out2 = new Uint32Array(8);
  const hist = new Array<number>(481).fill(0);
  let bestC = -1, bestCtr = -1;
  for (let ctr = j.start; ctr < j.end; ctr++) {
    hv.setUint32(j.ctrOff, ctr, false);
    hw[wi] = hv.getUint32(4 * wi, false);
    hw[wi + 1] = hv.getUint32(4 * wi + 4, false);
    compress(j.midH, hw, out);
    let m = out;
    if (tb) {
      const ro = j.rootOff!;
      for (let k = 0; k < 4; k++) tv!.setUint32(ro + 4 * k, out[k]!, false);
      for (let k = ro >> 2; k <= (ro + 16) >> 2 && k < 16; k++) tw![k] = tv!.getUint32(4 * k, false);
      compress(j.midT!, tw!, out2);
      m = out2;
    }
    const C = 480 - nib(m[0]!) - nib(m[1]!) - nib(m[2]!) - nib(m[3]!);
    hist[C]!++;
    if (C > bestC) { bestC = C; bestCtr = ctr; }
  }
  return { bestC, bestCtr, hist };
}

if (!isMainThread && workerData?.grindWorker) {
  parentPort!.on('message', (j: Job) => parentPort!.postMessage(runJob(j)));
}

// ---- main ----

const enc = new TextEncoder();
/** Seeded bytes: SHA-256 in counter mode over a label. */
function expand(label: string, n: number) {
  const out = new Uint8Array(n);
  for (let i = 0, o = 0; o < n; i++, o += 32) out.set(sha256(enc.encode(`${label} ${i}`)).subarray(0, Math.min(32, n - o)), o);
  return out;
}

class Pool {
  private ws: Worker[];
  constructor(n: number) {
    this.ws = Array.from({ length: n }, () => new Worker(new URL(import.meta.url), { workerData: { grindWorker: true } }));
  }
  get size() { return this.ws.length; }
  run(jobs: Job[]): Promise<JobResult[]> {
    const res: JobResult[] = new Array(jobs.length);
    let next = 0;
    return new Promise((resolve, reject) => {
      let done = 0;
      const feed = (w: Worker) => {
        if (next >= jobs.length) return;
        const i = next++;
        w.once('message', (r: JobResult) => { res[i] = r; if (++done === jobs.length) resolve(res); else feed(w); });
        w.postMessage(jobs[i]);
      };
      this.ws.forEach((w) => { w.removeAllListeners('error'); w.once('error', reject); feed(w); });
    });
  }
  close() { return Promise.all(this.ws.map((w) => w.terminate())); }
}

/** Split counters [0, attempts) into chunks and merge: largest C, ties to the smallest counter. */
async function grindLayer(pool: Pool | null, base: Omit<Job, 'start' | 'end'>, attempts: number): Promise<JobResult> {
  const chunk = 1 << 22;
  const jobs: Job[] = [];
  for (let s = 0; s < attempts; s += chunk) jobs.push({ ...base, start: s, end: Math.min(attempts, s + chunk) });
  const rs = pool ? await pool.run(jobs) : jobs.map(runJob);
  const hist = new Array<number>(481).fill(0);
  let bestC = -1, bestCtr = -1;
  for (const r of rs) { // jobs are in counter order, so a strict > keeps the smallest counter on ties
    r.hist.forEach((v, i) => { hist[i]! += v; });
    if (r.bestC > bestC) { bestC = r.bestC; bestCtr = r.bestCtr; }
  }
  return { bestC, bestCtr, hist };
}

/** Exact distribution of C for a uniformly random 16-byte layer message (sum of 32 uniform 0..15). */
export function exactCDist(): number[] {
  let p = [1];
  for (let i = 0; i < 32; i++) {
    const q = new Array<number>(p.length + 15).fill(0);
    p.forEach((v, c) => { for (let d = 0; d < 16; d++) q[c + d]! += v / 16; });
    p = q;
  }
  return p;
}

export async function grind(seed: number, attempts: number, nWorkers: number) {
  const { publicKey: pk } = keyFor(0);
  const msg = msgFor(0);
  const pkSeed = pk.subarray(0, N);
  const sig = expand(`pq-measure C-024 grind seed ${seed} sig`, SIG_BYTES);
  const c: Counts = { F: 0, H: 0, T: 0, Hmsg: 0, total: 0, layerC: [], layerSteps: [] };
  const h = mkHashes(pkSeed, c);
  const padBlock = cat(pkSeed, new Uint8Array(64 - N));
  const pool = nWorkers > 1 ? new Pool(nWorkers) : null;
  const layers: { layer: number; sigOffset: number; attempts: number; bestCounter: number; C: number; steps: number; hist: number[] }[] = [];

  /** Fill the top auth node at sig[off..off+16] with the best candidate for the H at `adrs` over node (bit = side). */
  const grindTop = async (layer: number, off: number, adrs: Adrs, node: Uint8Array, bit: number, tail?: (cand: Uint8Array) => { full: Uint8Array; rootOff: number }) => {
    sig.set(sha256(enc.encode(`pq-measure C-024 grind seed ${seed} layer ${layer}`)).subarray(0, 8), off);
    sig.fill(0, off + 8, off + 16);
    const cand = sig.subarray(off, off + N);
    const { mid: midH, last: lastH } = midAndLast(cat(padBlock, adrs.b, bit ? cat(cand, node) : cat(node, cand)));
    const ctrOff = 22 + (bit ? 0 : N) + 12; // in the last block (bytes 64..118): ADRS, then node first if bit = 0, counter at candidate + 12
    const job: Omit<Job, 'start' | 'end'> = { midH, lastH, ctrOff };
    if (tail) {
      const { full, rootOff } = tail(cand);
      const { mid: midT, last: lastT } = midAndLast(full);
      Object.assign(job, { midT, lastT, rootOff: rootOff - 64 * Math.floor(full.length / 64) });
    }
    const r = await grindLayer(pool, job, attempts);
    new DataView(sig.buffer).setBigUint64(off + 8, BigInt(r.bestCtr), false);
    layers.push({ layer, sigOffset: off, attempts, bestCounter: r.bestCtr, C: r.bestC, steps: stepsForC(r.bestC), hist: r.hist });
  };

  // H_msg and FORS (Algorithm 17), with the top auth node of the last FORS tree ground for M_0
  let { idxTree, idxLeaf, indices } = hmsgIndices(sig.subarray(0, N), pk, msg);
  const adrs = new Adrs();
  adrs.setTree(idxTree);
  adrs.setTypeAndClear(FORS_TREE);
  adrs.setKeyPair(idxLeaf);
  const roots: Uint8Array[] = [];
  let off = N;
  for (let i = 0; i < K; i++) {
    const sk = sig.subarray(off, off + N), auth = sig.subarray(off + N, off + N * (1 + A));
    adrs.setTreeHeight(0);
    adrs.setTreeIndex(i * (1 << A) + indices[i]!);
    if (i < K - 1) roots.push(climb(h.F(adrs, sk), indices[i]!, auth, A, adrs, h));
    else {
      const node = climb(h.F(adrs, sk), indices[i]!, auth, A - 1, adrs, h);
      const bit = (indices[i]! >>> (A - 1)) & 1;
      adrs.setTreeHeight(A);
      adrs.setTreeIndex(bit ? (adrs.getTreeIndex() - 1) / 2 : adrs.getTreeIndex() / 2);
      const forsPk = adrs.copy();
      forsPk.setTypeAndClear(FORS_ROOTS);
      forsPk.setKeyPair(adrs.getKeyPair());
      const topOff = off + N * A; // auth[11] of tree 13
      await grindTop(0, topOff, adrs, node, bit, () => ({ full: cat(padBlock, forsPk.b, ...roots, new Uint8Array(N)), rootOff: 64 + 22 + (K - 1) * N }));
      adrs.setTreeHeight(0);
      adrs.setTreeIndex(i * (1 << A) + indices[i]!);
      roots.push(climb(h.F(adrs, sk), indices[i]!, auth, A, adrs, h)); // with the ground node in place
    }
    off += N * (1 + A);
  }
  const forsPk = adrs.copy();
  forsPk.setTypeAndClear(FORS_ROOTS);
  forsPk.setKeyPair(adrs.getKeyPair());
  let node = h.T(forsPk, cat(...roots));
  // Hypertree: ground the top auth node of layers 0..5, which sets the messages of layers 1..6
  const ht = new Adrs();
  for (let j = 0; j < D; j++) {
    if (j > 0) { idxLeaf = Number(idxTree & BigInt((1 << HP) - 1)); idxTree >>= BigInt(HP); }
    ht.setLayer(j);
    ht.setTree(idxTree);
    const wsig = sig.subarray(off, off + LEN * N), auth = sig.subarray(off + LEN * N, off + (LEN + HP) * N);
    ht.setTypeAndClear(WOTS_HASH);
    ht.setKeyPair(idxLeaf);
    const leaf = wotsPkFromSig(wsig, node, ht, h, c);
    ht.setTypeAndClear(TREE);
    ht.setTreeIndex(idxLeaf);
    if (j < D - 1) {
      const top = climb(leaf, idxLeaf, auth, HP - 1, ht, h);
      const bit = (idxLeaf >>> (HP - 1)) & 1;
      const a = ht.copy();
      a.setTreeHeight(HP);
      a.setTreeIndex(bit ? (a.getTreeIndex() - 1) / 2 : a.getTreeIndex() / 2);
      await grindTop(j + 1, off + LEN * N + (HP - 1) * N, a, top, bit);
      ht.setTypeAndClear(TREE);
      ht.setTreeIndex(idxLeaf);
    }
    node = climb(leaf, idxLeaf, auth, HP, ht, h);
    off += (LEN + HP) * N;
  }
  await pool?.close();

  // re-verify the finished signature with the counting verifier and with noble
  const r = countVerify(sig, msg, pk);
  const nobleOk = slh_dsa_sha2_128s.verify(sig, msg, pk);
  const fastMatchesSlow = layers.every((l, j) => r.counts.layerC[j] === l.C);
  return { sig, pk, msg, layers, verify: r, nobleOk, fastMatchesSlow };
}

const hex = (b: Uint8Array) => Buffer.from(b).toString('hex');

/** Self-check of the fast compression against @noble/hashes on a few lengths. */
export function selfCheck() {
  for (const len of [0, 55, 64, 118, 310]) {
    const m = expand(`selfcheck ${len}`, len);
    const { mid, last } = midAndLast(m);
    const out = new Uint32Array(8);
    compress(mid, words(last), out);
    const want = words(sha256(m));
    if (!out.every((v, i) => v === want[i])) throw new Error(`fast sha256 mismatch at length ${len}`);
  }
}

if (isMainThread && import.meta.url === `file://${process.argv[1]}`) {
  selfCheck();
  const seed = Number(process.argv[2] ?? 20261217);
  const attempts = Number(process.argv[3] ?? 1 << 26);
  const nWorkers = Number(process.argv[4] ?? availableParallelism());
  const t0 = Date.now(), cpu0 = process.cpuUsage();
  const g = await grind(seed, attempts, nWorkers);
  const cpu = process.cpuUsage(cpu0);
  const dist = exactCDist();
  const tailAtLeast = (C: number) => dist.slice(C).reduce((s, v) => s + v, 0);
  const ceil = ceiling(SETS[0]!).ceilingCalls;
  const totalHist = new Array<number>(481).fill(0);
  g.layers.forEach((l) => l.hist.forEach((v, i) => { totalHist[i]! += v; }));
  const attemptsAll = totalHist.reduce((s, v) => s + v, 0);
  const meanC = totalHist.reduce((s, v, i) => s + v * i, 0) / attemptsAll;
  console.log(JSON.stringify({
    version: 'slhdsa-grind/v1',
    set: 'SLH-DSA-SHA2-128s',
    method: 'greedy per layer: top auth node of the last FORS tree (layer 0 message) and of XMSS layers 0..5 (layer 1..6 messages); candidate = SHA-256("pq-measure C-024 grind seed <seed> layer <j>")[0..8] || counter (64-bit BE); largest C, ties to the smallest counter',
    seed,
    attemptsPerLayer: attempts,
    attemptsTotal: attemptsAll,
    workers: nWorkers,
    wallSeconds: Math.round((Date.now() - t0) / 1000),
    cpuSeconds: Math.round((cpu.user + cpu.system) / 1e6),
    convention: 'calls of F, H, T_l, plus 2 for H_msg (same as count-verify.ts)',
    result: {
      totalHashCalls: g.verify.counts.total,
      ceiling: ceil,
      layerC: g.verify.counts.layerC,
      layerSteps: g.verify.counts.layerSteps,
      countingVerifierAccepts: g.verify.ok,
      nobleAccepts: g.nobleOk,
      grinderCMatchesCountingVerifier: g.fastMatchesSlow,
    },
    layers: g.layers.map(({ hist, ...l }) => ({
      ...l,
      chanceOfCAtLeastThisPerAttempt: tailAtLeast(l.C),
      attemptsWithCAtLeastThis: hist.slice(l.C).reduce((s, v) => s + v, 0),
    })),
    distributionOfC: {
      note: 'C of every attempted layer message, all layers together; exact model: sum of 32 uniform nibbles, mean 240',
      meanC: Math.round(meanC * 1000) / 1000,
      maxC: totalHist.findLastIndex((v) => v > 0),
      countsFromC380: Object.fromEntries(totalHist.map((v, i) => [i, v] as const).filter(([i, v]) => i >= 380 && v > 0)),
    },
    fixture: { pk: hex(g.pk), msg: hex(g.msg), sig: hex(g.sig) },
  }, null, 2));
}
