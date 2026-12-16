/**
 * Worst-case (ceiling) hash-call count for SLH-DSA verification, FIPS 205 SHA2 and SHAKE sets.
 *
 * Why: an invalid signature walks the same verification path as a valid one (every hypertree layer is
 * computed before the final compare with PK.root), so a native price has to come from the ceiling, not
 * from the median of honest vectors (andreolf and bernalli, ethresear.ch t/26443 posts 2 and 3).
 *
 * WOTS+ (lg_w = 4, w = 16): a layer's message has len1 = 2n base-16 digits m_i. Verification walks
 * 15 - m_i steps per message chain, so the message chains cost C = sum(15 - m_i), C in [0, 15 * len1].
 * The checksum C is written as len2 = 3 base-16 digits c_j (FIPS 205 Alg. 7 / 8: csum << 4, then the
 * top 3 nibbles), which cost sum(15 - c_j) = 45 - hexDigitSum(C). Per layer: C + 45 - hexDigitSum(C).
 *
 * The all-zero WOTS+ message (every m_i = 0) gives the largest C. For SHA2-128s that is C = 480 = 0x1E0,
 * checksum digits [1, 14, 0], and 510 chain steps per layer.
 *
 * Totals add, per layer, T_len (1 call) and h' authentication hashes; FORS k * (a + 1) + 1; and 2 calls for
 * H_msg (as counted in t/26443). No signing, no keys, no network: pure arithmetic.
 */

export type SlhDsaSet = { name: string; n: number; h: number; d: number; hp: number; a: number; k: number };

/** FIPS 205 Table 2 parameters (the SHA2 and SHAKE variants share them). */
export const SETS: readonly SlhDsaSet[] = [
  { name: '128s', n: 16, h: 63, d: 7, hp: 9, a: 12, k: 14 },
  { name: '192s', n: 24, h: 63, d: 7, hp: 9, a: 14, k: 17 },
  { name: '256s', n: 32, h: 64, d: 8, hp: 8, a: 14, k: 22 },
  { name: '128f', n: 16, h: 66, d: 22, hp: 3, a: 6, k: 33 },
  { name: '192f', n: 24, h: 66, d: 22, hp: 3, a: 8, k: 33 },
  { name: '256f', n: 32, h: 68, d: 17, hp: 4, a: 9, k: 35 },
];

const W = 16;
const LEN2 = 3;
const H_MSG_CALLS = 2;

/** FIPS 205 Algorithm 4 base_2b with b = 4. */
export function base16(x: Uint8Array, outLen: number): number[] {
  const out: number[] = [];
  for (let i = 0; i < outLen; i++) out.push(i % 2 === 0 ? x[i >> 1]! >> 4 : x[i >> 1]! & 15);
  return out;
}

/** WOTS+ digits of a layer message: len1 message digits then len2 checksum digits (FIPS 205 Alg. 7). */
export function wotsDigits(msg: Uint8Array): { digits: number[]; C: number; checksum: number[] } {
  const len1 = 2 * msg.length;
  const m = base16(msg, len1);
  const C = m.reduce((s, v) => s + (W - 1 - v), 0);
  const shifted = C << 4; // (8 - ((len2 * lg_w) % 8)) % 8 = 4
  const checksum = base16(Uint8Array.of((shifted >> 8) & 255, shifted & 255), LEN2);
  return { digits: [...m, ...checksum], C, checksum };
}

/** Chain steps a verifier walks for a layer message: sum(15 - digit). */
export function wotsVerifySteps(msg: Uint8Array): number {
  return wotsDigits(msg).digits.reduce((s, v) => s + (W - 1 - v), 0);
}

const hexDigitSum = (c: number): number => (c >> 8) + ((c >> 4) & 15) + (c & 15);
export const stepsForC = (C: number): number => C + 15 * LEN2 - hexDigitSum(C);

/** Exact distribution of C for uniformly random digests (convolution of len1 uniform digits). */
function distributionOfC(len1: number): number[] {
  let dist = [1];
  for (let i = 0; i < len1; i++) {
    const next = new Array(dist.length + 15).fill(0);
    dist.forEach((p, c) => { for (let v = 0; v < 16; v++) next[c + v] += p / 16; });
    dist = next;
  }
  return dist;
}

export type Ceiling = {
  set: string;
  len1: number;
  maxC: number;
  argmaxC: number;
  maxStepsPerLayer: number;
  expectedStepsPerLayer: number;
  fixedCalls: { fors: number; hypertreePerLayer: number; hMsg: number };
  ceilingCalls: number;
  expectedCalls: number;
  /** Same, if the 3 checksum digits were uniform (7.5 steps each), as in the t/26443 estimate. */
  expectedCallsUniformChecksum: number;
  ceilingOverExpected: number;
};

export function ceiling(s: SlhDsaSet): Ceiling {
  const len1 = 2 * s.n;
  const maxC = 15 * len1;
  let maxSteps = -1;
  let argmaxC = -1;
  for (let C = 0; C <= maxC; C++) {
    const st = stepsForC(C);
    if (st > maxSteps) { maxSteps = st; argmaxC = C; }
  }
  const dist = distributionOfC(len1);
  const expected = dist.reduce((e, p, c) => e + p * stepsForC(c), 0);
  const fors = s.k * (s.a + 1) + 1;
  const htLayer = 1 + s.hp;
  const ceilingCalls = s.d * (maxSteps + htLayer) + fors + H_MSG_CALLS;
  const expectedCalls = s.d * (expected + htLayer) + fors + H_MSG_CALLS;
  return {
    set: s.name, len1, maxC, argmaxC, maxStepsPerLayer: maxSteps,
    expectedStepsPerLayer: Math.round(expected * 1000) / 1000,
    fixedCalls: { fors, hypertreePerLayer: htLayer, hMsg: H_MSG_CALLS },
    ceilingCalls, expectedCalls: Math.round(expectedCalls * 10) / 10,
    expectedCallsUniformChecksum: Math.round((s.d * (7.5 * (len1 + LEN2) + htLayer) + fors + H_MSG_CALLS) * 10) / 10,
    ceilingOverExpected: Math.round((ceilingCalls / expectedCalls) * 1000) / 1000,
  };
}

/** The worst-case layer vector for SHA2-128s: the all-zero 16-byte WOTS+ message. */
export function worstCase128sVector() {
  const msg = new Uint8Array(16);
  const { C, checksum } = wotsDigits(msg);
  return { set: 'SLH-DSA-SHA2-128s', wotsMessage: '0x' + '00'.repeat(16), C, cHex: '0x' + C.toString(16), checksumDigits: checksum, stepsPerLayer: wotsVerifySteps(msg) };
}

export function results() {
  return {
    version: 'slhdsa-ceiling/v1',
    source: 'ethresear.ch t/26443 posts 2 (bernalli, closed form) and 3 (andreolf, per-set table). Recomputed here from FIPS 205 Table 2.',
    note: 'Hash calls, not gas. expectedCalls is exact for random digests: the checksum digits are not uniform, so it sits above the uniform-checksum estimate. An invalid signature pays for the same walk, so pricing should use ceilingCalls. Reaching the ceiling on every layer is not cheap for an attacker; it is the bound a price must cover.',
    worstCaseVector: worstCase128sVector(),
    sets: SETS.map(ceiling),
  };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  console.log(JSON.stringify(results(), null, 2));
}
