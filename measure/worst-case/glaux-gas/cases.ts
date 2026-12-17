// Writes the case file for GasFit.t.sol: valid, random and ground SLH-DSA-SHA2-128s signatures with their
// counting-verifier hash calls, plus (optional) the five valid and five constructed pairs of
// measure/slhdsa-worst-case-constructed (andreolf vectors, .rsp files given as paths).
// run: npx tsx measure/worst-case/glaux-gas/cases.ts measure/worst-case/grind-result.json [valid.rsp worst.rsp] > cases.json
// Local only: throwaway keys from fixed seeds, nothing is sent anywhere.
import { readFileSync } from 'node:fs';
import { sha256 } from '@noble/hashes/sha256';
import { slh_dsa_sha2_128s } from 'noble-pq/slh-dsa.js';
import { countVerify, keyFor, msgFor } from '../count-verify.ts';

const N_VALID = 16, N_RANDOM = 16;
const hx = (b: Uint8Array) => '0x' + Buffer.from(b).toString('hex');
const unhex = (s: string) => Uint8Array.from(Buffer.from(s.replace(/^0x/, ''), 'hex'));
type Case = { name: string; kind: string; pk: string; msg: string; sig: string; calls: number; F: number; ok: boolean };
const cases: Case[] = [];
const add = (name: string, kind: string, pk: Uint8Array, msg: Uint8Array, sig: Uint8Array) => {
  const r = countVerify(sig, msg, pk);
  if (r.ok !== slh_dsa_sha2_128s.verify(sig, msg, pk)) throw new Error(`verdict mismatch ${name}`);
  cases.push({ name, kind, pk: hx(pk), msg: hx(msg), sig: hx(sig), calls: r.counts.total, F: r.counts.F, ok: r.ok });
};

// Valid: key i, message i, deterministic signing (no extra entropy).
for (let i = 0; i < N_VALID; i++) {
  const { secretKey, publicKey } = keyFor(i);
  add(`valid-${i}`, 'valid', publicKey, msgFor(i), slh_dsa_sha2_128s.sign(msgFor(i), secretKey, { extraEntropy: false }));
}
// Random: 7,856 bytes from SHA-256 in counter mode over a fixed label, against key 0 and message 0.
const { publicKey: pk0 } = keyFor(0);
for (let i = 0; i < N_RANDOM; i++) {
  const sig = new Uint8Array(7856);
  for (let b = 0; b < 7856; b += 32) sig.set(sha256(new TextEncoder().encode(`pq-measure C-066 random ${i} ${b}`)).subarray(0, Math.min(32, 7856 - b)), b);
  add(`random-${i}`, 'random', pk0, msgFor(0), sig);
}
// Ground (C-024, seed 20261217).
const g = JSON.parse(readFileSync(process.argv[2]!, 'utf8')).fixture;
add('ground-20261217', 'ground', unhex(g.pk), unhex(g.msg), unhex(g.sig));
// andreolf pairs (sm = sig || msg, pure SLH-DSA, empty context), first five of each file.
const rsp = (p: string) => {
  const out: { pk: Uint8Array; msg: Uint8Array; sig: Uint8Array }[] = [];
  let cur: Record<string, Uint8Array> = {};
  for (const l of readFileSync(p, 'utf8').split('\n')) {
    const m = l.match(/^(msg|pk|sm) = ([0-9A-Fa-f]+)/);
    if (!m) continue;
    if (m[1] === 'sm') { out.push({ pk: cur.pk!, msg: cur.msg!, sig: unhex(m[2]!).subarray(0, 7856) }); cur = {}; }
    else cur[m[1]!] = unhex(m[2]!);
  }
  return out.slice(0, 5);
};
if (process.argv[4]) {
  rsp(process.argv[3]!).forEach((v, i) => add(`andreolf-valid-${i}`, 'andreolf-valid', v.pk, v.msg, v.sig));
  rsp(process.argv[4]!).forEach((v, i) => add(`andreolf-worst-${i}`, 'andreolf-worst', v.pk, v.msg, v.sig));
}
for (const c of cases) console.error(c.name, c.calls, c.ok);
console.log(JSON.stringify({ n: cases.length, cases }, null, 1));
