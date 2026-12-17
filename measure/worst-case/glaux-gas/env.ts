// Prints shell exports (PK, MSG, SIG_VALID, SIG_RANDOM, SIG_GROUND, SIG_FLIP) for GasCompare.t.sol, and the
// counting-verifier hash calls of each signature on stderr. run: npx tsx measure/worst-case/glaux-gas/env.ts measure/worst-case/grind-result.json > env.sh
import { readFileSync } from 'node:fs';
import { slh_dsa_sha2_128s } from 'noble-pq/slh-dsa.js';
import { countVerify, keyFor, msgFor } from '../count-verify.ts';
const f = JSON.parse(readFileSync(process.argv[2]!, 'utf8'));
const hx = (b: Uint8Array) => '0x' + Buffer.from(b).toString('hex');
const { secretKey, publicKey } = keyFor(0);
const msg = msgFor(0);
const valid = slh_dsa_sha2_128s.sign(msg, secretKey, { extraEntropy: false });
const flip = valid.slice(); flip[7856 - 44 * 16] ^= 1;
let s = 1; const rnd = new Uint8Array(7856).map(() => { s ^= s << 13; s >>>= 0; s ^= s >>> 17; s ^= s << 5; s >>>= 0; return s & 255; });
const ground = Uint8Array.from(Buffer.from(f.fixture.sig, 'hex'));
if (f.fixture.pk !== Buffer.from(publicKey).toString('hex')) throw new Error('pk');
const out: Record<string, string> = { PK: hx(publicKey), MSG: hx(msg), SIG_VALID: hx(valid), SIG_RANDOM: hx(rnd), SIG_GROUND: hx(ground), SIG_FLIP: hx(flip) };
for (const k of ['SIG_VALID', 'SIG_RANDOM', 'SIG_GROUND', 'SIG_FLIP']) console.error(k, countVerify(Uint8Array.from(Buffer.from(out[k]!.slice(2), 'hex')), msg, publicKey).counts.total);
for (const [k, v] of Object.entries(out)) console.log(`export ${k}=${v}`);
