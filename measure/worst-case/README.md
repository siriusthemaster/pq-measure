# Worst-case SLH-DSA verification (C = 480)

`slhdsa-ceiling.ts` computes the most hash calls an SLH-DSA verification can take, for the six FIPS 205 parameter sets. It follows the closed form in ethresear.ch [t/26443](https://ethresear.ch/t/26443) post 2 (bernalli) and the per-set table in post 3 (andreolf).

Why the ceiling and not the median: a verifier walks every hypertree layer before it compares with `PK.root`, so an invalid signature costs the same work as a valid one. A native price has to cover the ceiling.

## The vector

For SLH-DSA-SHA2-128s the worst WOTS+ layer message is all zero bytes (16 bytes). Every message digit is 0, so the checksum is `C = 32 x 15 = 480 = 0x1E0`, the checksum digits are `[1, 14, 0]`, and a verifier walks `480 + 45 - 15 = 510` chain steps on that layer.

## Results (`results.json`)

| Set | Ceiling (hash calls) | Exact mean, random digests | Uniform-checksum estimate | Ceiling / exact mean |
|---|---|---|---|---|
| 128s | 3,825 | 2,124.9 | 2,092.5 | 1.80 |
| 192s | 5,578 | 3,061.2 | 3,005.5 | 1.82 |
| 256s | 8,325 | 4,452.4 | 4,425.0 | 1.87 |
| 128f | 11,542 | 6,198.7 | 6,097.0 | 1.86 |
| 192f | 16,888 | 8,978.2 | 8,803.0 | 1.88 |
| 256f | 17,268 | 9,038.7 | 8,980.5 | 1.91 |

The ceilings match the t/26443 table exactly. The exact mean uses the exact distribution of `C` for uniformly random digests. The three checksum digits are not uniform (for C near 240 = 0x0F0 the top digit is 0), so the mean sits above the estimate that treats them as uniform.

## Measured on the verifier (SLH-DSA-SHA2-128s)

`count-verify.ts` is FIPS 205 verification with counters. Its accept or reject result is checked against the verifier the repo pins, noble-pq (`@noble/post-quantum` 0.5.4) `slh_dsa_sha2_128s.verify`, on every case: 1,016 of 1,016 agree. On every layer of every case the chain steps walked equal `C + 45 - hexDigitSum(C)` from `slhdsa-ceiling.ts`. Same call convention as above (F, H, T_l, plus 2 for H_msg). Local measurement, fixed throwaway seeds, nothing sent anywhere. Results: `verify-counts.json`.

| Case | n | Hash calls | Source |
|---|---:|---|---|
| Valid signatures | 8 | min 2,055, median 2,115, max 2,220 | measured, `count-verify.ts` |
| Valid signature with one bit flipped in the top-layer WOTS+ signature (rejected) | 8 | min 2,055, median 2,115, max 2,220, equal to the valid case | measured, `count-verify.ts` |
| Random 7,856-byte signatures (rejected) | 1,000 | min 1,905, median 2,130, max 2,370 | measured, `count-verify.ts` |
| Worst case (ceiling): every layer message all zero, C = 480, 510 steps per layer | bound | 3,825 | `slhdsa-ceiling.ts` from branch `feat/slhdsa-worst-case-c480` (c0022d7, script from 1dbe49c), FIPS 205 arithmetic. The counting verifier walks 510 F calls plus T_len on the all-zero layer message, and 2 + 183 + 7 x (510 + 1 + 9) = 3,825. Not a signature: every layer message is a hash output, so reaching it on all 7 layers needs preimages or grinding |

The largest per-layer walk seen in the 1,016 cases is 375 steps, against 510 at the ceiling.

Hash calls only, not gas, and not timed. Timing invalid signatures ground toward a high C is the next step (t/26443 post 3).

## Run

```
npx tsx measure/worst-case/slhdsa-ceiling.ts > measure/worst-case/results.json
npx tsx measure/worst-case/count-verify.ts > measure/worst-case/verify-counts.json   # about 35 s
npm test
```

`test/slhdsa-ceiling.test.ts` checks C = 480, the 510 steps, the 3,825 ceiling, every set in the table and that `results.json` is current. `test/slhdsa-count-verify.test.ts` checks the counting verifier against noble on a valid and invalid signature, the call breakdown, the 510-step walk on the all-zero layer message and the committed `verify-counts.json`.
