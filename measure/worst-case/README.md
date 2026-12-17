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

Hash calls only, not gas, and not timed.

## Ground invalid signature (`grind.ts`, C-024)

Every byte of an invalid signature is the signer's choice, and the verifier's only variable work is the WOTS+ chain steps, which on layer j depend only on that layer's 16-byte message M_j. M_0 is the FORS public key, so the top auth node of the last FORS tree moves it; M_j for j >= 1 is the XMSS root of layer j-1, so the top auth node of layer j-1 moves it and nothing before it. `grind.ts` grinds these seven 16-byte values one after the other (greedy is optimal, the count is a sum over layers) and keeps the largest C per layer. One attempt is one SHA-256 compression (two for layer 0). Each M_j is a hash output, so this is plain search: no shortcut toward C = 480 is known.

Local run, seed 20261217, 2^28 = 268,435,456 attempts per layer, 1,879,048,192 in all, 8 worker threads, 860 s CPU (744 s wall on a shared, loaded machine). Result and fixture: `grind-result.json`.

| | Hash calls | Source |
|---|---:|---|
| Random 7,856-byte signatures, max of 1,000 | 2,370 | measured, `count-verify.ts` (above) |
| Ground invalid signature, seed 20261217 | 3,150 | measured, `grind.ts`, re-verified by `count-verify.ts`; noble and the counting verifier both reject it |
| Ceiling | 3,825 | PAPER bound, `slhdsa-ceiling.ts` |

Per layer C = 384, 393, 391, 388, 381, 380, 383 (steps 420, 420, 420, 420, 405, 405, 405; mean of all attempts 240, as the exact model gives). Steps rise in plateaus of 16 values of C: C from 384 to 399 all give 420 steps, and 400 (0x190) gives 436. So the next 16 calls on a layer need C >= 400, a chance of about 2.8e-11 per attempt (exact distribution of C), so about 3.6e10 attempts per layer, 133 times the 2^28 of this run. The best found is 82% of the ceiling.

Gas, glaux-eth Solidity verifier (`github.com/glaux-eth/slh-dsa-verifier` at 72ab0f7, read only, `verifyPure` with empty context, forge 1.10.1 local EVM, prague, `gasleft()` around the call, no intrinsic transaction gas). Harness: `glaux-gas/`.

| Signature | Hash calls | glaux verdict | Gas |
|---|---:|---|---:|
| Valid (test key 0, message 0) | 2,055 | accept | 815,118 |
| Same, one bit flipped in top-layer WOTS+ | 2,055 | reject | 816,660 |
| Random bytes (xorshift seed 1) | 2,250 | reject | 878,877 |
| Ground, seed 20261217 | 3,150 | reject | 1,171,981 |

The ground signature costs 44% more gas than the valid one on this verifier, about 326 gas per extra hash call. Measured locally once per case, not a mainnet number.

## Hash calls to gas on the glaux verifier (C-066)

Same verifier and settings, 43 signatures in one forge run (`glaux-gas/cases.ts`, `GasFit.t.sol`, `fit.ts`; result `glaux-gas/gas-fit.json`, raw lines `glaux-gas/gas-GasFit-prague.log`): 16 valid (keys and messages 0 to 15), 16 random (SHA-256 counter mode), the ground signature, and the five valid and five constructed invalid pairs of the andreolf vectors on branch `measure/slhdsa-worst-case-constructed`. All 43 glaux verdicts equal noble and the counting verifier. Local EVM, one run.

| Fit `gas = a + b * calls` | n | b (gas per hash call) | a | R^2 | max residual |
|---|---:|---:|---:|---:|---:|
| All | 43 | 324.96 | 145,854 | 0.999999 | 275 |
| Accepted only | 21 | 324.87 | 146,050 | 0.999967 | 279 |
| Rejected only | 22 | 324.95 | 145,888 | 1.000000 | 174 |

| Case | Hash calls | Gas (local) |
|---|---:|---:|
| Valid, 16 + 5 | 2,025 to 2,220 | 803,940 to 867,325 |
| Random, 16 | 1,965 to 2,310 | 784,420 to 896,415 |
| andreolf constructed, 5 | 3,075 to 3,105 | 1,145,180 to 1,154,940 |
| Ground, seed 20261217 | 3,150 | 1,169,545 |

Reading it: the verifier's gas is a constant plus about 325 gas per hash call, with no measurable dependence on the verdict or on how the signature was made. The andreolf pairs here are 6,320 gas above the `GlauxPure` lines in that branch's `gas-GlauxPure-prague.log` for every pair (different harness: this one measures the external call from a test contract, that one the verifier's STATICCALL frame). The ground signature gives 1,169,545 here and 1,171,981 in the table above; same signature, different caller memory layout in the two harnesses. Running with `FOUNDRY_CONFIG=foundry.osaka.toml` gives identical gas for all 43. Extrapolating the fit to the 3,825-call ceiling gives about 1,388,800 gas (PAPER, no signature at the ceiling exists).

## Run

```
npx tsx measure/worst-case/slhdsa-ceiling.ts > measure/worst-case/results.json
npx tsx measure/worst-case/count-verify.ts > measure/worst-case/verify-counts.json   # about 35 s
npx tsx measure/worst-case/grind.ts 20261217 268435456 > measure/worst-case/grind-result.json   # about 15 CPU minutes
npm test
```

`test/slhdsa-ceiling.test.ts` checks C = 480, the 510 steps, the 3,825 ceiling, every set in the table and that `results.json` is current. `test/slhdsa-count-verify.test.ts` checks the counting verifier against noble on a valid and invalid signature, the call breakdown, the 510-step walk on the all-zero layer message and the committed `verify-counts.json`. `test/slhdsa-grind.test.ts` checks the fast SHA-256 against @noble/hashes, a small deterministic grind, and re-verifies the committed ground signature to its recorded 3,150 calls.
