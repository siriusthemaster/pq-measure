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

Hash calls only, not gas, and not timed. Timing invalid signatures ground toward a high C is the next step (t/26443 post 3).

## Run

```
npx tsx measure/worst-case/slhdsa-ceiling.ts > measure/worst-case/results.json
npm test
```

`test/slhdsa-ceiling.test.ts` checks C = 480, the 510 steps, the 3,825 ceiling, every set in the table and that `results.json` is current.
