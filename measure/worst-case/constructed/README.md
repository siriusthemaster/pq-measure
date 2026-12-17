# Constructed worst-case SLH-DSA signatures (built invalid signatures, SHA2-128s)

The sibling file [`../README.md`](../README.md) gives the structural ceiling: 3,825 hash calls for SLH-DSA-SHA2-128s, which needs every layer's message to hit one exact value. andreolf showed that an invalid signature can be ground layer by layer, bottom up, and published five such signatures that cost 3,075 to 3,105 hash calls ([ethresear.ch t/26443 post 8](https://ethresear.ch/t/26443/8), [Magicians 30620 post 15](https://ethereum-magicians.org/t/30620/15)). This folder checks those five signatures with upstream code and records the Solidity gas of the same pairs.

## The row

| Row | Hash calls | Solidity gas (GlauxPure, Prague = Osaka) |
| --- | ---: | ---: |
| Valid baselines, pairs 0 to 4 | 2,025 to 2,190 (mean 2,112) | 797,620 to 851,095 (mean 825,817) |
| Constructed invalid worst case, pairs 0 to 4 | 3,075 to 3,105 (mean 3,090) | 1,138,860 to 1,148,620 (mean 1,143,667) |
| Ratio of means | 1.463068x | 1.384892x |

Reading it: gas grows less than the hash count, because the fixed work of a verification (calldata decoding, FORS, authentication paths, setup) does not grow with the WOTS+ chain steps. Each extra chain hash costs 325 gas in all five pairs. The structural ceiling of 3,825 calls is not reached by these signatures.

## How it is checked

Following the practice of validating with upstream code rather than our own model:

- `upstream_slh_hash_count.py` is a verbatim copy of `analysis/slh_hash_count.py` from [andreolf/mldsa-gas-bench at 4328ebd](https://github.com/andreolf/mldsa-gas-bench/tree/4328ebd719831016b83fc9b93e60bf671aeece7d) (MIT, license in `LICENSE.mldsa-gas-bench`). `check.py` imports its `verify()` to count hash calls and to confirm that each valid baseline is accepted and each constructed signature is rejected. The counted calls equal the `hash_calls` field in the upstream file.
- `slhdsa_sha2_128s_32.rsp` and `slhdsa_sha2_128s_32_worst.rsp` are verbatim copies of the upstream vectors. Their SHA-256 values are in `results.json` and match the manifest in glaux-eth/fips205-evm-bench.
- OpenSSL 3.5 is the second verifier: it accepts the five baselines and rejects the five constructed signatures.
- `gas-GlauxPure-prague.log` and `gas-GlauxPure-osaka.log` are the `BENCH andreolf-*` lines for the pure Solidity verifier from a local `make reproduce` of [glaux-eth/fips205-evm-bench at 063fc5d](https://github.com/glaux-eth/fips205-evm-bench/tree/063fc5d2f076c235aee2cda9a4e82915bf6fcd78). The gas is measured inside the verifier's STATICCALL frame.

## Run

```
python3 measure/worst-case/constructed/check.py
python3 measure/worst-case/constructed/check.py --check
```

`--check` reruns everything and fails if any count, verdict, gas value or file hash differs from `results.json`. The OpenSSL version string is printed next to the recorded one but not compared, so the check also passes with another OpenSSL release that gives the same verdicts.

Limits: five pairs of one parameter set, one Solidity verifier. Not measured here: the other eleven sets, native timing, and how much further more grinding gets.
