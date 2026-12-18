# SLH-DSA-SHAKE on KECCAKF1600 with the C-155 tuning steps (C-157)

Board row C-157, 18 December 2026, Sirius (@siriusthemaster). Research code, no independent review. Nothing here is posted upstream, nothing here signs or sends a transaction on any network.

All gas is **local**: the C-124 patched go-ethereum `evm run --extraeips 8563`, Prague rules. KECCAKF1600 is EIP-8563 (ethereum/EIPs PR 12961), gas 60 provisional. No public client or devnet runs it.

## Why

C-155 tuned the SHA2-128-24 verifier in five steps:

1. Low-aligned address word.
2. Outputs written straight into the next input.
3. Call results checked once at the end.
4. A SWAR checksum.
5. Unrolled Merkle steps and WOTS+ chains.

The SHAKE side had only the C-132 tuned sponge entry, so the 128-24 and 128s SHA2 against SHAKE comparisons in PR 12 and the C-127 draft were not like for like (C-156 open point 2). This folder applies the same steps to the SHAKE KECCAKF1600 body.

## What changed (`gen_unrolled.py`)

The starting point is the C-150 generalised body with the C-132 tuned sponge entry (`../shake128_24/evm/gen_128_24.py`). It is imported and not rewritten. The hashes, the calldata interface (PK || SIG || len(ctx) || ctx || msg) and the permutations are unchanged.

- **Staging in the state (C-155 steps 1 and 2).** Every F and H input fits in one 136-byte block, so the hash is built directly in the KECCAKF1600 state:
  - one MCOPY of a 200-byte template that is written once per verify (PK.seed, 0x1f pad, 0x80 at byte 135, zero capacity);
  - one MSTORE of the ADRS;
  - the previous output, read from the state and stored as the message with the pad byte ORed in;
  - the sibling, copied from calldata;
  - then the opcode.

  The last F of a WOTS+ chain and the last H of a FORS tree store their output straight into the T_len or T_k slot.
- **C-155 step 3 has no SHAKE counterpart.** KECCAKF1600 is an opcode with no result to check. The root compare stays the only check.
- **SWAR checksum (C-155 step 4).** It uses `swar_sum` imported from `../../sha2_128_24/evm/gen_sha2_tuned.py`.
- **Unrolling (C-155 step 5).** The FORS (a steps) and XMSS (h' steps) Merkle steps are unrolled. The WOTS+ chains are unrolled per start digit: a switch over w - 1 start values, and a chain with no steps is one CALLDATACOPY.
- **Unchanged.** The multi-block hashes (H_msg, T_k, T_len) keep the C-132 tuned `shake()`.

## Corpora and method (`measure_unrolled.py`)

The corpora are the ones used before, with nothing re-signed:

- **SHAKE-128-24:** the 62 C-150 cases, with reference permutations from C-143.
- **SHAKE-128s and SHAKE-192s:** the 42 C-123 cases each, converted to this interface as C-150 `check_128s.py` does. Reference permutations come from `eip8141/slh192s/runs/hash_counts.txt`, which equals the C-124 client counter.

The checks for every case and build:

- The verdict must match.
- Wherever a reference count exists, the client permutation counter must equal it.
- A valid case must succeed at g and fail at g - 1, with the same counter.

All 4 builds pass all 146 cases. The `tuned_*` builds are the unchanged C-150 / C-132 body. Their SHAKE-128-24 gas files are byte-identical to C-150 `runs/gas.tuned_*.txt`, and `run.sh` checks this.

## Results (local; min / median / max over the valid cases; `runs/summary_c157.txt`)

| Set | Permutations | tuned_opt200 (C-132 / C-150) | unrolled_noopt (C-157) | unrolled_opt200 (C-157) | Overhead per permutation above 60, unrolled_noopt (median) |
| --- | --- | --- | --- | --- | ---: |
| SHAKE-128-24 (20 valid) | 274 / 289 / 304 | 128,462 / 132,687 / 136,647 | 74,276 / 76,209 / 78,090 | 75,248 / 77,470 / 79,633 | 203.6 |
| SHAKE-128s (32 valid) | 1,964 / 2,189 / 2,294 | 669,236 / 730,481 / 759,116 | 410,407 / 437,663 / 450,398 | 431,331 / 461,476 / 475,616 | 140.0 |
| SHAKE-192s (32 valid) | 2,943 / 3,108 / 3,243 | 1,013,165 / 1,058,712 / 1,096,145 | 624,075 / 644,169 / 660,602 | 636,278 / 657,654 / 675,073 | 147.2 |

- The optimizer makes the unrolled body slightly more expensive, by 1.6 to 5.4 percent at the median. The noopt build is the cheaper one here.
- The C-132 SHAKE-128s tuned_opt200 median on the C-123 interface was 730,327. The same body on this interface gives 730,481, so the interface change costs 154 gas.

### Like for like with the tuned SHA2 side (medians, each set on its own corpus)

| Comparison | SHA2 (C-155) | SHAKE before (C-150 / C-132 tuning) | SHAKE now (C-157) |
| --- | ---: | ---: | ---: |
| 128-24, optimizer runs 200 | 95,658 | 132,687 (1.39 x) | 77,470 (0.81 x) |
| 128-24, optimizer off | 97,825.5 | 150,048 (1.53 x) | 76,209 (0.78 x) |
| 128s, optimizer off. SHA2 is the C-155 tuned body on the PR 5 corpus (`check_128s.txt`) | 625,608 | 897,199 (1.43 x) | 437,663 (0.70 x) |

With both sides tuned the same way, SHAKE on KECCAKF1600 at 60 gas is below SHA2 on the SHA-256 precompile at 128-24 and at 128s.

Limits:

- The corpora differ, so these are comparisons between distributions, not pairs.
- The 60 gas price is provisional.
- Neither tuned build is a floor.

## Reproduce

```sh
cd eip8141/keccakf1600 && ./run.sh    # builds the patched evm in work/ (C-124)
cd shake_unrolled && ./run.sh         # about 15 s; ends with "runs/ reproduced"
```
