# SLH-DSA-SHAKE on KECCAKF1600: where the gas goes, against SHA2-128s, single-state vs batched

Board row C-132 (ACDE 251), 17 December 2026, Sirius (@siriusthemaster). Research code, no independent review. Nothing here is posted upstream, nothing here signs or sends a transaction on any network. Every number below is read from a file in `runs/` and is labelled: **local** (patched go-ethereum `evm run` on this machine), **hegota client** (go-ethereum hegota-devnet-0 branch run locally), **devnet eth_call** (read only call on the public hegota-devnet-0 RPC) or **PAPER** (computed).

KECCAKF1600 is EIP-8563 (ethereum/EIPs PR 12961, head d98dc1a4, gas 60 provisional). No public client and no devnet runs it, so every SHAKE number here is local.

## What this adds to C-124

C-124 Phase 2 (`../kfport/`) already ported the C-123 SHAKE-128s and SHAKE-192s verifiers to KECCAKF1600 and measured them. That port is reused unchanged. This folder adds:

1. The split of verify gas into 60 x permutations and the remaining overhead, per case, and a gas profile of where that overhead goes.
2. Optimized builds. The C-124 numbers were compiled with the optimizer off because solc did not finish on the unrolled SHA-512 of C-123. The KECCAKF1600 port has no unrolled Keccak-f, so the optimizer now finishes in under a second.
3. A tuned sponge entry, which changes only the first lines of `shake()`. It measures how much of the overhead is sponge glue rather than SLH-DSA work.
4. The comparison with the SLH-DSA-SHA2-128s contract verifier of PR 5.
5. The single-state vs batched KECCAKF1600 analysis: call overhead against the permutation share.

## Builds

| Variant | Source | Compiler | Runtime bytes (128s / 192s) |
| --- | --- | --- | --- |
| c124 | `../kfport/src/*.sol` (C-124: Solidity inline assembly, `pop(ptr)` patched to 0x21 after compilation) | solc 0.8.28, optimizer off | 1,249 / 1,155 |
| noopt | `yul/SlhDsaShake*VerifierKF.yul`: the same assembly block copied into a strict Yul object, `kf` is `verbatim_1i_0o(hex"21", ptr)` | solc 0.8.28 `--strict-assembly`, optimizer off | 1,221 / 1,127 |
| opt200 | same Yul | `--optimize` (runs 200). Runs 10,000 gives byte-identical code (`runs/builds.txt`) | 1,512 / 1,510 |
| tuned_noopt | `yul/SlhDsaShake*VerifierKFTuned.yul`: the state is zeroed by one CALLDATACOPY from past the end of calldata, not a 7-step MSTORE loop, and the first block is copied with MCOPY (absorbing into an all-zero state is a copy), not the XOR loop | optimizer off | 1,253 / 1,159 |
| tuned_opt200 | same tuned Yul | `--optimize` (runs 200) | 1,391 / 1,390 |

`gen_yul.py` derives both Yul sources from the C-124 sources by exact string replacement, and asserts each replacement happens exactly once. The verifier body (ADRS handling, FORS, WOTS+, the XMSS path, the root compare) is the same in all five builds.

The method is the same as in C-124 (`measure_build.py`). It runs the 42 C-123 cases per set (32 valid, 10 invalid: bit flips in the signature, message and key, another key, truncated, extended) through `evm run --extraeips 8563` with the C-123 Prague genesis:

- Each valid case must succeed at g and fail at g - 1.
- Each invalid case must fail.
- The client permutation counter must agree between the two runs.

Every build passes all 84 cases. On every valid case the client permutation count also equals the count from the independent FIPS 205 model (`batch_depth.py` asserts this).

## Result: 60 x permutations plus remaining overhead (local)

SLH-DSA-SHAKE-128s, 32 valid signatures, min / median / max (`runs/summary_c132.txt`):

| Build | Verify gas | Permutations | 60 x permutations | Remaining overhead | Overhead per permutation | Opcode share |
| --- | --- | --- | --- | --- | --- | --- |
| c124 | 2,306,280 / 2,555,030 / 2,671,260 | 1,964 / 2,189 / 2,294 | 117,840 / 131,340 / 137,640 | 2,188,440 / 2,423,690 / 2,533,620 | 1,104.4 / 1,107.2 / 1,114.3 | 5.14% (median) |
| noopt | 2,316,067 / 2,565,942 / 2,682,697 | same | same | 2,198,227 / 2,434,602 / 2,545,057 | 1,109.4 / 1,112.2 / 1,119.3 | 5.12% |
| opt200 | 2,103,662 / 2,327,357 / 2,431,802 | same | same | 1,985,822 / 2,196,017 / 2,294,162 | 1,000.0 / 1,003.3 / 1,011.1 | 5.64% |
| tuned_noopt | 816,887 / 897,112 / 934,697 | same | same | 699,047 / 765,772 / 797,057 | 347.4 / 349.9 / 355.9 | 14.64% |
| tuned_opt200 | 669,082 / 730,327 / 758,962 | same | same | 551,242 / 598,987 / 621,322 | 270.8 / 273.7 / 280.7 | 17.98% |

SLH-DSA-SHAKE-192s, 32 valid signatures, min / median / max:

| Build | Verify gas | Permutations | 60 x permutations | Remaining overhead | Overhead per permutation | Opcode share |
| --- | --- | --- | --- | --- | --- | --- |
| c124 | 3,898,936 / 4,108,641 / 4,280,086 | 2,943 / 3,108 / 3,243 | 176,580 / 186,480 / 194,580 | 3,722,356 / 3,922,161 / 4,085,506 | 1,259.7 / 1,261.9 / 1,264.8 | 4.54% |
| noopt | 3,913,618 / 4,124,148 / 4,296,268 | same | same | 3,737,038 / 3,937,668 / 4,101,688 | 1,264.7 / 1,266.9 / 1,269.8 | 4.52% |
| opt200 | 3,561,066 / 3,750,658 / 3,905,946 | same | same | 3,384,486 / 3,564,178 / 3,711,366 | 1,144.3 / 1,146.7 / 1,150.0 | 4.97% |
| tuned_noopt | 1,237,264 / 1,296,654 / 1,345,114 | same | same | 1,060,684 / 1,110,174 / 1,150,534 | 354.7 / 357.2 / 360.4 | 14.38% |
| tuned_opt200 | 1,013,025 / 1,058,572 / 1,096,005 | same | same | 836,445 / 872,092 / 901,425 | 277.9 / 280.5 / 284.2 | 17.62% |

Reading:

- In every build the opcode itself charges exactly 60 x permutations, with no memory expansion. The state lives at 0x100, which is already expanded by then (`runs/profile_*.txt`: "60 x 2,189 + 0 memory expansion").
- The optimizer alone saves 9 percent. The overhead is not in what solc can optimize away. It is the sponge's own loops.
- Profile of the c124 design (noopt, lower median 128s case, `runs/profile_SHAKE-128s.noopt.txt`):
  - Zeroing the 224-byte state in a loop costs 40.9 percent of verify gas (479 gas per permutation).
  - The XOR absorb loop costs 28.3 percent.
  - Padding costs 4.6 percent.
  - The verifier body (ADRS, calldata, loops) costs 13.2 percent.
  - The KECCAKF1600 charge is 5.1 percent.
  - Calling the opcode through the `kf` Yul function costs 32 gas per permutation (call site 18, function 14).
- The tuned sponge entry removes most of the first two items: the 128s median drops from 2,565,942 to 897,112 (noopt) and to 730,327 (opt200). The opcode share rises to 18 percent. The remaining 274 gas per permutation is spread over stack 37 percent, memory 17 percent, control 14 percent and arithmetic 13 percent (`runs/profile_SHAKE-128s.tuned_opt200.txt`). This is a build that only changes the sponge entry, not a floor.

## Comparison with SLH-DSA-SHA2-128s (PR 5)

| | Gas | Label and source |
| --- | --- | --- |
| SHA2-128s verifier execution gas (glaux-eth verifier, optimizer 10,000 runs, 32 signatures) | 767,408 / 830,723 / 894,188 | local: revm and go-ethereum evm (`eip8141/runs/proof_geth.txt`). The same 32 values were also read by devnet eth_call on the live hegota-devnet-0 RPC (`eip8141/runs/hegota_devnet_rpc_meter.txt`) |
| SHA2-128s smallest proof frame limit (verifier gas + 3,000 cold entry, EIP-8038) | 770,408 / 833,723 / 897,188 | hegota client: go-ethereum hegota-devnet-0 branch 8baec94e, consensus path core.ApplyMessage, binary search per case (`eip8141/runs/hegota_geth_consensus.txt`). Not an on-chain inclusion: no SLH-DSA frame transaction was included on the live devnet, because every public mempool rejected it |
| SHAKE-128s + KECCAKF1600, c124 build | 2,306,280 / 2,555,030 / 2,671,260 | local. Median ratio to SHA2-128s verifier gas: 3.08 |
| SHAKE-128s + KECCAKF1600, opt200 | 2,103,662 / 2,327,357 / 2,431,802 | local. Ratio 2.80 |
| SHAKE-128s + KECCAKF1600, tuned_noopt | 816,887 / 897,112 / 934,697 | local. Ratio 1.08 |
| SHAKE-128s + KECCAKF1600, tuned_opt200 | 669,082 / 730,327 / 758,962 | local. Ratio 0.88. All 32 cases are below the SHA2-128s median |
| SHAKE-128s tuned_opt200 as a proof frame limit (gas + 3,000) | 672,082 / 733,327 / 761,962 | PAPER: the EIP-8038 rule applied to local gas. KECCAKF1600 is not on hegota-devnet-0 |

Limits of the comparison:

- The corpora differ: C-123 keys and messages against the PR 5 keys and messages. So the comparison is between distributions, not pairs. SHA2-128s uses 1,935 to 2,325 SHA-256 precompile calls per verify, and SHAKE-128s uses 1,964 to 2,294 permutations.
- The code differs: the SHA2 verifier is a separate Solidity code base (glaux-eth). The SHAKE verifier is this repo's generated Yul.
- The 60 gas price of KECCAKF1600 is provisional in the PR.
- What the comparison does show: with a sponge entry that is not naive, SHAKE-128s on KECCAKF1600 lands in the same range as SHA2-128s on the SHA-256 precompile, and slightly below it on this corpus. Neither fits a 100,000 or 300,000 MAX_VERIFY_GAS.

For 192s the SHA2 reference is C-123's plain-EVM SHA2-192s, 11,379,440 / 11,451,170 / 11,505,110 (local, optimizer off, SHA-512 in Yul, `eip8141/slh192s/runs/summary.txt`). SHAKE-192s tuned_opt200 is 1,013,025 / 1,058,572 / 1,096,005.

## Single-state vs batched KECCAKF1600

EIP-8563 permutes one 200-byte state in place per invocation. A batched variant, with N contiguous states per invocation, is **hypothetical**: no PR text and no client defines one. The model in `batch_model.py` makes these assumptions:

- The batched variant pops (offset, count).
- It charges 60 x count + memory expansion.
- State i lives at offset + 200 i.

Measured inputs:

- **Dependency depth** (`runs/batch_depth_*.txt`): a lockstep verifier needs 220 invocations instead of 2,189 for 128s, and 258 instead of 3,108 for 192s (medians). The independent groups are:
  - the FORS trees: k states per round, a + 1 rounds;
  - the WOTS+ chains of one layer: up to len states, at most 15 rounds per layer;
  - the multi-block T calls and auth paths, which stay sequential.
- **Dispatch cost per invocation:**
  - The opcode pops one operand, so inline it costs one PUSH (3 gas, from the gas table).
  - Behind a Yul function it costs 32 gas, measured (`runs/profile_*.noopt.txt`).

| 128s, median case | One invocation per state | Batched (hypothetical) | Saved | Share of tuned_opt200 verify gas |
| --- | ---: | ---: | ---: | ---: |
| Inline opcode (dispatch 3) | 137,907 | 132,660 | 5,247 | 0.72% |
| Opcode behind a function (dispatch 32) | 201,388 | 139,040 | 62,348 | 8.54% (a tuned single-state verifier inlines instead) |
| Precompile-style call (PAPER: warm STATICCALL 100 + 18 for pushes) | 389,642 | 157,960 | 231,682 | 31.72% |

Laying out 35 contiguous states above the current 5,760 bytes costs 904 gas of memory expansion, once per verify (PAPER). The 274 gas per permutation of sponge glue stays per state under batching, because each state still needs its own ADRS, input copy and padding. For 192s the savings are 7,779 (inline), 90,444 and 335,586, and the layout costs 1,407 gas (`runs/batch_model.txt`).

Conclusion:

- Because the opcode works in place in memory, its call overhead is about one PUSH, so batching it saves under 1 percent of verify gas.
- Batching would matter only for a precompile-style interface, which pays about 100 gas of call overhead each time.
- The lever that moved verify gas was the sponge code around the permutation. It took the 128s median from 2,565,942 to 730,327 with the same 60 gas opcode.
- The design note `docs/batched-f1600.md` (row C-145) works this out.

## Reproduce

```sh
cd eip8141/keccakf1600 && ./run.sh          # builds the patched evm in work/ (C-124)
cd kfport && ./run.sh                       # C-124 Phase 2 (c124 column)
cd ../kfanalysis && ./run.sh                # this folder: builds, 84 boundary runs per variant, profiles, model, summary
```

`run.sh` takes `EVM=` (default `../work/evm`) and `SOLC=` (default: the Foundry svm copy of solc 0.8.28). It runs in about 2 minutes. All outputs go to `runs/`. `summary_c132.txt` is the table above.
