# Batched KECCAKF1600: N states per call vs N calls

Design note, board row C-145, 17 December 2026, Sirius (@siriusthemaster). Research note, no independent review, not posted upstream.

This note asks whether a batched form of KECCAKF1600 (EIP-8563, ethereum/EIPs PR 12961, head d98dc1a4) would lower the cost of SLH-DSA-SHAKE verification. A batched form would permute N states in one invocation.

**The batched variant is hypothetical.** The PR defines only the single-state opcode, and no client implements a batched one. Every batched figure below is PAPER, computed from measured inputs. Every measured input is local: a patched go-ethereum `evm run` on this machine. Each number below cites its run file. All paths are relative to `eip8141/keccakf1600/`.

## 1. The opcode as specified

- Opcode 0x21 pops one operand, `offset`.
- It permutes `memory[offset : offset + 200]` in place, as 25 little-endian lanes.
- It charges 60 gas (provisional) plus memory expansion.

C-124 checked the PR vectors on the patched client (`vectors.md`):

- Vector 1 costs 81 gas, which is 60 plus 21 for expanding from 0 to 224 bytes.
- With the state at offset 25 it costs 84 gas, because MSIZE becomes 256.
- The first quadratic memory step (22 to 23 words) costs 64 gas.

In place means a sponge keeps one 200-byte slot and permutes it repeatedly. After the first use of a slot the expansion cost is zero. In both SHAKE verifiers every permutation is charged exactly 60, with no memory expansion: the runs record "60 x 2,189 + 0 memory expansion" for 128s and "60 x 3,108 + 0" for 192s (`kfanalysis/runs/profile_SHAKE-128s.noopt.txt`, `kfanalysis/runs/profile_SHAKE-192s.noopt.txt`).

## 2. Cost model

Symbols:

- N is the number of independent states ready at the same time.
- d is the gas spent per invocation outside the opcode: argument pushes, plus jumps if the opcode sits behind a Yul function.
- M(a, b) is the memory expansion cost from a bytes to b bytes. The EVM rule is 3 w + floor(w^2 / 512) for w words.

**N calls of the single-state opcode (EIP-8563 as written).** The states can share one slot, or each can have its own slot:

    G_single(N) = N x (60 + d) + M(msize, msize + 200)    (the last term is once per verify, usually 0)

**One call of a batched opcode (hypothetical).** Assumptions: it pops (offset, count), state i is at offset + 200 i, it works in place, and it charges 60 per state:

    G_batch(N) = 60 N + (d + 3) + M(msize, msize + 200 N)

**Saving per batch:**

    G_single(N) - G_batch(N) = (N - 1) d - 3 - [M(msize, msize + 200 N) - M(msize, msize + 200)]

So batching saves at most d gas per state. It does not touch the 60 per permutation, and it does not touch the work that prepares each state: the sponge glue, meaning the ADRS, the input copy and the padding. That glue is needed per state whether the states are permuted one by one or together. If a batched form priced a state below 60, for example because a client could run several Keccak-f lanes with SIMD, that would be a pricing change and a client benchmark question. Nothing here measures it.

## 3. Measured inputs

| Input | 128s | 192s | Source |
| --- | ---: | ---: | --- |
| Permutations per verify, median of 32 | 2,189 | 3,108 | `kfanalysis/runs/gas_SHAKE-*.tuned_opt200.txt` (client counter) |
| Verify gas, tuned_opt200 build, median | 730,327 | 1,058,572 | `kfanalysis/runs/summary_c132.txt` |
| Verify gas, C-124 build, median | 2,555,030 | 4,108,641 | `kfport/runs/summary_kf.txt` |
| d, opcode behind the `kf` Yul function (call site 18 + function 14) | 32.0 | 32.0 | `kfanalysis/runs/profile_SHAKE-*.noopt.txt` |
| d, opcode inline: one PUSH of the offset | 3 | 3 | EVM gas table (PUSH = 3) |
| Sponge glue and verifier work per permutation, tuned_opt200 | 273.6 | 280.6 | `kfanalysis/runs/batch_model.txt` |
| Invocations if every independent group is permuted together (lockstep), median | 220 | 258 | `kfanalysis/runs/batch_depth_SHAKE-*.txt` |
| Mean states per batched round, median | 17.7 | 24.9 | same |
| Largest memory size during a verify | 5,760 B | 6,432 B | `kfanalysis/runs/profile_SHAKE-*.tuned_opt200.txt` |

How much can be batched comes from the structure of FIPS 205 (`kfanalysis/batch_depth.py`, run on the C-123 corpus). Its permutation total equals the client counter on all 64 valid cases.

- **FORS:** k independent trees (14 for 128s, 17 for 192s), each with a + 1 sequential steps. That gives a + 1 rounds of k states.
- **WOTS+:** in each hypertree layer, len independent chains (35 or 51). Chain i takes s_i sequential F calls, so there are at most 15 rounds per layer, and the rounds get narrower as chains finish.
- **Sequential parts:** H_msg, the multi-block T calls (T_k is 3 or 4 permutations, T_len is 5 or 10) and the 9 auth path steps per layer. Each depends on the previous output, so none of them can be batched.

## 4. Results (PAPER, from `kfanalysis/runs/batch_model.txt`)

Medians over 32 signatures:

| Interface | 128s: N calls | 128s: batched | 128s: saved (share of tuned verify) | 192s: saved (share) |
| --- | ---: | ---: | ---: | ---: |
| Single-state opcode, inline (d = 3) | 137,907 | 132,660 | 5,247 (0.72%) | 7,779 (0.73%) |
| Single-state opcode behind a function (d = 32, measured) | 201,388 | 139,040 | 62,348 (8.54%) | 90,444 (8.54%) |
| Precompile-style call: warm STATICCALL 100 (EIP-2929) + 18 for 6 pushes, d = 118 | 389,642 | 157,960 | 231,682 (31.72%) | 335,586 (31.70%) |

Memory layout for the widest round (all len chains at once):

- 128s: 35 states are 7,000 bytes above 5,760, which costs 904 gas once per verify.
- 192s: 51 states are 10,200 bytes above 6,432, which costs 1,407 gas once per verify.

This is under 0.2 percent of verify gas, so memory expansion does not decide the question either way.

## 5. Reading

1. **In-place semantics already remove the call overhead.** An opcode that pops one offset and works on memory where the state already lives costs one PUSH per use. Batching it saves 5,247 gas on a 730,327 gas verify (128s), which is 0.72 percent. That is not worth a second opcode or a count operand.
2. **The measured function-call overhead of 32 gas is a code generation choice, not a property of the opcode.** The optimizer inlines the opcode into 6 sites in the tuned build (`kfanalysis/runs/builds.txt`). A verifier gets most of the "batched" saving by inlining.
3. **A batched form would pay off for a precompile-style interface.** A call like BLAKE2F (EIP-152) pays about 100 gas of call overhead per invocation and copies the state in and out, and batching would cut that by about 30 percent of verify gas. That is an argument for the opcode form of EIP-8563, not for batching.
4. **The real cost driver is the EVM code around the permutation.** The C-124 build spends 1,107 gas per permutation besides the 60. A tuned sponge entry spends 274. The SHAKE-128s median dropped from 2,555,030 to 730,327 with the same opcode (`kfanalysis/runs/summary_c132.txt`). The overhead that remains is stack, memory, control flow and arithmetic in the verifier body and sponge, at 37 / 17 / 14 / 13 percent (`kfanalysis/runs/profile_SHAKE-128s.tuned_opt200.txt`). Batching cannot reach any of it.
5. **SLH-DSA has limited width anyway.** On average a batched round holds 17.7 states (128s) or 24.9 (192s). More than half of the invocations of a batched verifier are sequential single-state steps: 220 invocations, of which 118 are batched rounds.

## 6. Open questions not measured here

- Client cost of Keccak-f per state when several states are permuted together (SIMD lanes in a client). A per-state price below 60 would need such a benchmark.
- revm and other clients: the KECCAKF1600 numbers come from one patched go-ethereum only.
- A verifier tuned further than the sponge entry, for example by building the hash inputs directly in the state slot. The 274 gas per permutation is a measured upper bound, not a floor.
