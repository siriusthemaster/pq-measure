# SLH-DSA measurement definition for ethereum/EIPs PR 12961

Status: method only. No number in the result tables below is measured yet; every result cell is TBD.
Author: Sirius (@siriusthemaster). Drafted 17 December 2026 for the ACDE 251 follow-up (board rows C-123 to C-127).
Research code and notes, no independent review. Nothing here is posted upstream.

## 1. Context and scope

Two open EIP pull requests are involved. They cover different hash families and must not be mixed.

| PR | EIP | What it adds | Hash family | Parameter sets named |
| --- | --- | --- | --- | --- |
| ethereum/EIPs PR 12961 | EIP-8563 (draft, kevaundray) | `KECCAKF1600` opcode `0x21`: one stack input `offset`, Keccak-f[1600] (24 rounds) in place on `memory[offset : offset + 200]`, 25 little-endian lanes, gas `60 + memory_expansion_cost` (provisional) | Keccak (SHAKE, SHA-3) | none; it is a primitive |
| ethereum/EIPs PR 12945 | EIP-8562 (draft, lightclient) | claim-only protocol verifiers for EIP-8141 proof frames | SHAKE256 | SLH-DSA-SHAKE-256s (215,700 gas), SLH-DSA-SHAKE-256f (447,500 gas), constants as stated in the PR text |

Consequence for the measurement: `KECCAKF1600` can only speed up the SLH-DSA-SHAKE parameter sets. It gives nothing to the SLH-DSA-SHA2 sets, which are built on SHA-256 and SHA-512.

This document defines two separate tracks:

- **Track A (this definition's primary set): SLH-DSA-SHA2-192s**, a contract verifier in plain EVM bytecode, baseline only. It answers the ACDE 251 question "what does a category 3 SLH-DSA verifier cost in today's EVM" for the SHA2 family. It is not compared with `KECCAKF1600`, because the opcode does not apply to it.
- **Track B (kept apart): SLH-DSA-SHAKE sets** (128s, 192s, and the 128-24 set named on ACDE 251) as a contract verifier, first in plain EVM bytecode (Keccak-f[1600] written in EVM code) and then with `KECCAKF1600` in a local client fork. This is the comparison PR 12961 is about. The SHAKE-256s and SHAKE-256f sets of PR 12945 are protocol verifiers priced by constant; Track B may reproduce their permutation counts as a cross check but does not re-price them.

Results of the two tracks go in separate tables and are never summed or averaged together.

## 2. Track A: SLH-DSA-SHA2-192s baseline

### 2.1 What is measured

| Quantity | Definition | Label |
| --- | --- | --- |
| Verify gas | execution gas of one call to the verifier contract with a valid (key, message, signature), excluding the 21,000 transaction base and calldata; found by binary search of the smallest gas at which the call succeeds, checked at g (success) and g minus 1 (failure), as in eip8141/README.md | measured, local |
| Reject gas | the same for invalid inputs: one bit flipped in signature, message, or key; signature one byte short or long | measured, local |
| Hash call count | number of SHA-256 and SHA-512 compression calls per verify, from an instrumented reference (count-verify style, as measure/worst-case/count-verify.ts does for 128s) | measured, local |
| Calldata bytes | length of key, message and signature as sent; count of zero and nonzero bytes in each real signature | measured |
| Calldata gas | standard rule and EIP-7623 floor rule computed from the measured byte counts; EIP-7976 floor (64 gas per byte, as cited in EIP-8562) shown as a second column | computed |
| Signature and key sizes | from FIPS 205 Table 2, confirmed by the byte length of the generated signatures | sourced, then measured |

Parameters of SLH-DSA-SHA2-192s to be rechecked against FIPS 205 Table 2 before the first run: n = 24, h = 63, d = 7, h' = 9, a = 14, k = 17, lg_w = 4, m = 39; public key 48 bytes; signature 16,224 bytes. FIPS 205 Section 11.2.2 instantiates the category 3 and 5 SHA2 sets with SHA-512 for H_msg, PRF_msg, H and T, and SHA-256 for F and PRF. The EVM has a SHA-256 precompile (`0x02`) but no SHA-512 precompile, so SHA-512 must be implemented in EVM code. This is expected to dominate the 192s cost and is the main reason the 192s baseline differs from the 128s numbers of PR 5. Expected, not measured.

### 2.2 Tool, client, fork

| Item | Pin |
| --- | --- |
| Harness | siriusthemaster/pq-measure `eip8141/` from main e457b49 (PR 5 merged): binary search runner, revm and geth cross check |
| Verifier | SLH-DSA-SHA2-192s contract verifier. First choice: extend glaux-eth/slh-dsa-verifier (pinned in PR 5 at 38548a5, 128s only) to 192s with an EVM SHA-512; record the commit. If a public 192s EVM verifier exists, pin it instead and say so |
| Compiler | solc 0.8.28, optimizer 10,000 runs (same as PR 5) |
| EVM 1 | revm inside Foundry forge (version pinned at run time), evm_version osaka |
| EVM 2 | go-ethereum `evm run` (commit pinned at run time); both EVMs must agree on every boundary |
| Fork | Osaka rules for execution; the 128s numbers in PR 5 were identical under prague and osaka |
| Signatures | OpenSSL 3.5 or later (version pinned), SLH-DSA-SHA2-192s, pure signing with empty context, deterministic, every signature verified by OpenSSL before it enters the corpus |
| Devnet | none for Track A; the measurement is local execution gas. A devnet run is optional and labelled devnet if done |

### 2.3 Runs

- Valid corpus: at least 32 signatures, 4 keys from fixed seeds times 8 messages each, as in PR 5.
- Invalid corpus: at least 6 cases (bit flip in signature, message, key; one byte short; one byte long; signature for another key).
- Each case: binary search to the exact boundary on both EVMs. Report min, median and max over the valid corpus, and the spread.
- Reproducibility: the run is repeated once from a clean clone; both runs must give identical gas per case.

### 2.4 Output table (Track A)

| Parameter set | Key bytes | Signature bytes | Valid n | Verify gas min | Verify gas median | Verify gas max | Reject gas range | SHA-256 calls per verify | SHA-512 calls per verify | Calldata gas standard | Calldata gas EIP-7623 floor | Calldata gas EIP-7976 floor |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- | ---: | ---: | ---: | ---: | ---: |
| SLH-DSA-SHA2-192s | TBD | TBD | TBD | TBD | TBD | TBD | TBD | TBD | TBD | TBD | TBD | TBD |
| SLH-DSA-SHA2-128s (reference, PR 5 corpus) | TBD | TBD | TBD | TBD | TBD | TBD | TBD | TBD | TBD | TBD | TBD | TBD |

The 128s row is re-measured with the same pinned tools, not copied from PR 5, so both rows share one setup.

## 3. Track B: SLH-DSA-SHAKE sets, plain EVM versus KECCAKF1600

### 3.1 What is measured

| Quantity | Definition | Label |
| --- | --- | --- |
| Verify gas, baseline | execution gas of the SHAKE verifier with Keccak-f[1600] written in EVM bytecode, method as in 2.1 | measured, local |
| Verify gas, keccak-f | the same verifier with each permutation replaced by one `KECCAKF1600` call, in a local client fork that implements EIP-8563 as written in PR 12961 at a pinned commit | measured, local fork |
| Permutations per verify | number of Keccak-f[1600] calls per verify, counted by the instrumented verifier; for SHAKE256 over L bytes with at most 136 output bytes this should equal ceil((L + 1) / 136) per call, as EIP-8562 states | measured, then checked against the formula |
| Gas difference | baseline minus keccak-f, per case, and per permutation | computed |
| Opcode conformance | PR 12961 test cases: Vector 1, Vector 2, the KECCAK256 equivalence case, and every edge case row including offset = 25 with adjacent 0xFF bytes preserved, word boundary offset 24 versus 25, out of gas, overflow bounds, STATICCALL | pass or fail per case |

### 3.2 Tool, client, fork

| Item | Pin |
| --- | --- |
| Opcode spec | ethereum/EIPs PR 12961 head commit at run time (EIPS/eip-8563.md); gas constant 60 is provisional and is used as written |
| Client fork | a local fork of one client (revm, evmone, or the go-ethereum hegota branch used in eip8141/geth-hegota); name, base commit and patch committed. If kevaundray publishes a reference implementation, use or cross check it and name it |
| Verifier | SLH-DSA-SHAKE contract verifier with a switchable permutation (EVM code or `KECCAKF1600`); same source for both runs |
| Signatures | OpenSSL 3.5 or later for SHAKE-128s and SHAKE-192s, checked by OpenSSL first; the 128-24 set only if a sourced specification and a signer exist, otherwise reported as not measured with the reason |

### 3.3 Runs

Same corpus sizes and boundary method as Track A, per parameter set. The opcode conformance cases run before any verifier measurement; a failing case stops the track.

### 3.4 Output tables (Track B)

Opcode conformance:

| PR 12961 case | Expected (from the PR) | Result |
| --- | --- | --- |
| Vector 1, offset 0, len 0 | MSIZE 224, gas 81, output as in the PR | TBD |
| Vector 2, empty SHA3-256 block | MSIZE 224, gas 66, output as in the PR | TBD |
| Equivalence with KECCAK256 | as in the PR | TBD |
| Out of gas | halt, memory unchanged | TBD |
| Word boundary, offset 24 versus 25 | 81 versus 84 gas | TBD |
| Adjacent bytes, offset 25 | bytes outside [25, 225) unchanged | TBD |
| Overflow bounds | halt with OOG, memory unchanged | TBD |
| STATICCALL | same as Vector 1 | TBD |

Verifier gas:

| Parameter set | Signature bytes | Valid n | Permutations per verify | Verify gas baseline (min, median, max) | Verify gas keccak-f (min, median, max) | Difference median | Gas per permutation saved | Calldata gas standard | Calldata gas EIP-7623 floor | Calldata gas EIP-7976 floor |
| --- | ---: | ---: | ---: | --- | --- | ---: | ---: | ---: | ---: | ---: |
| SLH-DSA-SHAKE-128s | TBD | TBD | TBD | TBD | TBD | TBD | TBD | TBD | TBD | TBD |
| SLH-DSA-SHAKE-192s | TBD | TBD | TBD | TBD | TBD | TBD | TBD | TBD | TBD | TBD |
| 128-24 set (as named on ACDE 251) | TBD | TBD | TBD | TBD | TBD | TBD | TBD | TBD | TBD | TBD |

Cross check against EIP-8562 (protocol verifiers, not re-priced):

| Parameter set | Permutations per verify, EIP-8562 text | Permutations per verify, our count | Match |
| --- | ---: | ---: | --- |
| SLH-DSA-SHAKE-256s | 8,458 | TBD | TBD |
| SLH-DSA-SHAKE-256f | 17,548 | TBD | TBD |

## 4. Calldata rules used

- Standard: 4 gas per zero byte, 16 gas per nonzero byte.
- EIP-7623 floor: tokens = zero bytes + 4 times nonzero bytes, floor = 10 gas per token, applied as EIP-7623 specifies (intrinsic 21,000 included; the table states it per column).
- EIP-7976 floor: as cited by EIP-8562 (64 gas per byte); shown separately and labelled with its EIP, since it is a proposal.
- Zero and nonzero byte counts come from the real signatures of each corpus, not from an assumed distribution.

Calldata values are computed, not measured, and are labelled so.

## 5. Labels and limits

- measured, local: execution on revm and go-ethereum at pinned commits.
- measured, local fork: execution on the client fork with `KECCAKF1600`.
- computed: derived from measured byte counts or gas by a stated rule.
- sourced: copied from a named document (FIPS 205, EIP-8562, EIP-8563) at a pinned commit.
- not measured yet: any cell still TBD at publication stays TBD in the writeup (C-127).
- Gas of `KECCAKF1600` uses the provisional constant 60 from PR 12961; if the PR changes it, the keccak-f column is re-run.
- Not in scope: mempool admission (see PR 5), aggregation, protocol verifier pricing of EIP-8562, signing cost.

## 6. Deliverables and rows

| Row | Deliverable |
| --- | --- |
| C-123 | Track A table, corpus, harness branch |
| C-124 | Track B conformance and verifier tables, client fork patch |
| C-125 | calldata tables for every set, from measured byte counts |
| C-127 | draft comment for PR 12961 from these tables, in eph-hq drafts, not posted |
