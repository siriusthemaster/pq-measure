# EIP-8563 KECCAKF1600: PR 12961 test cases, expected versus measured

Measured 17 December 2026 by Sirius. Research code, no independent review. Nothing here is posted upstream.

## Pins

| Item | Pin |
| --- | --- |
| Spec | ethereum/EIPs PR 12961, EIPS/eip-8563.md at PR head d98dc1a49cdfe568e8b43e833198f4d7e14d0f88 (17 Dec 2026). Opcode 0x21, pops `offset`, gas 60 + memory expansion (provisional), in place on `memory[offset : offset + 200]`, little endian lanes |
| Client | go-ethereum master 81cf764779adda66adacbe757674d06c05f34894 (17 Dec 2026) plus `geth/0001-eip8563-keccakf1600.patch` (local commit 3c02cd8f0, not pushed anywhere). The opcode is enabled only with `vm.Config.ExtraEips = [8563]` (`evm run --extraeips 8563`), on Osaka rules (`params.MergedTestChainConfig`) |
| Permutation in the client | go-ethereum `crypto/keccak` keccakF1600 (pure Go path on darwin/arm64), exposed as `keccak.PermuteF1600` |
| Independent Keccak-f | `keccakf_ref.py`, written from FIPS 202 Algorithms 1 to 7 (round constants from the rc(t) LFSR, rho offsets from Algorithm 2, no copied tables), self checked against Python hashlib (OpenSSL 3.6.3) SHA3-256, SHA3-512, SHAKE128, SHAKE256 and the Keccak-256 empty string answer |
| Reference implementation by the EIP authors | none found: the PR changes only EIPS/eip-8563.md, the PR discussion links no client code, and no branch or file named for KECCAKF1600 or 8563 exists in kevaundray's public repositories (checked 17 Dec 2026 via the GitHub API and code search). The cross check is therefore against the PR's own vectors and the independent Python Keccak-f |

Gas below is the opcode's own cost as reported by the client tracer (static 60 plus memory expansion). "len" is the memory size before the opcode. All results are measured, local.

## Results

| PR 12961 case | Pre-state | Expected (PR text) | Measured (patched geth) | Independent Keccak-f | Result |
| --- | --- | --- | --- | --- | --- |
| Vector 1 | offset 0, len 0, 200 zero bytes | MSIZE 224, gas 81, output e7dde140...7bfff1ea | MSIZE 224, gas 81, output byte equal to the PR, bytes 200 to 223 zero | equal | pass |
| Vector 2 | offset 0, len 160, B[0] = 0x06, B[135] = 0x80 | MSIZE 224, gas 66, output a7ffc6f8...0e6e1392, first 32 bytes = SHA3-256("") | MSIZE 224, gas 66, output byte equal to the PR, first 32 bytes = hashlib SHA3-256("") | equal | pass |
| Equivalence with KECCAK256 | Keccak-256 sponge in EVM bytecode on KECCAKF1600 (rate 136, pad10*1, last 8 rate bytes XORed byte by byte so the capacity is never written), compared in the same call with KECCAK256 (0x20) | equal for lengths 0, 135 (0x81 pad), 136, 300 | equal for lengths 0, 1, 31, 32, 33, 135, 136, 137, 271, 272, 300, 1000, each with the state at offset 0, 25 and 257 (36 runs); permutations per run = floor(len / 136) + 1 | Python keccak256 equal | pass |
| Stack underflow | empty stack | halt, stack underflow | `stack underflow (0 <=> 1)` | n/a | pass |
| Out of gas, len 0 | offset 0, opcode given 80 gas | OOG, memory unchanged | `out of gas`, MSIZE stays 0, frame consumes all gas; with 81 gas it succeeds | n/a | pass |
| Out of gas, len 224 | offset 0, opcode given 59 gas | OOG, memory unchanged | `out of gas`, memory at the halt equal to memory before (224 bytes), all gas consumed; with 60 gas it succeeds | n/a | pass |
| Word boundary | offset 24 vs 25, len 0 | MSIZE 224 (81 gas) vs 256 (84 gas) | 224, 81 gas vs 256, 84 gas; permuted region equals Vector 1 output in both | equal | pass |
| Adjacent bytes | offset 25, len 256, 0xFF outside [25, 225) | surrounding 0xFF unchanged | all 56 bytes outside [25, 225) still 0xFF, MSIZE 256, gas 60; run with a zero state (region equals Vector 1 output) and with a random state | equal | pass |
| Overflow bounds | offset 2^64 - 200, 2^64, 2^256 - 231, 2^256 - 200, 2^256 - 1 (memory 32 bytes before) | halt with OOG, memory unchanged | all five halt with `gas uint64 overflow`, the frame consumes all 1,000,000 gas given, memory at the halt equal to memory before | n/a | pass (see note) |
| STATICCALL | offset 0, len 0, inner frame called with STATICCALL | succeeds identically to Vector 1 | success flag 1, inner opcode gas 81, MSIZE 224, returned 200 bytes equal to Vector 1 | equal | pass |

Extra cases, not in the PR:

| Case | Expected (computed from the EIP rule) | Measured | Result |
| --- | --- | --- | --- |
| First quadratic memory step (22 to 23 words, as suggested in the PR review): offset 536, len 704 | MSIZE 736, gas 60 + 3 + 1 = 64 | MSIZE 736, gas 64 | pass |
| 64 random states at random byte offsets 0 to 299, random surrounding bytes | output = independent Keccak-f of the region, every other byte unchanged, gas = 60 + expansion | all 64 equal, gas equal to the formula | pass |
| Command line, `evm run --extraeips 8563` | 0x600021: 81 gas; 0x601821 (offset 24): 81; 0x601921 (offset 25): 84 | gasCost 0x51, 0x51, 0x54 | pass |
| Without `--extraeips 8563` | 0x21 stays invalid | `invalid opcode: KECCAKF1600` | pass |

Cross check: `crosscheck.py` recomputed all 118 recorded cases (`geth/conformance_results.json`) with `keccakf_ref.py`, including expected memory size and gas: 118 agree, 0 mismatches.

Mutation check of the tests: decoding lanes big endian makes Vector 2 and the KECCAK256 equivalence fail; a 199 byte state makes Vector 1 fail. The tests are not vacuous.

## Note on the overflow error

The EIP text says "halt with out-of-gas". go-ethereum reports offsets that do not fit `offset + 200` in uint64 as `ErrGasUintOverflow` (the same path KECCAK256 and MCOPY take), not `ErrOutOfGas`. Both are exceptional halts that consume all gas of the frame and leave memory untouched, so the observable result is the one the EIP requires; only the error name differs. Client test fixtures that match on the error string would need to accept either.

## Reproduce

```sh
./run.sh            # clones go-ethereum at the base commit, applies the patch, runs everything above
```
