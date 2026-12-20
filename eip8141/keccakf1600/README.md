# SLH-DSA-SHAKE on KECCAKF1600 (EIP-8563, ethereum/EIPs PR 12961)

Track B of `research/slhdsa-12961-method.md`. Board row C-124, 17 December 2026, Sirius (@siriusthemaster). Research code, no independent review. Nothing here is posted upstream, nothing here signs or sends a transaction on any network.

## Status

| Part | Status |
| --- | --- |
| Phase 1: KECCAKF1600 in a local client, every PR 12961 test case | done, all pass, see `vectors.md` |
| Phase 2: C-123 SHAKE-128s and SHAKE-192s verifiers, plain EVM versus KECCAKF1600, gas per verify | done, 32 signatures per set, exact boundaries, see `kfport/` and below |
| Permutations per verify | counted by the client (C-123 corpus) and by a separate reference verifier (own corpus), see below |
| 128-24 set | permutations per verify counted (C-143, `shake128_24/`); EVM verifiers built and gas measured on both sides (C-150, `shake128_24/evm/`, see below) |
| C-132 follow-up: 60 x permutations plus overhead, optimized and tuned builds, SHA2-128s comparison, single-state vs batched | see `kfanalysis/README.md` |

## Client patch

`geth/0001-eip8563-keccakf1600.patch` on go-ethereum master 81cf764779adda66adacbe757674d06c05f34894. It adds opcode 0x21 behind `ExtraEips` 8563, a process counter of executed permutations (`vm.KeccakF1600Calls`, printed by `evm run --statdump`), an `--extraeips` flag for `evm run`, and `core/vm/runtime/eip8563_test.go` with every PR case. go-ethereum was chosen over revm because no Rust toolchain is installed on the measuring machine, so Foundry 1.10.1 (revm) cannot run the opcode; both columns below are measured with the patched `evm run`.

## Phase 2: the port

- Baseline: the C-123 verifiers as committed on branch claude/c-C-123-slhdsa-192s-baseline at 8349e2e (eip8141/slh192s, runtime code in eip8141/slh192s/runs/SlhDsaShake{128,192}sVerifier.runtime.hex), Keccak-f[1600] in EVM code behind the Yul function `kf(ptr)`.
- Port (`kfport/gen_kf.py`): imports the C-123 generator `scripts/gen_shake.py` unchanged and replaces only the body of `kf(ptr)` with `pop(ptr)` and the body of `initRC()` with nothing (no round constant table is needed). Same compiler settings as C-123 (`kfport/foundry.toml` is the C-123 file: solc 0.8.28, optimizer off, evm_version prague, bytecode_hash none), so the diff does not mix in an optimizer effect.
- Opcode: solc cannot emit 0x21 from inline assembly, so `kfport/patch_kf.py` locates `kf` through the solc source map, asserts it compiled to JUMPDEST POP JUMP, and rewrites the POP to 0x21. KECCAKF1600 pops `ptr` exactly as POP did; code length and every jump target are unchanged. Patched runtime: 128s 1,249 bytes, sha256 f8dffefa4c7e82527c287bdf975bf18abf9f14b2fcfb3208ed54ef1a6942fc00; 192s 1,155 bytes, sha256 86656f7e7995723feca6c68147caba32f3d3e522d5d594b5b7c90a64ff61c0f1.
- Run (`kfport/measure_kf.py`): the 42 C-123 cases per set (32 valid, 10 invalid) through `evm run --extraeips 8563` with the C-123 Prague genesis. For every valid case and both sides: success at g and failure at g - 1. Every invalid case fails on both sides. The client counter gives the permutations of each run.
- Checks: the baseline boundary equals the C-123 go-ethereum number on all 64 valid cases, and the client permutation count equals the C-123 reference count on all 64.

## Results table (measured, local, patched go-ethereum `evm run`, Prague rules plus EIP-8563)

| Parameter set | Signature bytes | Valid n | Baseline gas per verify, min / median / max | KECCAKF1600 gas per verify, min / median / max | Diff, min / median / max | Ratio baseline / keccak-f, min / median / max | Permutations per verify (client counter), min / median / max |
| --- | ---: | ---: | --- | --- | --- | --- | --- |
| SLH-DSA-SHAKE-128s | 7,856 | 32 | 116,434,536 / 129,758,036 / 135,975,816 | 2,306,280 / 2,555,030 / 2,671,260 | 114,128,256 / 127,203,006 / 133,304,556 | 50.49 / 50.78 / 50.90 | 1,964 / 2,189 / 2,294 |
| SLH-DSA-SHAKE-192s | 16,224 | 32 | 174,916,882 / 184,714,737 / 192,731,032 | 3,898,936 / 4,108,641 / 4,280,086 | 171,017,946 / 180,606,096 / 188,450,946 | 44.86 / 44.96 / 45.03 | 2,943 / 3,108 / 3,243 |
| SLH-DSA-SHAKE-128-24 (SP 800-230 ipd, ACDE 251), C-150 straight port (`shake128_24/evm/`, strict Yul, optimizer off) | 3,856 | 20 (16 NIST ACVP, 4 pycryptodome) | 16,670,458 / 17,579,612 / 18,488,387 | 372,437 / 389,191 / 406,016 | 16,298,021 / 17,190,461 / 18,082,491 | 44.75 / 45.17 / 45.55 | 274 / 289 / 304 |
| SLH-DSA-SHA2-192s (Track A) | 16,224 | 32 | 11,379,440 / 11,451,170 / 11,505,110 (C-123) | does not apply | n/a | n/a | 0 |

Rejects: baseline 79 to 134,199,335 (128s) and 79 to 192,731,031 (192s) execution gas; keccak-f 79 to 2,638,079 and 79 to 4,280,085.

Under the EIP-7825 transaction cap of 16,777,216 gas: baseline 0 of 32 for both sets, keccak-f 32 of 32 for both sets.

### Gas saved per permutation

- Measured: the difference is exactly 58,110 x permutations + 216 on every one of the 64 valid cases (both sets). 216 is the removed `initRC` (24 stores of 9 gas). So one in-verifier Keccak-f call in EVM code costs 58,170 gas and the opcode 60, a saving of 58,110 per permutation.
- Check against the C-123 unit cost, permutations x (60,772 - 60): measured over predicted is 0.9571 on every case (for example 128s median 127,203,006 against 132,898,568). The 2,602 gas gap per permutation is the difference between the C-123 unit (the marginal gas of one more 136 byte block in the SHAKE256 probe, which also absorbs that block) and the permutation alone; the absorb part stays in the ported verifier. That attribution is an inference from the code, not a separate measurement.
- What is left: with KECCAKF1600, the opcode's own charges (60 x permutations) are 5.1 percent (128s) and 4.5 percent (192s) of verify gas. The rest, median 2,423,690 (128s) and 3,922,161 (192s), is sponge absorb, address handling, memory and control flow of the unoptimized Yul. That part is not tuned here, so the keccak-f column is an upper bound for this verifier design, not a floor.

### Permutations per verify on a second corpus (reference verifier)

`slhdsa_shake_count.py` counts the same quantity on an independent FIPS 205 verifier and its own OpenSSL corpus (`make_corpus.sh`, different keys and messages from C-123), labelled measured, local:

| Parameter set | Valid n | Permutations min / median / max | Worst case (computed) | Opcode charges only, 60 x median (computed) |
| --- | ---: | --- | ---: | ---: |
| SLH-DSA-SHAKE-128s | 32 | 2,024 / 2,189 / 2,384 | 3,854 | 131,340 |
| SLH-DSA-SHAKE-192s | 32 | 2,958 / 3,123 / 3,258 | 5,643 | 187,380 |

Permutations per verify depend on the signature, because the WOTS+ chain lengths depend on the message digest. Fixed parts per verify: 128s H 231, T 38 (8 calls), H_msg 1; 192s H 301, T 74 (8 calls), H_msg 1. The variable part is F: 128s 1,754 to 2,114, 192s 2,582 to 2,882 over this corpus.

### Cross check against EIP-8562 (protocol verifiers, not re-priced)

| Parameter set | EIP-8562 text (PR 12945 head ea99442667b6) | Our closed form worst case + 1 public key Keccak-256 | Our corpus, min / median / max (measured, local, no public key hash) |
| --- | ---: | ---: | --- |
| SLH-DSA-SHAKE-256s | 8,458 | 8,457 + 1 = 8,458, match | 4,272 / 4,564.5 / 4,812 |
| SLH-DSA-SHAKE-256f | 17,548 | 17,547 + 1 = 17,548, match | 9,057 / 9,327 / 9,732 |

EIP-8562 prices the worst case (every WOTS+ chain walked as far as the checksum allows: W = 990 steps per layer for n = 32). Real signatures in our corpus take 50 to 57 percent of that (compared with the totals above).

### Method of the count

`slhdsa_shake_count.py` is a FIPS 205 verifier (pure, empty context) with a counter on every SHAKE256 call: ceil((L + 1) / 136) permutations for L input bytes and at most 136 output bytes, as EIP-8562 states. Every valid signature of the corpus is accepted and a one bit flip in each is rejected, so the counted path is the real verify path. One call in 500 of each kind is recomputed through the independent `keccakf_ref.py` sponge (1,556 calls in total); all equal hashlib. Corpus: `make_corpus.sh`, OpenSSL 4.1.1, 4 keys from fixed seeds times 8 messages per set, deterministic signing, every signature verified by OpenSSL before use. Counts per signature: `runs/perm_counts.json`.

## Why the SHA2 sets get nothing from KECCAKF1600

SLH-DSA-SHA2 sets are instantiated with SHA-256 (F, PRF and, for category 1, all functions) and SHA-512 (H_msg, H, T for categories 3 and 5), FIPS 205 Section 11.2. Neither uses Keccak-f[1600], so there is no permutation to replace; the SHA2-192s verifier keeps its plain EVM cost (Track A, row C-123). No port is attempted.

## 128-24 set

Added by C-143 (18 December 2026). The set is SLH-DSA-SHAKE-128-24 from NIST SP 800-230 ipd (April 2026), Table 1. It is limited to 2^24 signatures per key. Parameters: n 16, h 22, d 1, h' 22, a 24, k 6, lg_w 2, m 21, signature 3,856 bytes. The same values appear in pycryptodome v4.8.0 `lib/Crypto/PublicKey/SLHDSA.py` and in usnistgov/ACVP-Server `AttributesHelper.cs`.

Signer search (18 December 2026):

- OpenSSL 4.1.1 and 3.6.3 have no 128-24 set.
- pycryptodome 4.8.0 signs and verifies all SP 800-230 sets. Pin: tag v4.8.0 at commit 92bce9fa559fc5d01eb68ad43c980f7e9c901b08. Wheel `pycryptodome-4.8.0-cp39-abi3-macosx_10_9_universal2.whl` with sha256 01a99d36af12e6c60770f106cb949ac43bb5fbee65ba2ca2f7d94604406d210a, equal to the PyPI digest.
- NIST ACVP-Server at commit c719d09ba78c58c8a2083f0967c23fafb2e088bc carries sigGen and sigVer vectors for the set. These are NIST's own signatures.

Checks, all passing:

- pycryptodome reproduces ACVP sigGen tcId 355 byte for byte. That vector is deterministic, external and pure, and NIST's test key is in `acvp_sk_355.json`.
- pycryptodome agrees with the expected verdict on all 28 external pure ACVP vectors: 16 valid and 12 invalid.
- The C-124 reference verifier agrees on the same 28.
- `slhdsa_shake_count.py` needed one generalization for lg_w 2. len2 is now computed from FIPS 205 Equation 5.3 instead of fixed at 3: it is 4 here and stays 3 for every FIPS 205 set. The worst-case output for the six FIPS 205 sets is unchanged, compared line by line with `runs/run.log`.

Permutations per verify (measured, local, reference verifier, pure SLH-DSA, empty context):

| Signatures | Valid n | Permutations min / median / max | F | H | T | H_msg | Worst case (computed) | Opcode charges only, 60 x median (computed) |
| --- | ---: | --- | --- | ---: | ---: | ---: | ---: | ---: |
| NIST ACVP, sigVer tgId 43 and sigGen tgId 43 and 97 | 16 | 274 / 289 / 304 | 96 to 126 | 166 | 11 | 1 | 385 | 17,340 |
| pycryptodome corpus, 1 seeded key x 4 messages, deterministic | 4 | 274 / 289 / 298 | 96 to 120 | 166 | 11 | 1 | 385 | 17,340 |

- Against SHAKE-128s (median 2,189 on the C-123 corpus), 128-24 needs about 7.6 times fewer permutations per verify. It has one hypertree layer instead of 7, and every F and H call fits one Keccak-f block: 64 and 80 bytes against a rate of 136.
- T is 2 calls: the FORS root costs 2 permutations and the WOTS+ public key costs 9.
- C-150 built the EVM verifiers for this set and measured gas on both sides, including the C-132 tuned build (KECCAKF1600 median 132,687): see `shake128_24/evm/README.md`.
- Signing is slow, because every key generation and every signature rebuilds the 2^22-leaf tree (d = 1). Under load it took 7 to 17 minutes per step (`shake128_24/runs/make_corpus.log`). That is why the own corpus has 4 signatures.

Files in `shake128_24/`:

| File | Contents |
| --- | --- |
| `acvp_shake128_24.json` | the 28 vectors extracted, with the sha256 of the source files pinned |
| `acvp_128_24.py` | extract, then count; writes `runs/acvp_counts.json` |
| `acvp_pycryptodome.py` | pycryptodome cross check |
| `make_corpus_128_24.py` | KAT plus seeded corpus |
| `corpus/` | the 4 signatures and `perm_counts.json` |
| `run.sh` | runs the counts in seconds; `SIGN=1` also re-signs, which takes about an hour |
| `evm/` | C-150: baseline and KECCAKF1600 verifiers (straight port and C-132 tuned), gas per verify, calldata |

## Files

| File | What |
| --- | --- |
| `geth/0001-eip8563-keccakf1600.patch` | client patch, base go-ethereum 81cf7647 |
| `geth/conformance_results.json` | every recorded conformance case (pre and post memory, gas, error) |
| `vectors.md` | PR 12961 cases, expected versus measured |
| `keccakf_ref.py` | independent Keccak-f[1600] from FIPS 202 |
| `crosscheck.py` | recomputes every conformance case with `keccakf_ref.py` |
| `make_corpus.sh`, `slhdsa_shake_count.py`, `runs/perm_counts.json` | SHAKE corpus and permutation counts |
| `kfport/` | Phase 2: `gen_kf.py` (port), `patch_kf.py` (0x21 patch), `measure_kf.py` (boundaries), `summarize_kf.py`, `runs/` (per case gas, permutations, summary), `run.sh` |
| `run.sh` | reproduces Phase 1 and the reference counts; then `kfport/run.sh` with `EVM=work/evm` |
