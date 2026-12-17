# SLH-DSA-SHAKE on KECCAKF1600 (EIP-8563, ethereum/EIPs PR 12961)

Track B of `research/slhdsa-12961-method.md`. Board row C-124, 17 December 2026, Sirius (@siriusthemaster). Research code, no independent review. Nothing here is posted upstream, nothing here signs or sends a transaction on any network.

## Status

| Part | Status |
| --- | --- |
| Phase 1: KECCAKF1600 in a local client, every PR 12961 test case | done, all pass, see `vectors.md` |
| Permutations per verify, SHAKE-128s and 192s (plus 256s and 256f as a check of EIP-8562) | measured on a reference verifier, see below |
| Phase 2: SHAKE contract verifier, plain EVM versus KECCAKF1600, gas per verify | not measured yet: the SHAKE baseline verifier (board row C-123) has not landed |
| 128-24 set | not measured: no sourced parameter set and no signer (see below) |

## Client patch

`geth/0001-eip8563-keccakf1600.patch` on go-ethereum master 81cf764779adda66adacbe757674d06c05f34894. It adds opcode 0x21 behind `ExtraEips` 8563, a process counter of executed permutations (`vm.KeccakF1600Calls`, printed by `evm run --statdump`), an `--extraeips` flag for `evm run`, and `core/vm/runtime/eip8563_test.go` with every PR case. go-ethereum was chosen over revm because no Rust toolchain is installed on the measuring machine; Foundry 1.10.1 (revm) therefore cannot run the opcode, and the Phase 2 verifier will be measured with the patched `evm run` (and cross checked on unpatched revm and geth for the baseline column).

## Results table

Labels: measured, local = counted on the instrumented reference verifier over a real OpenSSL corpus; computed = derived by the stated rule; not measured yet = no EVM run exists.

| Parameter set | Signature bytes | Valid n | Baseline gas per verify (plain EVM) | KECCAKF1600 gas per verify | Diff | Ratio | Permutations per verify, min / median / max (measured, local) | Worst case permutations (computed) | Opcode charges only, 60 x median permutations (computed) |
| --- | ---: | ---: | --- | --- | --- | --- | --- | ---: | ---: |
| SLH-DSA-SHAKE-128s | 7,856 | 32 | not measured yet | not measured yet | not measured yet | not measured yet | 2,024 / 2,189 / 2,384 | 3,854 | 131,340 |
| SLH-DSA-SHAKE-192s | 16,224 | 32 | not measured yet | not measured yet | not measured yet | not measured yet | 2,958 / 3,123 / 3,258 | 5,643 | 187,380 |
| 128-24 set (ACDE 251) | n/a | 0 | not measured | not measured | not measured | not measured | not measured | not measured | not measured |
| SLH-DSA-SHA2-192s (Track A) | 16,224 | n/a | see C-123 | does not apply | n/a | n/a | 0 | 0 | n/a |

The last column is only the sum of the opcode's static charges at the provisional 60 gas. It is not the verifier gas: absorbing, padding, address handling, memory copies and calldata come on top and are what Phase 2 measures.

Permutations per verify depend on the signature, because the WOTS+ chain lengths depend on the message digest. Fixed parts per verify: 128s H 231, T 38 (8 calls), H_msg 1; 192s H 301, T 74 (8 calls), H_msg 1. The variable part is F: 128s 1,754 to 2,114, 192s 2,582 to 2,882 over the corpus.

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

Not measured. The method document names it only "as named on ACDE 251"; no parameter values for a 128-bit set limited to 2^24 signatures are pinned in the method, in PR 12961 or in FIPS 205, and neither OpenSSL 4.1.1 nor 3.6.3 can sign with such a set. Measuring it needs a sourced parameter set (n, h, d, h', a, k, lg_w, m) and a signer; with those, `slhdsa_shake_count.py` gives the count by adding one line to `PARAMS`.

## Files

| File | What |
| --- | --- |
| `geth/0001-eip8563-keccakf1600.patch` | client patch, base go-ethereum 81cf7647 |
| `geth/conformance_results.json` | every recorded conformance case (pre and post memory, gas, error) |
| `vectors.md` | PR 12961 cases, expected versus measured |
| `keccakf_ref.py` | independent Keccak-f[1600] from FIPS 202 |
| `crosscheck.py` | recomputes every conformance case with `keccakf_ref.py` |
| `make_corpus.sh`, `slhdsa_shake_count.py`, `runs/perm_counts.json` | SHAKE corpus and permutation counts |
| `run.sh` | reproduces all of the above |
