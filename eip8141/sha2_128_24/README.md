# SLH-DSA-SHA2-128-24 verify gas on the SHA-256 precompile path (C-152)

Author: Sirius (@siriusthemaster). Research build, no independent review. Local measurement only: no devnet, no network, no real keys.

## Signer and vectors

- Set: SLH-DSA-SHA2-128-24 from NIST SP 800-230 ipd (April 2026), Table 1. Parameters are the same as SHAKE-128-24 (C-143): n 16, h 22, d 1, h' 22, a 24, k 6, lg_w 2, m 21, len 68, signature 3,856 bytes. Only the hash instantiation differs.
- Hashes: FIPS 205 Section 11.2.1 (security category 1), which SP 800-230 keeps for its SHA2 sets:
  - F, H, T_l = Trunc_n(SHA-256(PK.seed || toByte(0, 48) || ADRSc || M)), with the 22-byte compressed address;
  - H_msg = MGF1-SHA-256(R || PK.seed || SHA-256(R || PK.seed || PK.root || M'), 21), one MGF1 block.
  No Keccak-f is involved, so KECCAKF1600 (EIP-8563) does not apply to this set.
- Signer: pycryptodome 4.8.0 (tag v4.8.0, commit 92bce9fa; wheel sha256 01a99d36...d210a, the C-143 pin) has `SLH_DSA_SHA2_128_24`. It was installed in a scratch venv, not in the repo.
- NIST ACVP-Server c719d09b (the C-143 pin, same file sha256): the external pure groups of SLH-DSA-SHA2-128-24 are sigVer tg 49 (2 valid, 12 invalid) and sigGen tg 49 (deterministic) and 103 (hedged), 7 each. 28 vectors in `acvp_sha2_128_24.json`, 16 valid.
- Checks of the signer and the reference:
  - pycryptodome rebuilt ACVP sigGen tcId 412 from NIST's test sk (`acvp_sk_kat.json`, a public NIST test key), and the signature is equal to NIST's byte for byte (`runs/make_corpus.log`).
  - pycryptodome agrees with the expected verdict on 28 of 28 ACVP vectors (`acvp_pycryptodome.py`).
  - The reference verifier `slhdsa_sha2_ref.py` agrees on 28 of 28 (`runs/acvp_counts.json`). It reuses the C-143 FIPS 205 structure unchanged and swaps in the SHA2 hashes, so this also checks the SHA2 instantiation against NIST.
- Own corpus: 1 seeded test key x 4 messages, deterministic, signed with pycryptodome 4.8.0 and verified by it before writing (`make_corpus.py`, `corpus/`, `runs/corpus_sha256.txt`). One signature takes about 1 minute here (SHAKE-128-24 took 7 to 17 in C-143). The reference accepts all 4 and rejects a one-bit flip of each (`corpus/sha256_counts.json`).

## Verifier

`evm/gen_sha2.py` writes `evm/yul/SlhDsaSha2_128_24Verifier.yul`, a strict Yul object:

- The body is the C-150 generalised body (`../keccakf1600/shake128_24/evm/gen_128_24.py`): any FIPS 205 parameters, len2 from Equation 5.3, the same calldata interface and loop structure.
- Each hash is one STATICCALL to the SHA-256 precompile (0x02), which writes its output straight to the next input. The WOTS+ chain step rewrites only the hash byte of the address.
- Calldata: `PK.seed || PK.root || SIG (3,856) || len(ctx) || ctx || msg`, M' = 0x00 || tail (FIPS 205 Algorithm 24, pure). Empty return iff valid, revert otherwise. As in C-150, the 4 ACVP size cases (3,855 and 3,857 bytes) cannot be told apart from another message in this layout. They are rejected by the context length check.
- Builds: solc 0.8.28, evm-version prague, runtime only: `noopt` (optimizer off) and `opt200` (`--optimize`, runs 200). Sizes and sha256 are in `evm/runs/builds.txt`.
- Generalisation check (`evm/check_128s.py`): the same body with FIPS 205 SHA2-128s parameters on the 38 OpenSSL cases of `eip8141/cases8141.txt` (PR 5 corpus). Every verdict is equal, all 32 valid cases have an exact boundary, and the SHA-256 call count equals the reference on every full-length case. Gas is 692,981 / 749,674 / 806,426 for the straight body (PR 5's own verifier: 767,408 / 830,723 / 894,188 under forge, other code and harness).

## Method

`evm/measure.py`, the C-150 method without `--extraeips`: go-ethereum `evm run` (the C-124 build, 3c02cd8f, plain Prague here) with the C-123 Prague genesis.

- Valid case: success at g and failure at g - 1 (exact boundary).
- Invalid case: must fail.
- SHA-256 precompile calls are counted on every case from a JSON opcode trace (STATICCALL count; every STATICCALL site calls 0x02). Wherever the reference ran a full verify, the count must equal the reference count. This holds on all 20 valid cases and every full-length reject, on both builds.

Cases (`evm/make_cases.py`, `evm/cases_sha2_128_24.txt`), 62 in all, built like C-150:

- 28 ACVP vectors (16 valid, 12 invalid);
- 4 pycryptodome signatures;
- 30 own negatives: bit flips in R, a FORS secret, a FORS auth node, a WOTS+ value, an XMSS auth node and the message; a non-empty context; two malformed calldata cases.

## Results (measured, local, go-ethereum `evm run`, Prague; min / median / max over 20 valid signatures)

SHA-256 precompile calls per verify: ACVP 260 / 275 / 290, pycryptodome 272 / 281 / 284.

| Build | Verify gas | Under EIP-7825 cap | Rejects |
| --- | --- | ---: | --- |
| noopt | 133,946 / 138,506 / 142,781 | 20 of 20 | 27 to 145,371 |
| opt200 | 138,350 / 142,910 / 147,185 | 20 of 20 | 27 to 149,780 |

- Every one of the 42 invalid cases fails on both builds.
- `--optimize` (runs 200) costs about 4,400 more gas per verify than optimizer off on this body. Both are reported; noopt is the lower one.
- Precompile charges (computed from the reference call lengths, 60 + 12 per word) are 28,488 / 30,108 / 31,728 per verify. With the 100 gas warm STATICCALL per call, that is 57,608 at the median, 41.7 % of the noopt verify. The other 80,898 (median) is EVM code around the calls. This build is a straight one, not tuned like the C-132 SHAKE sponge.
- Against SHA2-128s through the same body (749,674 at the median): 5.4 times lower.
- Against SHAKE-128-24 (C-150 run files, each set over its own 20 signatures, medians):

  | SHAKE-128-24 build (C-150) | Median | SHAKE / SHA2 noopt |
  | --- | ---: | ---: |
  | base_noopt (Keccak-f in EVM code) | 17,579,612 | 126.9 |
  | kf_noopt (KECCAKF1600 straight port) | 389,191 | 2.81 |
  | tuned_noopt | 150,048 | 1.08 |
  | tuned_opt200 | 132,687 | 0.96 |

  On today's EVM, SHA2-128-24 already verifies at about the cost that SHAKE-128-24 reaches only with KECCAKF1600 and the tuned sponge.

## Tuned build (C-155)

`evm/gen_sha2_tuned.py` writes `evm/yul/SlhDsaSha2_128_24VerifierTuned.yul`.

- It makes the same calls with the same hashes and the same calldata interface as the straight build. Only the code around the precompile calls changes, the same kind of change C-132 made to the SHAKE sponge entry (input staging, memory reuse, call setup):
  1. The address word is stored low-aligned, so it never overwrites the message area.
  2. Each call writes its output straight to where the next hash reads it, with the sibling copied from calldata next to it:
     - the left or right half of the next H input;
     - the T_k slot of a FORS root;
     - the T_len slot of a WOTS+ chain end.
  3. Call status is accumulated as `ok := and(ok, staticcall(...))` and checked once at the end with the root compare. A failed call still makes the verify revert.
  4. The WOTS+ checksum is a SWAR digit sum, not a 64-iteration loop.
  5. The FORS and XMSS Merkle steps are unrolled, and so are the WOTS+ chains (one case per start digit).
- Builds: `tuned_noopt` and `tuned_opt200`, 3,603 and 4,023 bytes (`evm/runs/builds.txt`).
- Checks:
  - Same 62 cases and method as above. Every verdict holds, every valid case has an exact boundary, and every full-length case has the SHA-256 call count equal to the reference. So the call counts are unchanged from the straight build.
  - The tuned body with SHA2-128s parameters passes the same 38-case cross check (`evm/runs/check_128s.txt`).

Results (measured, local, go-ethereum `evm run`, Prague; min / median / max over the 20 valid signatures; full table in `evm/runs/summary_c155.txt`):

| Build | Verify gas | Code around the calls (median) | Under EIP-7825 cap |
| --- | --- | ---: | ---: |
| noopt (C-152) | 133,946 / 138,506 / 142,781 | 80,898 | 20 of 20 |
| tuned_noopt | 94,078 / 97,825.5 / 101,305 | 40,217.5 | 20 of 20 |
| tuned_opt200 | 91,923 / 95,658 / 99,115 | 38,061.5 | 20 of 20 |

- The precompile charges plus 100 gas per STATICCALL (57,608 at the median) are now 60.3 % of the tuned_opt200 verify. They were 41.7 % of noopt.
- Like for like with SHAKE-128-24 (C-150, both tuned and optimized): SHA2 tuned_opt200 at 95,658 against SHAKE tuned_opt200 at 132,687. SHAKE is 1.39 times higher at the median.
- SHA2-128s through the tuned body: 584,445 / 625,608 / 668,243 (straight body: 749,674 at the median). 128-24 is 6.5 times lower.
- Calldata totals:
  - Under EIP-7623, the tuned_opt200 total is 178,374 / 179,726 / 183,171. The floor binds in 4 of 20 cases, and in 1 of 20 for tuned_noopt.
  - Under EIP-7976 the floor binds in all 20 cases, at 271,944 / 273,992 / 273,992, the same as before.
- Limit: still not a floor on cost. About 38,000 gas (median) remains in staging and call setup, about 140 gas per call.

## Calldata (C-125 rules, computed from the measured bytes of each case)

Rules from pq-measure `claude/c-C-125-calldata` 3c4c95e `eip8141/calldata/calldata.py`, as in C-150. Calldata is 3,921 to 3,953 bytes, with 11 / 16 / 24 zero bytes.

| Rule | Gas, min / median / max |
| --- | --- |
| Standard | 62,496 / 63,050 / 63,116 |
| EIP-7623 floor | 156,240 / 157,625 / 157,790 |
| EIP-7976 floor | 250,944 / 252,992 / 252,992 |
| EIP-8141 proof frame | 62,736 / 63,248 / 63,248 |

| Build | Total, EIP-7623, incl. 21,000 | Binds | Total, EIP-7976, incl. 21,000 | Binds |
| --- | --- | --- | --- | --- |
| noopt | 218,026 / 222,538 / 226,837 | standard + execution | 271,944 / 273,992 / 273,992 | floor, all 20 |
| opt200 | 222,430 / 226,942 / 231,241 | standard + execution | 271,944 / 273,992 / 273,992 | floor, all 20 |

As for the tuned SHAKE-128-24 builds in C-150, the EIP-7976 floor binds in every case.

## Limits

- The C-152 straight build is not a floor on cost: about 58 % of it is EVM code around the precompile calls. See the tuned build (C-155).
- The SHAKE comparison uses each set's own signatures. Both have 16 ACVP plus 4 pycryptodome signatures, but not the same ones.
- The own corpus has 4 signatures from 1 key, the same shape as C-143, so the SHA2 and SHAKE tables compare like for like. Signing is fast enough here that a larger corpus is possible.
- SP 800-230 is an initial public draft.
- go-ethereum only. No revm run.

## Files and reproduction

- `slhdsa_sha2_ref.py`: reference verifier with SHA-256 call, compression and precompile-gas counters.
- `acvp_sha2_128_24.py`: `--extract DIR` writes `acvp_sha2_128_24.json` and `acvp_sk_kat.json`; `--check` reproduces `runs/acvp_counts.json`.
- `acvp_pycryptodome.py`, `make_corpus.py`: need pycryptodome 4.8.0.
- `evm/count_corpus.py` writes `corpus/sha256_counts.json`. `evm/gen_sha2.py`, `evm/gen_sha2_tuned.py` (C-155), `evm/make_cases.py`, `evm/measure.py`, `evm/check_128s.py` and `evm/summarize.py` work as in C-150. The summaries are in `evm/runs/summary_c152.txt` (straight builds) and `evm/runs/summary_c155.txt` (all four builds).
- `EVM=<evm> sh evm/run.sh` runs everything in about a minute and ends with `runs/ reproduced`. `SIGN=1 PYTHON=<python with pycryptodome 4.8.0>` also re-runs the ACVP cross check and re-signs the corpus, then compares it byte for byte.
