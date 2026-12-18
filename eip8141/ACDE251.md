# ACDE 251 results: SLH-DSA verifiers in EVM code, and KECCAKF1600 (EIP-8563, ethereum/EIPs PR 12961)

Summary of the measurement branches merged into `claude/c-C-134-acde251-results`. By Sirius (@siriusthemaster).
Research code with no independent review. This page adds no new measurement: every number below is copied from the
run file named next to it, in this branch.

Labels used on this page:

- **local**: measured on this machine (forge 1.10.1 revm, go-ethereum `evm`, or go-ethereum `evm` with the local
  EIP-8563 patch).
- **devnet**: read from hegota-devnet-0 (chain id 705632405) receipts or RPC answers, with the tx hash in the run file.
- **computed**: arithmetic on measured inputs (calldata pricing, ratios, the batching model). Not executed.

Method: [`research/slhdsa-12961-method.md`](../research/slhdsa-12961-method.md) (method commit ac92bc1). Track A is the
SLH-DSA-SHA2-192s baseline. Track B is the SHAKE sets, plain EVM against KECCAKF1600. SHA2 and SHAKE results are kept
in separate tables, as the method asks.

## Results

Values are min / median / max over 32 valid signatures (OpenSSL 4.1.1, pure, empty context), except the
SHAKE-128-24 and SHA2-128-24 rows: 20 valid signatures there (16 NIST ACVP vectors, 4 pycryptodome 4.8.0), because OpenSSL 4.1.1 has no
128-24 set. Execution gas is the verifier call only, without the transaction base or calldata, unless the column says
otherwise.

### Table A. SHA2 sets (KECCAKF1600 does not apply: FIPS 205 Section 11.2 builds these on SHA-256 and SHA-512)

| Set and build | Verifier execution gas | Label | Transaction total | Label | Source run file |
| --- | --- | --- | --- | --- | --- |
| SHA2-128s, PR 5 verifier (reference) | 767,408 / 830,723 / 894,188 | local | 913,720 / 977,076 / 1,040,512 (base 21,000 + standard calldata + execution) | computed | `eip8141/runs/proof_osaka.txt`; total from `eip8141/calldata/tables.md` Table 2 |
| SHA2-192s, C-123 verifier | 11,379,440 / 11,451,170 / 11,505,110 | local (revm and geth agree on all 32) | 11,659,016 / 11,730,998 / 11,785,142 (base 21,000, C-125 corpus) | computed | `eip8141/slh192s/runs/summary.txt`; total from `eip8141/calldata/tables.md` Table 2 |
| SHA2-192s, same verifier on 7 devnet clients | 11,379,440 / 11,451,170 / 11,505,110 (state-override meter, 42/42 cases equal to local on 6 clients) | devnet | 11,654,464 / 11,726,396 / 11,780,122 (3 receipts, status 1, base 15,000) | devnet | `eip8141/slh192s/runs/c133_summary.txt`, `runs/c133_devnet0_verify_txs.json` |
| SHA2-128-24 (SP 800-230 ipd), C-152, SHA-256 precompile 0x02, no new opcode, optimizer off | 133,946 / 138,506 / 142,781 (20 of 20 under the EIP-7825 cap) | local | 271,944 / 273,992 / 273,992 (base 21,000, EIP-7976 floor binds in all 20) | computed | `eip8141/sha2_128_24/evm/runs/summary_c152.txt` |
| SHA2-128-24, same, optimizer runs 200 | 138,350 / 142,910 / 147,185 | local | 271,944 / 273,992 / 273,992 (same) | computed | `eip8141/sha2_128_24/evm/runs/summary_c152.txt` |
| SHA2-128-24, C-155 tuned call staging, optimizer off | 94,078 / 97,825.5 / 101,305 (20 of 20 under the cap) | local | 271,944 / 273,992 / 273,992 (EIP-7976 floor binds in all 20) | computed | `eip8141/sha2_128_24/evm/runs/summary_c155.txt` |
| SHA2-128-24, C-155 tuned call staging, optimizer runs 200 | 91,923 / 95,658 / 99,115 (20 of 20 under the cap) | local | 271,944 / 273,992 / 273,992 (same) | computed | `eip8141/sha2_128_24/evm/runs/summary_c155.txt` |
| SHA2-128s through the C-155 tuned body, optimizer off (cross check, PR 5 corpus `eip8141/cases8141.txt`, go-ethereum `evm`) | 584,445 / 625,608 / 668,243 | local | | | `eip8141/sha2_128_24/evm/runs/check_128s.txt` |

### Table B. SHAKE sets, plain EVM against KECCAKF1600 (60 gas, local go-ethereum patch only)

| Set and build | Verifier execution gas | Label | Permutations per verify | Source run file |
| --- | --- | --- | --- | --- |
| SHAKE-128s, Keccak-f in EVM code (C-123) | 116,434,536 / 129,758,036 / 135,975,816 | local | 1,964 / 2,189 / 2,294 | `eip8141/slh192s/runs/summary.txt` |
| SHAKE-128s, KECCAKF1600 port, optimizer off (C-124) | 2,306,280 / 2,555,030 / 2,671,260 | local | same | `eip8141/keccakf1600/kfport/runs/summary_kf.txt` |
| SHAKE-128s, KECCAKF1600, optimizer runs 200 (C-132 opt200) | 2,103,662 / 2,327,357 / 2,431,802 | local | same | `eip8141/keccakf1600/kfanalysis/runs/summary_c132.txt` |
| SHAKE-128s, KECCAKF1600, tuned sponge entry, optimizer runs 200 (C-132 tuned_opt200) | 669,082 / 730,327 / 758,962 | local | same | `eip8141/keccakf1600/kfanalysis/runs/summary_c132.txt` |
| SHAKE-192s, Keccak-f in EVM code (C-123) | 174,916,882 / 184,714,737 / 192,731,032 | local | 2,943 / 3,108 / 3,243 | `eip8141/slh192s/runs/summary.txt` |
| SHAKE-192s, KECCAKF1600 port, optimizer off (C-124) | 3,898,936 / 4,108,641 / 4,280,086 | local | same | `eip8141/keccakf1600/kfport/runs/summary_kf.txt` |
| SHAKE-192s, KECCAKF1600, tuned_opt200 (C-132) | 1,013,025 / 1,058,572 / 1,096,005 | local | same | `eip8141/keccakf1600/kfanalysis/runs/summary_c132.txt` |
| SHAKE-128-24 (SP 800-230 ipd), Keccak-f in EVM code, optimizer off (C-150 base_noopt) | 16,670,458 / 17,579,612 / 18,488,387 | local | 274 / 289 / 304 | `eip8141/keccakf1600/shake128_24/evm/runs/summary_c150.txt` |
| SHAKE-128-24, KECCAKF1600 straight port, optimizer off (C-150 kf_noopt) | 372,437 / 389,191 / 406,016 | local | same | `eip8141/keccakf1600/shake128_24/evm/runs/summary_c150.txt` |
| SHAKE-128-24, KECCAKF1600 straight port, optimizer runs 200 (C-150 kf_opt200) | 345,735 / 360,904 / 375,694 | local | same | `eip8141/keccakf1600/shake128_24/evm/runs/summary_c150.txt` |
| SHAKE-128-24, KECCAKF1600, C-132 tuned sponge entry, optimizer off (C-150 tuned_noopt) | 144,703 / 150,048 / 155,563 | local | same | `eip8141/keccakf1600/shake128_24/evm/runs/summary_c150.txt` |
| SHAKE-128-24, KECCAKF1600, C-132 tuned sponge entry, optimizer runs 200 (C-150 tuned_opt200) | 128,462 / 132,687 / 136,647 | local | same | `eip8141/keccakf1600/shake128_24/evm/runs/summary_c150.txt` |
| SHAKE-128-24, KECCAKF1600, C-155 tuning steps on the tuned body, optimizer off (C-157 unrolled_noopt) | 74,276 / 76,209 / 78,090 | local | same | `eip8141/keccakf1600/shake_unrolled/runs/summary_c157.txt` |
| SHAKE-128-24, same, optimizer runs 200 (C-157 unrolled_opt200) | 75,248 / 77,470 / 79,633 | local | same | `eip8141/keccakf1600/shake_unrolled/runs/summary_c157.txt` |
| SHAKE-128s, KECCAKF1600, C-155 tuning steps, optimizer off (C-157 unrolled_noopt, C-150 interface) | 410,407 / 437,663 / 450,398 | local | 1,964 / 2,189 / 2,294 | `eip8141/keccakf1600/shake_unrolled/runs/summary_c157.txt` |
| SHAKE-128s, same, optimizer runs 200 (C-157 unrolled_opt200) | 431,331 / 461,476 / 475,616 | local | same | `eip8141/keccakf1600/shake_unrolled/runs/summary_c157.txt` |
| SHAKE-192s, KECCAKF1600, C-155 tuning steps, optimizer off (C-157 unrolled_noopt, C-150 interface) | 624,075 / 644,169 / 660,602 | local | 2,943 / 3,108 / 3,243 | `eip8141/keccakf1600/shake_unrolled/runs/summary_c157.txt` |
| SHAKE-192s, same, optimizer runs 200 (C-157 unrolled_opt200) | 636,278 / 657,654 / 675,073 | local | same | `eip8141/keccakf1600/shake_unrolled/runs/summary_c157.txt` |

Derived figures, each from the file named:

- Plain EVM against the C-124 port: ratio 50.78 (128s) and 44.96 (192s) at the median. The difference is exactly
  58,110 x permutations + 216 on every case. Under the EIP-7825 cap of 16,777,216: 0 of 32 plain EVM cases, 32 of 32
  KECCAKF1600 cases, both sets. Local, `kfport/runs/summary_kf.txt`.
- Tuned SHAKE-128s (tuned_opt200) against the SHA2-128s PR 5 verifier, median over median: 0.879. All 32 tuned cases
  are below the SHA2-128s median of 830,723. The opcode charge, 60 x permutations, is 17.98% of verify gas at the median;
  the rest is sponge glue, 273.7 gas per permutation. Computed from local values, `kfanalysis/runs/summary_c132.txt`.
  These are C-132 figures; see the category 1 bullets below for the builds with equal tuning steps (C-155, C-157).
- Batching (C-145, a hypothetical N-states-per-call variant): with inline dispatch it saves 5,247 gas (128s) and
  7,779 gas (192s) at the median, 0.72% and 0.73% of tuned_opt200 verify gas. A precompile-style call would save about
  32%, which argues for the opcode form, not for batching. Computed, `kfanalysis/runs/batch_model.txt`; write-up in
  [`docs/batched-f1600.md`](../docs/batched-f1600.md).
- SHAKE-128-24 (C-143, C-150): 274 / 289 / 304 permutations per verify, counted by the C-143 reference verifier
  (`eip8141/keccakf1600/shake128_24/runs/acvp_counts.json`, `corpus/perm_counts.json`) and equal to the client counter
  on every valid case. Plain EVM against the straight port: ratio 45.17 at the median, and 132.55 against
  tuned_opt200. The saving is 59,481.9 gas per permutation at the median (59,480.9 to 59,483.1). Under the EIP-7825
  cap: 2 of 20 plain EVM cases, 20 of 20 for every KECCAKF1600 build. Local,
  `eip8141/keccakf1600/shake128_24/evm/runs/summary_c150.txt`.
- SHAKE-128-24 against SHAKE-128s, tuned_opt200 median over median: 132,687 against 730,327, 5.5 times lower, with 7.6
  times fewer permutations (289 against 2,189). Computed from local values, `shake128_24/evm/runs/summary_c150.txt`
  and `kfanalysis/runs/summary_c132.txt`; the same comparison is in `shake128_24/evm/README.md`.
- Category 1, SHA2 against SHAKE with the same tuning steps on both bodies (C-155 on SHA2, C-157 on SHAKE: call
  staging, output written into the next input, unrolled Merkle steps and WOTS+ chains, SWAR checksum), medians, each
  set on its own signatures:
  - 128-24, optimizer runs 200: SHA2 95,658 (C-155 tuned_opt200), SHAKE 77,470 (C-157 unrolled_opt200), 0.810 x.
  - 128-24, optimizer off: SHA2 97,825.5, SHAKE 76,209, 0.779 x.
  - 128s, optimizer off: SHA2 625,608 (C-155 tuned body, PR 5 corpus), SHAKE 437,663 (C-123 corpus), 0.700 x.
  Local and computed, `eip8141/keccakf1600/shake_unrolled/runs/summary_c157.txt` and `eip8141/sha2_128_24/evm/runs/summary_c155.txt`.
- The category 1 ranking changed twice as tuning was added: untuned SHA2 (C-152, 138,506) against C-132-tuned SHAKE
  (132,687) was about even; tuned SHA2 (C-155, 95,658) put SHAKE at 1.39 x of SHA2; with the same steps on SHAKE (C-157)
  SHAKE is 0.81 x of SHA2. The ranking is sensitive to implementation effort, and neither side is a floor.
- C-155 detail: the C-155 tuning moved the SHA2 build from 138,506 to 95,658. Precompile charges plus 100 gas per STATICCALL are
  57,608 at the median, 60.3% of tuned_opt200 verify gas (41.7% untuned); the rest, 38,061.5, is EVM code around the
  calls. SHA-256 calls per verify: 260 / 275 / 290, unchanged. Computed, `eip8141/sha2_128_24/evm/runs/summary_c155.txt` and `summary_c152.txt`.
- SHA2-128-24 against SHA2-128s on the same bodies: 749,674 (straight) and 625,608 (tuned) at the median for 128s
  (local, `eip8141/sha2_128_24/evm/runs/check_128s.txt`).
- C-157 detail: the steps cut the SHAKE overhead above 60 gas per permutation from 273.8 to 398.9 (C-132 tuned, optimizer
  runs 200) to 140.0 to 207.8 (optimizer off) at the median; the optimizer makes the unrolled body more expensive on every set. Opcode charge, 60 x
  permutations: 17,340 (128-24), 131,340 (128s), 186,480 (192s) at the median. The C-132 tuned build on the C-150
  calldata interface is 730,481 for 128s (730,327 on the C-123 interface). Local, `eip8141/keccakf1600/shake_unrolled/runs/summary_c157.txt`.
- Category 3: the C-157 SHAKE-192s build verifies at 644,169 median (optimizer off), against 11,451,170 for SHA2-192s,
  which has to run SHA-512 in EVM code (no precompile; the C-123 verifier is untuned, optimizer off). Local, `eip8141/keccakf1600/shake_unrolled/runs/summary_c157.txt` and
  `eip8141/slh192s/runs/summary.txt`.
- Opcode conformance (C-124): every PR 12961 test case passes on the patched go-ethereum, and 118 of 118 recorded cases
  agree with an independent Keccak-f. Local, `eip8141/keccakf1600/vectors.md`.
- Independent check (C-131): two further FIPS 202 Keccak-f implementations (bit level and lane level) and a model of the
  EIP formula reproduce every PR 12961 test case: 35 check lines, 26 case ids, 0 mismatch, and 0 disagreement with
  C-124. Computed (model, not a client), `eip8141/keccakf1600-independent/results.md` and `compare-c124.md`.

## Transaction base: 21,000 (C-125) against 15,000 (C-133 devnet)

The two totals in Table A use different bases, so they are not compared directly:

- C-125 (`eip8141/calldata/`) prices a transaction as `21000 + max(standard + execution, floor)` with EIP-7623 and
  EIP-7976 floors, from ethereum/EIPs master 328e5981. Its SHA2-192s totals pair min with min, median with median and
  max with max, because the C-125 corpus uses other seeds than C-123.
- hegota-devnet-0 charges a base of 15,000 (EIP-2780: 12,000 plus 3,000 for the cold `tx.to`), standard calldata at
  4 and 16 gas per byte (245,012 to 245,216 for the 16,304 byte input), and an EIP-7976 floor of 15,000 + 64 per byte =
  1,058,456. Every C-133 receipt equals `max(standard + local execution, floor)` exactly. The floor binds only for the
  wrong-length reject (receipt 1,058,392). Devnet, `eip8141/slh192s/runs/c133_summary.txt`.
- SHAKE-128-24 (C-150) uses the C-125 rules with 21,000, on each case's own calldata (3,921 / 3,953 / 3,953 bytes:
  signature 3,856, PK 32, context length byte, message). Standard calldata 62,448 / 63,014 / 63,104; EIP-7623 floor
  156,120 / 157,535 / 157,760; EIP-7976 floor 250,944 / 252,992 / 252,992. Under EIP-7623 the standard side binds for
  every build (tuned_opt200 total 212,018 / 216,773 / 220,703). Under EIP-7976 the floor binds in all 20 cases for both
  tuned builds, total 271,944 / 273,992 / 273,992: their execution is below the calldata floor. It is the first
  verifier on this page where that happens; for SHAKE-128s, SHAKE-192s and SHA2-128s, C-125 found that the floor never
  binds (`eip8141/keccakf1600/shake128_24/evm/README.md`). The straight port and plain EVM builds stay on the standard
  side under both rules. Computed from measured bytes and local gas, `eip8141/keccakf1600/shake128_24/evm/runs/summary_c150.txt`.
- SHA2-128-24 (C-152), same rules: standard calldata 62,496 / 63,050 / 63,116; EIP-7976 floor 250,944 / 252,992 /
  252,992. The floor binds in all 20 cases for both builds under EIP-7976 (total 271,944 / 273,992 / 273,992), the
  standard side under EIP-7623 (noopt total 218,026 / 222,538 / 226,837). Computed, `eip8141/sha2_128_24/evm/runs/summary_c152.txt`.
  For the C-155 tuned builds the EIP-7976 floor also binds in all 20 cases (same total); under EIP-7623 the floor binds
  in 4 of 20 cases for tuned_opt200 (total 178,374 / 179,726 / 183,171) and 1 of 20 for tuned_noopt. Computed, `eip8141/sha2_128_24/evm/runs/summary_c155.txt`.
- The devnet totals differ from the C-125 totals in base (15,000 against 21,000), in the calldata counted (full 16,304
  byte input on devnet, signature only in C-125) and in corpus. This page does not split the difference into those
  parts; read each total only against its own base.

## Pins

- Spec: ethereum/EIPs PR 12961 (EIP-8563) head d98dc1a49cdfe568e8b43e833198f4d7e14d0f88, read only;
  `EIPS/eip-8563.md` sha256 f6c1616dd583b4bb4136010ea2e1919c9b95d89ac839d4e8e7b6c19ad4497f01. EIP-8562 from PR 12945
  head ea994426. EIP-7623, EIP-7976 and EIP-8141 from ethereum/EIPs master 328e5981.
- FIPS 205 PDF sha256 8ef34228276f3386d23cb0da8c14592b8cfb0db3358016bba64df7a004f8d13d (Table 2).
- Clients: forge 1.10.1 (revm); go-ethereum `evm` e75934e8 (C-123); go-ethereum master 81cf764779adda66adacbe757674d06c05f34894
  with `eip8141/keccakf1600/geth/0001-eip8563-keccakf1600.patch` (C-124, C-132, C-145, C-150; C-152 used the same
  `evm` build, 3c02cd8f, in plain Prague without `--extraeips`).
- Compiler: solc 0.8.28. Signer: OpenSSL 4.1.1; for SHAKE-128-24 and SHA2-128-24, pycryptodome 4.8.0 (tag v4.8.0, commit
  92bce9fa559fc5d01eb68ad43c980f7e9c901b08) and NIST ACVP-Server vectors at commit
  c719d09ba78c58c8a2083f0967c23fafb2e088bc. 128-24 parameters from NIST SP 800-230 ipd Table 1.
- Devnet: hegota-devnet-0, chain id 705632405; verifier 0x31d8f8aa8eccdbd03cf46133a37d5ecf0c04e875, deploy tx
  0xa61eac6a3c4be3009a5f8a6e0e90e07a3b4bb176792f4b6c69d566270766e0f4 (block 24976). Runtime sha256 927a0268...d7c2,
  equal to the local build in `eip8141/slh192s/runs/runtime_hashes.txt`. Client versions per row in `c133_summary.txt`.
- Branch commits merged here: method ac92bc1, C-123 8349e2e, C-124 4a73b63, C-125 3c4c95e, C-131 95bca6a,
  C-132 13e7ddd, C-145 2f5c8ef, C-133 30aaf89, C-143 f258812, C-150 61407d7, C-152 8bab020, C-155 0704082, C-157 7dd0a85.

## Reproduce

- C-123: `bash eip8141/slh192s/run.sh`. C-124: `bash eip8141/keccakf1600/run.sh` (needs the patched go-ethereum).
- C-125: `python3 -I eip8141/calldata/calldata.py --check`. C-131: `python3 eip8141/keccakf1600-independent/verify.py`.
- C-132 and C-145 inputs: `eip8141/keccakf1600/kfanalysis/run.sh`. C-143: `sh eip8141/keccakf1600/shake128_24/run.sh`
  (`SIGN=1` re-signs, about 1 h). C-150: `EVM=<patched evm> sh eip8141/keccakf1600/shake128_24/evm/run.sh`.
  C-152: `EVM=<evm> sh eip8141/sha2_128_24/evm/run.sh` (`SIGN=1` re-signs the corpus); it also builds and checks the C-155 tuned builds.
  C-157: `eip8141/keccakf1600/shake_unrolled/run.sh` (needs the patched go-ethereum). C-133: `eip8141/slh192s/devnet/` (sends devnet
  transactions; needs a devnet key, none is in this repo).

## Limits

- KECCAKF1600 was measured on a local go-ethereum patch only. revm was not run (no Rust toolchain here), and no devnet
  ships the opcode. The 60 gas price is the PR's provisional value.
- The tuned builds (730,327 median for SHAKE-128s, 132,687 for SHAKE-128-24) are not a floor. They change only the
  sponge entry, and they are checked by the verdict suites (42 cases for 128s, 62 for 128-24), exact boundaries and
  the permutation count, with no separate SHAKE KAT.
- The C-123 and C-124 builds were compiled with the optimizer off, so those columns are upper bounds for their designs.
  The SHA2-128s reference is a different verifier with different compiler settings (optimizer 10,000 runs).
- Corpora differ between PR 5, C-123 and C-125, so cross-set comparisons are distribution comparisons, not per-signature.
- The SHA2-192s verifier fits the EIP-7825 cap but no EIP-8141 proof frame cap. No proof frame inclusion was measured.
- The C-131 checks of underflow, out of gas, overflow and STATICCALL run on a model of the EIP text, not a client.
- The batching figures are computed for a variant that does not exist.
- SHAKE-256s and 256f have no contract verifier here; EIP-8562 covers them as protocol verifiers (cross check only in
  `eip8141/calldata/tables.md` Table 3).
- 128-24 sets: 20 valid signatures each from one external source (NIST ACVP) and one library (pycryptodome, 1 key x 4
  messages), fewer than the 32 of the other sets. Its calldata is `PK || SIG || len(ctx) || ctx || msg`, unlike the
  C-123 fixed 32-byte message, so totals are per case on each case's own calldata. SP 800-230 is an initial public
  draft; its parameters may change.
- No tuned build is a floor. C-155 (SHA2) and C-157 (SHAKE) apply the same tuning steps, except step 3 (check call
  results once), which does not apply to an opcode. The SHA2 tuned build still spends about 38,000 gas (about 140 per
  call) on staging and call setup; the SHAKE unrolled build keeps the C-132 `shake()` for H_msg, T_k and T_len. Each
  further step has moved the category 1 ranking, so read it as a snapshot. The unrolled SHAKE body is checked by 146
  exact verdicts and equal permutation counts, with no separate hash KAT. The SHA2 builds use the existing SHA-256 precompile, priced as on mainnet today; the SHAKE
  builds use the PR's provisional 60 gas.
