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

Values are min / median / max over 32 valid signatures (OpenSSL 4.1.1, pure, empty context). Execution gas is the
verifier call only, without the transaction base or calldata, unless the column says otherwise.

### Table A. SHA2 sets (KECCAKF1600 does not apply: FIPS 205 Section 11.2 builds these on SHA-256 and SHA-512)

| Set and build | Verifier execution gas | Label | Transaction total | Label | Source run file |
| --- | --- | --- | --- | --- | --- |
| SHA2-128s, PR 5 verifier (reference) | 767,408 / 830,723 / 894,188 | local | 913,720 / 977,076 / 1,040,512 (base 21,000 + standard calldata + execution) | computed | `eip8141/runs/proof_osaka.txt`; total from `eip8141/calldata/tables.md` Table 2 |
| SHA2-192s, C-123 verifier | 11,379,440 / 11,451,170 / 11,505,110 | local (revm and geth agree on all 32) | 11,659,016 / 11,730,998 / 11,785,142 (base 21,000, C-125 corpus) | computed | `eip8141/slh192s/runs/summary.txt`; total from `eip8141/calldata/tables.md` Table 2 |
| SHA2-192s, same verifier on 7 devnet clients | 11,379,440 / 11,451,170 / 11,505,110 (state-override meter, 42/42 cases equal to local on 6 clients) | devnet | 11,654,464 / 11,726,396 / 11,780,122 (3 receipts, status 1, base 15,000) | devnet | `eip8141/slh192s/runs/c133_summary.txt`, `runs/c133_devnet0_verify_txs.json` |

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
| SHAKE-128-24 / SHA2-128-24 | not measured (no signer in OpenSSL 4.1.1) | | | `eip8141/calldata/tables.md` Table 1 |

Derived figures, each from the file named:

- Plain EVM against the C-124 port: ratio 50.78 (128s) and 44.96 (192s) at the median. The difference is exactly
  58,110 x permutations + 216 on every case. Under the EIP-7825 cap of 16,777,216: 0 of 32 plain EVM cases, 32 of 32
  KECCAKF1600 cases, both sets. Local, `kfport/runs/summary_kf.txt`.
- Tuned SHAKE-128s (tuned_opt200) against the SHA2-128s PR 5 verifier, median over median: 0.879. All 32 tuned cases
  are below the SHA2-128s median of 830,723. The opcode charge, 60 x permutations, is 17.98% of verify gas at the median;
  the rest is sponge glue, 273.7 gas per permutation. Computed from local values, `kfanalysis/runs/summary_c132.txt`.
- Batching (C-145, a hypothetical N-states-per-call variant): with inline dispatch it saves 5,247 gas (128s) and
  7,779 gas (192s) at the median, 0.72% and 0.73% of tuned_opt200 verify gas. A precompile-style call would save about
  32%, which argues for the opcode form, not for batching. Computed, `kfanalysis/runs/batch_model.txt`; write-up in
  [`docs/batched-f1600.md`](../docs/batched-f1600.md).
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
- The devnet totals differ from the C-125 totals in base (15,000 against 21,000), in the calldata counted (full 16,304
  byte input on devnet, signature only in C-125) and in corpus. This page does not split the difference into those
  parts; read each total only against its own base.

## Pins

- Spec: ethereum/EIPs PR 12961 (EIP-8563) head d98dc1a49cdfe568e8b43e833198f4d7e14d0f88, read only;
  `EIPS/eip-8563.md` sha256 f6c1616dd583b4bb4136010ea2e1919c9b95d89ac839d4e8e7b6c19ad4497f01. EIP-8562 from PR 12945
  head ea994426. EIP-7623, EIP-7976 and EIP-8141 from ethereum/EIPs master 328e5981.
- FIPS 205 PDF sha256 8ef34228276f3386d23cb0da8c14592b8cfb0db3358016bba64df7a004f8d13d (Table 2).
- Clients: forge 1.10.1 (revm); go-ethereum `evm` e75934e8 (C-123); go-ethereum master 81cf764779adda66adacbe757674d06c05f34894
  with `eip8141/keccakf1600/geth/0001-eip8563-keccakf1600.patch` (C-124, C-132, C-145).
- Compiler: solc 0.8.28. Signer: OpenSSL 4.1.1.
- Devnet: hegota-devnet-0, chain id 705632405; verifier 0x31d8f8aa8eccdbd03cf46133a37d5ecf0c04e875, deploy tx
  0xa61eac6a3c4be3009a5f8a6e0e90e07a3b4bb176792f4b6c69d566270766e0f4 (block 24976). Runtime sha256 927a0268...d7c2,
  equal to the local build in `eip8141/slh192s/runs/runtime_hashes.txt`. Client versions per row in `c133_summary.txt`.
- Branch commits merged here: method ac92bc1, C-123 8349e2e, C-124 4a73b63, C-125 3c4c95e, C-131 95bca6a,
  C-132 13e7ddd, C-145 2f5c8ef, C-133 30aaf89.

## Reproduce

- C-123: `bash eip8141/slh192s/run.sh`. C-124: `bash eip8141/keccakf1600/run.sh` (needs the patched go-ethereum).
- C-125: `python3 -I eip8141/calldata/calldata.py --check`. C-131: `python3 eip8141/keccakf1600-independent/verify.py`.
- C-132 and C-145 inputs: `eip8141/keccakf1600/kfanalysis/run.sh`. C-133: `eip8141/slh192s/devnet/` (sends devnet
  transactions; needs a devnet key, none is in this repo).

## Limits

- KECCAKF1600 was measured on a local go-ethereum patch only. revm was not run (no Rust toolchain here), and no devnet
  ships the opcode. The 60 gas price is the PR's provisional value.
- The tuned build (730,327 median) is not a floor. It changes only the sponge entry, and it is checked by the 42-case
  verdict suite and the permutation count, with no separate SHAKE KAT.
- The C-123 and C-124 builds were compiled with the optimizer off, so those columns are upper bounds for their designs.
  The SHA2-128s reference is a different verifier with different compiler settings (optimizer 10,000 runs).
- Corpora differ between PR 5, C-123 and C-125, so cross-set comparisons are distribution comparisons, not per-signature.
- The SHA2-192s verifier fits the EIP-7825 cap but no EIP-8141 proof frame cap. No proof frame inclusion was measured.
- The C-131 checks of underflow, out of gas, overflow and STATICCALL run on a model of the EIP text, not a client.
- The batching figures are computed for a variant that does not exist.
- SHAKE-256s and 256f have no contract verifier here; EIP-8562 covers them as protocol verifiers (cross check only in
  `eip8141/calldata/tables.md` Table 3).
- 128-24 sets: parameters from NIST SP 800-230 ipd, no signer, not measured.
