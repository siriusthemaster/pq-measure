# SLH-DSA-SHAKE-128-24 verify gas: Keccak-f[1600] in EVM code against KECCAKF1600 (C-150)

Author: Sirius (@siriusthemaster). Research build, no independent review. Local measurement only: no devnet, no network, no keys.

## What is measured

- Set: SLH-DSA-SHAKE-128-24 from NIST SP 800-230 ipd (April 2026), Table 1. Parameters: n 16, h 22, d 1, h' 22, a 24, k 6, lg_w 2, m 21, len 68 (len2 4 from FIPS 205 Equation 5.3), signature 3,856 bytes. They come from `PARAMS` in `../../slhdsa_shake_count.py` (C-143), which matches pycryptodome 4.8.0 and NIST ACVP-Server `AttributesHelper.cs`.
- Client: go-ethereum 81cf7647 plus `../../geth/0001-eip8563-keccakf1600.patch` (C-124). The binary was built from commit 3c02cd8f (`evm version 1.17.12-unstable-3c02cd8f-20261217`), and its diff equals the committed patch. The KECCAKF1600 price is 60 gas (provisional, EIP-8563 draft).
- Signatures: the C-143 corpus, nothing re-signed.
  - 28 NIST ACVP vectors (sigVer tg 43, sigGen tg 43 and 97): 16 valid, 12 invalid.
  - 4 pycryptodome 4.8.0 signatures.
  - 30 own negatives on those 4 signatures: one bit flipped in R, a FORS secret, a FORS auth node, a WOTS+ value, an XMSS auth node and the message; a non-empty context; two malformed calldata cases.
- Method: the same as C-124 `kfport/measure_kf.py` and C-132 `kfanalysis/measure_build.py`.
  - Valid case: success at g and failure at g - 1 (exact boundary).
  - Invalid case: must fail.
  - The client KECCAKF1600 counter must equal the C-143 reference count. This is checked on every valid case and on every reject that runs a full verify.

## Builds

Every build is a strict Yul object holding runtime code only, compiled with solc 0.8.28 and evm-version prague. Sizes and sha256 are in `runs/builds.txt`.

| Build | Source | Label |
| --- | --- | --- |
| `base_noopt` | C-123 `gen_shake.py` kf_code (Keccak-f in EVM code), optimizer off | baseline. With `--optimize`, solc stops with StackTooDeepError, so there is no optimized baseline |
| `kf_noopt` | the same body; kf is `verbatim_1i_0o(hex"21", ptr)` from C-132 `gen_yul.py` | straight port (C-124 design) |
| `kf_opt200` | the same, `--optimize` (runs 200) | straight port, optimized |
| `tuned_noopt` | C-132 tuned sponge entry (CALLDATACOPY zeroing, MCOPY first block) | tuned |
| `tuned_opt200` | the same, `--optimize` (runs 200) | tuned, optimized (the C-132 best build) |

The verifier body is the C-123 generator body generalised to any FIPS 205 parameters. C-123 hard-codes h 63, d 7, h' 9 and lg_w 4. The generalisation is checked by `check_128s.py`, which runs the same body with SHAKE-128s parameters on the 42 C-123 cases:

- every verdict is equal;
- all 32 valid cases have an exact boundary;
- permutations equal C-123 `hash_counts.txt` on all 32;
- gas is 2,316,154 / 2,566,029 / 2,682,784, against 2,306,280 / 2,555,030 / 2,671,260 for the C-124 port. The difference of about 11,000 comes from the calldata layout and the higher H_msg buffer.

### Interface

Calldata is `PK.seed || PK.root || SIG (3,856) || len(ctx) || ctx || msg`, so M' = 0x00 || the tail (FIPS 205 Algorithm 24, pure). C-123 instead fixes a 32-byte message and an empty context. The ACVP messages are 64 bytes.

In this layout a wrong signature length cannot be told apart from another message. The four ACVP size cases (3,855 and 3,857 bytes) are therefore encoded byte for byte and rejected by the context length check, not by a length check.

## Results (measured, local, patched go-ethereum `evm run`, Prague plus EIP-8563; min / median / max over 20 valid signatures)

Permutations per verify (client counter, equal to C-143 on every case):

- ACVP: 274 / 289 / 304
- pycryptodome: 274 / 289 / 298

| Build | Verify gas | Under EIP-7825 cap (16,777,216) | Saved vs baseline | Ratio baseline / build | 60 x perms share |
| --- | --- | ---: | --- | --- | ---: |
| base_noopt (baseline) | 16,670,458 / 17,579,612 / 18,488,387 | 2 of 20 | | | |
| kf_noopt (straight port) | 372,437 / 389,191 / 406,016 | 20 of 20 | 16,298,021 / 17,190,461 / 18,082,491 | 44.75 / 45.17 / 45.55 | 4.5 % |
| kf_opt200 | 345,735 / 360,904 / 375,694 | 20 of 20 | 16,324,723 / 17,218,708 / 18,112,693 | 48.19 / 48.72 / 49.23 | 4.8 % |
| tuned_noopt | 144,703 / 150,048 / 155,563 | 20 of 20 | 16,525,725 / 17,429,604 / 18,332,944 | 115.18 / 117.19 / 118.94 | 11.6 % |
| tuned_opt200 (tuned) | 128,462 / 132,687 / 136,647 | 20 of 20 | 16,541,996 / 17,446,925 / 18,351,740 | 129.70 / 132.55 / 135.48 | 13.1 % |

- Rejects: baseline 27 to 18,488,268; kf_noopt 40 to 405,975; tuned_opt200 27 to 136,533. Every one of the 42 invalid cases fails on all 5 builds.
- Gas saved per permutation, (baseline - kf_noopt) / perms: 59,480.9 / 59,481.9 / 59,483.1.
  - C-124 found an exact linear fit (58,110 x perms + 216), because its port differed from the baseline by one patched byte.
  - Here the two builds are compiled separately. The Merkle left and right branches cost a few gas differently per build, so the fit is close but not exact.
- The baseline is over the EIP-7825 cap in 18 of 20 cases. With KECCAKF1600 every build fits with a wide margin.
- Against SHAKE-128s on the same builds (C-132 `kfanalysis/runs/summary_c132.txt`): tuned_opt200 is 730,327 at the median for 128s and 132,687 for 128-24 (5.5 times less). The permutations are 7.6 times fewer.

## Calldata (C-125 rules, computed from the measured bytes of each case)

Rules from pq-measure `claude/c-C-125-calldata` 3c4c95e `eip8141/calldata/calldata.py`:

- tokens = zero bytes + 4 x nonzero bytes;
- standard 4 per token;
- EIP-7623 floor 10 per token;
- EIP-7976 floor 64 per byte;
- EIP-8141 proof frame 16 per byte flat;
- total = 21,000 + max(standard + execution, floor).

Each case is priced on its own full calldata, paired with its own measured execution gas.

Bytes and zero counts:

- Calldata is 3,921 to 3,953 bytes. It has 10 / 18 / 28 zero bytes, of which 9 / 17 / 26 are in the signature.

Calldata gas:

| Rule | Gas, min / median / max |
| --- | --- |
| Standard | 62,448 / 63,014 / 63,104 |
| EIP-7623 floor | 156,120 / 157,535 / 157,760 |
| EIP-7976 floor | 250,944 / 252,992 / 252,992 |
| EIP-8141 proof frame | 62,736 / 63,248 / 63,248 |

Signature alone, all-nonzero bound:

| Rule | Gas |
| --- | --- |
| Standard | 61,696 |
| EIP-7623 floor | 154,240 |
| EIP-7976 floor | 246,784 |
| EIP-8141 proof frame | 61,696 |

| Build | Total, EIP-7623, incl. 21,000 | Binds | Total, EIP-7976, incl. 21,000 | Binds |
| --- | --- | --- | --- | --- |
| base_noopt | 16,754,014 / 17,663,698 / 18,572,443 | standard + execution | 16,754,014 / 17,663,698 / 18,572,443 | standard + execution |
| kf_noopt | 455,993 / 473,237 / 490,048 | standard + execution | 455,993 / 473,237 / 490,048 | standard + execution |
| kf_opt200 | 429,291 / 444,990 / 459,750 | standard + execution | 429,291 / 444,990 / 459,750 | standard + execution |
| tuned_noopt | 228,289 / 234,094 / 239,595 | standard + execution | 271,944 / 273,992 / 273,992 | floor, all 20 |
| tuned_opt200 | 212,018 / 216,773 / 220,703 | standard + execution | 271,944 / 273,992 / 273,992 | floor, all 20 |

For the tuned builds, the EIP-7976 floor binds in every case: execution is now below the calldata floor. This is the first verifier in these rows where that happens. For SHAKE-128s, 192s and SHA2-128s, C-125 found that the floor never binds.

## Limits

- The tuned build is not a floor on cost. Its checks are the 62 verdicts, the exact boundaries and the permutation match. There is no separate SHAKE KAT for the tuned sponge, as in C-132.
- KECCAKF1600 was measured on go-ethereum only. There is no Rust toolchain here for revm.
- The calldata interface differs from C-123, as described under Interface.
- The own corpus has 4 signatures from 1 key, because signing takes 7 to 17 minutes per signature (C-143). Most of the valid cases are the 16 ACVP vectors.

## Files and reproduction

- `gen_128_24.py`: writes `yul/` and `yul/check/`; `--check` verifies them.
- `make_cases.py`: writes `cases_128_24.txt`; `--check` verifies it.
- `measure.py`: builds, writes `runs/*.runtime.hex`, `runs/builds.txt` and `runs/gas.<build>.txt`.
- `check_128s.py`: writes `runs/check_128s.txt`.
- `summarize.py`: writes `runs/summary_c150.txt`.
- `run.sh`: runs all of the above in about 15 s and ends with `runs/ reproduced`. Set `EVM=` to the patched evm and `SOLC=` to solc 0.8.28.
