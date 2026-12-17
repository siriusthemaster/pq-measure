# SLH-DSA signature calldata cost: EIP-7623, EIP-7976 and the EIP-8141 proof frame

Author: Sirius (@siriusthemaster). Computed 17 December 2026 for the ACDE 251 follow-up (aggregation versus protocol verifier). Method: research/slhdsa-12961-method.md, section 4.
Research code, no independent review. Nothing here signs or sends a transaction on any network; all keys are throwaway seeds.

Question: what does an SLH-DSA signature cost as calldata, per parameter set, and when does the calldata floor bind?

Short answer:

- SLH-DSA-SHA2-192s (16,224 bytes): 646,440 to 647,580 gas at the EIP-7623 floor over 32 real signatures (the rough "650k" is the all-nonzero bound, 648,960). The standard rate is 258,576 to 259,032 gas.
- The floor is a floor on the whole transaction, not an extra charge. Under EIP-7623 it binds only when execution gas is below about 388,000 (192s) or 188,000 (128s). The measured SHA2-128s contract verifier uses 767,408 to 894,188 execution gas, so on all 32 signatures the transaction pays the standard rate plus execution, and the floor does not bind, under EIP-7623 and EIP-7976 alike.
- Update (C-123, C-124 landed): with execution gas from those rows the floor cannot bind for any measured contract verifier either. Totals including 21,000: SHA2-192s 11,659,016 / 11,730,998 / 11,785,142; SHAKE-128s with `KECCAKF1600` 2,452,496 / 2,701,342 / 2,817,740 and SHAKE-192s with `KECCAKF1600` 4,178,620 / 4,388,457 / 4,560,106 (min / median / max). The SHAKE baselines without the opcode are above the EIP-7825 cap of 16,777,216. Calldata (standard rate) is about 2 percent of the SHA2-192s total and 4 to 6 percent of the SHAKE totals with the opcode.
- In an EIP-8141 proof frame the proof is priced by length only, at 16 gas per byte on the standard side (all bytes counted as nonzero), with a 64 gas per byte floor on the encoded frame. Zero byte counts then do not matter.
- For the EIP-8562 protocol verifiers (small fixed verifier gas) the floor does bind: SLH-DSA-SHAKE-256s pays 1,910,784 gas of floor for its 29,856-byte proof versus 693,396 on the standard side plus verifier.

## Sources and pins

| Item | Pin |
| --- | --- |
| EIP-7623 | ethereum/EIPs master 328e598145cc640e765827db7f8ce2dca4a0ed9c, EIPS/eip-7623.md last changed at 451cd9e1 (status Final): `STANDARD_TOKEN_COST` 4, `TOTAL_COST_FLOOR_PER_TOKEN` 10, `tokens_in_calldata = zero_bytes + 4 * nonzero_bytes`, `tx.gasUsed = 21000 + max(4 * tokens + execution_gas_used, 10 * tokens)` |
| EIP-7976 | same master, EIPS/eip-7976.md last changed at 5ef38012 (status Last Call): standard side unchanged, `floor_tokens_in_calldata = (zero_bytes + nonzero_bytes) * 4`, `TOTAL_COST_FLOOR_PER_TOKEN` 16, so the floor is 64 gas per byte. EIP-8562 cites it as "the 64 gas per byte of the EIP-7976 floor" |
| EIP-8141 | same master, EIPS/eip-8141.md last changed at 17e50434: `frame_data_tokens` prices a proof frame's proof with `floor_tokens_in` (4 tokens per byte, so 16 gas per byte on the standard side), `calldata_floor_gas = FRAME_TX_INTRINSIC_COST (12,000) + 64 * content_bytes` where `content_bytes` is the RLP length of all frames |
| EIP-8562 | ethereum/EIPs PR 12945 head ea99442667b658338af46ef95037f893c0723430 (draft): verifier gas 215,700 (SHAKE-256s) and 447,500 (SHAKE-256f); proof = pk (64 B) + signature |
| FIPS 205 | NIST FIPS 205, 13 August 2024, PDF sha256 8ef34228276f3386d23cb0da8c14592b8cfb0db3358016bba64df7a004f8d13d, Table 2 (printed page 43): signature bytes 7,856 (128s), 16,224 (192s), 29,792 (256s), 49,856 (256f); public key 32, 48, 64, 64 |
| SP 800-230 | NIST SP 800-230 ipd, April 2026, PDF sha256 62d092f787a1f79260454bf332b642ff3b5b73dbcce2678a133a1406065e452e, Table 1: SLH-DSA-SHA2-128-24 and SLH-DSA-SHAKE-128-24, n 16, h 22, d 1, a 24, k 6, lg_w 2, signature 3,856 bytes |
| Signer | OpenSSL 4.1.1 (1 Dec 2026), pure SLH-DSA, empty context, deterministic signing, every signature verified by OpenSSL before it is counted |
| Corpus | 4 keys times 8 messages per set. SHA2-128s uses the PR 5 seeds of eip8141/scripts/gen_cases.py and reproduces eip8141/cases8141.txt byte for byte (asserted by the script). Other sets: seed `shake256("pq-measure C-125 calldata <set> key<i>")` of 3n bytes, message `sha256("pq-measure C-125 calldata <set> msg <i>.<j>")` |

Sizes: the script also recomputes each signature size from the FIPS 205 formula `(1 + k(1 + a) + h + d * len) * n` and asserts it equals the table value and the length of every generated signature. 7,856 and 16,224 are confirmed from FIPS 205 Table 2, by the formula, and by 32 OpenSSL signatures each (SHA2 and SHAKE).

## Labels

- measured: byte lengths, zero byte counts (local, OpenSSL corpus).
- computed: every gas column, from the measured counts by the named EIP formula. These are REPRICED style values in the sense of the board: rule applied to bytes, not gas read from a client.
- sourced: execution gas of SLH-DSA-SHA2-128s from PR 5 (eip8141/runs/proof_osaka.txt, measured local on revm and geth), verifier constants of EIP-8562, sizes of FIPS 205 and SP 800-230.
- sourced (added 17 Dec 2026, update): execution gas of SHA2-192s, SHAKE-128s and SHAKE-192s baselines from C-123 (branch claude/c-C-123-slhdsa-192s-baseline 8349e2e, eip8141/slh192s/runs/summary.txt, revm and go-ethereum, measured local) and the `KECCAKF1600` column from C-124 (branch claude/c-C-124-keccakf1600 4a73b63, eip8141/keccakf1600/kfport/runs/summary_kf.txt, patched go-ethereum, measured local fork). Both builds are compiled with the optimizer off, so their gas is an upper bound for that verifier design. Their corpora use other seeds than this one, so Table 2 combines min + min, median + median, max + max for those rows (the script asserts that the smallest execution value is above both break-evens, so the floor cannot bind in any case).
- not measured: contract verifiers for SHAKE-256s and SHAKE-256f (only the EIP-8562 protocol verifiers exist; see Table 3) and every 128-24 value.

## Model and what is excluded

- Tables 1 and 2 price the signature bytes alone, as if the signature were the transaction's only calldata. The 32-byte key, 32-byte message, ABI selector, public key (except Table 3), frame encoding and other frames are excluded. They add a few hundred bytes at most and do not change any binding term below.
- Table 1 excludes the 21,000 intrinsic gas. Table 2 includes it, using the EIP-7623 and EIP-7976 transaction formula `21000 + max(standard + execution, floor)`.
- Break-even execution gas: the floor binds only when execution gas is below `floor - standard`. Under EIP-7623 that is `6 * tokens` (about 24 gas per byte), under EIP-7976 about 48 gas per byte. In an EIP-8141 frame transaction the corresponding gap for the proof bytes is `64 - 16 = 48` gas per byte (approximate, RLP headers and other frames excluded).
- Zero byte counts change the EIP-7623 columns by at most 30 gas per zero byte (floor) and 12 (standard). Across 32 signatures the spread is at most 1,140 gas for 128s and 192s and 1,890 gas for SHAKE-256f (EIP-7623 floor). EIP-7976 floor and the EIP-8141 proof rule do not depend on them.
- SHA2 and SHAKE are kept in separate rows; `KECCAKF1600` (EIP-8563, PR 12961) can only change the SHAKE rows.

## Results

### Table 1. Signature bytes and calldata gas of the signature alone (intrinsic 21,000 excluded)

Values are min / median / max over 32 signatures; one value when all 32 agree.

| Parameter set | Family | Signature bytes (FIPS 205, = measured) | Valid n, OpenSSL verified | Zero bytes in signature | Calldata gas standard, 4/16 (computed) | EIP-7623 floor, 10/40 (computed) | EIP-7976 floor, 64/64 (computed) | EIP-8141 proof frame standard side, 16 per byte (computed) |
| --- | --- | ---: | ---: | --- | --- | --- | --- | --- |
| SLH-DSA-SHA2-128s | SHA2 | 7,856 | 32 | 19 / 30 / 40 | 125,216 / 125,330 / 125,468 | 313,040 / 313,325 / 313,670 | 502,784 | 125,696 |
| SLH-DSA-SHA2-192s | SHA2 | 16,224 | 32 | 46 / 63 / 84 | 258,576 / 258,828 / 259,032 | 646,440 / 647,070 / 647,580 | 1,038,336 | 259,584 |
| SLH-DSA-SHAKE-128s | SHAKE | 7,856 | 32 | 18 / 32 / 40 | 125,216 / 125,312 / 125,480 | 313,040 / 313,280 / 313,700 | 502,784 | 125,696 |
| SLH-DSA-SHAKE-192s | SHAKE | 16,224 | 32 | 47 / 64 / 75 | 258,684 / 258,816 / 259,020 | 646,710 / 647,040 / 647,550 | 1,038,336 | 259,584 |
| SLH-DSA-SHAKE-256s | SHAKE | 29,792 | 32 | 91 / 116 / 136 | 475,040 / 475,274 / 475,580 | 1,187,600 / 1,188,185 / 1,188,950 | 1,906,688 | 476,672 |
| SLH-DSA-SHAKE-256f | SHAKE | 49,856 | 32 | 163 / 193 / 226 | 794,984 / 795,374 / 795,740 | 1,987,460 / 1,988,435 / 1,989,350 | 3,190,784 | 797,696 |
| SLH-DSA-SHA2-128-24 / SHAKE-128-24 | both | 3,856 (SP 800-230 ipd, not measured) | 0, no signer available | not measured | at most 61,696 (all nonzero bound) | at most 154,240 (bound) | 246,784 | 61,696 |

### Table 2. Transaction totals, signature as the only calldata (intrinsic 21,000 included)

| Parameter set | Execution gas baseline | Execution gas keccak-f | EIP-7623 break-even execution gas (floor binds below) | Total baseline, EIP-7623 (incl. 21,000) | Total baseline, EIP-7976 (incl. 21,000) | Total keccak-f | Binding term |
| --- | --- | --- | --- | --- | --- | --- | --- |
| SLH-DSA-SHA2-128s | 767,408 / 830,723 / 894,188 (sourced: PR 5, eip8141/runs/proof_osaka.txt, measured local) | not applicable (SHA2, KECCAKF1600 does not apply) | 187,824 / 187,995 / 188,202 | 913,720 / 977,076 / 1,040,512 | 913,720 / 977,076 / 1,040,512 | not applicable | standard + execution (floor does not bind in any of 32 cases) |
| SLH-DSA-SHA2-192s | 11,379,440 / 11,451,170 / 11,505,110 (sourced: C-123 8349e2e, eip8141/slh192s/runs/summary.txt, measured local) | not applicable (SHA2, KECCAKF1600 does not apply) | 387,864 / 388,242 / 388,548 | 11,659,016 / 11,730,998 / 11,785,142 | 11,659,016 / 11,730,998 / 11,785,142 | not applicable | standard + execution (floor cannot bind: minimum execution is above both break-evens) |
| SLH-DSA-SHAKE-128s | 116,434,536 / 129,758,036 / 135,975,816 (sourced: C-123 8349e2e, eip8141/slh192s/runs/summary.txt, measured local) | 2,306,280 / 2,555,030 / 2,671,260 (sourced: C-124 4a73b63, eip8141/keccakf1600/kfport/runs/summary_kf.txt, measured local fork) | 187,824 / 187,968 / 188,220 | 116,580,752 / 129,904,348 / 136,122,296 (over the EIP-7825 cap of 16,777,216) | 116,580,752 / 129,904,348 / 136,122,296 (over the EIP-7825 cap of 16,777,216) | 2,452,496 / 2,701,342 / 2,817,740 | standard + execution (floor cannot bind: minimum execution is above both break-evens) |
| SLH-DSA-SHAKE-192s | 174,916,882 / 184,714,737 / 192,731,032 (sourced: C-123 8349e2e, eip8141/slh192s/runs/summary.txt, measured local) | 3,898,936 / 4,108,641 / 4,280,086 (sourced: C-124 4a73b63, eip8141/keccakf1600/kfport/runs/summary_kf.txt, measured local fork) | 388,026 / 388,224 / 388,530 | 175,196,566 / 184,994,553 / 193,011,052 (over the EIP-7825 cap of 16,777,216) | 175,196,566 / 184,994,553 / 193,011,052 (over the EIP-7825 cap of 16,777,216) | 4,178,620 / 4,388,457 / 4,560,106 | standard + execution (floor cannot bind: minimum execution is above both break-evens) |
| SLH-DSA-SHAKE-256s | not measured (no contract verifier built; EIP-8562 protocol verifier, see Table 3) | not measured (no contract verifier built; EIP-8562 protocol verifier, see Table 3) | 712,560 / 712,911 / 713,370 | 21,000 + 475,040 / 475,274 / 475,580 + execution, if execution is at least the break-even | same with the EIP-7976 break-even 1,431,108 / 1,431,414 / 1,431,648 | not measured yet | not known until execution gas is measured |
| SLH-DSA-SHAKE-256f | not measured (no contract verifier built; EIP-8562 protocol verifier, see Table 3) | not measured (no contract verifier built; EIP-8562 protocol verifier, see Table 3) | 1,192,476 / 1,193,061 / 1,193,610 | 21,000 + 794,984 / 795,374 / 795,740 + execution, if execution is at least the break-even | same with the EIP-7976 break-even 2,395,044 / 2,395,410 / 2,395,800 | not measured yet | not known until execution gas is measured |
| SLH-DSA-128-24 | not measured yet | not measured yet | at most 92,544 (bound) | not measured yet | not measured yet | not measured yet | not known |

The 128s totals are per signature: each of the 32 signatures is paired with its own measured execution gas from PR 5 (same corpus, asserted byte for byte), then the formula is applied.

### Table 3. EIP-8562 cross check, protocol verifiers (not re-priced)

| Parameter set | Proof bytes (pk + sig) | Zero bytes in proof | EIP-7976 floor on proof, 64 per byte (computed) | EIP-8141 proof frame standard side, 16 per byte (computed) | Verifier gas (sourced, EIP-8562) | Standard side + verifier | Binding term |
| --- | ---: | --- | ---: | ---: | ---: | ---: | --- |
| SLH-DSA-SHAKE-256s | 29,856 | 92 / 116 / 136 | 1,910,784 | 477,696 | 215,700 | 693,396 | floor |
| SLH-DSA-SHAKE-256f | 49,920 | 163 / 193 / 226 | 3,194,880 | 798,720 | 447,500 | 1,246,220 | floor |

EIP-8562 states "about 1.9 million" and "about 3.2 million" for these proofs at 64 gas per byte; the computed 1,910,784 and 3,194,880 agree.

## Reading for ACDE 251 (computed, not a measurement of any client)

- The "roughly 650k gas at the EIP-7623 floor" for a 192s signature is right as a floor (646,440 to 647,580 on real signatures) but it is not what a contract verifier transaction pays. With any execution gas above about 388k the floor is inactive and the signature costs about 259k of calldata on top of execution. The measured 192s execution gas (C-123, 11.38M to 11.51M, optimizer off) is far above that, so calldata adds about 259k, about 2 percent.
- For a protocol verifier the opposite holds: execution is a small constant, so the floor binds and calldata dominates (Table 3). Aggregation that moves the signature out of calldata removes this term entirely; that is the trade the ACDE 251 question is about, and these tables only price the calldata side of it.

## Per-signature raw counts on the measured corpora (C-139)

`raw_counts.py` writes `counts_128s.json` and `counts_128s.md`. Unlike `calldata.py` it reads the corpora whose execution gas was measured, so each signature is paired with its own execution gas instead of min + min, median + median, max + max:

- SHA2-128s: `eip8141/cases8141.txt` with `eip8141/runs/proof_osaka.txt` (PR 5, measured local).
- SHAKE-128s: `eip8141/slh192s/cases_SHAKE-128s.txt` (C-123) with `eip8141/keccakf1600/kfport/runs/kf_SHAKE-128s.txt` (C-124 baseline and `KECCAKF1600`, measured local fork), read with `git show` from commit 4a73b630c20eaab02a3a52268fb8fefb7550ec54. Fetch it first: `git fetch origin claude/c-C-124-keccakf1600`.

The sha256 of all four inputs is pinned and asserted. Every signature is verified again with OpenSSL before it is counted. Stored per signature (measured): zero and nonzero counts of the signature alone and of the whole verifier input (pk || msg32 || sig, 7,920 bytes). Stored per signature (computed): tokens, standard side, EIP-7623 floor, EIP-7976 floor, and for each execution variant the binding term, the margin (standard + execution minus floor) and the total including 21,000.

Results (computed from measured counts and sourced execution gas, min / median / max over 32):

| Set | Zero bytes in signature | Nonzero bytes | Execution | Floor binds (EIP-7623 / EIP-7976, signature alone or whole input) | Total incl. 21,000, signature alone |
| --- | --- | --- | --- | --- | --- |
| SLH-DSA-SHA2-128s | 19 / 30 / 40 | 7,816 / 7,825 / 7,837 | PR 5 contract verifier | 0 of 32 in all four | 913,720 / 977,076 / 1,040,512 |
| SLH-DSA-SHAKE-128s | 22 / 30 / 44 | 7,812 / 7,825 / 7,834 | C-123 baseline | 0 of 32 in all four | 116,580,944 / 129,904,418 / 136,122,116 |
| SLH-DSA-SHAKE-128s | same | same | C-124 `KECCAKF1600` | 0 of 32 in all four | 2,452,688 / 2,701,412 / 2,817,560 |

The SHAKE-128s totals differ slightly from Table 2 (2,452,496 / 2,701,342 / 2,817,740 with the opcode) because Table 2 pairs C-125's own corpus with the C-123 corpus by rank; these are the exact per-signature values. The SHAKE-128s zero counts differ from Table 1 because the corpus differs (C-123 seeds versus C-125 seeds). The per-signature table is in `counts_128s.md`.

```sh
python3 -I eip8141/calldata/raw_counts.py           # about 2 seconds
python3 -I eip8141/calldata/raw_counts.py --check
```

## Run

```sh
python3 eip8141/calldata/calldata.py           # regenerate corpus.json and tables.md (about 10 minutes under load)
python3 eip8141/calldata/calldata.py --check   # regenerate in memory and compare
```

Needs OpenSSL 3.5 or later with SLH-DSA in `PATH` and Python 3 (standard library only). `corpus.json` holds, per signature, its sha256, byte length and zero byte count, the public key's counts, and for SHA2-128s the PR 5 execution gas. `tables.md` is the generated table text pasted above.

## Not covered

- Execution gas of SHAKE-256s and SHAKE-256f contract verifiers (none built).
- The 128-24 sets: no signer for them in OpenSSL 4.1.1, so no zero byte counts; only length-based values and all-nonzero bounds are given.
- Full transaction encoding (RLP, frame fields, access lists); blob alternatives; mempool admission.
