pq-measure

[![license](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

Gas measurement notes and reference code for ERC-8441 scheme 3 (hybrid ML-KEM-768 and secp256k1 stealth addresses), by Sirius.

Research code with no independent review. Nothing here signs or sends a transaction on a public network.

Contents

- `eip8141/ACDE251.md`: ACDE 251 summary. SLH-DSA verifier gas in EVM code (SHA2-128s, SHA2-192s, SHAKE-128s, SHAKE-192s), the KECCAKF1600 opcode (EIP-8563, ethereum/EIPs PR 12961) on a local go-ethereum patch, calldata pricing, and the SHA2-192s verifier on hegota-devnet-0. One results section, pins, method link and limits; every number cites its run file.
- `mainnet/LEANSPHINCS_GAS.md`: leanSPHINCS spend gas estimates from qu0b's 7 December 2026 comment on ethereum/pm issue 2328. Unaggregated, 4,660 B is about 322k calldata floor gas and 7,740 B is about 520k. These are estimates, kept apart from measured receipts. Constants: `mainnet/scripts/leansphincs-estimates.mjs`. Tests: `node --test mainnet/scripts/leansphincs-estimates.test.mjs`.
- `mainnet/BATCH_AMORTIZED_N128.md`: a separate batch-amortized (N=128, shared batch) row from bernalli's mainnet submitBatch receipt, rechecked here. Not comparable to a standalone single spend. Script: `mainnet/scripts/batch-amortized.mjs`. Tests: `node --test mainnet/scripts/batch-amortized.test.mjs`.
- `commitments/`: the ERC6538Commitments sketch (hash in one slot, bytes in the log), its tests, and live Sepolia receipts.
- `measure/`: the ERC-8441 gas measurement scripts (same files as the public gist), runnable against a local anvil only. See `measure/README.md`.
- `vendor/`: vendored MIT sources (Kohaku stealth package and @ephmoney/stealth-receive 0.3.0) so `npm install && npm test` works on a fresh clone. See `vendor/README.md`.
- `src/`, `test/`, `vectors.json`, `SPEC.md`: the pq-recover v1 reference checker and test vectors for quantum recovery of ERC-5564 and ERC-8441 stealth addresses. The vectors use throwaway keys and are already public in a gist by Sirius. The checkers return a verdict, never a throw, even for malformed or missing inputs: `{ ok: true }` or `{ ok: false, reason }` with one of the reason strings exported from `src/recover.ts` (`R1_REASONS`, `R3_REASONS`, `CLAIM_REASONS`), listed in SPEC.md section 5.1. The claim reasons shared by both checkers are `scheme id`, `destination`, `chain id`, `claim nonce` and `message`.

pq-recover reference checker

Run from the repository root with Node 22 (the version CI uses):

```bash
npm ci              # install
npm test            # checker tests, including a byte-for-byte check of vectors.json
npm run vectors     # regenerate vectors.json (deterministic: a clean tree stays clean)
```

`vectors.json` has `version` (`pq-recover/v1`), `note` and a `vectors` array. Every vector has a `name`, the `public` inputs, the `witness` and `expect`. Accept vectors (`R1-1`, `R1-2`, `R3-1`) also carry the throwaway keys they were built from. Reject vectors carry a `why` line. All keys come from `SHA-256("pq_recover test vector / ...")`; SPEC.md section 6 lists the vectors.

`expect` is the verdict that `checkR1` (names starting with `R1`) or `checkR3` (names starting with `R3`) must return for that vector: `ok` for `{ ok: true }`, otherwise the `reason` of `{ ok: false, reason }`, which names the first check that fails. The reason strings, in the order the checks run (exported from `src/recover.ts`):

- `checkR1` (`R1_REASONS`): `r_spend length`, `commitment`, `p_spend range`, `p_view range`, `ephemeral key`, `k = 0`, `address`, then the claim reasons.
- `checkR3` (`R3_REASONS`): `master length`, `keygen`, `meta-address`, `ephemeral key`, `offset`, `address`, then the claim reasons.
- Claim reasons, shared by both (`CLAIM_REASONS`): `scheme id`, `destination`, `chain id`, `claim nonce`, `message`.

Malformed inputs return a verdict, never a throw (since PR #3): a field with the wrong length, bad hex or the wrong type fails at the check that reads it, and a null, undefined or non-object argument reads as one with every field missing (for example `r_spend length` or `master length` for a missing witness). SPEC.md section 5.1 has the details.

Related

The measurement scripts that reproduce the ERC-8441 gas figures from the ethresear post are published as a public gist by Sirius: https://gist.github.com/siriusthemaster/832b39f8d582d12e127fc776ff47efaa

Sirius
