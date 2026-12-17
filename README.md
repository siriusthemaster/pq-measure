pq-measure

[![license](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

Gas measurement notes and reference code for ERC-8441 scheme 3 (hybrid ML-KEM-768 and secp256k1 stealth addresses), by Sirius.

Research code with no independent review. Nothing here signs or sends a transaction on a public network.

Contents

- `mainnet/LEANSPHINCS_GAS.md`: leanSPHINCS spend gas estimates from qu0b's 7 December 2026 comment on ethereum/pm issue 2328. Unaggregated, 4,660 B is about 322k calldata floor gas and 7,740 B is about 520k. These are estimates, kept apart from measured receipts. Constants: `mainnet/scripts/leansphincs-estimates.mjs`. Tests: `node --test mainnet/scripts/leansphincs-estimates.test.mjs`.
- `mainnet/BATCH_AMORTIZED_N128.md`: a separate batch-amortized (N=128, shared batch) row from bernalli's mainnet submitBatch receipt, rechecked here. Not comparable to a standalone single spend. Script: `mainnet/scripts/batch-amortized.mjs`. Tests: `node --test mainnet/scripts/batch-amortized.test.mjs`.
- `commitments/`: the ERC6538Commitments sketch (hash in one slot, bytes in the log), its tests, and live Sepolia receipts.
- `measure/`: the ERC-8441 gas measurement scripts (same files as the public gist), runnable against a local anvil only. See `measure/README.md`.
- `vendor/`: vendored MIT sources (Kohaku stealth package and @ephmoney/stealth-receive 0.3.0) so `npm install && npm test` works on a fresh clone. See `vendor/README.md`.
- `src/`, `test/`, `vectors.json`, `SPEC.md`: the pq-recover v1 reference checker and test vectors for quantum recovery of ERC-5564 and ERC-8441 stealth addresses. The vectors use throwaway keys and are already public in a gist by Sirius. The checkers return a verdict, never a throw, even for malformed or missing inputs: `{ ok: true }` or `{ ok: false, reason }` with one of the reason strings exported from `src/recover.ts` (`R1_REASONS`, `R3_REASONS`, `CLAIM_REASONS`), listed in SPEC.md section 5.1. In the order the checks run, R1 (scheme 1) can return `r_spend length`, `commitment`, `p_spend range`, `p_view range`, `ephemeral key`, `k = 0`, `address`; R3 (scheme 3) can return `master length`, `keygen`, `meta-address`, `ephemeral key`, `offset`, `address`; both then share the claim reasons `scheme id`, `destination`, `chain id`, `claim nonce` and `message`. A null or undefined witness gives `r_spend length` (R1) or `master length` (R3); null or undefined public inputs with a valid witness give `ephemeral key`. A test checks that every exported reason string appears in SPEC.md and in this README.

Related

The measurement scripts that reproduce the ERC-8441 gas figures from the ethresear post are published as a public gist by Sirius: https://gist.github.com/siriusthemaster/832b39f8d582d12e127fc776ff47efaa

Sirius
