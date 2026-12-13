pq-measure

[![license](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

Gas measurement notes and reference code for ERC-8441 scheme 3 (hybrid ML-KEM-768 and secp256k1 stealth addresses), by Sirius.

Research code with no independent review. Nothing here signs or sends a transaction on a public network.

Contents

- `mainnet/LEANSPHINCS_GAS.md`: leanSPHINCS spend gas estimates from qu0b's 7 December 2026 comment on ethereum/pm issue 2328. Unaggregated, 4,660 B is about 322k calldata floor gas and 7,740 B is about 520k. These are estimates, kept apart from measured receipts. Constants: `mainnet/scripts/leansphincs-estimates.mjs`. Tests: `node --test mainnet/scripts/leansphincs-estimates.test.mjs`.
- `commitments/`: the ERC6538Commitments sketch (hash in one slot, bytes in the log), its tests, and live Sepolia receipts.
- `measure/`: the ERC-8441 gas measurement scripts (same files as the public gist), runnable against a local anvil only. See `measure/README.md`.
- `vendor/`: vendored MIT sources (Kohaku stealth package and @ephmoney/stealth-receive 0.3.0) so `npm install && npm test` works on a fresh clone. See `vendor/README.md`.
- `slh/`: an independent local run of the standalone glaux SLH-DSA-SHA2-128s verifier (glaux-eth/slh-dsa-verifier, unaudited) over the pinned fips205-evm-bench corpus plus our own 34-row context-negative corpus signed with @noble/post-quantum. 140 of 140 verdicts as expected; valid checks 762,209 to 884,098 execution gas; anvil receipts in `slh/results/`. See `slh/README.md`.
- `src/`, `test/`, `vectors.json`, `SPEC.md`: the pq-recover v1 reference checker and test vectors for quantum recovery of ERC-5564 and ERC-8441 stealth addresses. The vectors use throwaway keys and are already public in a gist by Sirius.

Related

The measurement scripts that reproduce the ERC-8441 gas figures from the ethresear post are published as a public gist by Sirius: https://gist.github.com/siriusthemaster/832b39f8d582d12e127fc776ff47efaa

Sirius
