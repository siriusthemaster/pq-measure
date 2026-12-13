# CLAUDE.md: pq-measure

Measurement and reference repo for post-quantum stealth payments: a reference checker and test vectors for quantum recovery of ERC-5564 stealth addresses (scheme 1 and ERC-8441 scheme 3), the ERC6538Commitments sketch, and ERC-8441 gas measurements.

## Layout
- `src/`, `test/`, `vectors.json`: TS reference checker (`npm test`) and vectors (`npm run vectors`).
- `commitments/`: Foundry project for ERC6538Commitments (`src/`, `test/`, `script/`, live Sepolia receipts in `data/`, `RESULTS.md`). Its tests import `forge-std`, which is not vendored: `git clone --depth 1 https://github.com/foundry-rs/forge-std commitments/lib/forge-std`.
- `measure/`: ERC-8441 gas measurement scripts, local anvil only (never sign or send on a public network). `measure/contracts/` is a Foundry project.
- `mainnet/`: mainnet gas notes and scripts.
- `vendor/`: vendored reference code (kohaku-stealth, stealth-receive).

## Commands
```bash
npm ci                                   # install (CI uses Node 22)
npm test                                 # tsx --test test/*.test.ts
(cd commitments && forge test)           # needs commitments/lib/forge-std (see above)
(cd measure/contracts && forge build)
```

CI (`.github/workflows/ci.yml`) runs `npm test`, `forge test` in `commitments/` and `forge build` in `measure/contracts/` on every pull request and on pushes to `main`.

## Hard rules for AI contributors (Claude Code, Codex, review bots, hired devs)

1. Work ONLY on a branch named `claude/<topic>` (or another feature branch you were told to use). Open **Draft PRs** only, targeting `main`.
2. EVERY PR must pass `npm test`, `(cd commitments && forge test)` and `(cd measure/contracts && forge build)` locally before you push. Paste the result summary in the PR description.
3. NEVER push to `main` or `mainnet-kit`, and never force-push shared branches.
4. NEVER merge PRs. Merging is done by the owner (Sirius) only.
5. NEVER deploy to production (no npm publish, no site deploy, no contract deploy, no broadcast scripts).
6. NEVER commit secrets: private keys, keystores, mnemonics, RPC URLs with API keys, `.env` files, tokens. Use throwaway keys generated inside tests only.
7. NEVER touch mainnet contracts or send transactions to a public network without explicit owner approval.
8. Keep changes small and focused; do not reformat or refactor unrelated code. Describe what changed and why in the PR.
