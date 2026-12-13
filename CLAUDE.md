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

## Task queue

`TASKS.md` holds a prioritized list of small engineering tasks for the scheduled Claude Code runs (`grokbotrun`).

1. Each run takes the top task in `TASKS.md` whose status is `open`. Skip tasks that are `in progress (PR #n)`, `done` or `blocked`. If an open Draft PR already covers that task, skip it and take the next open task.
2. One task per run and one task per Draft PR. Work on branch `claude/<task-id>-<slug>` (for example `claude/t1-some-short-slug`), open the Draft PR against `main`.
3. In the same Draft PR, set that task's status in `TASKS.md` to `in progress (PR #n)`. If the PR number is not known before the first push, open the Draft PR, then push the status update to the same branch.
4. Run the acceptance checks listed for the task and the checks required above (`npm test`, `forge test` in `commitments/`, `forge build` in `measure/contracts/`). Paste the result summary in the PR description.
5. Never merge, never push to `main`, never force-push, never deploy or publish.
6. If the task is blocked, write the blocker under that task in `TASKS.md` in the Draft PR (or in the PR description if no commit is possible) and stop. Do not work around it by touching secrets, keys or deployments.
7. If no task is `open`, make no change and open no PR.
8. Tasks never require mainnet keys, deployments, publishing or secrets. If a task seems to, stop and report it as blocked.
