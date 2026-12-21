# TASKS.md: pq-measure

Prioritized queue for the scheduled Claude Code runs. Rules: see "Task queue" in `CLAUDE.md`.
Status values: `open`, `in progress (PR #n)`, `done`, `blocked`. Highest priority first.

Required checks for every task: `npm test`, `(cd commitments && forge test)` (needs `commitments/lib/forge-std`, see CLAUDE.md), `(cd measure/contracts && forge build)`.

## T1: Add an R1-reject-ephemeral-key vector to vectors.json

- Status: done (merged as PR #4)
- Why: follow-up suggested in merged PR #3. Since PR #3, `checkR1` returns `{ ok: false, reason: "ephemeral key" }` for a malformed `P_e` instead of throwing. SPEC.md section 6 says the reject vectors matter most for the Lean side, and no vector yet covers this rejection.
- Do: in `src/vectors.ts` add a reject vector `R1-reject-ephemeral-key`: the `R1-1` public inputs with `ephemeralPublicKey` set to an off-curve compressed key (for example `0x02` followed by 32 zero bytes), the `R1-1` witness, `expect: "ephemeral key"`, and a short `why`. Regenerate `vectors.json` with `npm run vectors`. Add the name to the reject list in SPEC.md section 6.
- Acceptance criteria:
  - `vectors.json` contains `R1-reject-ephemeral-key` with `expect: "ephemeral key"`; all existing vectors are byte-identical.
  - The test "reject vectors fail at exactly the expected check" counts 8 reject vectors and passes.
  - "vectors.json is reproducible" passes (`npm run vectors` output equals the committed file).
  - `npm test`, `(cd commitments && forge test)`, `(cd measure/contracts && forge build)` pass.
- Files likely touched: `src/vectors.ts`, `vectors.json`, `test/recover.test.ts`, `SPEC.md`.

## T2: Verdicts instead of throws for malformed destination, chainId and claimNonce

- Status: in progress (PR #8)
- Why: PR #3 made malformed `P_e`, `p_view` and odd-length hex return a verdict, but other malformed fields still throw. Checked locally on main (13 Dec 2026): `checkR1` throws "address must be 20 bytes" for `destination: "0x12"`, "hex string expected" for a non-hex destination and for `chainId: -1n`, and "Cannot read properties of undefined" for a missing `claimNonce`; `checkR3` throws "address must be 20 bytes" for a short destination. A Lean or zkVM side that feeds arbitrary bytes gets a crash instead of the failing check.
- Do: validate `stealthAddress`, `destination` (20 bytes, valid hex), `message` (32 bytes), `chainId` and `claimNonce` (bigint, 0 <= x < 2^256) before `claimMessage` runs, in both `checkR1` and `checkR3`. Return `{ ok: false, reason }` with stable reason strings. Do not change the verdict of any existing vector.
- Acceptance criteria:
  - None of the inputs above throws; each returns `ok: false` with a reason.
  - Every existing vector still fails at the same first check, and `npm run vectors` leaves `vectors.json` unchanged (unless T1 is already merged, then unchanged relative to T1).
  - New tests cover each malformed field for R1 and R3.
  - `npm test`, `(cd commitments && forge test)`, `(cd measure/contracts && forge build)` pass.
- Files likely touched: `src/recover.ts`, `test/recover.test.ts`.

## T3: Reject vectors for malformed witness fields (R1 p_view range, R3 ephemeral key)

- Status: in progress (PR #13)
- Why: the malformed-input verdicts from PR #3 are covered only by inline tests, not by vectors the Lean side can read from `vectors.json`.
- Do: add `R1-reject-p-view-range` (`R1-1` with witness `pView` = 0) and `R3-reject-ephemeral-key` (`R3-1` with `ephemeralPubKey` truncated or with an invalid `epk`), each with `expect` equal to the reason the checker returns and a `why`. Regenerate `vectors.json`. List them in SPEC.md section 6. Depends on T1 only for ordering; it can be done independently.
- Acceptance criteria:
  - Both vectors exist and fail at exactly the stated check in "reject vectors fail at exactly the expected check".
  - Existing vectors unchanged; "vectors.json is reproducible" passes.
  - `npm test`, `(cd commitments && forge test)`, `(cd measure/contracts && forge build)` pass.
- Files likely touched: `src/vectors.ts`, `vectors.json`, `test/recover.test.ts`, `SPEC.md`.

## T4: Run the leanSPHINCS estimate tests in CI

- Status: in progress (PR #14)
- Why: README lists `node --test mainnet/scripts/leansphincs-estimates.test.mjs` (6 tests, passing locally), but `.github/workflows/ci.yml` never runs it, so a regression there would not fail a PR.
- Do: add a CI step `node --test mainnet/scripts/leansphincs-estimates.test.mjs` to the existing `test` job. Keep `permissions: contents: read`.
- Acceptance criteria:
  - CI workflow runs the leanSPHINCS tests; the step fails the job if a test fails.
  - `node --test mainnet/scripts/leansphincs-estimates.test.mjs` passes locally, plus the required checks.
- Files likely touched: `.github/workflows/ci.yml`.

## T5: Document the pq-recover commands and vector format in README

- Status: in progress (PR #16)
- Why: README names `src/`, `test/`, `vectors.json` and `SPEC.md` in one line but does not say how to run the checker tests, how to regenerate the vectors, or what `expect` means. A Lean implementer has to read the code to find out.
- Do: add a short README section: `npm ci`, `npm test`, `npm run vectors`, the meaning of `expect` (`ok` or the first failing check), the list of verdict reason strings from `src/recover.ts`, and the note that malformed inputs return a verdict (PR #3).
- Acceptance criteria:
  - Every command in the new section runs as written on a fresh clone.
  - Reason strings listed match the ones returned by `checkR1` and `checkR3`.
  - Required checks pass.
- Files likely touched: `README.md`.

## T6: Consistency test for vectors.json, SPEC.md and the T1 status row

- Status: in progress (PR #10)
- Why: the reject list in SPEC.md section 6 and `vectors.json` are edited by hand and by `npm run vectors`; nothing checks that they agree. Also the T1 row above still says "in progress (PR #4)" although PR #4 is merged.
- Do: (1) in `test/recover.test.ts` add a test that every vector in `vectors.json` has a unique `name`, a non-empty `why`, and `expect` equal to `ok` or to one of the reason strings that `checkR1` or `checkR3` can return (derive the set from `src/recover.ts`, do not hard-code a copy that can drift); (2) a test that every reject vector name appears in the SPEC.md section 6 list and every name listed there exists in `vectors.json`; (3) set the T1 status in this file to `done` with "merged as PR #4".
- Acceptance criteria:
  - New tests pass; break one `why` or one name locally and see them fail (say so in the PR).
  - `npm test`, `(cd commitments && forge test)`, `(cd measure/contracts && forge build)` pass.
  - `npm run vectors` leaves `vectors.json` unchanged.
- Files likely touched: `test/recover.test.ts`, `TASKS.md`.
- Rules: open a draft PR only; never merge, never deploy or publish, never force-push, no mainnet transactions, no public posting or outreach, no secrets in commits.

## T7: Verdicts instead of throws for null or undefined public inputs and witness

- Status: in progress (PR #11)
- Why: follow-up to PR #8. On main, `checkR1` and `checkR3` throw a TypeError when the public-inputs or witness argument is `null` or `undefined`; any other non-object argument already gets a verdict.
- Do: read a missing argument as an object with every field missing, so the verdict is the first check that fails; extend `test/fuzz.test.ts` to replace whole arguments (seeded); document the reason strings in SPEC.md and README. No new reason, no vector change.
- Acceptance criteria:
  - No null, undefined or non-object argument throws; the extended fuzz fails against the checker from main.
  - `npm run vectors` leaves `vectors.json` unchanged.
  - `npm test`, `(cd commitments && forge test)`, `(cd measure/contracts && forge build)` pass.
- Files likely touched: `src/recover.ts`, `test/fuzz.test.ts`, `SPEC.md`, `README.md`.
