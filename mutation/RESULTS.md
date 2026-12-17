# Mutation run of the pq-recover checker

Script: `node mutation/mutants.mjs` (after `npm ci`). Each mutant is one text edit of `src/recover.ts`, applied to a temporary copy of the repo, never to `src/`. For each mutant the script runs `test/recover.test.ts` and `test/fuzz.test.ts` and records the failing tests. A mutant is killed if at least one test fails. "By a vector test" means one of the tests that read `vectors.json` failed (reproducibility, accept vectors verify, reject vectors fail at the expected check, vectors.json consistency, SPEC.md section 6 list).

Run: 17 December 2026, local, branch claude/c-C-103-kill-mutants (the C-088 script on top of 180759a, with the new exact-reason tests and the `R3-reject-other-ephemeral` vector), default fuzz seed 20261216. 30 mutants, 26 killed, 4 survived; 15 killed by at least one vector test. The 4 survivors are unreachable or equivalent.

First run (base a5cb9dd, before those tests): 30 mutants, 22 killed, 8 survived; 14 killed by at least one vector test. M01, M17, M20 and M30 survived and M28 was killed only by the fuzz.

| id | mutant | killed | by a vector test | failing tests in test/recover.test.ts | failing tests in test/fuzz.test.ts |
|---|---|---|---|---|---|
| M01 | r_spend length: accept more than 32 bytes | yes | no | exact reasons: r_spend and master of the wrong length fail at the length check, not later | none |
| M02 | commitment: check skipped | yes | yes | R1: commitment, destination and chain are bound; reject vectors fail at exactly the expected check | fuzz R1; malformed destination, chainId, claimNonce, schemeId and message get a verdict, not a throw (R1 and R3) |
| M03 | commitment: wrong domain separator | yes | yes | R1: every scheme 1 vector verifies; R1: commitment, destination and chain are bound; hex fields are compared case-insensitively: every accept vector with upper-case hex digits verifies | malformed destination, chainId, claimNonce, schemeId and message get a verdict, not a throw (R1 and R3) |
| M04 | p_spend: r_spend used as p_spend (no hash) | yes | yes | R1: every scheme 1 vector verifies; R1: a quantum attacker who knows p_spend, p_view and the one-time key still has no witness; R1: wallets with random keys (0.3.0 generateStealthKeys) cannot use R1; sweep before Q-day; R1: commitment, destination and chain are bound; reject vectors fail at exactly the expected check; exact reasons: with chainId and claimNonce both malformed the verdict is chain id (SPEC.md 5.1 order); hex fields are compared case-insensitively: every accept vector with upper-case hex digits verifies | fuzz R1; malformed destination, chainId, claimNonce, schemeId and message get a verdict, not a throw (R1 and R3) |
| M05 | p_spend range: hashToScalar accepts 0 | **no** | no | none | none |
| M06 | p_view range: 0 accepted | yes | no | R1/R3: malformed inputs get a verdict, not a throw | fuzz R1; fuzz is deterministic: the same seed gives the same verdict counts |
| M07 | p_view range: n accepted | yes | no | none | fuzz R1; fuzz is deterministic: the same seed gives the same verdict counts |
| M08 | ephemeral key: length check relaxed to >= 33 | **no** | no | none | none |
| M09 | k: not reduced mod n | yes | yes | R1: every scheme 1 vector verifies; R1: a quantum attacker who knows p_spend, p_view and the one-time key still has no witness; R1: commitment, destination and chain are bound; reject vectors fail at exactly the expected check; exact reasons: with chainId and claimNonce both malformed the verdict is chain id (SPEC.md 5.1 order); hex fields are compared case-insensitively: every accept vector with upper-case hex digits verifies | fuzz R1; fuzz is deterministic: the same seed gives the same verdict counts; malformed destination, chainId, claimNonce, schemeId and message get a verdict, not a throw (R1 and R3) |
| M10 | k: p_spend - H(shared) instead of + | yes | yes | R1: every scheme 1 vector verifies; R1: commitment, destination and chain are bound; reject vectors fail at exactly the expected check; exact reasons: with chainId and claimNonce both malformed the verdict is chain id (SPEC.md 5.1 order); hex fields are compared case-insensitively: every accept vector with upper-case hex digits verifies | fuzz R1; malformed destination, chainId, claimNonce, schemeId and message get a verdict, not a throw (R1 and R3) |
| M11 | k = 0: check removed | **no** | no | none | none |
| M12 | R1 address: check skipped | yes | yes | R1: a quantum attacker who knows p_spend, p_view and the one-time key still has no witness; R1: wallets with random keys (0.3.0 generateStealthKeys) cannot use R1; sweep before Q-day; reject vectors fail at exactly the expected check | fuzz R1; fuzz is deterministic: the same seed gives the same verdict counts; malformed destination, chainId, claimNonce, schemeId and message get a verdict, not a throw (R1 and R3) |
| M13 | R1: claim check skipped | yes | yes | R1: commitment, destination and chain are bound; reject vectors fail at exactly the expected check; exact reasons: with chainId and claimNonce both malformed the verdict is chain id (SPEC.md 5.1 order) | fuzz R1; malformed destination, chainId, claimNonce, schemeId and message get a verdict, not a throw (R1 and R3) |
| M14 | claim: scheme id check removed | yes | no | none | fuzz R1; fuzz R3; fuzz is deterministic: the same seed gives the same verdict counts; malformed destination, chainId, claimNonce, schemeId and message get a verdict, not a throw (R1 and R3) |
| M15 | claim: destination check removed | yes | no | none | fuzz R1; fuzz R3; fuzz is deterministic: the same seed gives the same verdict counts; malformed destination, chainId, claimNonce, schemeId and message get a verdict, not a throw (R1 and R3) |
| M16 | claim: message check removed | yes | yes | R1: commitment, destination and chain are bound; R3: tracking key + quantum-derived spending key is not enough; wrong index, meta and message fail; reject vectors fail at exactly the expected check | fuzz R1; fuzz R3; malformed destination, chainId, claimNonce, schemeId and message get a verdict, not a throw (R1 and R3) |
| M17 | claim: chain id and claim nonce checks swapped (reason order) | yes | no | exact reasons: with chainId and claimNonce both malformed the verdict is chain id (SPEC.md 5.1 order) | none |
| M18 | isU256: no upper bound | yes | no | exact reasons: with chainId and claimNonce both malformed the verdict is chain id (SPEC.md 5.1 order) | fuzz R1; fuzz R3; fuzz is deterministic: the same seed gives the same verdict counts; malformed destination, chainId, claimNonce, schemeId and message get a verdict, not a throw (R1 and R3) |
| M19 | isU256: negatives accepted | yes | no | exact reasons: with chainId and claimNonce both malformed the verdict is chain id (SPEC.md 5.1 order) | fuzz R1; fuzz R3; fuzz is deterministic: the same seed gives the same verdict counts; malformed destination, chainId, claimNonce, schemeId and message get a verdict, not a throw (R1 and R3) |
| M20 | sameHex: case-sensitive | yes | no | hex fields are compared case-insensitively: every accept vector with upper-case hex digits verifies | none |
| M21 | claimMessage: stealth address and destination swapped | yes | yes | vectors.json is reproducible; R1: every scheme 1 vector verifies; R3: the ERC-8441 vector verifies with the master as witness; hex fields are compared case-insensitively: every accept vector with upper-case hex digits verifies | fuzz R1 |
| M22 | claimMessage: chain id not bound | yes | yes | vectors.json is reproducible; R1: every scheme 1 vector verifies; R3: the ERC-8441 vector verifies with the master as witness; hex fields are compared case-insensitively: every accept vector with upper-case hex digits verifies | fuzz R1 |
| M23 | claimMessage: other domain separator | yes | yes | vectors.json is reproducible; R1: every scheme 1 vector verifies; R3: the ERC-8441 vector verifies with the master as witness; hex fields are compared case-insensitively: every accept vector with upper-case hex digits verifies | fuzz R1 |
| M24 | R1: null public inputs not handled | yes | no | none | fuzz R1; null, undefined or non-object public inputs and witness get a verdict, not a throw (R1 and R3) |
| M25 | R3: keygen index ignored (always 0) | yes | yes | R3: tracking key + quantum-derived spending key is not enough; wrong index, meta and message fail; reject vectors fail at exactly the expected check | fuzz R3 |
| M26 | R3 meta-address: check skipped | yes | yes | R3: tracking key + quantum-derived spending key is not enough; wrong index, meta and message fail; reject vectors fail at exactly the expected check | fuzz R3; malformed destination, chainId, claimNonce, schemeId and message get a verdict, not a throw (R1 and R3) |
| M27 | R3 offset: null check removed | **no** | no | none | none |
| M28 | R3 address: check skipped | yes | yes | reject vectors fail at exactly the expected check | fuzz R3; malformed destination, chainId, claimNonce, schemeId and message get a verdict, not a throw (R1 and R3) |
| M29 | R3: claim checked with scheme id 1 | yes | yes | R3: the ERC-8441 vector verifies with the master as witness; R3: tracking key + quantum-derived spending key is not enough; wrong index, meta and message fail; R3: fresh random payment to a master-derived meta-address round-trips; exact reasons: with chainId and claimNonce both malformed the verdict is chain id (SPEC.md 5.1 order); hex fields are compared case-insensitively: every accept vector with upper-case hex digits verifies | fuzz R3; malformed destination, chainId, claimNonce, schemeId and message get a verdict, not a throw (R1 and R3) |
| M30 | R3 master length: 31 bytes accepted | yes | no | exact reasons: r_spend and master of the wrong length fail at the length check, not later | none |

## Survivors

| id | why it survives | killable? |
|---|---|---|
| M05 | hashToScalar returning 0 needs SHA-256 = 0, probability 2^-256. | no (unreachable) |
| M08 | A P_e longer than 33 bytes is rejected by the point decoder anyway, with the same reason. | no (equivalent) |
| M11 | k = 0 needs probability about 2^-256 (SPEC.md 5.1). | no (unreachable) |
| M27 | The offset is out of range with probability about 2^-127.65 (SPEC.md 5.1). | no (unreachable) |

Killed since the first run, each by an exact-reason test in `test/recover.test.ts`:

| id | first-run reason it survived | test that kills it now |
|---|---|---|
| M01 | An r_spend longer than 32 bytes hashes to another p_spend and fails at `address`, not `r_spend length`. | "exact reasons: r_spend and master of the wrong length fail at the length check, not later" (33 and 31 bytes give `r_spend length`) |
| M17 | Only an input with both chainId and claimNonce malformed tells the order apart. | "exact reasons: with chainId and claimNonce both malformed the verdict is chain id (SPEC.md 5.1 order)" (R1 and R3) |
| M20 | No test passed a hex field in another letter case and required `ok`. | "hex fields are compared case-insensitively: every accept vector with upper-case hex digits verifies" |
| M30 | A 31-byte master fails in keygen, at `keygen` instead of `master length`. | the same length test (33 and 31 bytes give `master length`) |

## Gaps in the vectors

- M28 (R3 address check skipped) was killed only by the fuzz in the first run. The reject vector `R3-reject-other-ephemeral` (right master, the announcement of another payment to the same meta-address, `expect: "address"`) now kills it through "reject vectors fail at exactly the expected check", like `R1-reject-other-ephemeral` does for R1.
- M06, M07 (p_view range), M14, M15 (scheme id, destination), M18, M19 (chain id and claim nonce range) and M24 (null argument) are killed only by inline and fuzz tests. Repo task T3 already plans `R1-reject-p-view-range`.
