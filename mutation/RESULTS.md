# Mutation run of the pq-recover checker

Script: `node mutation/mutants.mjs` (after `npm ci`). Each mutant is one text edit of `src/recover.ts`, applied to a temporary copy of the repo, never to `src/`. For each mutant the script runs `test/recover.test.ts` and `test/fuzz.test.ts` and records the failing tests. A mutant is killed if at least one test fails. "By a vector test" means one of the tests that read `vectors.json` failed (reproducibility, accept vectors verify, reject vectors fail at the expected check, vectors.json consistency, SPEC.md section 6 list).

Run: 17 December 2026, local, base commit a5cb9dd (branch claude/c-C-028-docs-reasons), default fuzz seed 20261216. 30 mutants, 22 killed, 8 survived; 14 killed by at least one vector test.

| id | mutant | killed | by a vector test | failing tests in test/recover.test.ts | failing tests in test/fuzz.test.ts |
|---|---|---|---|---|---|
| M01 | r_spend length: accept more than 32 bytes | **no** | no | none | none |
| M02 | commitment: check skipped | yes | yes | R1: commitment, destination and chain are bound; reject vectors fail at exactly the expected check | fuzz R1; malformed destination, chainId, claimNonce, schemeId and message get a verdict, not a throw (R1 and R3) |
| M03 | commitment: wrong domain separator | yes | yes | R1: every scheme 1 vector verifies; R1: commitment, destination and chain are bound | malformed destination, chainId, claimNonce, schemeId and message get a verdict, not a throw (R1 and R3) |
| M04 | p_spend: r_spend used as p_spend (no hash) | yes | yes | R1: every scheme 1 vector verifies; R1: a quantum attacker who knows p_spend, p_view and the one-time key still has no witness; R1: wallets with random keys (0.3.0 generateStealthKeys) cannot use R1; sweep before Q-day; R1: commitment, destination and chain are bound; reject vectors fail at exactly the expected check | fuzz R1; malformed destination, chainId, claimNonce, schemeId and message get a verdict, not a throw (R1 and R3) |
| M05 | p_spend range: hashToScalar accepts 0 | **no** | no | none | none |
| M06 | p_view range: 0 accepted | yes | no | R1/R3: malformed inputs get a verdict, not a throw | fuzz R1; fuzz is deterministic: the same seed gives the same verdict counts |
| M07 | p_view range: n accepted | yes | no | none | fuzz R1; fuzz is deterministic: the same seed gives the same verdict counts |
| M08 | ephemeral key: length check relaxed to >= 33 | **no** | no | none | none |
| M09 | k: not reduced mod n | yes | yes | R1: every scheme 1 vector verifies; R1: a quantum attacker who knows p_spend, p_view and the one-time key still has no witness; R1: wallets with random keys (0.3.0 generateStealthKeys) cannot use R1; sweep before Q-day; R1: commitment, destination and chain are bound; reject vectors fail at exactly the expected check | fuzz R1; fuzz is deterministic: the same seed gives the same verdict counts; malformed destination, chainId, claimNonce, schemeId and message get a verdict, not a throw (R1 and R3) |
| M10 | k: p_spend - H(shared) instead of + | yes | yes | R1: every scheme 1 vector verifies; R1: commitment, destination and chain are bound; reject vectors fail at exactly the expected check | fuzz R1; malformed destination, chainId, claimNonce, schemeId and message get a verdict, not a throw (R1 and R3) |
| M11 | k = 0: check removed | **no** | no | none | none |
| M12 | R1 address: check skipped | yes | yes | R1: a quantum attacker who knows p_spend, p_view and the one-time key still has no witness; R1: wallets with random keys (0.3.0 generateStealthKeys) cannot use R1; sweep before Q-day; reject vectors fail at exactly the expected check | fuzz R1; fuzz is deterministic: the same seed gives the same verdict counts; malformed destination, chainId, claimNonce, schemeId and message get a verdict, not a throw (R1 and R3) |
| M13 | R1: claim check skipped | yes | yes | R1: commitment, destination and chain are bound; reject vectors fail at exactly the expected check | fuzz R1; malformed destination, chainId, claimNonce, schemeId and message get a verdict, not a throw (R1 and R3) |
| M14 | claim: scheme id check removed | yes | no | none | fuzz R1; fuzz R3; fuzz is deterministic: the same seed gives the same verdict counts; malformed destination, chainId, claimNonce, schemeId and message get a verdict, not a throw (R1 and R3) |
| M15 | claim: destination check removed | yes | no | none | fuzz R1; fuzz R3; fuzz is deterministic: the same seed gives the same verdict counts; malformed destination, chainId, claimNonce, schemeId and message get a verdict, not a throw (R1 and R3) |
| M16 | claim: message check removed | yes | yes | R1: commitment, destination and chain are bound; R3: tracking key + quantum-derived spending key is not enough; wrong index, meta and message fail; reject vectors fail at exactly the expected check | fuzz R1; fuzz R3; malformed destination, chainId, claimNonce, schemeId and message get a verdict, not a throw (R1 and R3) |
| M17 | claim: chain id and claim nonce checks swapped (reason order) | **no** | no | none | none |
| M18 | isU256: no upper bound | yes | no | none | fuzz R1; fuzz R3; fuzz is deterministic: the same seed gives the same verdict counts; malformed destination, chainId, claimNonce, schemeId and message get a verdict, not a throw (R1 and R3) |
| M19 | isU256: negatives accepted | yes | no | none | fuzz R1; fuzz R3; fuzz is deterministic: the same seed gives the same verdict counts; malformed destination, chainId, claimNonce, schemeId and message get a verdict, not a throw (R1 and R3) |
| M20 | sameHex: case-sensitive | **no** | no | none | none |
| M21 | claimMessage: stealth address and destination swapped | yes | yes | vectors.json is reproducible; R1: every scheme 1 vector verifies; R3: the ERC-8441 vector verifies with the master as witness | fuzz R1 |
| M22 | claimMessage: chain id not bound | yes | yes | vectors.json is reproducible; R1: every scheme 1 vector verifies; R3: the ERC-8441 vector verifies with the master as witness | fuzz R1 |
| M23 | claimMessage: other domain separator | yes | yes | vectors.json is reproducible; R1: every scheme 1 vector verifies; R3: the ERC-8441 vector verifies with the master as witness | fuzz R1 |
| M24 | R1: null public inputs not handled | yes | no | none | fuzz R1; null, undefined or non-object public inputs and witness get a verdict, not a throw (R1 and R3) |
| M25 | R3: keygen index ignored (always 0) | yes | yes | R3: tracking key + quantum-derived spending key is not enough; wrong index, meta and message fail; reject vectors fail at exactly the expected check | fuzz R3 |
| M26 | R3 meta-address: check skipped | yes | yes | R3: tracking key + quantum-derived spending key is not enough; wrong index, meta and message fail; reject vectors fail at exactly the expected check | fuzz R3; malformed destination, chainId, claimNonce, schemeId and message get a verdict, not a throw (R1 and R3) |
| M27 | R3 offset: null check removed | **no** | no | none | none |
| M28 | R3 address: check skipped | yes | no | none | fuzz R3; malformed destination, chainId, claimNonce, schemeId and message get a verdict, not a throw (R1 and R3) |
| M29 | R3: claim checked with scheme id 1 | yes | yes | R3: the ERC-8441 vector verifies with the master as witness; R3: tracking key + quantum-derived spending key is not enough; wrong index, meta and message fail; R3: fresh random payment to a master-derived meta-address round-trips | fuzz R3; malformed destination, chainId, claimNonce, schemeId and message get a verdict, not a throw (R1 and R3) |
| M30 | R3 master length: 31 bytes accepted | **no** | no | none | none |

## Survivors

| id | why it survives | killable? |
|---|---|---|
| M01 | An r_spend longer than 32 bytes hashes to another p_spend, so the claim still fails, at `address` instead of `r_spend length`. The tests check that the reason is in the set, not which one. | yes: a test that a 33-byte r_spend gives `r_spend length` |
| M05 | hashToScalar returning 0 needs SHA-256 = 0, probability 2^-256. | no (unreachable) |
| M08 | A P_e longer than 33 bytes is rejected by the point decoder anyway, with the same reason. | no (equivalent) |
| M11 | k = 0 needs probability about 2^-256 (SPEC.md 5.1). | no (unreachable) |
| M17 | Only an input with both chainId and claimNonce malformed tells the order apart. | yes: a test with both malformed that expects `chain id` |
| M20 | No test passes a hex field in another letter case and requires `ok`. The fuzz makes such inputs but only counts `ok` overall. | yes: a test that upper-cases the hex fields of each accept vector and expects `ok` |
| M27 | The offset is out of range with probability about 2^-127.65 (SPEC.md 5.1). | no (unreachable) |
| M30 | A 31-byte master fails in keygen (length assertion), at `keygen` instead of `master length`. | yes: a test that a 31-byte master gives `master length` |

## Gaps in the vectors

- M28 (R3 address check skipped) is killed only by the fuzz, not by any vector: there is no R3 reject vector that fails at `address`. An `R3-reject-other-ephemeral` vector (right master, the announcement of another payment) would cover it, like `R1-reject-other-ephemeral` does for R1.
- M06, M07 (p_view range), M14, M15 (scheme id, destination), M18, M19 (chain id and claim nonce range) and M24 (null argument) are killed only by inline and fuzz tests. Repo task T3 already plans `R1-reject-p-view-range`.
