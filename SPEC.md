# Quantum recovery for ERC-5564 stealth addresses (draft v1)

Status: draft, local only. Reference checker in `src/recover.ts`, vectors in `vectors.json`, tests in `test/`. No independent review. Not a prover.

## 1. Goal

If secp256k1 breaks, a stealth address holder must still be able to prove "these funds are mine, send them to D" under a post-quantum proof system, while nobody else can. Same goal as ZIP 2005 for Orchard notes (see the dhsorens and dmpierre thread "Quantum Recoverability, Formally Verified in Lean", ethresear.ch topic 26324): recoverability protects money, not privacy. Harvest-now-decrypt-later privacy is a separate problem that ERC-8441 scheme 3 addresses.

Out of scope: the fork or contract that freezes ECDSA spends and accepts recovery proofs. This spec only fixes the statement such a mechanism would verify, plus the key derivation wallets must use today so the statement has a witness later.

## 2. Why stealth addresses are worse off than ordinary EOAs

An unspent ordinary EOA hides its public key behind keccak. A stealth address does not get that protection:

* The meta-address publishes `P_spend` and `P_view` (ERC-6538).
* Every Announcement publishes `P_e`.
* With Shor, an attacker gets `p_view` and `p_spend`, computes `s_h = keccak(p_view * P_e)` for every announcement, and so gets the one-time key `k = p_spend + s_h` of every scheme 1 stealth address, spent or not.

So for scheme 1 "unspent" buys nothing. Any recovery has to rest on a secret that is not a discrete log of anything public.

ERC-8441 scheme 3 is better: `s` comes from a hybrid of ECDH and ML-KEM-768, so an attacker with Shor alone gets `spending_sk` but not `s`, and an address that never signed stays safe. It still needs this spec, because moving the funds means an ECDSA signature that reveals the one-time public key, which a quantum attacker front-runs. And a scanning service holding the tracking key (`viewing_ec || d || z`) plus Shor has everything.

## 3. Rule: the spend secret must be a hash preimage

The one secret a quantum attacker cannot recover is a preimage under a hash. So the spend key must be derived from a hash of a secret the wallet keeps:

Scheme 1, recovery-ready keys (`recoveryReadyKeys(seed)`):

```
r_spend = HKDF-SHA256(ikm = seed, salt = none, info = "ephemeral/pq-recover/v1/spend-preimage", L = 32)
r_view  = HKDF-SHA256(ikm = seed, salt = none, info = "ephemeral/pq-recover/v1/view-preimage",  L = 32)
p_spend = SHA-256("ephemeral/pq-recover/v1/spend-key" || r_spend) as integer, must be in 1..n-1
p_view  = SHA-256("ephemeral/pq-recover/v1/view-key"  || r_view)  as integer, must be in 1..n-1
C       = SHA-256("ephemeral/pq-recover/v1/commit"    || r_spend)      (optional, see 3.1)
```

On chain nothing changes: it is a normal scheme 1 meta-address, senders and scanners are untouched (tested).

Scheme 3 already has this property when keys come from `deriveKeys(master)`: `spending_seed` is an HKDF output of the 32-byte master. Keys from `generateRandomKeys()` do not (the spending seed is raw randomness).

Wallets with random scheme 1 keys, including everything made with `@ephmoney/stealth-receive` `generateStealthKeys()` up to 0.3.0, cannot use this statement at all. Their only path is to sweep before Q-day (0.3.0 sweep helpers) into an account that has one.

### 3.1 Optional commitment

Publishing `C` before Q-day (for example in a separate ERC-6538 scheme id, so scheme 1 parsers are not affected) gives a timestamped, unambiguous declaration of which KDF version the address uses. It adds one SHA-256 to the statement. The statement is sound without it.

## 4. Statement R1 (scheme 1)

Public: `chainId`, stealth address `A` (20 bytes), `P_e` (33 bytes, from the Announcement), destination `D` (20 bytes), `claimNonce` (32 bytes), optional `C`, `msg`.
Witness: `r_spend` (32 bytes), `p_view` (32 bytes).

```
1. if C given: SHA-256(DS_commit || r_spend) == C
2. p_spend = SHA-256(DS_spend_key || r_spend) mod n, nonzero, below n
3. s_h     = keccak256(compress(p_view * P_e))          (ERC-5564 scheme 1)
4. k       = p_spend + s_h mod n, nonzero
5. address(k * G) == A
6. msg == keccak256("ephemeral/pq-recover/v1/claim" || u256(1) || u256(chainId) || A || D || u256(claimNonce))
```

`p_view` is a witness, not a public input, so the proof does not reveal it, but it carries no ownership weight: the attacker knows it anyway. Ownership rests on step 2.

Soundness sketch: an attacker who knows `p_spend`, `p_view` and `k` needs `r` with `SHA-256(DS || r) = p_spend`, a preimage. Picking a fresh `r` and a matching address costs about 2^160 classically and 2^80 with Grover (address width), the same margin as Vitalik's 2024 hard-fork recovery proposal for BIP-32 wallets. A 32-byte `C` raises the preimage target to 256 bits.

Cost, fixed size, no allocation: 2 SHA-256 blocks (3 with `C`), 1 secp256k1 ECDH, 1 fixed-base scalar mult, 3 keccak. This fits a no_std, panic = abort guest with fixed-size inputs, which is the shape dhsorens expects to land well below the Orchard guest.

## 5. Statement R3 (ERC-8441 scheme 3)

Public: `chainId`, `A`, `epk || ct` (1121 bytes, from the Announcement), `D`, `claimNonce`, optional `H(meta) = SHA-256(meta-address)`, `msg`.
Witness: `master` (32 bytes), `keygenIndex`.

```
1. seed = HKDF-SHA256(master, info = "pq-stealth/keygen/v1" || u64(3) || u64(|name|) || name || u64(keygenIndex), L = 128)
2. (spending_sk, viewing_ec, d, z) = split(seed); ERC-8441 keygen checks; (ek, dk) = ML-KEM-768.KeyGen(d || z)
3. if H(meta) given: SHA-256(spending_pk || viewing_pk || ek) == H(meta)
4. ss_pq = ML-KEM-768.Decaps(dk, ct); ss_ec = ECDH(viewing_ec, epk).x
5. s = SHA3-256("pq-stealth/hybrid-payment/v1" || ss_ec || ss_pq || epk || ct || viewing_pk || ek)
6. k = spending_sk + H_offset(s) mod n; address(k * G) == A
7. msg as in R1 with schemeId 3
```

The witness is deliberately the master, not `(spending_sk, tracking key)`: a scanner holding the tracking key plus a quantum computer has both of those. Only the HKDF preimage separates owner from scanner.

Cost: ML-KEM-768 keygen and decaps dominate (Keccak-heavy, which SP1 has precompiles for). Larger than R1 by an order of magnitude; I would do R1 first.

### 5.1 Verdicts and reason strings

`checkR1` and `checkR3` never throw. They return `{ ok: true }` or `{ ok: false, reason }`, where `reason` names the first check that fails. The reason sets are exported from `src/recover.ts` as `R1_REASONS`, `R3_REASONS` and `CLAIM_REASONS`, in the order the checks run:

* R1: `r_spend length`, `commitment`, `p_spend range`, `p_view range`, `ephemeral key`, `k = 0`, `address`, then the claim reasons.
* R3: `master length`, `keygen`, `meta-address`, `ephemeral key`, `offset`, `address`, then the claim reasons.
* R3 `keygen`: `keygenIndex` is not a JavaScript number that is a safe integer >= 0 (so `"0"`, `0n`, `[]`, `false` and `1.5` are rejected, not read as an index), or keygen rejects the seed.
* Claim reasons (step 6 of R1, step 7 of R3), shared by both: `scheme id` (not the checker's scheme), `destination` (not 20 bytes of hex), `chain id` and `claim nonce` (not a bigint in 0..2^256-1; the check is `typeof v === "bigint"`, so a JavaScript number such as `1` is rejected even though it is an integer), `message` (not the claim message computed from the other fields).

Malformed inputs get a verdict too: a field with the wrong length, bad hex or the wrong type fails at the check that reads it (a malformed `A` gives `address`, a malformed `C` gives `commitment`). A public-inputs or witness argument that is null, undefined or not an object with fields (a number, a string, an array) reads as an object with every field missing, so it also gets the first check that fails. The witness checks run first, so for `null` or `undefined`:

| argument that is null or undefined | R1 verdict | R3 verdict |
|---|---|---|
| witness only (valid public inputs) | `r_spend length` | `master length` |
| public inputs only (valid witness) | `ephemeral key` | `ephemeral key` |
| both | `r_spend length` | `master length` |

A missing public-inputs argument gets `ephemeral key` because the optional `C` and `H(meta)` are skipped when absent, and `P_e` (R1) or `epk || ct` (R3) is the first public input read.

`p_spend range`, `k = 0` and `offset` are not expected in practice. With n the secp256k1 group order and 2^256 - n about 2^128.35:

* `p_spend range` (R1) and `offset` (R3): a SHA-256 value that is 0 or at least n, probability (2^256 - n + 1) / 2^256, about 2^-127.65.
* `k = 0` (R1): `H(shared)` is a 256-bit keccak value that is not reduced mod n, and k is 0 only if `H(shared)` is congruent to n - p_spend mod n. That is one value out of 2^256, or two when p_spend > n - (2^256 - n), so the probability is 2^-256 (at most 2^-255).

## 6. Test vectors

`vectors.json`, regenerated with `npm run vectors` and checked byte for byte in the tests:

* Accept: `R1-1`, `R1-2` (with commitment), `R3-1` (with meta hash).
* Reject, each with the first check that must fail. These matter most for the Lean side: dhsorens points out that vacuity only shows up on inputs the statement rejects, so these are inputs for that check.
  * `R1-reject-quantum-attacker`: witness built from `p_spend`, `p_view` as Shor would give them.
  * `R1-reject-redirect`, `R1-reject-commitment`, `R1-reject-other-ephemeral`, `R1-reject-ephemeral-key`.
  * `R3-reject-scanner`, `R3-reject-index`, `R3-reject-meta`.

All keys are throwaway, derived from `SHA-256("pq_recover test vector / ...")`.

## 7. Relation to the no-ETH sweep (SDK 0.3.0)

Before Q-day, the sweep helpers in `@ephmoney/stealth-receive` 0.3.0 (`buildSponsoredSweep` for EIP-7702, `buildPermitSweep` for ERC-2612) move stealth funds with no ETH at the address. Every one of them signs with ECDSA and reveals the one-time public key, so after Q-day they are unsafe. EIP-7702 does not help either: the EOA key can always re-delegate, so a PQ verifier behind a 7702 delegate is only as strong as secp256k1. The recovery claim in R1/R3 is designed to plug into the same sweep shape: the verifier contract (or fork rule) checks a proof of R over `msg` instead of an ECDSA signature over the Sweep struct, and then pays `D`.

## 8. Open questions

1. Where to publish `C`: a new ERC-6538 scheme id, the Announcement metadata, or nowhere.
2. Should the claim message also bind the token list and amounts, or only `D` (all funds at `A` go to `D`)?
3. Batch claims: one proof over many `A` reveals they share an owner. One proof per address leaks less but costs more.
4. The fork side: who freezes ECDSA for stealth addresses, given they are indistinguishable from ordinary EOAs. Probably "freeze all EOAs whose public key is derivable from public data", which for scheme 1 means every address that appears in an Announcement.
5. Hardware wallets: the master never leaves the device, so the prover has to run there or accept a one-time export at recovery time.
6. Scheme 3 KDF strings are the namnc / kohaku-stealth ones; they should be frozen in ERC-8441 itself if this is to be relied on.
