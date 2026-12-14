# EIP-8141 proof frame gas: SLH-DSA-SHA2-128s contract verifier

Measured 14 December 2026 by Sirius, for the EIP-8141 MAX_VERIFY_GAS discussion (ethereum/EIPs PR 12644, https://ethereum-magicians.org/t/27617/206).

Question: does a post-quantum stealth spend that proves its one-time key with an SLH-DSA-SHA2-128s contract verifier in a PROOF frame fit the validation prefix budget at 100,000 or 300,000 gas?

Answer: no. The verifier alone needs 767,408 to 894,188 execution gas over 32 valid signatures. Both caps are far below that.

Research code, no independent review. Nothing here signs or sends a transaction on a public network.

## Pins

| Item | Pin |
| --- | --- |
| Spec | EIP-8141 at ethereum/EIPs master 405f24bf6103b0242172cdd378e605541e1e2249 (13 Dec 2026): proof frame input is key, msg, proof; claim holds iff the call succeeds; contract verifier is always charged cold at frame entry; sum of prefix limits.execution must not exceed MAX_VERIFY_GAS |
| Verifier | glaux-eth/slh-dsa-verifier 38548a523a2b5e2565c0a13231352fe3f76e5458, src/GlauxSlhVerifier.sol unchanged, solc 0.8.28, optimizer 10,000 runs |
| Adapter | src/SlhProofVerifier8141.sol: fallback takes key (32 B public key), msg (32 B), proof (7,856 B signature), Pure SLH-DSA with empty context, reverts unless valid |
| EVM 1 | revm inside Foundry forge 1.7.1 (4072e48705af9d93e3c0f6e29e93b5e9a40caed8), evm_version prague and osaka, results identical |
| EVM 2 | go-ethereum evm 1.17.12-unstable at e75934e8178cf0f1d16b3713b59b6b324eb2e728 (master, 14 Dec 2026), `evm run` |
| Signatures | OpenSSL 3.5.10, 4 keys from seeds sha512("ephemeral pq-measure 8141 proof key{i}")[:48], 8 messages each, deterministic signing, every signature checked by OpenSSL first |

## Method

For each case, binary search the smallest gas g at which the verifier call completes. Then check both sides: the call succeeds at g and fails at g - 1. Both EVMs agree on every boundary and every rejection cost, to the gas unit. The minimum equals gas used in every case (no 63/64 slack).

The proof frame limit adds the 2,600 cold entry charge, which EIP-8141 takes from the frame's own limits.execution. That addition is a spec rule, not a measurement.

## Results (38 cases)

| Case | n | Verifier gas (measured) | Proof frame limit (+2,600) | Fits 100k | Fits 300k |
| --- | ---: | --- | --- | --- | --- |
| Valid signature | 32 | min 767,408, median 830,723, max 894,188 | 770,008 to 896,788 | 0 of 32 | 0 of 32 |
| Bit flip in signature, message or key | 4 | rejects after 806,411 to 855,161 | n/a | n/a | n/a |
| Proof one byte short or long | 2 | rejects after 122 | n/a | n/a | n/a |

At the 300k cap the smallest valid case is still 2.6 times over, at 100k it is 7.7 times over. The cost depends on the signature (126,780 gas spread over 32 signatures), so a signer cannot pick a fixed limit below about 895k without a per-signature check.

Rejections: a wrong length fails in 122 gas, but a valid-length forgery runs the full verification (806k to 855k) before it reverts. Under any cap the node stops a forgery at the declared limit, so the cap bounds that waste.

## Same verifier on the fips205-evm-bench corpus

All 140 corpus rows of glaux-eth/fips205-evm-bench (including the 34 context vectors in siriusthemaster/fips205-evm-bench branch corpus/context-negatives-34) through the ABI entry point verifyPure, same pins: the 27 accepted rows need 758,525 to 880,420 gas. Early rejects (bad lengths, context over 255 bytes) need 1,263 to 1,288. Both EVMs agree on all 140 boundaries. Logs: runs/corpus_revm.txt and runs/corpus_geth.txt.

## Not covered

- Not run on an EIP-8141 client (hegota-devnet-0 geth or Nethermind). These are execution numbers of the verifier code on two EVMs, not mempool admission tests.
- leanSPHINCS (21,200) and secp256k1 (3,000) protocol verifiers: spec constants, not measured here.
- LMS contract verifiers: see https://ethereum-magicians.org/t/27617/204 to /207.
- The sender VERIFY and pay frames of a full stealth spend need HASCLAIM, TXPARAM and APPROVE, which neither EVM above has.

## Run

```sh
./run.sh
```
