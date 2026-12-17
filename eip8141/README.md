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


## On a real EIP-8141 client: go-ethereum hegota-devnet-0 (added 14 December 2026)

Question: on the client code that runs hegota-devnet-0, is a frame transaction whose PROOF frame proves an SLH-DSA-SHA2-128s claim with this contract verifier accepted at MAX_VERIFY_GAS 100,000 or 300,000?

Answer: no, on both paths. The block (consensus) path accepts it only when the proof frame limit is at least verifier gas + 3,000 (770,408 to 897,188), so it is consensus valid with a large limit, but the public mempool rejects it at both caps.

### Pins

| Item | Pin |
| --- | --- |
| Client | ethereum/go-ethereum branch hegota-devnet-0 at 8baec94eeeb3e0052f663eb385aa48f63c408c01 (13 Dec 2026), the branch ethpandaops builds as ethpandaops/geth:hegota-devnet-0 |
| Spec | EIP-8141 at 2a8d5a46 (hegota-devnet-0 pin), MAX_VERIFY_GAS = 100_000 in core/txpool/framepool/prefix.go |
| Verifier | geth-hegota/SlhProofVerifier8141.runtime.hex, sha256 4b73387f339cbef02706e73ebeafc22f2d2c3c664d19f82e5bf18f6414dbfa7c (runtime of src/SlhProofVerifier8141.sol, same build as above) |
| Live devnet | https://rpc.hegota-devnet-0.ethpandaops.io, chain id 705632405, load balanced across EL clients (reth v2.12.1 and Nimbus v0.4.5 answered) |

### Tests (geth-hegota/run.sh)

Frame transaction: [secp256k1 PROOF (sender, 3,100), SLH-DSA PROOF (contract verifier, limit L), VERIFY sender approve execution and payment (40,000), SENDER no-op]. Prefix execution budget = L + 43,100.

1. Consensus, core.ApplyMessage (the block path), L = 100k, 300k, 1M, then a binary search of the smallest L that makes the tx valid.
2. Public mempool, framepool.Add, with L = cap - 43,100 (largest L that fits) and L = 1,000,000. Run with MAX_VERIFY_GAS 100k (as shipped), 300k and 2M (the last two are local one-line edits of the constant, the 2M run is a positive control).
3. Live devnet, read only: eth_call with a state override places the verifier and a gas meter, so the same 38 cases run on the clients behind the public RPC.

### Results

| Path | Limit | Valid signatures (32) | Forgeries and bad lengths (6) | Error |
| --- | --- | --- | --- | --- |
| Block | L = 100,000 | 0 valid | 0 valid | invalid frame execution: proof frame claim does not hold |
| Block | L = 300,000 | 0 valid | 0 valid | same |
| Block | L = 1,000,000 | 32 valid, tx gas used 1,148,332 to 1,148,356 (a proof frame is charged its full limit) | 0 valid | n/a |
| Block | smallest L | 770,408 to 897,188 = verifier gas + 3,000 for every case (tx gas used there 918,764 to 1,045,544) | n/a | at L - 1: claim does not hold |
| Mempool, cap 100k | L = 56,900 | 0 accepted | 0 accepted | out of gas in nested call, or claim does not hold (after executing) |
| Mempool, cap 100k | L = 1,000,000 | 0 accepted | 0 accepted | frame validation prefix exceeds gas limit (static, before execution) |
| Mempool, cap 300k | L = 256,900 | 0 accepted | 0 accepted | as at 100k |
| Mempool, cap 300k | L = 1,000,000 | 0 accepted | 0 accepted | frame validation prefix exceeds gas limit |
| Mempool, cap 2M (control) | L = 1,000,000 and 1,956,900 | 32 accepted | 0 accepted | forgeries: claim does not hold |
| Live devnet eth_call | 3,000,000 | 32 succeed, verifier gas identical to geth master and revm on all 38 cases | 6 revert | n/a |

Logs: runs/hegota_geth_consensus.txt, runs/hegota_geth_pool_cap*.txt, runs/hegota_devnet_rpc_meter.txt.

Correction to the table above: under EIP-8038 (active with Amsterdam, so on hegota-devnet-0) the cold entry charge of a contract verifier is 3,000, not 2,600. The hegota client confirms it: the smallest valid proof frame limit is exactly verifier gas + 3,000 in all 32 cases, so the proof frame limits are 770,408 to 897,188.

### Live hegota-devnet-0 run (14 December 2026, after the Bogota fork at 14:28 CET)

Operator 0x39d0e9A36D6f871b602dD47411950541913a9F4C, funded from the devnet faucet. Transactions are built by geth-hegota/framepool_pqmeasure_devnet_test.go (chain id 705632405 only, key read from a file and never printed) and sent with eth_sendRawTransaction to https://rpc.hegota-devnet-0.ethpandaops.io, which fans each send out to every client's node and reports each node's answer.

| Step | Tx | Result |
| --- | --- | --- |
| Deploy the verifier | 0x4336a263238a7dfcf689a4d7933b478c6fef21e44084f1ae135d8d8689998658, block 557 | status 1, gas 3,763,004 (code deposit is state gas under EIP-8037); runtime at 0x73C3eF2D1e73b5e55aF266015F30A8333AFa25BD matches the hash above |
| Control: frame tx with only the secp256k1 proof | 0x0d223bb8d85d6e058ab0cfbe92ef7aabb95631d114ad2b1956b51ad71155d744, block 638 | included, gas 25,056, frame receipts 3,100 / 100 / 3,000 all success |
| SLH proof, prefix 100,000 (L = 56,900) | 0xf86c511c1c26641a97ec277853ea7b97ba2c114f96323063227865cd9e383cb9 | geth nodes: frame validation trace violation: out of gas in nested call. One upstream returned the hash on the first send, but the tx was never included and no node returns it; the sender nonce did not move |
| SLH proof, prefix 300,000 (L = 256,900) | 0x5cc7320de1294ae79553c615479fb46b2f4e58d7fc4a2aa1367ac0c9db1c3e86 | rejected by every client, see below |
| SLH proof, L = 1,000,000 (enough for the verifier) | 0x82f78b0a56eda7e154fee5bc9187105ec90a8b5f7035ecbd2a7bee17c172f0fd | rejected by every client, see below |

Rejections at prefix 300,000 and at L = 1,000,000 (identical for both):

| Client | Error |
| --- | --- |
| geth | frame validation prefix exceeds gas limit |
| reth | EIP-8141 public mempool policy: verification gas budget exceeded |
| nethermind | frame transaction validation prefix exceeds the node verification budget |
| erigon | frame validation exceeds gas limit |
| ethrex | Frame transaction proof frames exceed MAX_VERIFY_GAS |
| besu | the verifier of proof frame 1 is not a protocol verifier (besu admits only protocol verifiers in proof frames) |
| nimbus-eth1 | eth_sendRawTransaction raised an exception |

Two earlier deploy attempts ran out of gas at a 1,500,000 limit (0x6372127a..., 0x1f922b48...) and one deployed a code copy shifted by two bytes (0xf8553dD3836c24E0E7A94c87Df48C43840EC2737, unused). Logs: runs/hegota_devnet_sendlog.json, runs/hegota_devnet_per_client.json.

### What was not tested

- No SLH-DSA frame transaction was included on the live devnet: every public mempool rejects it, and there is no private path to a builder. Block validity with a large limit is shown on the geth client path only (test 1).
- Only geth's framepool was run locally. The other clients' pools were reached only through the public RPC, one send per client node.
- The 300k and 2M caps are local edits of one constant, not a shipped configuration.

## Frame transaction base gas (added 17 December 2026)

Base gas and per-frame gas from receipts, local geth hegota-devnet-0 and live hegota-devnet-0, compared with the 9000 base gas line of the Eisblume decision log: BASEGAS-C121.md.
