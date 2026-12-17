# EIP-8141 frame transaction base gas: receipts against the 9000 base gas line

Measured 17 December 2026 by Sirius (@siriusthemaster). Research code, no independent review. Devnet keys only.

The Eisblume decision log (https://hackmd.io/@matt/eisblume-decision-log) has this line:

> Benchmark the 9000 base gas for frame tx
> Normally the 12,000 gas charges 3,000 for ecrecover, but frames doesn't do that until later so we postpone that charge until it actually happens

The line itself has no date. The page was last modified Thu, 17 Dec 2026 14:13:24 GMT (HTTP Last-Modified header of the /download URL, read 17 Dec 2026 17:51 GMT), and it closes with "hegota-devnet-1 Dec 21". The same log also lists "40 byte signature hash, 32 byte txRoot (mpt value), 32 byte txHash (rpc)", "Use the sighash as the user-facing tx hash identifier" and "Lower floor for signatures to 48/50 gas per bytes".

## Pins

| Item | Pin |
| --- | --- |
| Local client | ethereum/go-ethereum branch hegota-devnet-0 at 189a6185d5265d5ee1d0132b29c7cdd86df3cfe2 (17 Dec 2026). FrameTxIntrinsicGas 12000, FrameTxPerFrameGas 475, FrameTxFloorGasPerByte 64, Secp256k1VerifierGas 3000 |
| Local method | Each case is the only transaction of block 1 of a fresh chain (same genesis), built by GenerateChainWithGenesis and then re-executed by InsertChain on a fresh BlockChain. Gas is read from the stored receipt and its frame receipts |
| Live devnet | hegota-devnet-0, chain id 705632405, https://rpc.hegota-devnet-0.ethpandaops.io, blocks 23547 to 23570 |
| Contract verifier | P-256 verifier (59 bytes, geth-hegota/core_pqmeasure_basegas_test.go): checks keccak256(qx, qy) == key and calls P256VERIFY (0x100). ECRECOVER cannot be used: a proof frame runs in the pure context, which halts a STATICCALL to ECRECOVER |
| Harness | geth-hegota/run_basegas.sh (local), geth-hegota/run_devnet_basegas.sh and devnet_send_basegas.py (devnet) |

Frame shape: [secp256k1 PROOF for the sender (limit 3,100), optional P-256 PROOF (limit 20,000), VERIFY default code approve both (limit 50,000), SENDER frames (limit 30,000 each)].

## Results (gas from receipts)

Local and devnet-0 receipts agree to the gas unit on every case that was sent to both (all except SLH-DSA, which the public mempool rejects, see README).

| Case | Frames | Tx bytes | gasUsed | Frame gas | Intrinsic (calc) | Floor (calc) | Binding | What-if 9000 (local) | What-if 9000 + floor 48 (local) |
| --- | ---: | ---: | ---: | --- | ---: | ---: | --- | ---: | ---: |
| Legacy EIP-1559 transfer, 1 wei to an existing EOA | n/a | 107 | 21,000 | n/a | n/a | n/a | n/a | 21,000 | 21,000 |
| Proof + VERIFY only | 2 | 213 | 23,072 | 3,100 / 100 | 14,486 | 23,072 | floor | 20,072 | 17,304 |
| + 1 SENDER no-op | 3 | 244 | 25,056 | 3,100 / 100 / 3,000 | 14,961 | 25,056 | floor | 22,056 | 18,792 |
| + 2 SENDER no-op | 4 | 276 | 27,040 | 3,100 / 100 / 3,000 / 100 | 15,436 | 27,040 | floor | 24,040 | 20,280 |
| + 3 SENDER no-op | 5 | 308 | 29,024 | ... / 100 | 15,911 | 29,024 | floor | 26,024 | 21,768 |
| + 4 SENDER no-op | 6 | 339 | 31,008 | ... / 100 | 16,386 | 31,008 | floor | 28,008 | 23,256 |
| Frame transfer, 1 wei to an existing EOA | 3 | 244 | 27,161 | 3,100 / 100 / 3,000 | 20,961 | 25,056 | intrinsic | 24,161 | 24,161 |
| P-256 contract proof, 32 byte sighash | 4 | 471 | 44,324 | 3,100 / 20,000 / 100 / 3,000 | 18,124 | 39,456 | intrinsic | 41,324 | 41,324 |
| P-256, 40 byte hash proxy (8 more proof bytes) | 4 | 479 | 44,452 | same | 18,252 | 39,968 | intrinsic | 41,452 | 41,452 |
| P-256, high-s (malleated) proof | 4 | 471 | 44,324 | same | 18,124 | 39,456 | intrinsic | 41,324 | 41,324 |
| SLH-DSA-SHA2-128s proof (PR 5 verifier, limit 1M), local only | 4 | 8,202 | 1,148,356 | 3,100 / 1,000,000 / 100 / 3,000 | 142,156 | 534,240 | intrinsic | 1,145,356 | 1,145,356 |

Devnet-0 tx hashes (all status 1): proof + VERIFY 0xa539853e..., no-op k1 to k4 0x4fbe04e0..., 0x1c997919..., 0x3922a5e0..., 0x8482843a..., frame transfer 0x4cda886d..., P-256 0x406f9723..., 40 byte proxy 0xec9bed56..., high-s 0x867de885..., legacy 0x6b8a5d9b.... Full hashes, raw receipts and per-RPC answers: runs/c121_devnet0_sendlog.json, runs/c121_devnet0_txs.txt.

## What the receipts say about the base

1. Base gas measured. Where the intrinsic path binds, gasUsed minus the frame gas equals the computed intrinsic gas exactly, and intrinsic minus calldata minus 475 per frame leaves 12,000 in all four cases (frame transfer, P-256, 40 byte proxy, SLH-DSA). With the local one-constant edit to 9,000 every receipt drops by exactly 3,000 and the same subtraction leaves 9,000.
2. The ecrecover charge is paid twice today. The secp256k1 proof frame is charged 3,100 (3,000 verifier plus 100 warm access) on top of the 12,000 base, so a one-signer frame transaction pays 15,100 for what EIP-2780's 12,000 already prices. At 9,000 that becomes 12,100.
3. The calldata floor hides the base for small frame transactions. All five no-op cases (2 to 6 frames) are floor bound: the floor (12,000 + 64 per encoded frame byte) is above intrinsic plus frame gas. Lowering the base to 9,000 still lowers these by 3,000, because the floor starts from the same constant. A 48 per byte floor (the other log line, applied to all frame bytes here, not only signatures) lowers them further.
4. Per-frame gas. While the floor binds, each extra no-op SENDER frame costs 1,984 gas (31 encoded bytes times 64), not the 475 + 100 of the intrinsic path. At a 48 per byte floor it is 1,488.
5. A frame transfer costs 27,161 against 21,000 for an EIP-1559 transfer on the same chain (6,000 of it is the EIP-2780 value charge on the frame side). At 9,000 it is 24,161.

## 40 byte signature hash

hegota-devnet-0 cannot carry a 40 byte signature hash: the claim message is 32 bytes and the signature hash is a 32 byte keccak. The proxy case puts 8 more bytes in the P-256 proof (the verifier checks the length only). Cost: +128 gas intrinsic (8 proof bytes at 16, proof bytes always count as non-zero), +512 on the floor (8 at 64), frame gas unchanged. Measured: 44,452 against 44,324, both local and devnet. This is a calldata proxy, not the devnet-1 rule; the real case runs with run_devnet_basegas.sh once a devnet-1 client exists.

## Sighash as the user-facing tx hash, and a malleable signature

| Case | Signature hash | Tx hash | Result |
| --- | --- | --- | --- |
| P-256 proof, low s (devnet nonce 10) | 0xf293bf31...89989195 | 0x406f9723...a999b20c | included, block 23566, 44,324 gas |
| Same tx, high-s P-256 proof (twin) | 0xf293bf31...89989195 (same) | 0xaea6adfd...b08f111d8 | sent after the original: all 23 upstreams answered "nonce too low" |
| Local: same pair on two fresh chains | same signature hash | different tx hashes | both valid, both 44,324 gas, identical frame gas |
| secp256k1 protocol proof, high s (devnet nonce 4) | 0xc0b9a62b...24dbd8ea | 0xb09a6e0f... | not included and not found after 24 s; local: "proof frame claim does not hold" (the protocol verifier enforces low s). The low-s tx at the same nonce was then included |

On hegota-devnet-0 the RPC and receipt identifier is the full tx hash (keccak over the signature hash and the proof digests). eth_getTransactionByHash with the signature hash returns null; with the tx hash it returns the transaction (runs/c121_devnet0_lookup.txt). So a relay that swaps a malleable contract-verifier proof before inclusion changes the hash the wallet holds, at the same gas. Using the signature hash as the user-facing identifier, as the log decides, keeps it stable. The secp256k1 protocol verifier is not malleable this way.

## Spend

Devnet funder: 0.01 ETH to a fresh operator key plus 0.000226 ETH fees, including one failed funding attempt (0xb7ab9e11..., status 0: a 21,000 limit does not cover the 183,600 state gas of a new account under EIP-8037; kept as runs/c121_devnet0_sendlog_attempt1.json). Total 0.0102256 ETH devnet.

## hegota-devnet-1 (planned 21 Dec 2026)

Not up when this was measured. run_devnet_basegas.sh is ready: it requires EXPECT_CHAIN_ID, stops unless eth_chainId matches, refuses mainnet and public testnet ids, needs ALLOW_DEVNET0=1 for chain 705632405, refuses a funder with pending transactions and a funding amount above 0.05 ETH, pins and prints the geth branch commit (default hegota-devnet-1), runs the local receipts on that branch first and then sends. The Go builders target the hegota-devnet-0 types; if devnet-1 changes the frame or claim encoding (40 byte hash), they need a small update before the send.

## Not covered

- Only the geth client path ran locally. Devnet receipts come from the chain, whichever client built the block.
- The 9,000 and 48 per byte numbers are local edits of one constant each, not a shipped configuration.
- No SLH-DSA frame transaction on the devnet (the public mempool rejects it, see README).
