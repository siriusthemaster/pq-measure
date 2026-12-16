# Batch-amortized (N=128, shared batch) row

Separate row, not comparable to a standalone single spend. It is the cost of one signature inside a full batch of 128 that is proved off chain and verified together on chain. A single spend only reaches it by joining such a shared batch.

## Source

bernalli, 16 December 2026, on the Ethereum Magicians EIP-8288 thread, [post 20](https://ethereum-magicians.org/t/eip-8288-frame-type-for-pq-sig-and-stark-aggregation/28723/20) and [post 22](https://ethereum-magicians.org/t/eip-8288-frame-type-for-pq-sig-and-stark-aggregation/28723/22): v0.3.0 of glaux-eth/pq-stark-prover verifies 128 SLH-DSA-SHA2-128s (FIPS 205) signatures in one STARK proof on Ethereum mainnet. Details: [ethresear.ch t/26431](https://ethresear.ch/t/26431). Unaudited, verification-only demo, as described by its author.

## Row

| Row | Kind | N | submitBatch gasUsed | verifyProof gas | Signed RLP | Gas per signature | Block | Tx |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| Batch-amortized (N=128, shared batch) | mainnet receipt, rechecked | 128 | 4,899,342 | 3,097,972 | 105,842 B | 38,276.11 (38,277 rounded up) | [26,640,928](https://etherscan.io/block/26640928) | [0x7cd00245...0a32](https://etherscan.io/tx/0x7cd002451fa8a1f11860d078981096d83e86a76acc7f07d5939ed9c300690a32) |

## What was rechecked (16 December 2026)

Read from Ethereum mainnet over a public RPC, the recorded files are in `data/`:

- Receipt of [0x7cd00245...0a32](https://etherscan.io/tx/0x7cd002451fa8a1f11860d078981096d83e86a76acc7f07d5939ed9c300690a32): status success, block 26,640,928, gasUsed 4,899,342. Matches.
- The call is `submitBatch` (selector `0x3ea6d2c7`) on `StarkBatchAggregatorSlh` at 0xdeccafba613998cd227e9b9b01bad181ad19a7d5. The batch header in the `BatchSubmitted` log and in the calldata has `opCount` 128. Matches N=128.
- Signed transaction bytes from `eth_getRawTransactionByHash`: 105,842 B. Matches.
- Call trace: `submitBatch` staticcalls the verifier 0xf54f7a39d4851849eb87039f0e59b0539dc6c7b9, which uses 3,097,972 gas. Matches.
- Rounding: 4,899,342 / 128 = 38,276.109375. Rounded to the nearest integer that is 38,276. The published 38,277 is the value rounded up. The difference is under 1 gas.

## Why it is not a standalone single spend

- A standalone single spend verifies its own signature and does not share the proof. It only gets this amortization by joining a shared batch of 128.
- Per-op Merkle membership and account execution sit on top of this row. The trace of the batch tx has only staticcalls into the verifier contracts, so no account executed in it.
- The 1,088-byte ML-KEM announcement ciphertext stays calldata either way: 64 x 1,088 = 69,632 gas at the EIP-7976 calldata floor, the same for a standalone spend and for a spend inside a batch.
- For scale only, not a like for like comparison: the standalone SLH-DSA-SHA2-128s contract verifier measured in this repo needs 767,408 to 894,188 execution gas (`../eip8141/README.md`).

## Reproduce

```
node mainnet/scripts/batch-amortized.mjs
node --test mainnet/scripts/batch-amortized.test.mjs
```

The script reads the recorded receipt, tx summary and call trace and recomputes the figures offline. To recheck against the chain: `eth_getTransactionReceipt`, `eth_getRawTransactionByHash` and `debug_traceTransaction` with `callTracer` for the tx hash above.
