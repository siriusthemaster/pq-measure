**ERC-8441 gas measurement scripts**

These scripts reproduce the gas figures in the ethresear.ch post "Post-quantum stealth payments after Glamsterdam: measured ERC-8441 costs and a one-slot registry commitment", by Sirius.

They never sign or send a transaction on a public network. All writes go to a local anvil process.

The TypeScript stealth implementation is MIT (Kohaku). The measurement scripts and the commitment sketch are CC0.

**What you need**

- Foundry (anvil, cast, forge)
- Node 22 or newer
- A public mainnet RPC for the fork. The default is https://ethereum-rpc.publicnode.com. Set the MAINNET_RPC environment variable if you use another. Do not put an API key in a committed file.

**Setup (from this directory, measure/)**

```
# the tree is already laid out in this directory; start at npm install
npm install
(cd contracts && forge build)
./scripts/run-forks.sh
```

Compare the new files in runs/ with the samples/ recorded on 4 December 2026.

**What each script measures**

**scripts/run-forks.sh** starts two local anvil nodes and runs measure.ts against both.

1. A fork of Ethereum mainnet (today's rules: no EIP-8037).
2. A fresh chain with chain id 11155111 and the canonical Sepolia runtime bytecode of the ERC-5564 announcer (0x5564...5564) and the ERC-6538 registry (0x6538...6538). This is the Glamsterdam schedule, including EIP-8037.

It writes runs/fork-mainnet.json and runs/local-sepolia-rules.json.

**scripts/measure.ts** is the measurement itself. It refuses any RPC that is not localhost. It creates throwaway keys with anvil_setBalance and never prints a key. For each chain it records gasUsed of:

- registerKeys for scheme 3 (1250-byte meta-address) and scheme 1 (66-byte, no zero bytes in the key material)
- a 32-byte value written through the existing registerKeys path
- deploy of the ERC6538Commitments sketch, commitKeys (hash in one slot, bytes in the log, then a round-trip check), commitHash (hash only), and storing the meta-address as contract code
- announce with a 1-byte view tag and with 57-byte native transfer metadata, for both schemes
- a payment to a fresh stealth address, a second payment to the same address, a scan that recovers the one-time key, and a sweep to an existing account

**scripts/delegation.sh** measures a self-sponsored EIP-7702 delegation by a freshly funded address. Local anvil only. Sample output is in sample-delegation.jsonl: 36,800 gas on the mainnet fork, 58,006 under Glamsterdam.

**scripts/estimate-live.ts** is a read-only cross-check on live mainnet: eth_estimateGas for registerKeys, announce, and a transfer to a fresh address. Nothing is signed or sent. The estimate is slightly above gasUsed because of the estimator's search margin.

**ERC6538Commitments.sol** is the hash-commitment sketch from the post. Research code with no independent review.

**Gas formulas used in the post** (under Glamsterdam, unless noted)

- CPSB = 1530 (EIP-8037)
- New storage slot: 64 x CPSB = 97,920 state gas. A 1250-byte ERC-6538 bytes value uses 41 slots, so 4,014,720
- New account: 120 x CPSB = 183,600 state gas. Plus 21,000 = 204,600 for the first payment to a fresh address
- Announce, as measured: every announce sat at 15,000 + 64 x calldata bytes (EIP-2780 base plus cold access, and the EIP-7976 calldata floor)
- The scheme 3 per-payment premium is the 1088-byte ML-KEM ciphertext at that floor: 64 x 1088 = 69,632 gas
- On mainnet today, scheme 3 announce sits on the older EIP-7623 floor: 21,000 + 10 x (zero bytes + 4 x nonzero bytes). Scheme 1 announce pays the standard rate
- Scheme 1 registerKeys of 66 bytes is 461,090 gas under Glamsterdam when the 64 bytes of key material contain no zeros, and 12 gas less per accidental zero byte at the 4/16 calldata rate. On a mainnet fork it is 115,310, matching the ERC-8441 Cost section

**Sample outputs** were recorded on 4 December 2026, from a fork of mainnet block 26,557,484 and from the Sepolia-rules chain. Scheme 3 figures can move by up to a few hundred gas between runs, with the number of zero bytes in the random key and ciphertext.


**Live Sepolia deployment (4 December 2026)**

The commitment sketch is also verified on Sepolia at [0x0201A0e95407A48c76825Ec0DB7626037553F954](https://sepolia.etherscan.io/address/0x0201A0e95407A48c76825Ec0DB7626037553F954), deployed through the Arachnid CREATE2 factory. These are live transactions, not anvil writes.

| Tx | gasUsed | Link |
| --- | ---: | --- |
| Deploy via CREATE2 | 1,284,961 | [0xa1004814...9fac](https://sepolia.etherscan.io/tx/0xa100481492d7a6e59e5688a8ac348ce5cecaf58e10fb92330c47773cb5469fac) |
| commitKeys(3, 1250 B) | 159,719 | [0x1b9e6f56...2805](https://sepolia.etherscan.io/tx/0x1b9e6f56414ed7b457ff2044eea602ff99994c5b71c6d6938cc0b1c3eaf92805) |
| commitHash(3, h) | 128,581 | [0x47e1df76...8ac5](https://sepolia.etherscan.io/tx/0x47e1df76693dcdec3df29e480ddf6faadfdffa18bbf9d6e1820e72fae6178ac5) |

commitHash matches the local prediction exactly. commitKeys is 72 gas above it, from a different calldata byte pattern: the 1250 bytes are the real scheme 3 meta-address from the mainnet register in tx 0x7ef94d32ecfad7f082bd962896627b41fbd5b9407c99ab895e50bb7659bb29b2.

**Limits**

Research code with no independent review. These scripts do not send mainnet transactions.

Sirius


**scripts/gas-limit-3x.ts** (16 December 2026) recomputes the recorded stealth payment and spend steps for a block gas limit three times the current one. Output: samples/gas-limit-3x.json.

```
npx tsx scripts/gas-limit-3x.ts [currentLimit] > samples/gas-limit-3x.json
```

Assumptions: per-transaction gas does not change with the block gas limit (EIP-8037 keeps CPSB = 1530, tuned for a 150M reference limit, and EIP-7825 caps execution gas per transaction at 2^24). EIP-8037 meters execution and state gas separately, each capped by the block limit, so a fresh stealth EOA payment (183,600 of its 204,600 is state gas) is counted against the state dimension. What changes at 3x is the share of a block and how many fit, not the gas of each step. The EIP-8141 per-verification cap (MAX_VERIFY_GAS, 100,000) is a separate constant and does not move with the block limit either.


**scripts/pq-precompile-bench.ts** (C-218) compares the call paths for ML-DSA-65 (0x71) and SLH-DSA-SHA2-128s (0x72) precompiles against an EVM fallback, for an ERC-8441 stealth account bootstrap and a gasless sweep. It starts its own anvil on 127.0.0.1 (chain id label 705632405, port 8618 or PQ_BENCH_PORT) and sends nothing anywhere else.

```
node --import tsx measure/scripts/pq-precompile-bench.ts --out measure/samples/pq-precompile-vs-evm.json
npx tsx --test test/pq-bench-model.test.ts
```

- Measured on the local anvil: the pinned SLH-DSA-SHA2-128s contract verifier (eip8141/geth-hegota runtime, sha256 checked) over valid noble-pq signatures, tampered inputs that must be rejected, and the call path into zero-cost stubs at 0x71 and 0x72.
- Arithmetic (PAPER): calldata at the EIP-7976 floor and the standard rate, key storage state gas at 1,530 per byte (EIP-8037), frame constants from the C-001 devnet report.
- Not measured yet, so null in the JSON: the real precompile verification gas (pass `--g-mldsa G` or `--g-slh G` to fill it in; the break-even field gives the value at which the precompile stops being cheaper) and any ML-DSA-65 EVM verifier (none is vendored).
- Hegota rules are not in anvil. The input shape key || msg || signature is an assumption.
- Output is byte for byte identical across runs (no timestamps, deterministic keys and signatures).
