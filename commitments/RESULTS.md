# ERC6538Commitments live on Sepolia (Glamsterdam / EIP-8037 rules)

Date: 4 Dec 2026. Chain id 11155111. Contract is verified on Sepolia Etherscan (compiler 0.8.30, optimizer 200 runs, evm prague).

## Addresses

| What | Address |
| --- | --- |
| ERC6538Commitments (CREATE2) | [0x0201A0e95407A48c76825Ec0DB7626037553F954](https://sepolia.etherscan.io/address/0x0201A0e95407A48c76825Ec0DB7626037553F954#code) |
| CREATE2 factory (Arachnid) | 0x4e59b44847b379578588920cA78FbF26c0B4956C |
| CREATE2 salt | keccak256("ERC6538Commitments.v1") = 0x7669cdfffc0025c5d266cdf8aea87b73a56202445ac898b3e1bc4e3f1163d422 |
| Deployer / funder (existing Sepolia test key, not treasury) | 0xaB3CccB8708A2b6360BAE6106619545d06f7c32A |
| Registrant A (fresh, commitKeys) | 0xb891E1B5299A578b2d3C2157f53E30A3658721D4 |
| Registrant B (fresh, commitHash) | 0x6be246E05Fe0340E084BCa352B0B2492598b9782 |

Registrant keys are in ~/.secrets/sepolia-commitments-registrants.json (mode 600, not in git). Each registrant was funded with 0.002 Sepolia ETH and its first transaction (nonce 0) is the measured one.

## Transactions and gas

| Tx | Hash | gasUsed | Predicted | Delta |
| --- | --- | ---: | ---: | ---: |
| Deploy via CREATE2 factory | [0xa100481492d7a6e59e5688a8ac348ce5cecaf58e10fb92330c47773cb5469fac](https://sepolia.etherscan.io/tx/0xa100481492d7a6e59e5688a8ac348ce5cecaf58e10fb92330c47773cb5469fac) | 1,284,961 | 1,281,103 | +3,858 (+0.30%) |
| commitKeys(3, 1250 B), registrant A | [0x1b9e6f56414ed7b457ff2044eea602ff99994c5b71c6d6938cc0b1c3eaf92805](https://sepolia.etherscan.io/tx/0x1b9e6f56414ed7b457ff2044eea602ff99994c5b71c6d6938cc0b1c3eaf92805) | 159,719 | 159,647 | +72 (+0.05%) |
| commitHash(3, h), registrant B | [0x47e1df76693dcdec3df29e480ddf6faadfdffa18bbf9d6e1820e72fae6178ac5](https://sepolia.etherscan.io/tx/0x47e1df76693dcdec3df29e480ddf6faadfdffa18bbf9d6e1820e72fae6178ac5) | 128,581 | 128,581 | 0 |
| Fund A (0.002 ETH) | 0x059fa9a7ca1be684ce1b50778ccaa753d969c8b94c26aedb81d110651b844a5e | | | |
| Fund B (0.002 ETH) | 0x794586335efcfee5e479a3aeffbc1ab6da119c43939fed0f2e083eee5d358183 | | | |

Block numbers: deploy 12,270,350 (0xbb3b0e), commitKeys 0xbb3b12, commitHash 0xbb3b13.

Notes on the deltas:

* commitKeys: the 1250 bytes are the real scheme 3 meta-address registered on Ethereum mainnet in tx 0x7ef94d32...29b2 (read back from that log). Calldata is priced per zero and nonzero byte, so a different byte pattern than the earlier local run explains +72 gas.
* commitHash: exact match. The hash used is keccak256 of that same meta-address.
* Deploy: the prediction was a plain contract-creation tx. This deploy goes through the CREATE2 factory, which adds call and copy overhead. I did not isolate the 3,858 gas further.
* Because commitHash matches to the gas on a live chain, the earlier local "Sepolia rules" chain reproduced Sepolia's Glamsterdam schedule for this path.

## Sender check on the live logs

Read from the receipts, keccak256 of the bytes in the log data against `commitmentOf(registrant, 3)` and the indexed commitment topic:

* Registrant A: log carries 1250 bytes, keccak256 = 0xc8fc86e6a0eb27f8fc2ea53c029adfd9fa507674ad985768fd5157b427a84934, equals commitmentOf(A, 3) and the indexed topic. PASS.
* Registrant B: log bytes empty by design (hash only). commitmentOf(B, 3) = 0xc8fc86e6...4934 = the indexed topic. The log does not carry the bytes, so the sender gets them elsewhere and checks keccak256 against this value.

## Tests

`forge test` in this folder: 7 tests pass (commit, hash-only, overwrite, event round-trip with sender check, empty bytes in commitHash log, fuzz round-trip, empty input). Sources: src/ERC6538Commitments.sol (reuses the gist sketch, now implementing IERC6538Commitments), test/ERC6538Commitments.t.sol, script/Create2Addr.s.sol. lib/forge-std is not committed.

## Reproduce

```
forge test
forge script script/Create2Addr.s.sol   # prints the CREATE2 address
```
