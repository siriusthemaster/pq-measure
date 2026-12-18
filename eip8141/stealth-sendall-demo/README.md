# Stealth address sweep in one EIP-8141 frame transaction (local dry run)

Prepared 17 December 2026 by Sirius (@siriusthemaster) for the hegota-devnet-1 demo (devnet-1 expected 21 December 2026).

Goal: move the full balance of an ERC-5564 (scheme 1) stealth address out in one EIP-8141 frame transaction, with the stealth address as `tx.sender`, and show the balances before and after.

Status: local dry run done, label **local** (geth `--dev` chain, chain id 1337, built from the hegota-devnet-0 client commit below). Nothing has been sent to hegota-devnet-0 or devnet-1 for this demo. The devnet-1 run is prepared in `run-devnet1.sh` and still open.

Research code, no independent review. All keys come from public seeds and are test keys only.

## What "SENDALL semantics" means on the client

There is no SENDALL opcode, precompile or frame mode in EIP-8141 or in the Hegota client. What exists:

| Source | Pin | What it says |
| --- | --- | --- |
| EIP-8141 | ethereum/EIPs master 328e598145cc640e765827db7f8ce2dca4a0ed9c (17 Dec 2026), eip-8141.md last changed in 17e50434e1fa956e166e6904da52d7d704b8ed87 | No SENDALL or sweep. Value moves only through `frame.value` of a SENDER frame (a static amount signed in the tx). An account without code runs the "default code": VERIFY approves on a secp256k1 claim, SENDER with `SET_DELEGATE_SELECTOR` installs an EIP-7851 delegation, anything else returns. SELFDESTRUCT is banned only in the validation prefix. |
| EIP-4758 | same EIPs commit, status Stagnant | Renames SELFDESTRUCT to SENDALL: move all ETH to the target, no code or storage deletion. Open PR ethereum/EIPs 12823 (head ee9f4f0c9d599d02db702911e95781eb92b83e63, read only) clarifies "send to the beneficiary and halt", citing the Bogota execution spec. |
| Execution spec | ethereum/execution-specs forks/bogota 125048f8fdac4439621b294bb935c43d5dc1784f | `selfdestruct` moves the full balance to the beneficiary, emits the transfer log, deletes only an account created in the same transaction (EIP-6780), halts. The code comment calls this "a sweep". |
| Client | ethereum/go-ethereum hegota-devnet-0 189a6185d5265d5ee1d0132b29c7cdd86df3cfe2 (17 Dec 2026) | Bogota jump table = Amsterdam + EIP-7851 + EIP-8141; SELFDESTRUCT is `opSelfdestruct6780`: for an existing account it moves the full balance and deletes nothing. |

So SENDALL semantics on Hegota is opcode 0xff (SELFDESTRUCT under EIP-6780) run by an account that already exists. A stealth address is an EOA with no code, so it can reach that opcode only through a delegation. Without code, the full balance must be computed in the transaction: `value = balance - fee`, which is exact only if the fee is fixed in advance.

Two ways to sweep follow from this, and both are in the demo:

- **v1, exact static sweep (no code).** The stealth address pays its own fee. The SENDER frame sends `B - max_fee`. The tip is set so that `tip * max_gas >= max_fee` and every frame limit equals what the frame uses, so `gas_used == max_gas`. Under the spec fee rules the payer then pays exactly `max_fee` at any base fee up to the fee cap, the refund is 0 and the balance ends at 0.
- **v2, SENDALL through delegation (recipient pays).** The stealth address installs a delegation to a tiny sweeper (default-code set-delegate), and the next SENDER frame runs SELFDESTRUCT(recipient), which moves the whole balance. The recipient pays the fee through a `pay` frame, so no refund comes back to the stealth address.
- **v3, control.** Same as v2 but the stealth address pays. SELFDESTRUCT moves `B - max_cost`, and the payer refund (`max_cost - paid`) lands on the stealth address after the last frame. This shows why SENDALL alone does not empty a self-paying sender: settlement runs after all frames.

## Stealth address derivation (ERC-5564 scheme 1, fixed seeds)

`k(name) = sha256("pq-measure C-126 stealth-sendall-demo " || name) mod n`. Spend key `k("spend")`, view key `k("view")`, ephemeral key `k("ephemeral <variant> <index>")`, recipient key `k("recipient <index>")`.

`s = p_eph * P_view`, `s_h = keccak256(compressed(s))`, view tag `s_h[0]`, `P_stealth = P_spend + s_h * G`, `p_stealth = p_spend + s_h mod n` (the same hash of the 33 byte compressed point as siriusthemaster/stealth-receive `src/derive.ts`).

The tool checks both sides (sender side point and recipient side key give the same address). `crosscheck/derive_noble.mjs` repeats the derivation with @noble/curves 1.9.7 and @noble/hashes, and gives the same ephemeral keys, shared hashes, view tags and addresses for index 0.

| Variant | P_ephemeral | View tag | Stealth address |
| --- | --- | --- | --- |
| v1 | 0x0304d4b1f990967233fd71942a1b262e47fe6fab7733cb1c535d233f1404d55e3a | 0x2c | 0x7AcbB9eC6bFf3169e290102b682Da2dBAC5ca42e |
| v2 | 0x03a9452bd2062c25358cc884a1d88465d9100b8b6e949183ab0a818387246ecf5a | 0xef | 0x3c879BC86b60E6879F35FBd57675070778Ad4506 |
| v3 | 0x03d9540d557c8941f7e0679556310517572f09921adf8943069b081bdeb804cffd | 0xad | 0x59ed16571bB5B966F9417913eb6251935d3Fc876 |

Meta-address (index 0): `st:eth:0x03f8459c22d03c73691ed74057a0310d6ff65d7d7f6ea921b59cdd6be58ef11fa203af9b74d895036931c34d72ed7843edffab63b3b728761cd26b02a25325fcf391`. Recipient (index 0): 0x206C32B3c7F51Ce2b12C01F13207Eb102F59aa05.

## Frame layouts

Secp256k1 proof frames use the client layout: 64 byte claim (key || msg) plus a 65 byte proof v || r || s, limit 3,100 (warm access 100 + verifier 3,000). The client claim is 64 bytes; EIP-8141 at master describes a 66 byte claim with a 0x2020 prefix. The tool follows the client.

v1 (self relay, `[self_verify]` prefix):

| # | Mode | Flags | Target | Exec limit | State limit | Value | Data |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 0 | PROOF | 0 | 0x81a1 (secp256k1) | 3,100 | 0 | 0 | claim(stealth) + sig |
| 1 | VERIFY | 3 | stealth (default code) | 100 | 0 | 0 | |
| 2 | SENDER | 0 | recipient | 3,000 | 0 | B - max_fee | |

v2 (`[only_verify, pay]` prefix, the recipient is a default-code payer):

| # | Mode | Flags | Target | Exec limit | State limit | Data |
| --- | --- | --- | --- | --- | --- | --- |
| 0 | PROOF | 0 | 0x81a1 | 3,100 | 0 | claim(stealth) + sig |
| 1 | PROOF | 0 | 0x81a1 | 3,100 | 0 | claim(recipient) + sig |
| 2 | VERIFY | 2 | stealth | 5,000 | 0 | |
| 3 | VERIFY | 1 | recipient | 5,000 | 0 | |
| 4 | SENDER | 0 | stealth | 10,000 | 70,380 | 0xca5eb5e1 + sweeper (set-delegate) |
| 5 | SENDER | 0 | stealth (now delegated) | 20,000 | 0 | recipient, 32 bytes |

Sweeper runtime (11 bytes): `0x303314600757005b5f35ff` = `ADDRESS CALLER EQ PUSH1 7 JUMPI STOP JUMPDEST PUSH0 CALLDATALOAD SELFDESTRUCT`. It sweeps only when the caller is the account itself (a SENDER frame of that account), otherwise it stops.

v3: `[proof(stealth), self_verify (flags 3, 5,000), set-delegate, sweep]`, the stealth address pays.

## Local dry run (label: local)

`./run.sh` on 17 December 2026: geth `--dev` (chain id 1337, Bogota from genesis) built from 189a6185d5265d5ee1d0132b29c7cdd86df3cfe2, go 1.27.1. All transactions went through `eth_sendRawTransaction`, so the client's frame mempool admitted all three layouts, and the blocks were built by the client. Each stealth address was funded with B = 0.01 ETH (10,000,000,000,000,000 wei) first. Full log: `runs/local_dryrun.jsonl` (receipts with frame receipts). The tx hashes below exist only on that throwaway local chain.

| Variant | Tx (local) | gas_used / max_gas | Payer | Stealth before | Stealth after | Recipient gained |
| --- | --- | --- | --- | --- | --- | --- |
| v1 exact sweep | 0x82f6cb75c8fcfdba2cd510b60938fb008d25b78d4be15648f2b0a1dcc1570ff8 | 27,161 / 27,161 | stealth | 10,000,000,000,000,000 | **0** | 9,910,453,578,125,000 = B - max_fee (max_fee 89,546,421,875,000) |
| v2 SENDALL, recipient pays | 0xefd48f7ca306d59c2bd66a187fdb0db6c14ed2e0b04435b774d66fe3cb62c011 | 80,390 / 135,254 | recipient | 10,000,000,000,000,000 | **0** | 9,882,831,435,041,010 net = B - fee; SELFDESTRUCT transfer log = B exactly |
| v3 control, stealth pays | 0x37f4eabb004cc360dcbb6680224916a75411dc8f253c0f31a908c964f9f30965 | 74,804 / 124,668 | stealth | 10,000,000,000,000,000 | 67,428,818,138,680 (the refund) | 9,831,417,136,617,340 = B - max_cost |

Frame receipts (execution gas used, state gas used, status):

- v1: proof 3,100; self_verify 100; sender 3,000. All status 1.
- v2: proofs 3,100 and 3,100; only_verify 100; pay 3,000; set-delegate 44,290 (35,190 of it state gas, the EIP-7851 delegation write); sweep 8,126, with one EIP-7708 transfer log of exactly B. All status 1.
- v3: proof 3,100; self_verify 100; set-delegate 44,290 (35,190 state); sweep 11,126. All status 1.

Checks (all 15 pass, `runs/local_dryrun.jsonl`, kind `check`):

- v1: status 1, stealth balance after 0, recipient gained B - max_fee, stealth paid exactly max_fee, gas_used == max_gas, payer is the stealth address.
- v2: status 1, stealth balance after 0, recipient gained B - gas_used * effective price, the SELFDESTRUCT log carries B, payer is the recipient, stealth code after is `0xef0101 || sweeper`.
- v3: status 1, SELFDESTRUCT moved B - max_cost (computed from the including block's base fee), stealth keeps exactly max_cost - paid, which is nonzero.

Chain id guard (`runs/local_guard.txt`): against the local node, `-expect-chain-id 705632405` is refused (RPC reports 1337) and `-expect-chain-id 1` is refused as a public network, both before anything is signed or sent.

## What to expect on devnet-1, and the limits

- v1 needs every frame limit to match use exactly and an existing recipient (a new recipient costs state gas that depends on the block's cost per state byte). The tool funds the recipient first. If the including block's base fee exceeds the fee cap per gas (3 x base fee at build + 1 gwei by default), the tx is not includable and stays pending. Because the tip absorbs the whole cap, v1 pays `max_fee`, more than v2 would for the same work.
- v2 leaves the stealth address delegated (EIP-7851, ECDSA disabled) to the sweeper, which has no APPROVE. The address cannot send again, and anything paid to it later is locked. For a one-time stealth address this is acceptable for the demo, not for a wallet.
- v2 and v3 need the sweeper deployed on the chain; the tool deploys it from the funder in the same run.
- Mempool admission was tested on the local geth only. Other devnet-1 clients may treat a default-code `pay` frame (v2) differently.
- The client claim layout (64 bytes) differs from EIP-8141 master (66 bytes). If devnet-1 ships the 66 byte claim, the proof frame builder must change; rebuild against the devnet-1 client with `GETH_REF`.

## Run

Local dry run (needs go 1.25+, git, curl):

```sh
./run.sh
```

Devnet-1, when it is up (devnet keys only, funder key read from a file and never printed):

```sh
RPC_URL=<devnet-1 EL RPC> HEGOTA_DEVNET1_CHAIN_ID=<id from the devnet-1 config> \
KEYFILE=<devnet funder key file> EXPECT_FUNDER=<its address> \
GETH_REF=<devnet-1 geth commit> ./run-devnet1.sh
```

The tool refuses any chain id other than 1337, 705632405 and `HEGOTA_DEVNET1_CHAIN_ID`, refuses public network ids (mainnet, Sepolia, Holesky, Hoodi and major L2s) even if set, and refuses when `eth_chainId` differs from the expected id. Output: `runs/devnet1_<UTC time>.jsonl` with tx hashes, receipts (frame receipts, payer) and the same balance checks, label devnet.

Offline derivation only: `.bin/pqmsweep -mode derive` (after `./run.sh` has built it).

Reproducibility (C-140, 18 December 2026): `geth --dev` seals blocks on the wall clock, so `blockHash` and `blockTimestamp` in the receipts change on every run. Every other field stays the same: derivation, tx hashes, gas, fees, balances and checks. `run.sh` therefore writes the fresh run to `runs/local_dryrun.fresh.jsonl` and runs `repro_check.py`. That script compares the fresh run with the committed log, ignores only those two keys, and fails on any other difference. The committed log is kept unless `UPDATE_LOG=1`. Two fresh-clone runs on 18 December 2026 both passed.
