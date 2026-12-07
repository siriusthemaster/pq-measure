# LeanSPHINCS spend gas estimates

Estimates only. Nothing in this file is a reason to use the pq-measure keystore or to send a transaction.

## Source

qu0b, 7 December 2026, on [ethereum/pm#2328](https://github.com/ethereum/pm/issues/2328#issuecomment-7478586327):

> For the signature scheme topic: unaggregated, `7,740 B` vs `4,660 B` `leanSPHINCS` is ~`520k` vs ~`322k` calldata floor gas.

The comment also gives EIP-8288 aggregation timings. Those are not used here.

## What the quote is not

Sirius's first summary was "signature about 5.7 kB, 144-bit, calldata about 322k gas". The source differs, and this tree follows the source:

- 322k belongs to the **4,660 B** set, not to 5.7 kB.
- 5,684 B (about 5.7 kB) is a different one-tree leanSPHINCS set. qu0b does not cite it.
- 7,740 B is the layered EthLib set, at about **520k**, not 322k.
- The comment does not state a 144-bit security level. Both cited sizes are in the ~128-bit family (the 7,740 B set is proved at 127 bits). A 144-bit figure appears in the same issue only as an XMSS agenda item.

## Consistency check (not the source of record)

`21,000 + 64 x signature_bytes` (intrinsic plus the EIP-7976 calldata rate) gives 319,240 for 4,660 B and 516,360 for 7,740 B, next to the rounded 322k and 520k citations. Recomputed totals below use the cited rounded floors.

## Measured receipts, left unchanged

From the 4 December 2026 ERC-8441 measurements (live Sepolia / published tables):

| Step | Kind | Gas |
| --- | --- | ---: |
| `registerKeys(3, 1250 B)`, first write | measured | 4,563,569 |
| `announce(3, …)` with native-token metadata | measured | 105,368 |
| `announce(3, …)` view tag only | floor formula published with the measurements | 103,320 |
| First payment to a fresh stealth EOA | measured | 204,600 |
| ECDSA sweep to an existing account | measured | 21,000 |
| Per payment, scheme 3 (announce + fund + sweep) | measured | 330,968 |
| Four-step cycle (register + those three) | measured register, announce, fund and sweep | 4,894,537 |

## Recomputed totals (measured announce, fund and register + estimated spend)

| Item | ECDSA spend (measured) | 4,660 B leanSPHINCS (estimate) | 7,740 B leanSPHINCS (estimate) |
| --- | ---: | ---: | ---: |
| Spend / sweep | 21,000 | 322,000 | 520,000 |
| Per payment (105,368 + 204,600 + spend) | 330,968 | 631,968 | 829,968 |
| Four-step cycle (4,563,569 + 105,368 + 204,600 + spend) | 4,894,537 | 5,195,537 | 5,393,537 |

The cited spend floor is already above the measured 204,600 cost of creating a fresh account. These leanSPHINCS totals have not been measured on a PQ devnet.

Arithmetic and constants: `scripts/leansphincs-estimates.mjs`. Tests: `node --test scripts/leansphincs-estimates.test.mjs`.
