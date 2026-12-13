# slh: independent run of the standalone glaux SLH-DSA verifier

Local only. Nothing here sends a transaction on a public network. The verifier is unaudited (per its own README); so is this harness.

What is pinned

- Verifier: `GlauxSlhVerifier.sol` and `ISlhDsaVerifier.sol` from glaux-eth/slh-dsa-verifier at 38548a523a2b5e2565c0a13231352fe3f76e5458 (MIT, author Samuele Martinalli, @bernalli on GitHub), copied unchanged to `vendor/`. Source SHA-256 `671e2814d75c0f1e943a1473a84f9bd9f3cb60e45e8cb1db9849b1ea24cba357`. Built with solc 0.8.28, prague, optimizer 10000, `bytecode_hash = none`: runtime 2,058 B, runtime keccak `0xe12f569992d5fe0c2c122e12f661ee1af45c14df882f3c4f37258f42b4207039`, equal to the upstream `parity.lock.json`.
- Upstream corpus: the four jsonl files from glaux-eth/fips205-evm-bench at e15300af6f12f29402d8407f20c05352ca03f2d3 (106 rows), checked against its `SHA256SUMS` on every build.
- Our context-negative corpus: `corpus/context-negatives.json`, 34 rows. Keys and signatures come from @noble/post-quantum 0.5.4 (a second SLH-DSA implementation, deterministic signing, fixed seeds). Contexts of 0, 1, 32 and 255 bytes, each signature then mutated only at the context and message boundary: stripped, first or last bit flipped, truncated, extended by 0x00, context moved into the message, boundary shifted left or right, length byte smuggled into the message, context injected into an empty-context signature. Every row is also checked with noble, so each verdict has two independent oracles.

Reproduce

```sh
npm ci                                # repo root, for noble
node slh/scripts/build-corpus.mjs     # writes corpus/corpus.json (gitignored) and context-negatives.json
node slh/scripts/build-corpus.mjs --check
cd slh && forge install foundry-rs/forge-std --no-git   # or copy any forge-std into lib/
forge test -vv                        # writes results/gas.csv
anvil --port 8547 --hardfork prague & node scripts/anvil-receipts.mjs
```

Results (13 December 2026, forge 1.9.0)

- 140 of 140 verdicts as expected (106 upstream, 34 ours). noble agrees with all 106 upstream expected values. No call reverted.
- Execution gas of `verifyPure` (staticcall from the test, verifier warm): valid signatures 762,209 min, 835,326 median, 884,098 max (27 rows). Wrong context or message: 781,777 to 889,147, the same order as a valid check, there is no early exit once lengths are fine.
- Length checks exit early: context of 256 bytes 4,993, 31 or 33 byte key and 7,855 or 7,857 byte signature 4,944 to 4,958.
- Anvil receipts (plain transaction, Prague, includes 21,000 and calldata): valid, 32 byte context, 8,228 B calldata: 961,224. Same signature with the last context bit flipped: 971,164. Valid, 255 byte context, 8,452 B calldata: 999,313. 256 byte context, rejected after 4,993 execution gas: 350,380, which is exactly the EIP-7623 floor 21,000 + 10 x (290 + 4 x 8,162). A cheap rejection still pays the full calldata floor.

Files: `results/gas.csv` (per row), `results/anvil-receipts.json`.
