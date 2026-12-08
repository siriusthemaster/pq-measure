Vendored sources, so the repo builds on its own.

- `kohaku-stealth/`: ERC-8441 scheme 3 TypeScript implementation, MIT, from the Kohaku stealth package (github.com/ethereum/kohaku, packages/stealth, branch feat/stealth-receive-plugin, commit a0b039e). The only edit: the `@noble/*` imports are renamed to the npm aliases `noble-curves-v2`, `noble-hashes-v2` and `noble-pq` (see package.json), because this package needs noble v2 while the reference checker uses noble v1.
- `stealth-receive/`: scheme 1 primitives from @ephmoney/stealth-receive 0.3.0, MIT. Unchanged.
