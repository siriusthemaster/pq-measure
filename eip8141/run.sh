#!/usr/bin/env bash
# Needs: forge/cast 1.7.1 on PATH, python3, OpenSSL 3.5+ (only to regenerate cases), go (for the geth cross-check).
set -euo pipefail
cd "$(dirname "$0")"
if [ ! -d lib/forge-std ]; then
  git clone -q https://github.com/glaux-eth/slh-dsa-verifier.git .glaux
  git -C .glaux checkout -q 38548a523a2b5e2565c0a13231352fe3f76e5458
  mkdir -p lib && cp -r .glaux/lib/forge-std lib/forge-std
  cmp .glaux/src/GlauxSlhVerifier.sol src/GlauxSlhVerifier.sol
fi
python3 scripts/gen_cases.py --check
forge test --mt test_proofFrame -vv --gas-limit 18446744073709551615 | grep PROOF > runs/proof_prague.txt
FOUNDRY_CONFIG=$PWD/foundry.osaka.toml forge test --mt test_proofFrame -vv --gas-limit 18446744073709551615 | grep PROOF > runs/proof_osaka.txt
cmp runs/proof_prague.txt runs/proof_osaka.txt && echo "prague == osaka"
if [ ! -x .evm ]; then
  git clone -q https://github.com/ethereum/go-ethereum.git .geth
  git -C .geth checkout -q e75934e8178cf0f1d16b3713b59b6b324eb2e728
  (cd .geth && go build -o ../.evm ./cmd/evm)
fi
python3 scripts/geth_check.py
