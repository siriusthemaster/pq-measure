#!/usr/bin/env bash
# C-126 on hegota-devnet-1 (expected 21 Dec 2026). Not run yet.
# Devnet keys only. The tool refuses any chain id other than 1337,
# 705632405 (hegota-devnet-0) and HEGOTA_DEVNET1_CHAIN_ID, and always
# refuses public networks (mainnet, Sepolia, Holesky, Hoodi, L2s).
#
# Required environment:
#   RPC_URL                  devnet-1 execution RPC
#   HEGOTA_DEVNET1_CHAIN_ID  chain id from the devnet-1 config (checked against eth_chainId)
#   KEYFILE                  devnet funder key file with PRIVATE_KEY=0x... (read, never printed)
#   EXPECT_FUNDER            address that key must hold
# Optional:
#   GETH_REF                 client commit to build the tool against (default: the run.sh pin);
#                            set it to the devnet-1 geth branch head once published
#   INDEX                    run index (fresh stealth addresses and recipient), default 0
#   VARIANTS                 default v1,v2,v3
set -euo pipefail
cd "$(dirname "$0")"
HERE=$PWD
: "${RPC_URL:?}" "${HEGOTA_DEVNET1_CHAIN_ID:?}" "${KEYFILE:?}" "${EXPECT_FUNDER:?}"
GETH_REF=${GETH_REF:-189a6185d5265d5ee1d0132b29c7cdd86df3cfe2}
if [ ! -d .geth-hegota ]; then
  git clone -q --filter=blob:none https://github.com/ethereum/go-ethereum.git .geth-hegota
fi
git -C .geth-hegota fetch -q origin "$GETH_REF" || git -C .geth-hegota fetch -q origin
git -C .geth-hegota checkout -q "$GETH_REF"
mkdir -p .geth-hegota/cmd/pqmsweep .bin
cp sweepdemo/main.go .geth-hegota/cmd/pqmsweep/main.go
(cd .geth-hegota && go build -o $HERE/.bin/pqmsweep ./cmd/pqmsweep)
OUT=runs/devnet1_$(date -u +%Y%m%dT%H%M%SZ).jsonl
export HEGOTA_DEVNET1_CHAIN_ID
.bin/pqmsweep -mode run -rpc "$RPC_URL" -expect-chain-id "$HEGOTA_DEVNET1_CHAIN_ID" \
  -fund keyfile -keyfile "$KEYFILE" -expect-funder "$EXPECT_FUNDER" \
  -index "${INDEX:-0}" -variants "${VARIANTS:-v1,v2,v3}" -out "$OUT" > /dev/null
echo "client $(git -C .geth-hegota rev-parse HEAD)" >> "$OUT.meta"
grep '"kind":"\(tx\|check\)"' "$OUT" | sed -E 's/.*"check":"([^"]*)".*"pass":(true|false).*/\2  \1/; s/.*"hash":"(0x[0-9a-f]+)".*"variant":"(v[0-9])".*/\2 tx \1/'
grep '"kind":"result"' "$OUT"
