#!/usr/bin/env bash
# Runs scripts/measure.ts on (1) an anvil fork of Ethereum mainnet and (2) a local chain with
# Sepolia rules (chain id 11155111, Glamsterdam) and the canonical runtime bytecode.
# Nothing is broadcast to any public network. Output: runs/fork-mainnet.json, runs/local-sepolia-rules.json
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="${HOME}/.foundry/bin:${PATH}"
MAINNET_RPC=${MAINNET_RPC:-https://ethereum-rpc.publicnode.com}
P1=${P1:-8611}; P2=${P2:-8612}
mkdir -p runs
anvil --port "$P1" --silent --fork-url "$MAINNET_RPC" & A1=$!
anvil --port "$P2" --silent --chain-id 11155111 & A2=$!
trap 'kill $A1 $A2 2>/dev/null || true' EXIT
for p in $P1 $P2; do
  for i in $(seq 1 100); do
    cast chain-id --rpc-url "http://127.0.0.1:$p" >/dev/null 2>&1 && break
    sleep 0.2
  done
done
B=contracts
cast rpc --rpc-url "http://127.0.0.1:$P2" anvil_setCode 0x55649E01B5Df198D18D95b5cc5051630cfD45564 "$(cat "$B/announcer.sepolia.runtime.hex")" >/dev/null
cast rpc --rpc-url "http://127.0.0.1:$P2" anvil_setCode 0x6538E6bf4B0eBd30A8Ea093027Ac2422ce5d6538 "$(cat "$B/registry.sepolia.runtime.hex")" >/dev/null
echo "fork block $(cast block-number --rpc-url http://127.0.0.1:$P1), fork chain $(cast chain-id --rpc-url http://127.0.0.1:$P1)" >&2
RPC_URL=http://127.0.0.1:$P1 node scripts/measure.ts > runs/fork-mainnet.json
RPC_URL=http://127.0.0.1:$P2 node scripts/measure.ts > runs/local-sepolia-rules.json
echo done >&2
