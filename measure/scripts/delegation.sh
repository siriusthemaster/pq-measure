#!/usr/bin/env bash
# Measures, on a local anvil only: gas for a fresh one-time EOA (funded by a payment) to set an
# EIP-7702 delegation in a self-sponsored type-4 tx. Throwaway keys. Prints JSON lines.
set -euo pipefail
RPC=$1
[[ "$RPC" =~ ^http://127\.0\.0\.1:[0-9]+$ ]] || { echo "local anvil only" >&2; exit 1; }
DELEGATE=0x00000000000000000000000000000000000c0de1   # stand-in delegate whose code is a single STOP
cast rpc --rpc-url $RPC anvil_setCode $DELEGATE 0x00 >/dev/null
F=0x$(openssl rand -hex 32)
FA=$(cast wallet address --private-key $F)
cast rpc --rpc-url $RPC anvil_setBalance $FA 0x8AC7230489E80000 >/dev/null
S=0x$(openssl rand -hex 32)
SA=$(cast wallet address --private-key $S)
P=$(cast send --rpc-url $RPC --private-key $F $SA --value 0.01ether --json | python3 -c "import sys,json;d=json.load(sys.stdin);d=d.get('data',d) if isinstance(d,dict) else d;d=d.get('receipt',d);g=d['gasUsed'];print(int(g,16) if isinstance(g,str) else g)")
D=$(cast send --rpc-url $RPC --private-key $S $SA --auth $DELEGATE --json < <(echo y) 2>/dev/null | python3 -c "import sys,json;d=json.load(sys.stdin);d=d.get('data',d) if isinstance(d,dict) else d;d=d.get('receipt',d);g=d['gasUsed'];print(int(g,16) if isinstance(g,str) else g)")
CODE=$(cast code --rpc-url $RPC $SA)
echo "{\"chainId\":$(cast chain-id --rpc-url $RPC),\"fund_fresh_eoa\":$P,\"self_sponsored_7702_delegation\":$D,\"code\":\"$CODE\"}"
