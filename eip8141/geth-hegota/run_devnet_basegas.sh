#!/usr/bin/env bash
# C-121: base gas cases on a live hegota devnet. Prepared for hegota-devnet-1
# (planned 21 Dec 2026); the same script ran the hegota-devnet-0 sends.
#
# Required env:
#   RPC_URL          devnet RPC
#   EXPECT_CHAIN_ID  the devnet's chain id; the script stops unless eth_chainId equals it
#   KEYFILE          devnet operator key file (0x<hex>), never printed
#   OPERATOR_ADDR    address of that key (checked against the key)
#   SINK             an existing EOA without code on that devnet (transfer target)
# Optional env:
#   GETH_BRANCH      go-ethereum branch the devnet runs (default hegota-devnet-1)
#   GETH_COMMIT      pin inside that branch (default: branch head, printed)
#   FUNDER_KEYFILE, FUNDER_ADDR, FUND_WEI  one funding transfer (at most 0.05 ETH, checked)
#   ALLOW_DEVNET0=1  needed to run against hegota-devnet-0 (chain id 705632405)
#   FEECAP, TIP      wei per gas (default 2 gwei, 1 gwei)
# Devnet keys only. Never mainnet. Nothing here deploys outside the devnet.
set -euo pipefail
cd "$(dirname "$0")"
HERE=$PWD
: "${RPC_URL:?}" "${EXPECT_CHAIN_ID:?}" "${KEYFILE:?}" "${OPERATOR_ADDR:?}" "${SINK:?}"
case "$EXPECT_CHAIN_ID" in
  1|10|56|137|8453|42161|11155111|17000|560048|84532) echo "refusing chain id $EXPECT_CHAIN_ID: devnet only"; exit 1;;
  705632405) [ "${ALLOW_DEVNET0:-}" = 1 ] || { echo "chain id 705632405 is hegota-devnet-0; set ALLOW_DEVNET0=1 to run there"; exit 1; };;
esac
rpc() { curl -s -m 30 -X POST -H 'content-type: application/json' --data "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$1\",\"params\":$2}" "$RPC_URL" | python3 -c 'import json,sys; print(json.load(sys.stdin)["result"])'; }
GOT=$(python3 -c "print(int('$(rpc eth_chainId '[]')',16))")
if [ "$GOT" != "$EXPECT_CHAIN_ID" ]; then echo "chain id guard: rpc says $GOT, expected $EXPECT_CHAIN_ID"; exit 1; fi
echo "rpc chain id $GOT, client $(rpc web3_clientVersion '[]')"
NONCE=$(python3 -c "print(int('$(rpc eth_getTransactionCount "[\"$OPERATOR_ADDR\",\"pending\"]")',16))")
FUND_ENV=()
if [ -n "${FUNDER_KEYFILE:-}" ]; then
  FL=$(python3 -c "print(int('$(rpc eth_getTransactionCount "[\"$FUNDER_ADDR\",\"latest\"]")',16))")
  FP=$(python3 -c "print(int('$(rpc eth_getTransactionCount "[\"$FUNDER_ADDR\",\"pending\"]")',16))")
  if [ "$FL" != "$FP" ]; then echo "funder has pending transactions ($FL latest, $FP pending); stop"; exit 1; fi
  FUND_ENV=(PQM_FUNDER_KEYFILE="$FUNDER_KEYFILE" PQM_FUNDER_ADDR="$FUNDER_ADDR" PQM_FUNDER_NONCE="$FL" PQM_FUND_WEI="${FUND_WEI:?}")
fi
BRANCH=${GETH_BRANCH:-hegota-devnet-1}
DIR=.geth-$BRANCH
[ -d "$DIR" ] || git clone -q --branch "$BRANCH" https://github.com/ethereum/go-ethereum.git "$DIR"
git -C "$DIR" fetch -q origin "$BRANCH"
git -C "$DIR" checkout -q "${GETH_COMMIT:-origin/$BRANCH}"
echo "geth $BRANCH $(git -C "$DIR" rev-parse HEAD)"
cp core_pqmeasure_basegas_test.go "$DIR/core/zz_pqmeasure_basegas_test.go"
cp core_pqmeasure_basegas_devnet_test.go "$DIR/core/zz_pqmeasure_basegas_devnet_test.go"
TAG=chain$EXPECT_CHAIN_ID
TXS=$(mktemp)
(cd "$DIR" && env ${FUND_ENV[@]+"${FUND_ENV[@]}"} PQM_CHAIN_ID="$EXPECT_CHAIN_ID" PQM_KEYFILE="$KEYFILE" PQM_EXPECT_ADDR="$OPERATOR_ADDR" \
  PQM_NONCE="$NONCE" PQM_SINK="$SINK" PQM_FEECAP="${FEECAP:-2000000000}" PQM_TIP="${TIP:-1000000000}" PQM_OUT="$TXS" \
  go test ./core -run TestPQMeasureBaseGasDevnetTxs -count=1 -v | grep '^PQM')
# Local receipts from the same branch first (dry run), then the sends.
(cd "$DIR" && PQM_CASES=$HERE/../cases8141.txt PQM_RUNTIME=$HERE/SlhProofVerifier8141.runtime.hex PQM_OUT=$HERE/../runs/c121_local_receipts_$BRANCH.json \
  go test ./core -run TestPQMeasureBaseGas$ -count=1 -v | grep '^PQM' > "$HERE/../runs/c121_local_basegas_$BRANCH.txt")
cut -d' ' -f1-6 "$TXS" > "$HERE/../runs/c121_${TAG}_txs.txt"
RPC_URL="$RPC_URL" EXPECT_CHAIN_ID="$EXPECT_CHAIN_ID" python3 devnet_send_basegas.py "$TXS" "$HERE/../runs/c121_${TAG}_sendlog.json"
rm -f "$TXS" "$DIR/core/zz_pqmeasure_basegas_test.go" "$DIR/core/zz_pqmeasure_basegas_devnet_test.go"
