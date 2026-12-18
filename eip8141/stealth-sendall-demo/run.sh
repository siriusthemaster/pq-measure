#!/usr/bin/env bash
# C-126 local dry run: sweep ERC-5564 stealth addresses in one EIP-8141 frame
# transaction each, on a local geth --dev chain (chain id 1337, Bogota active
# from genesis) built from the pinned go-ethereum hegota-devnet-0 commit.
# Needs: go 1.25+, git, curl. Sends nothing to any public network.
set -euo pipefail
cd "$(dirname "$0")"
HERE=$PWD
GETH_COMMIT=189a6185d5265d5ee1d0132b29c7cdd86df3cfe2 # ethereum/go-ethereum hegota-devnet-0, 17 Dec 2026
PORT=${PORT:-18545}
if [ ! -d .geth-hegota ]; then
  git clone -q --filter=blob:none --branch hegota-devnet-0 https://github.com/ethereum/go-ethereum.git .geth-hegota
fi
git -C .geth-hegota fetch -q origin hegota-devnet-0 || true
git -C .geth-hegota checkout -q $GETH_COMMIT
mkdir -p .geth-hegota/cmd/pqmsweep .bin
cp sweepdemo/main.go .geth-hegota/cmd/pqmsweep/main.go
(cd .geth-hegota && go build -o $HERE/.bin/geth ./cmd/geth && go build -o $HERE/.bin/pqmsweep ./cmd/pqmsweep)
# 1. Offline derivation (fixed public seeds).
.bin/pqmsweep -mode derive > runs/derive_offline.jsonl
# 2. Fresh local dev chain.
rm -rf .devdata
.bin/geth --dev --dev.period 1 --datadir .devdata --http --http.addr 127.0.0.1 --http.port $PORT \
  --http.api eth,net,web3,debug --nodiscover --ipcdisable > .geth.log 2>&1 &
GETH_PID=$!
trap 'kill $GETH_PID 2>/dev/null || true' EXIT
for _ in $(seq 1 30); do
  curl -s -X POST -H 'content-type: application/json' --data '{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]}' http://127.0.0.1:$PORT >/dev/null && break
  sleep 1
done
grep -m1 'Bogota:' .geth.log
# 3. The three variants, label local. Written to a fresh file first and compared with the committed
#    log (block hash and timestamp follow the wall clock; every other field must be equal). The committed
#    log is kept, so the tree stays clean; UPDATE_LOG=1 replaces it with the fresh run instead.
OUT=runs/local_dryrun.fresh.jsonl
rm -f $OUT
.bin/pqmsweep -mode run -rpc http://127.0.0.1:$PORT -expect-chain-id 1337 -fund dev -index 0 -out $OUT > /dev/null
grep '"kind":"check"' $OUT | sed -E 's/.*"check":"([^"]*)".*"pass":(true|false).*/\2  \1/'
grep '"kind":"result"' $OUT
if [ "${UPDATE_LOG:-0}" = 1 ]; then
  mv $OUT runs/local_dryrun.jsonl
else
  python3 -I repro_check.py $OUT
  rm $OUT
fi
# 4. Chain id guard: a wrong expected id and a public network id are refused before anything is sent.
for id in 705632405 1; do
  if .bin/pqmsweep -mode run -rpc http://127.0.0.1:$PORT -expect-chain-id $id -fund dev 2>&1 | tail -1; then
    echo "guard did not refuse $id"; exit 1
  fi
done 2>&1 | tee runs/local_guard.txt
