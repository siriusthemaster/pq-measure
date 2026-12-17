#!/usr/bin/env bash
# C-121: base gas and per-frame gas of EIP-8141 frame transactions, read from
# block receipts on go-ethereum branch hegota-devnet-0 (local dry run, no
# network). Also runs two local what-if edits of one constant each:
# FrameTxIntrinsicGas 9000 (the Eisblume log line) and, on top, a 48 gas per
# byte calldata floor. The edits are local only and reverted at the end.
# Needs: go 1.25+, git. Nothing is signed for or sent to any network.
set -euo pipefail
cd "$(dirname "$0")"
HERE=$PWD
GETH_COMMIT=189a6185d5265d5ee1d0132b29c7cdd86df3cfe2 # hegota-devnet-0 head, 17 Dec 2026
RUNS=$HERE/../runs
if [ ! -d .geth-hegota ]; then
  git clone -q --branch hegota-devnet-0 https://github.com/ethereum/go-ethereum.git .geth-hegota
fi
git -C .geth-hegota fetch -q origin hegota-devnet-0 || true
git -C .geth-hegota checkout -q $GETH_COMMIT
cp core_pqmeasure_basegas_test.go .geth-hegota/core/zz_pqmeasure_basegas_test.go
cd .geth-hegota
export PQM_CASES=$HERE/../cases8141.txt PQM_RUNTIME=$HERE/SlhProofVerifier8141.runtime.hex
run() { # $1 = label
  PQM_OUT=$RUNS/c121_local_receipts_$1.json go test ./core -run TestPQMeasureBaseGas -count=1 -v | grep '^PQM' > $RUNS/c121_local_basegas_$1.txt
}
run base12000
sed -i.bak -E 's/(FrameTxIntrinsicGas +uint64 = )[0-9]+/\19000/' params/protocol_params.go
run base9000
sed -i.bak -E 's/(FrameTxFloorGasPerByte +uint64 = )[0-9]+/\148/' params/protocol_params.go
run base9000_floor48
git checkout -q params/protocol_params.go
rm -f params/protocol_params.go.bak core/zz_pqmeasure_basegas_test.go
echo "geth $(git rev-parse HEAD)"
