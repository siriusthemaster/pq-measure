#!/usr/bin/env bash
# EIP-8141 checks of the SLH-DSA-SHA2-128s proof frame on a real 8141 client:
# go-ethereum branch hegota-devnet-0 (the geth build of hegota-devnet-0).
# Needs: go 1.25+, git, python3, curl. Nothing is signed for or sent to mainnet.
set -euo pipefail
cd "$(dirname "$0")"
HERE=$PWD
GETH_COMMIT=8baec94eeeb3e0052f663eb385aa48f63c408c01
CASES=$HERE/../cases8141.txt
RUNTIME=$HERE/SlhProofVerifier8141.runtime.hex
if [ ! -d .geth-hegota ]; then
  git clone -q --branch hegota-devnet-0 https://github.com/ethereum/go-ethereum.git .geth-hegota
fi
git -C .geth-hegota checkout -q $GETH_COMMIT
cp core_pqmeasure_slh_test.go .geth-hegota/core/zz_pqmeasure_slh_test.go
cp framepool_pqmeasure_slh_test.go .geth-hegota/core/txpool/framepool/zz_pqmeasure_slh_test.go
cd .geth-hegota
export PQM_CASES=$CASES PQM_RUNTIME=$RUNTIME
# 1. Consensus: apply the frame tx as a block would, proof frame limit 100k, 300k, 1M, then the exact minimum.
go test ./core -run TestPQMeasureSlhProofFrame -count=1 -v | grep '^PQM' > $HERE/../runs/hegota_geth_consensus.txt
# 2. Public mempool admission (framepool.Add) with MAX_VERIFY_GAS 100k (as shipped), 300k and 2M (local edits).
for cap in 100_000 300_000 2_000_000; do
  sed -i -E "s/(MaxVerifyGas +uint64 = )[0-9_]+/\1$cap/" core/txpool/framepool/prefix.go
  go test ./core/txpool/framepool -run TestPQMeasureSlhAdmission -count=1 -v | grep '^PQM' > $HERE/../runs/hegota_geth_pool_cap$cap.txt
done
git checkout -q core/txpool/framepool/prefix.go
cd $HERE
# 3. Live devnet (public RPC, load-balanced across EL clients; client printed): verifier gas through eth_call with a state override. Read-only.
python3 devnet_meter.py > ../runs/hegota_devnet_rpc_meter.txt
