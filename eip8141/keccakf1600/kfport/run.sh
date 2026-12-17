#!/bin/sh
# Phase 2: KECCAKF1600 port of the C-123 SHAKE verifiers and its gas against the C-123 baseline.
# Needs forge 1.10.1 (solc 0.8.28), python3, and the patched evm from ../run.sh (EVM=path, default ../work/evm).
set -eu
cd "$(dirname "$0")"
EVM=${EVM:-../work/evm}
python3 -I gen_kf.py --check
forge build
python3 -I patch_kf.py
python3 -I measure_kf.py "$EVM" SHAKE-128s >/dev/null
python3 -I measure_kf.py "$EVM" SHAKE-192s >/dev/null
python3 -I summarize_kf.py | tee runs/summary_kf.txt
