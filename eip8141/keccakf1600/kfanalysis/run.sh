#!/bin/sh
# C-132: KECCAKF1600 SHAKE verifiers, 60 x permutations plus remaining overhead, optimizer and
# tuned sponge builds, gas profile, comparison with SHA2-128s, single-state vs batched model.
# Needs: python3, solc 0.8.28 (SOLC=path; default: the Foundry svm copy), and the patched evm
# built by ../run.sh (EVM=path; default ../work/evm). Local only, no network, no keys.
set -eu
cd "$(dirname "$0")"
EVM=${EVM:-../work/evm}
SOLC=${SOLC:-"$HOME/Library/Application Support/svm/0.8.28/solc-0.8.28"}
[ -x "$SOLC" ] || SOLC="$HOME/.svm/0.8.28/solc-0.8.28"
python3 -I gen_yul.py --check
python3 -I build_yul.py "$SOLC"
for s in SHAKE-128s SHAKE-192s; do
  for v in noopt opt200 tuned_noopt tuned_opt200; do
    python3 -I measure_build.py "$EVM" $s $v >/dev/null
    python3 -I profile_kf.py "$EVM" "$SOLC" $s $v >/dev/null
  done
  python3 -I batch_depth.py $s >/dev/null
done
python3 -I batch_model.py >/dev/null
python3 -I summarize.py
