#!/bin/sh
# C-157: the C-155 tuning steps applied to the tuned SHAKE KECCAKF1600 body; SHAKE-128-24, SHAKE-128s, SHAKE-192s.
# Needs: python3, solc 0.8.28 (SOLC=path; default the Foundry svm copy), and the C-124 patched evm (EVM=path;
# default ../work/evm, built by ../run.sh). Local only: no network, no keys, nothing signed. About 15 s.
set -eu
cd "$(dirname "$0")"
EVM=${EVM:-../work/evm}
SOLC=${SOLC:-"$HOME/Library/Application Support/svm/0.8.28/solc-0.8.28"}
[ -x "$SOLC" ] || SOLC="$HOME/.svm/0.8.28/solc-0.8.28"
python3 -I gen_unrolled.py --check
python3 -I measure_unrolled.py "$EVM" "$SOLC" >/dev/null
cmp runs/gas.SHAKE-128-24.tuned_noopt.txt ../shake128_24/evm/runs/gas.tuned_noopt.txt
cmp runs/gas.SHAKE-128-24.tuned_opt200.txt ../shake128_24/evm/runs/gas.tuned_opt200.txt
python3 -I summarize.py >/dev/null
git diff --exit-code -- runs && echo "runs/ reproduced"
