#!/bin/sh
# C-150: SLH-DSA-SHAKE-128-24 (NIST SP 800-230 ipd) verify gas, Keccak-f[1600] in EVM code against KECCAKF1600.
# Needs: python3, solc 0.8.28 (SOLC=path; default the Foundry svm copy), and the patched evm (EVM=path;
# default ../../work/evm, built by ../../run.sh from geth/0001-eip8563-keccakf1600.patch). Local only:
# no network, no keys, nothing signed. About 15 s on a loaded laptop.
set -eu
cd "$(dirname "$0")"
EVM=${EVM:-../../work/evm}
SOLC=${SOLC:-"$HOME/Library/Application Support/svm/0.8.28/solc-0.8.28"}
[ -x "$SOLC" ] || SOLC="$HOME/.svm/0.8.28/solc-0.8.28"
python3 -I gen_128_24.py --check
python3 -I make_cases.py --check
python3 -I measure.py "$EVM" "$SOLC" >/dev/null
python3 -I check_128s.py "$EVM" "$SOLC"
python3 -I summarize.py >/dev/null
git diff --exit-code -- runs && echo "runs/ reproduced"
