#!/bin/sh
# C-152 and C-155: SLH-DSA-SHA2-128-24 (NIST SP 800-230 ipd) verify gas on the SHA-256 precompile path,
# straight builds (C-152) and tuned builds (C-155).
# Needs: python3, solc 0.8.28 (SOLC=path; default the Foundry svm copy) and a go-ethereum evm (EVM=path; any
# Prague evm, default the C-124 build ../../keccakf1600/work/evm; no extra EIP is enabled). Local only:
# no network, no keys, nothing signed. About a minute on a loaded laptop (opcode traces on every case).
# SIGN=1 first re-runs the pycryptodome 4.8.0 ACVP cross check and re-signs the corpus (PYTHON must have
# pycryptodome 4.8.0; about 1 to 2 minutes per tree build, 6 builds) and compares it byte for byte.
set -eu
cd "$(dirname "$0")"
EVM=${EVM:-../../keccakf1600/work/evm}
SOLC=${SOLC:-"$HOME/Library/Application Support/svm/0.8.28/solc-0.8.28"}
[ -x "$SOLC" ] || SOLC="$HOME/.svm/0.8.28/solc-0.8.28"
if [ "${SIGN:-0}" = 1 ]; then
  PY=${PYTHON:-python3}
  $PY -I ../acvp_pycryptodome.py
  T=$(mktemp -d)
  $PY -I ../make_corpus.py "$T" 1 4 4
  for f in ../corpus/SLH-DSA-SHA2-128-24/*; do cmp "$f" "$T/SLH-DSA-SHA2-128-24/$(basename "$f")"; done
  echo "pycryptodome corpus reproduced byte for byte"
fi
python3 -I ../acvp_sha2_128_24.py --check
python3 -I count_corpus.py
git diff --exit-code -- ../corpus/sha256_counts.json
python3 -I gen_sha2.py --check
python3 -I gen_sha2_tuned.py --check
python3 -I make_cases.py --check
python3 -I measure.py "$EVM" "$SOLC" >/dev/null
python3 -I check_128s.py "$EVM" "$SOLC"
python3 -I summarize.py >/dev/null
git diff --exit-code -- runs && echo "runs/ reproduced"
