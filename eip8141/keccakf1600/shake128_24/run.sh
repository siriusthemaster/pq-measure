#!/bin/sh
# C-143: SLH-DSA-SHAKE-128-24 (NIST SP 800-230 ipd) Keccak-f[1600] permutations per verify, C-124 counter.
# Fast path (seconds): counts on the committed NIST ACVP vectors and the committed pycryptodome corpus.
# SIGN=1 also re-signs the corpus with pycryptodome 4.8.0 (PYTHON must have it) and compares byte for byte;
# each key generation and signature rebuilds a 2^22-leaf tree (minutes each, about an hour in all under load).
# Local only. Signs nothing on any network.
set -eu
cd "$(dirname "$0")"
python3 -I acvp_128_24.py --check
python3 -I ../slhdsa_shake_count.py corpus
git diff --exit-code -- corpus/perm_counts.json && echo "corpus/perm_counts.json reproduced"
if [ "${SIGN:-0}" = 1 ]; then
  PY=${PYTHON:-python3}
  $PY -I acvp_pycryptodome.py
  rm -rf ../work/c143-resign
  $PY -I make_corpus_128_24.py ../work/c143-resign 1 4 4
  for f in corpus/SLH-DSA-SHAKE-128-24/*; do cmp "$f" "../work/c143-resign/SLH-DSA-SHAKE-128-24/$(basename "$f")"; done
  echo "pycryptodome corpus reproduced byte for byte"
fi
