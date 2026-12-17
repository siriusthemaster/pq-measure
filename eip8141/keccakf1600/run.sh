#!/bin/sh
# Reproduces C-124 Phase 1 (EIP-8563 conformance) and the permutation counts.
# Needs: git, go 1.25+, python3, OpenSSL 3.5+ with SLH-DSA. Local only.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
WORK=${WORK:-$HERE/work}
BASE=81cf764779adda66adacbe757674d06c05f34894   # ethereum/go-ethereum master, 17 Dec 2026
mkdir -p "$WORK"
if [ ! -d "$WORK/go-ethereum" ]; then
  git clone -q --filter=blob:none https://github.com/ethereum/go-ethereum "$WORK/go-ethereum"
fi
cd "$WORK/go-ethereum"
git checkout -q -B eip8563-local $BASE
git -c user.name=local -c user.email=local@localhost am -q "$HERE/geth/0001-eip8563-keccakf1600.patch"
# 1. conformance tests (every PR 12961 case) on the patched client
(cd core/vm/runtime && EIP8563_RESULTS="$WORK/conformance_results.json" go test -count=1 -run EIP8563 -v . | grep -E '^(--- |ok|FAIL)')
# 2. same cases from the command line through evm run
go build -o "$WORK/evm" ./cmd/evm
for c in 600021 601821 601921; do
  printf '%s: ' $c; "$WORK/evm" run --extraeips 8563 --json --gas 100000 0x$c 2>&1 | grep KECCAKF1600 | sed 's/.*"gasCost":"\([^"]*\)".*/KECCAKF1600 gasCost \1/'
done
# 3. independent Keccak-f cross check of every recorded case
python3 -I "$HERE/crosscheck.py" "$WORK/conformance_results.json"
# 4. permutations per verify on an OpenSSL SHAKE corpus
"$HERE/make_corpus.sh" "$WORK/corpus"
python3 -I "$HERE/slhdsa_shake_count.py" "$WORK/corpus"
python3 -I "$HERE/slhdsa_shake_count.py" --worst
