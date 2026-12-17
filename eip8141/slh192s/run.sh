#!/usr/bin/env bash
# Reproduces every number in README.md. Needs: forge 1.10.1, python3, go (for the geth cross-check),
# OpenSSL 3.5+ (only for the corpus --check, which re-signs every case and re-verifies it).
# Local execution only: nothing here signs or sends a transaction on any network.
set -euo pipefail
cd "$(dirname "$0")"
if [ ! -d lib/forge-std ]; then
  git clone -q https://github.com/glaux-eth/slh-dsa-verifier.git .glaux
  git -C .glaux checkout -q 38548a523a2b5e2565c0a13231352fe3f76e5458
  mkdir -p lib && cp -r .glaux/lib/forge-std lib/forge-std
fi
python3 scripts/keccak_tables.py
python3 scripts/gen_verifier.py --check
python3 scripts/gen_shake.py --check
for s in SHA2-192s SHAKE-128s SHAKE-192s; do python3 scripts/gen_cases.py "$s" --check; done
python3 scripts/gen_sha512_kat.py && python3 scripts/gen_shake_kat.py && git diff --exit-code -- sha512_kat.txt shake256_kat.txt
forge test --mt '_kat' -vv | grep -E 'KAT ok|PASS|FAIL'
forge test --mt test_unit_costs -vv | grep '^  UNIT' | sed 's/^  //' > runs/unit_costs.txt
G=18446744073709551615
forge test --mt test_sha2_192s -vv --gas-limit $G | grep '^  SLH192S' | sed 's/^  //' > runs/revm_SHA2-192s.txt
FOUNDRY_CONFIG=$PWD/foundry.osaka.toml forge test --mt test_sha2_192s -vv --gas-limit $G | grep '^  SLH192S' | sed 's/^  //' > runs/revm_osaka_SHA2-192s.txt
cmp <(awk '$3=="1"{print $2,$4}' runs/revm_SHA2-192s.txt) <(awk '$3=="1"{print $2,$4}' runs/revm_osaka_SHA2-192s.txt) && echo 'SHA2-192s boundaries: prague == osaka'
forge test --mt test_shake_128s -vv --gas-limit $G | grep '^  SLHSHAKE128S' | sed 's/^  //' > runs/revm_SHAKE-128s.txt
forge test --mt test_shake_192s -vv --gas-limit $G | grep '^  SLHSHAKE192S' | sed 's/^  //' > runs/revm_SHAKE-192s.txt
if [ ! -x .evm ]; then
  git init -q .geth && git -C .geth remote add origin https://github.com/ethereum/go-ethereum.git
  git -C .geth fetch -q --depth 1 origin e75934e8178cf0f1d16b3713b59b6b324eb2e728 && git -C .geth checkout -q FETCH_HEAD
  (cd .geth && go build -o ../.evm ./cmd/evm)
fi
python3 scripts/geth_check.py SHA2-192s SlhDsaSha2_192sVerifier 60000000
python3 scripts/geth_check.py SHA2-192s SlhDsaSha2_192sVerifier 16777216 latest
python3 scripts/geth_check.py SHAKE-128s SlhDsaShake128sVerifier 300000000
python3 scripts/geth_check.py SHAKE-192s SlhDsaShake192sVerifier 300000000
python3 scripts/count_hashes.py SHA2-192s SHAKE-128s SHAKE-192s
python3 scripts/summarize.py
for c in SlhDsaSha2_192sVerifier SlhDsaShake128sVerifier SlhDsaShake192sVerifier; do python3 -c "import json,hashlib,sys;o=json.load(open(f\"out/{sys.argv[1]}.sol/{sys.argv[1]}.json\"))[\"deployedBytecode\"][\"object\"].removeprefix(\"0x\");open(f\"runs/{sys.argv[1]}.runtime.hex\",\"w\").write(\"0x\"+o+\"\n\");print(sys.argv[1],len(o)//2,\"bytes sha256\",hashlib.sha256(bytes.fromhex(o)).hexdigest())" $c; done | tee runs/runtime_hashes.txt
