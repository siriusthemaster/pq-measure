"""Cross-check with go-ethereum `evm run` (pinned build at ./.evm): for every valid case the call succeeds
at g and fails at g - 1, with g equal to the revm boundary in runs/revm_<set>.txt; every reject case
fails, and its execution gas is recorded. Writes runs/geth_<set>.txt and runs/rejects_<set>.txt.
Usage: python3 scripts/geth_check.py SET CONTRACT CAP [FORK]
FORK prague (default): --prestate geth_prague_genesis.json, no per-transaction gas cap.
FORK latest: geth's built-in dev config (Osaka and later), which caps execution at 2^24 gas (EIP-7825);
only valid for sets whose verify gas is below the cap. Output file gets the suffix _latest."""
import json, re, subprocess, sys, os
name, contract, cap = sys.argv[1], sys.argv[2], int(sys.argv[3])
fork = sys.argv[4] if len(sys.argv) > 4 else "prague"
pre = ["--prestate", ".genesis.json"] if fork == "prague" else []
genesis = json.load(open("geth_prague_genesis.json"))
suffix = "" if fork == "prague" else "_" + fork
here = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
os.chdir(here)
rt = json.load(open(f"out/{contract}.sol/{contract}.json"))["deployedBytecode"]["object"]
open(".runtime.hex", "w").write(rt)
tag = {"SHA2-192s": "SLH192S", "SHAKE-128s": "SLHSHAKE128S", "SHAKE-192s": "SLHSHAKE192S"}[name]
rev = {}
for l in open(f"runs/revm_{name}.txt"):
    p = l.split()
    if p[0] == tag and len(p) > 3 and p[2] == "1":
        rev[p[1]] = int(p[3])

def run(g):
    # with --prestate, evm run takes the gas from the genesis gasLimit (cmd/evm/runner.go), not from --gas
    genesis["gasLimit"] = hex(g)
    json.dump(genesis, open(".genesis.json", "w"))
    o = subprocess.run(["./.evm", "run", *pre, "--codefile", ".runtime.hex", "--inputfile", ".case.hex", "--gas", str(g), "--statdump"],
                       capture_output=True, text=True)
    o = o.stdout + o.stderr
    return "error" not in o, int(re.search(r"EVM gas used:\s+(\d+)", o).group(1))

lines, rej = [], []
for l in open(f"cases_{name}.txt"):
    cid, exp, cd = l.split()
    open(".case.hex", "w").write(cd)
    ok, used = run(cap)
    assert ok == (exp == "1"), (cid, ok)
    if ok:
        assert run(used)[0] and not run(used - 1)[0], cid
        assert rev[cid] == used, (cid, rev[cid], used)
        lines.append(f"{cid} 1 {used}")
    else:
        lines.append(f"{cid} 0 reject_exec_gas {used}")
        rej.append(used)
open(f"runs/geth_{name}{suffix}.txt", "w").write("\n".join(lines) + "\n")
print(f"{name} ({fork}): geth evm agrees with revm on {len(rev)} valid boundaries; {len(rej)} rejects, exec gas {min(rej)} to {max(rej)}")
