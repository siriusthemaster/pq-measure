"""Measures verify gas of one runtime build on the patched go-ethereum `evm run --extraeips 8563`
(C-124 patch ../geth/), C-123 Prague genesis, C-123 cases (cases_<set>.txt, 32 valid, 10 invalid).

Same method as ../kfport/measure_kf.py: for every valid case run at CAP, take gas used g, check
success at g and failure at g - 1 (exact boundary); record the client's KECCAKF1600 counter.
Invalid cases must fail. Writes runs/gas_<set>.<variant>.txt: case expected gas permutations.
Usage: python3 measure_build.py EVM SET VARIANT [CAP]
"""
import json, os, re, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
SLH = os.path.join(HERE, "..", "..", "slh192s")
evm, name, variant = sys.argv[1], sys.argv[2], sys.argv[3]
cap = int(sys.argv[4]) if len(sys.argv) > 4 else 30_000_000
n = {"SHAKE-128s": 128, "SHAKE-192s": 192}[name]
code = os.path.join(HERE, "runs", f"SlhDsaShake{n}sVerifierKF.{variant}.runtime.hex")
genesis = json.load(open(os.path.join(SLH, "geth_prague_genesis.json")))
tmp = tempfile.mkdtemp()
gpath, cpath = os.path.join(tmp, "genesis.json"), os.path.join(tmp, "case.hex")

def run(g):
    genesis["gasLimit"] = hex(g)
    json.dump(genesis, open(gpath, "w"))
    o = subprocess.run([evm, "run", "--extraeips", "8563", "--prestate", gpath, "--codefile", code,
                        "--inputfile", cpath, "--gas", str(g), "--statdump"], capture_output=True, text=True)
    o = o.stdout + o.stderr
    m = re.search(r"KECCAKF1600 calls: (\d+)", o)
    return "error" not in o, int(re.search(r"EVM gas used:\s+(\d+)", o).group(1)), int(m.group(1)) if m else 0

out = []
for line in open(os.path.join(SLH, f"cases_{name}.txt")):
    cid, exp, cd = line.split()
    open(cpath, "w").write(cd)
    ok, used, perms = run(cap)
    assert ok == (exp == "1"), (cid, ok)
    if ok:
        ok1, u1, p1 = run(used)
        ok0, _, _ = run(used - 1)
        assert ok1 and u1 == used and p1 == perms and not ok0, cid
    out.append(f"{cid} {exp} {used} {perms}")
    print(out[-1], flush=True)
open(os.path.join(HERE, "runs", f"gas_{name}.{variant}.txt"), "w").write("\n".join(out) + "\n")
