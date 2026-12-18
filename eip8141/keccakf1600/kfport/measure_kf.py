"""Measures verify gas of the C-123 SHAKE baseline and its KECCAKF1600 port on the
patched go-ethereum `evm run --extraeips 8563` (geth-c124, patch ../geth/), Prague genesis
of C-123 (eip8141/slh192s/geth_prague_genesis.json), same calldata cases (cases_<set>.txt).

For every valid case: run at CAP, take gas used g, then check success at g and failure at
g - 1 (exact boundary). Records the KECCAKF1600 count the client reports per run.
Rejects: must fail on both. Writes runs/kf_<set>.txt.
Usage: python3 measure_kf.py EVM SET [CAP]
"""
import json, os, re, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
SLH = os.path.join(HERE, "..", "..", "slh192s")
evm, name = sys.argv[1], sys.argv[2]
cap = int(sys.argv[3]) if len(sys.argv) > 3 else 300_000_000
n = {"SHAKE-128s": 128, "SHAKE-192s": 192}[name]
codes = {
    "base": os.path.join(SLH, "runs", f"SlhDsaShake{n}sVerifier.runtime.hex"),
    "kf": os.path.join(HERE, "runs", f"SlhDsaShake{n}sVerifierKF.runtime.hex"),
}
genesis = json.load(open(os.path.join(SLH, "geth_prague_genesis.json")))
tmp = tempfile.mkdtemp()
gpath, cpath = os.path.join(tmp, "genesis.json"), os.path.join(tmp, "case.hex")

def run(code, g):
    genesis["gasLimit"] = hex(g)  # with --prestate, evm run takes the gas from the genesis gasLimit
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
    row = [cid, exp]
    for side in ("base", "kf"):
        ok, used, perms = run(codes[side], cap)
        assert ok == (exp == "1"), (cid, side, ok)
        if ok:
            ok1, u1, _ = run(codes[side], used)
            ok0, _, _ = run(codes[side], used - 1)
            assert ok1 and u1 == used and not ok0, (cid, side)
        row += [side, str(used), str(perms)]
    out.append(" ".join(row))
    print(out[-1], flush=True)
os.makedirs(os.path.join(HERE, "runs"), exist_ok=True)
open(os.path.join(HERE, "runs", f"kf_{name}.txt"), "w").write("\n".join(out) + "\n")
