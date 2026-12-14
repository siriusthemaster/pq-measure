"""Cross-check with go-ethereum evm: same boundary (succeeds at g, fails at g - 1) and same rejection cost as revm."""
import json, re, subprocess
rt = json.load(open("out/SlhProofVerifier8141.sol/SlhProofVerifier8141.json"))["deployedBytecode"]["object"]
open(".runtime.hex", "w").write(rt)
rev = {l.split()[1]: l.split() for l in open("runs/proof_prague.txt")}
def run(g):
    o = subprocess.run(["./.evm", "run", "--codefile", ".runtime.hex", "--inputfile", ".case.hex", "--gas", str(g), "--statdump"], capture_output=True, text=True)
    o = o.stdout + o.stderr
    return "error" not in o, int(re.search(r"EVM gas used:\s+(\d+)", o).group(1))
lines = []
for l in open("cases8141.txt"):
    cid, exp, cd = l.split()
    open(".case.hex", "w").write(cd)
    ok, used = run(5_000_000)
    assert ok == (exp == "1"), cid
    if ok:
        assert run(used)[0] and not run(used - 1)[0], cid
        assert int(rev[cid][3]) == used, cid
    else:
        assert int(rev[cid][4]) == used, cid
    lines.append(f"{cid} {exp} {used}")
open("runs/proof_geth.txt", "w").write("\n".join(lines) + "\n")
print("geth evm agrees with revm on", len(lines), "cases")
