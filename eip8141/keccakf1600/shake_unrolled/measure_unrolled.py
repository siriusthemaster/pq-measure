"""Measures the C-157 builds on the C-124 patched go-ethereum `evm run --extraeips 8563 --statdump`.

Sets and corpora (unchanged, converted only in layout):
  SHAKE-128-24  ../shake128_24/evm/cases_128_24.txt (C-150: 62 cases, reference permutations from C-143)
  SHAKE-128s    eip8141/slh192s/cases_SHAKE-128s.txt (C-123: 42 cases), key || msg || sig converted to
  SHAKE-192s    eip8141/slh192s/cases_SHAKE-192s.txt   key || sig || 0x00 || msg as in C-150 check_128s.py;
                reference permutations from eip8141/slh192s/runs/hash_counts.txt (equal to the C-124 counter)
Variants per set: tuned_noopt / tuned_opt200 (C-150 body with the C-132 tuned sponge entry, same interface,
the like-for-like reference) and unrolled_noopt / unrolled_opt200 (C-157, gen_unrolled.py).
Per case (method of C-124, C-132, C-150): run at CAP; the verdict must equal the expected one; where a reference
count exists the client KECCAKF1600 counter must equal it; for a valid case, success at g and failure at g - 1
with the same counter. Writes runs/builds.txt and runs/gas.<set>.<variant>.txt (id expected gas permutations).
Usage: python3 -I measure_unrolled.py EVM SOLC
"""
import hashlib, os, subprocess, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "shake128_24", "evm"))
from measure import build, runner, ops, SLH  # noqa: E402  (C-150 helpers, unchanged)
R = os.path.join(HERE, "runs")
CAP = 30_000_000
TAGS = {"SHAKE-128-24": "Shake128_24", "SHAKE-128s": "Shake128s", "SHAKE-192s": "Shake192s"}
VARIANTS = {"tuned_noopt": ("KFTuned", []), "tuned_opt200": ("KFTuned", ["--optimize"]),
            "unrolled_noopt": ("KFUnrolled", []), "unrolled_opt200": ("KFUnrolled", ["--optimize"])}


def cases(name):
    if name == "SHAKE-128-24":
        return [tuple(l.split()) for l in open(os.path.join(HERE, "..", "shake128_24", "evm", "cases_128_24.txt"))]
    n = {"SHAKE-128s": 16, "SHAKE-192s": 24}[name]
    hc = {}
    for l in open(os.path.join(SLH, "runs", "hash_counts.txt")):
        p = l.split()
        if p[0] == name and p[1] != "SUMMARY":
            hc[p[1]] = p[p.index("keccak_perms") + 1]
    out = []
    for l in open(os.path.join(SLH, f"cases_{name}.txt")):
        cid, exp, cd = l.split()
        b = bytes.fromhex(cd[2:])
        new = "0x" + (b[:2 * n] + b[2 * n + 32:] + b"\x00" + b[2 * n:2 * n + 32]).hex()
        out.append((cid, exp, hc[cid] if exp == "1" else "-", new))
    return out


if __name__ == "__main__":
    evm, solc = sys.argv[1], sys.argv[2]
    os.makedirs(R, exist_ok=True)
    ver = subprocess.run([solc, "--version"], capture_output=True, text=True).stdout.strip().splitlines()[-1]
    lines = [f"solc {ver}"]
    for name, tag in TAGS.items():
        cs = cases(name)
        for v, (suf, flags) in VARIANTS.items():
            cname = f"SlhDsa{tag}Verifier{suf}"
            hexf = os.path.join(R, f"{name}.{v}.runtime.hex")
            code = build(solc, os.path.join(HERE, "yul", cname + ".yul"), flags, hexf)
            assert ops(code).count(0x21) >= 1
            lines.append(f"{name} {v} ({cname}.yul {' '.join(flags) or 'optimizer off'}): {len(code)} bytes, "
                         f"KECCAKF1600 sites {ops(code).count(0x21)}, sha256 {hashlib.sha256(code).hexdigest()}")
            run = runner(evm, hexf)
            out = []
            for cid, exp, rp, cd in cs:
                ok, used, perms = run(cd, CAP)
                assert ok == (exp == "1"), (name, v, cid, ok)
                if rp != "-":
                    assert perms == int(rp), (name, v, cid, perms, rp)
                if ok:
                    ok1, u1, p1 = run(cd, used)
                    ok0, _, _ = run(cd, used - 1)
                    assert ok1 and u1 == used and p1 == perms and not ok0, (name, v, cid)
                out.append(f"{cid} {exp} {used} {perms}")
            open(os.path.join(R, f"gas.{name}.{v}.txt"), "w").write("\n".join(out) + "\n")
            print(name, v, "ok", len(out), "cases", flush=True)
    open(os.path.join(R, "builds.txt"), "w").write("\n".join(lines) + "\n")
    print("\n".join(lines))
