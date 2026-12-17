"""Compiles yul/*.yul with solc 0.8.28 --strict-assembly in three settings and writes
runs/<contract>.<variant>.runtime.hex plus runs/builds.txt (sizes, sha256, 0x21 count).

Variants (variants.py): noopt (optimizer off, the C-124 setting), opt200 (--optimize, runs 200),
opt10k (--optimize --optimize-runs 10000, the PR 5 SHA2-128s setting), and tuned_noopt,
tuned_opt200 for the tuned sponge sources. evm_version prague.
Usage: python3 build_yul.py SOLC
"""
import hashlib, os, re, subprocess, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from variants import VARIANTS, contract  # noqa: E402
solc = sys.argv[1]

def ops(code):
    i, out = 0, []
    while i < len(code):
        op = code[i]
        out.append(op)
        i += 1 + (op - 0x5f if 0x60 <= op <= 0x7f else 0)
    return out

ver = subprocess.run([solc, "--version"], capture_output=True, text=True).stdout.strip().splitlines()[-1]
lines = [f"solc {ver}"]
os.makedirs(os.path.join(HERE, "runs"), exist_ok=True)
for n in (128, 192):
    for v, (_, flags, _) in VARIANTS.items():
        cname = contract(n, v)
        o = subprocess.run([solc, "--strict-assembly", "--evm-version", "prague", *flags, "--bin",
                            os.path.join(HERE, "yul", cname + ".yul")], capture_output=True, text=True, check=True)
        h = re.search(r"Binary representation:\s*([0-9a-f]+)", o.stdout).group(1)
        code = bytes.fromhex(h)
        k = ops(code).count(0x21)
        assert k >= 1, (cname, v, "no KECCAKF1600 opcode")
        open(os.path.join(HERE, "runs", f"SlhDsaShake{n}sVerifierKF.{v}.runtime.hex"), "w").write("0x" + h + "\n")
        lines.append(f"SHAKE-{n}s {v} ({cname}.yul): {len(code)} bytes, KECCAKF1600 sites {k}, sha256 {hashlib.sha256(code).hexdigest()}")
open(os.path.join(HERE, "runs", "builds.txt"), "w").write("\n".join(lines) + "\n")
print("\n".join(lines))
