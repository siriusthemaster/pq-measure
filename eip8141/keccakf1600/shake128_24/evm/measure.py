"""Builds the SLH-DSA-SHAKE-128-24 verifiers and measures verify gas on the patched go-ethereum evm.

Build (solc 0.8.28 --strict-assembly, evm-version prague; runtime code only, as in C-132 build_yul.py):
  base_noopt     Keccak-f[1600] in EVM code, optimizer off (C-123 baseline design; the optimizer stops with
                 StackTooDeepError on the unrolled Keccak-f, so there is no optimized baseline)
  kf_noopt       straight port: KECCAKF1600, optimizer off (C-124 design)
  kf_opt200      straight port, --optimize (runs 200)
  tuned_noopt    C-132 tuned sponge entry, optimizer off
  tuned_opt200   C-132 tuned sponge entry, --optimize (runs 200)  (the C-132 best build)
Writes runs/<variant>.runtime.hex and runs/builds.txt.

Measure (same method as C-132 measure_build.py and C-124 measure_kf.py): `evm run --extraeips 8563
--statdump` with the C-123 Prague genesis. Valid case: run at CAP, take gas used g, assert success at g,
failure at g - 1 (exact boundary), and the client KECCAKF1600 counter equal to the reference count of
cases_128_24.txt (C-143 counter). Invalid case: must fail; where the reference ran a full verify, the
counter must equal its count too (the baseline has no counter: its kf is EVM code).
Writes runs/gas.<variant>.txt: id expected gas permutations.
Usage: python3 -I measure.py EVM SOLC [VARIANT ...]  [CAP env, default 60000000]
"""
import hashlib, json, os, re, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
SLH = os.path.join(HERE, "..", "..", "..", "slh192s")
R = os.path.join(HERE, "runs")
VARIANTS = {
    "base_noopt": ("SlhDsaShake128_24Verifier", []),
    "kf_noopt": ("SlhDsaShake128_24VerifierKF", []),
    "kf_opt200": ("SlhDsaShake128_24VerifierKF", ["--optimize"]),
    "tuned_noopt": ("SlhDsaShake128_24VerifierKFTuned", []),
    "tuned_opt200": ("SlhDsaShake128_24VerifierKFTuned", ["--optimize"]),
}
CAP = int(os.environ.get("CAP", "60000000"))


def ops(code):
    i, out = 0, []
    while i < len(code):
        op = code[i]
        out.append(op)
        i += 1 + (op - 0x5f if 0x60 <= op <= 0x7f else 0)
    return out


def build(solc, yul, flags, out):
    o = subprocess.run([solc, "--strict-assembly", "--evm-version", "prague", *flags, "--bin", yul],
                       capture_output=True, text=True, check=True)
    code = bytes.fromhex(re.search(r"Binary representation:\s*([0-9a-f]+)", o.stdout).group(1))
    open(out, "w").write("0x" + code.hex() + "\n")
    return code


def runner(evm, codefile):
    genesis = json.load(open(os.path.join(SLH, "geth_prague_genesis.json")))
    tmp = tempfile.mkdtemp()
    gpath, cpath = os.path.join(tmp, "genesis.json"), os.path.join(tmp, "case.hex")

    def run(cd, g):
        open(cpath, "w").write(cd)
        genesis["gasLimit"] = hex(g)  # with --prestate, evm run takes the gas from the genesis gasLimit
        json.dump(genesis, open(gpath, "w"))
        o = subprocess.run([evm, "run", "--extraeips", "8563", "--prestate", gpath, "--codefile", codefile,
                            "--inputfile", cpath, "--gas", str(g), "--statdump"], capture_output=True, text=True)
        o = o.stdout + o.stderr
        m = re.search(r"KECCAKF1600 calls: (\d+)", o)
        return "error" not in o, int(re.search(r"EVM gas used:\s+(\d+)", o).group(1)), int(m.group(1)) if m else 0
    return run


def measure(evm, variant, cases):
    run = runner(evm, os.path.join(R, f"{variant}.runtime.hex"))
    kf = not variant.startswith("base")
    out = []
    for cid, exp, rp, cd in cases:
        ok, used, perms = run(cd, CAP)
        assert ok == (exp == "1"), (variant, cid, ok)
        if kf and rp != "-":
            assert perms == int(rp), (variant, cid, perms, rp)
        if ok:
            ok1, u1, p1 = run(cd, used)
            ok0, _, _ = run(cd, used - 1)
            assert ok1 and u1 == used and p1 == perms and not ok0, (variant, cid)
        out.append(f"{cid} {exp} {used} {perms if kf else '-'}")
        print(variant, out[-1], flush=True)
    open(os.path.join(R, f"gas.{variant}.txt"), "w").write("\n".join(out) + "\n")


if __name__ == "__main__":
    evm, solc = sys.argv[1], sys.argv[2]
    todo = sys.argv[3:] or list(VARIANTS)
    os.makedirs(R, exist_ok=True)
    ver = subprocess.run([solc, "--version"], capture_output=True, text=True).stdout.strip().splitlines()[-1]
    lines = [f"solc {ver}"]
    for v, (cname, flags) in VARIANTS.items():
        code = build(solc, os.path.join(HERE, "yul", cname + ".yul"), flags, os.path.join(R, f"{v}.runtime.hex"))
        k = ops(code).count(0x21)
        assert (k == 0) == v.startswith("base"), (v, k)
        lines.append(f"{v} ({cname}.yul {' '.join(flags) or 'optimizer off'}): {len(code)} bytes, KECCAKF1600 sites {k}, "
                     f"sha256 {hashlib.sha256(code).hexdigest()}")
    open(os.path.join(R, "builds.txt"), "w").write("\n".join(lines) + "\n")
    print("\n".join(lines))
    cases = [l.split() for l in open(os.path.join(HERE, "cases_128_24.txt"))]
    for v in todo:
        measure(evm, v, cases)
