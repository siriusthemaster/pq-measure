"""Builds the SLH-DSA-SHA2-128-24 verifier and measures verify gas on go-ethereum `evm run` (Prague).

Build (solc 0.8.28 --strict-assembly, evm-version prague; runtime code only, as in C-150 measure.py):
  noopt     yul/SlhDsaSha2_128_24Verifier.yul, optimizer off
  opt200    the same, --optimize (runs 200)
  tuned_noopt, tuned_opt200   yul/SlhDsaSha2_128_24VerifierTuned.yul (C-155), the same two settings
Writes runs/<variant>.runtime.hex and runs/builds.txt.

Measure (C-150 method, without --extraeips: SHA2 uses no Keccak-f): `evm run` with the C-123 Prague genesis.
Valid case: run at CAP, take gas used g, assert success at g and failure at g - 1 (exact boundary). Invalid
case: must fail. On every case the number of SHA-256 precompile calls is counted from a JSON opcode trace
(STATICCALL count; every STATICCALL site in this code calls address 0x02) and, where the reference ran a full
verify, asserted equal to the reference count in cases_sha2_128_24.txt.
Writes runs/gas.<variant>.txt: id expected gas sha256_calls.
Usage: python3 -I measure.py EVM SOLC [VARIANT ...]  [CAP env, default 30000000]
"""
import hashlib, json, os, re, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
SLH = os.path.join(HERE, "..", "..", "slh192s")
R = os.path.join(HERE, "runs")
VARIANTS = {
    "noopt": ("SlhDsaSha2_128_24Verifier", []),
    "opt200": ("SlhDsaSha2_128_24Verifier", ["--optimize"]),
    "tuned_noopt": ("SlhDsaSha2_128_24VerifierTuned", []),        # C-155, gen_sha2_tuned.py
    "tuned_opt200": ("SlhDsaSha2_128_24VerifierTuned", ["--optimize"]),
}
CAP = int(os.environ.get("CAP", "30000000"))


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

    def run(cd, g, trace=False):
        open(cpath, "w").write(cd)
        genesis["gasLimit"] = hex(g)  # with --prestate, evm run takes the gas from the genesis gasLimit
        json.dump(genesis, open(gpath, "w"))
        extra = ["--trace", "--trace.format", "json", "--nostack"] if trace else []
        o = subprocess.run([evm, "run", "--prestate", gpath, "--codefile", codefile, "--inputfile", cpath,
                            "--gas", str(g), "--statdump", *extra], capture_output=True, text=True)
        o = o.stdout + o.stderr
        calls = len(re.findall(r'"op":250,', o)) if trace else None
        tail = o[o.rfind("EVM gas used"):] if trace else o
        return "error" not in tail and '"error"' not in o[-2000:], int(re.search(r"EVM gas used:\s+(\d+)", o).group(1)), calls
    return run


def measure(evm, variant, cases):
    run = runner(evm, os.path.join(R, f"{variant}.runtime.hex"))
    out = []
    for cid, exp, rc, cd in cases:
        ok, used, calls = run(cd, CAP, trace=True)
        assert ok == (exp == "1"), (variant, cid, ok)
        if rc != "-":
            assert calls == int(rc), (variant, cid, calls, rc)
        if ok:
            ok1, u1, _ = run(cd, used)
            ok0, _, _ = run(cd, used - 1)
            assert ok1 and u1 == used and not ok0, (variant, cid)
        out.append(f"{cid} {exp} {used} {calls}")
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
        o = ops(code)
        assert o.count(0x21) == 0 and o.count(0xfa) > 0, v
        lines.append(f"{v} ({cname}.yul {' '.join(flags) or 'optimizer off'}): {len(code)} bytes, STATICCALL sites {o.count(0xfa)}, "
                     f"KECCAKF1600 sites 0, sha256 {hashlib.sha256(code).hexdigest()}")
    open(os.path.join(R, "builds.txt"), "w").write("\n".join(lines) + "\n")
    print("\n".join(lines))
    cases = [l.split() for l in open(os.path.join(HERE, "cases_sha2_128_24.txt"))]
    for v in todo:
        measure(evm, v, cases)
