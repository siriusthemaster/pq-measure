"""Gas profile of one verify: where the gas goes besides the 60 gas KECCAKF1600 charge.

Compiles yul/<contract>.yul with solc standard JSON (same settings as build_yul.py, asserts the
bytecode equals runs/<contract>.<variant>.runtime.hex), runs the lower median valid case of
runs/gas_<set>.<variant>.txt on the patched `evm run --trace`, and charges every executed
instruction's gasCost (memory expansion included) to the smallest source region that contains
its source map range. Regions are named spans of the generated Yul (see REGIONS). The
KECCAKF1600 instruction itself (opcode 0x21) is its own row. With the optimizer on, inlined code
is mapped by solc to the call site in the verifier body, so for opt200 the region rows are not
meaningful (stated in the output); the opcode class rows are valid for every build.
Writes runs/profile_<set>.<variant>.txt. Usage: python3 profile_kf.py EVM SOLC SET VARIANT
"""
import json, os, re, subprocess, sys, tempfile
from collections import defaultdict
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from variants import VARIANTS, contract  # noqa: E402
SLH = os.path.join(HERE, "..", "..", "slh192s")
evm, solc, name, variant = sys.argv[1:5]
n = {"SHAKE-128s": 128, "SHAKE-192s": 192}[name]
cname = contract(n, variant)
src = open(os.path.join(HERE, "yul", cname + ".yul")).read()
opt = VARIANTS[variant][2]
sj = {"language": "Yul", "sources": {"v.yul": {"content": src}},
      "settings": {"evmVersion": "prague", "optimizer": opt,
                   "outputSelection": {"*": {"*": ["evm.bytecode.object", "evm.bytecode.sourceMap"]}}}}
j = json.loads(subprocess.run([solc, "--standard-json"], input=json.dumps(sj), capture_output=True, text=True, check=True).stdout)
b = j["contracts"]["v.yul"][cname]["evm"]["bytecode"]
hexfile = os.path.join(HERE, "runs", f"SlhDsaShake{n}sVerifierKF.{variant}.runtime.hex")
assert "0x" + b["object"] == open(hexfile).read().strip(), "standard JSON build differs from build_yul.py"
code = bytes.fromhex(b["object"])

# pc -> (start, length) from the compressed source map
pcs, i = [], 0
while i < len(code):
    pcs.append(i)
    op = code[i]
    i += 1 + (op - 0x5f if 0x60 <= op <= 0x7f else 0)
s = l = fidx = None
loc = {}
for k, ent in enumerate(b["sourceMap"].split(";")):
    p = ent.split(":")
    if len(p) > 0 and p[0] != "": s = int(p[0])
    if len(p) > 1 and p[1] != "": l = int(p[1])
    if len(p) > 2 and p[2] != "": fidx = int(p[2])
    if k < len(pcs):
        loc[pcs[k]] = (s, l) if fidx == 0 and s is not None and s >= 0 else None

def span(text, start=0):
    a = src.find(text, start)
    return (a, a + len(text)) if a >= 0 else (-1, -1)

def fn_span(fname):
    a = src.index(f"function {fname}(")
    d, e = 0, src.index("{", a)
    for q in range(e, len(src)):
        d += (src[q] == "{") - (src[q] == "}")
        if d == 0:
            return a, q + 1

REGIONS = [("kf function (dispatch)", *fn_span("kf")),
           ("shake: zero 224 B state (CALLDATACOPY, tuned)", *span("calldatacopy(0x100, calldatasize(), 224)")),
           ("shake: first block MCOPY (tuned)", *span("case 1 { mcopy(0x100, src, len) }")),
           ("shake: first block MCOPY (tuned)", *span("mcopy(0x100, src, 136)")),
           ("shake: zero 224 B state", *span("for { let i := 0 } lt(i, 224) { i := add(i, 32) } { mstore(add(0x100, i), 0) }")),
           ("shake: padding 0x1f / 0x80", span("let p := add(0x100, len)")[0], span("mstore8(0x187, xor(byte(0, mload(0x187)), 0x80))")[1]),
           ("shake: other (loop, entry, exit)", *fn_span("shake")),
           ("xorIn function", *fn_span("xorIn")),
           ("initRC (empty)", *fn_span("initRC"))]
a0 = fn_span("shake")[0]
for t in ("kf(0x100)", "xorIn(src, 136)", "xorIn(src, len)"):
    q = a0
    while True:
        q = src.find(t, q)
        if q < 0 or q > fn_span("shake")[1]:
            break
        REGIONS.append(("kf call site in shake" if t.startswith("kf") else "xorIn call site in shake", q, q + len(t)))
        q += len(t)

def region(pc):
    r = loc.get(pc)
    if r is None:
        return "unmapped (compiler generated)"
    st, ln = r
    best = None
    for nm, a, e in REGIONS:
        if a <= st and st + ln <= e and (best is None or e - a < best[2] - best[1]):
            best = (nm, a, e)
    return best[0] if best else "verifier body (ADRS, calldata, loops, shake call sites)"

rows = [r.split() for r in open(os.path.join(HERE, "runs", f"gas_{name}.{variant}.txt")) if r.split()[1] == "1"]
rows.sort(key=lambda r: int(r[2]))
cid, _, gas, perms = rows[len(rows) // 2 - 1]
cd = [x.split()[2] for x in open(os.path.join(SLH, f"cases_{name}.txt")) if x.split()[0] == cid][0]
tmp = tempfile.mkdtemp()
open(os.path.join(tmp, "case.hex"), "w").write(cd)
g = json.load(open(os.path.join(SLH, "geth_prague_genesis.json")))
g["gasLimit"] = hex(int(gas))
json.dump(g, open(os.path.join(tmp, "g.json"), "w"))
p = subprocess.Popen([evm, "run", "--extraeips", "8563", "--prestate", os.path.join(tmp, "g.json"), "--codefile", hexfile,
                      "--inputfile", os.path.join(tmp, "case.hex"), "--gas", gas, "--trace", "--trace.nostack"],
                     stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
tot, cnt = defaultdict(int), defaultdict(int)
cls = defaultdict(int)

def opclass(op):
    if op == 0x21: return "KECCAKF1600"
    if op in (0x51, 0x52, 0x53, 0x5e, 0x37): return "memory (MLOAD, MSTORE, MSTORE8, MCOPY, CALLDATACOPY)"
    if op in (0x35, 0x36): return "calldata (CALLDATALOAD, CALLDATASIZE)"
    if 0x01 <= op <= 0x1d: return "arithmetic and bitwise"
    if op == 0x50 or 0x5f <= op <= 0x9f: return "stack (PUSH, DUP, SWAP, POP)"
    if op in (0x56, 0x57, 0x5b): return "control (JUMP, JUMPI, JUMPDEST)"
    return "other"
steps = kfops = kfgas = msize = 0
for line in p.stderr:
    if not line.startswith('{"pc"'):
        continue
    t = json.loads(line)
    c = int(t["gasCost"], 16)
    steps += 1
    msize = max(msize, t["memSize"])
    if t["op"] == 0x21:
        kfops += 1
        kfgas += c
        nm = "KECCAKF1600 opcode charge"
    else:
        nm = region(t["pc"])
    tot[nm] += c
    cnt[nm] += 1
    cls[opclass(t["op"])] += c
p.wait()
total = sum(tot.values())
assert total == int(gas), (total, gas)
assert kfops == int(perms), (kfops, perms)
out = [f"{name} {variant} case {cid}: verify gas {int(gas):,}, permutations {int(perms):,}, steps {steps:,}",
       f"{'region':58s} {'gas':>11s} {'share':>7s} {'gas/perm':>9s} {'instr':>9s}"]
for nm, v in sorted(tot.items(), key=lambda x: -x[1]):
    out.append(f"{nm:58s} {v:11,d} {100 * v / total:6.2f}% {v / int(perms):9.1f} {cnt[nm]:9,d}")
if "opt200" in variant or "opt10k" in variant:
    out.append("note: optimizer inlining maps inlined code to its call site, so the region rows above are not a valid split for this build")
out.append(f"{'opcode class':58s} {'gas':>11s} {'share':>7s} {'gas/perm':>9s}")
for nm, v in sorted(cls.items(), key=lambda x: -x[1]):
    out.append(f"{nm:58s} {v:11,d} {100 * v / total:6.2f}% {v / int(perms):9.1f}")
disp = tot["kf function (dispatch)"] + tot["kf call site in shake"]
out.append(f"largest memory size during the run: {msize:,} bytes")
out.append(f"KECCAKF1600 opcode gas {kfgas:,} = 60 x {kfops:,} + {kfgas - 60 * kfops:,} memory expansion")
if "noopt" in variant:
    out.append(f"per-permutation dispatch around the opcode (call site + kf function): {disp / int(perms):.1f} gas")
out.append(f"remaining overhead (verify gas - 60 x permutations): {int(gas) - 60 * int(perms):,} = {(int(gas) - 60 * int(perms)) / int(perms):.1f} gas per permutation")
open(os.path.join(HERE, "runs", f"profile_{name}.{variant}.txt"), "w").write("\n".join(out) + "\n")
print("\n".join(out))
