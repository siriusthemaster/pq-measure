"""Patches the kf body of the compiled KF verifiers: POP -> KECCAKF1600.

Without the optimizer solc compiles `function kf(ptr) { pop(ptr) }` to JUMPDEST POP JUMP
(ptr is on top of the stack, the return address below it). The site is located through
the solc source map: the instructions whose source range is the whole function kf. The
script asserts exactly JUMPDEST POP JUMP there and that no 0x21 opcode exists elsewhere,
then replaces the POP by 0x21: KECCAKF1600 pops ptr exactly as POP did, length unchanged.
Writes runs/<contract>.runtime.hex. Run after forge build.
"""
import hashlib, json, os, sys
HERE = os.path.dirname(os.path.abspath(__file__))

def instrs(code):
    i, out = 0, []
    while i < len(code):
        op = code[i]
        n = op - 0x5f if 0x60 <= op <= 0x7f else 0
        out.append((i, op))
        i += 1 + n
    return out

def patch(cname):
    j = json.load(open(os.path.join(HERE, "out", cname + ".sol", cname + ".json")))
    code = bytearray.fromhex(j["deployedBytecode"]["object"].removeprefix("0x"))
    smap = j["deployedBytecode"]["sourceMap"].split(";")
    src = open(os.path.join(HERE, "src", cname + ".sol")).read()
    src = src.encode()
    s0 = src.index(b"function kf(ptr)")
    fl = src.index(b"}", src.index(b"pop(ptr)", s0)) + 1 - s0
    ins = instrs(code)
    s = l = f = None
    hits = []
    for k, (pc, op) in enumerate(ins):
        if k < len(smap):
            p = smap[k].split(":")
            if len(p) > 0 and p[0] != "": s = int(p[0])
            if len(p) > 1 and p[1] != "": l = int(p[1])
        if s == s0 and l == fl:
            hits.append((k, pc, op))
    assert [h[2] for h in hits] == [0x5B, 0x50, 0x56], hits
    k, pc, _ = hits[1]
    assert all(op != 0x21 for _, op in ins), "0x21 already present as an opcode"
    code[pc] = 0x21
    h = bytes(code).hex()
    os.makedirs(os.path.join(HERE, "runs"), exist_ok=True)
    open(os.path.join(HERE, "runs", cname + ".runtime.hex"), "w").write("0x" + h + "\n")
    print(f"{cname}: patched POP at pc {pc} to 0x21, {len(code)} bytes, sha256 {hashlib.sha256(bytes(code)).hexdigest()}")

for c in sys.argv[1:] or ["SlhDsaShake128sVerifierKF", "SlhDsaShake192sVerifierKF"]:
    patch(c)
