"""Generates the KECCAKF1600 ports of the C-123 SLH-DSA-SHAKE verifiers.

Imports eip8141/slh192s/scripts/gen_shake.py unchanged and replaces only kf_code:
initRC becomes empty (no round constant table is needed) and kf(ptr) becomes pop(ptr).
solc cannot emit 0x21 from inline assembly, so patch_kf.py then rewrites the two bytes
DUP1 POP of the kf body into DUP1 KECCAKF1600 (same length, no jump target moves):
the opcode pops the duplicated ptr exactly as POP did. Everything else (sponge, xorIn,
the verifier body, compiler settings) is byte for byte the C-123 generator output.
Run: python3 gen_kf.py [--check]
"""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "slh192s", "scripts"))
import gen_shake  # noqa: E402

def kf_code_opcode(opcode):
    assert opcode
    return """            function initRC() {
            }
            // KECCAKF1600 (0x21, EIP-8563) on memory[ptr : ptr + 200]; the POP below is patched to 0x21.
            function kf(ptr) {
                pop(ptr)
            }"""

gen_shake.kf_code = kf_code_opcode
files = {}
for name, n, a, k in (("SHAKE-128s", 16, 12, 14), ("SHAKE-192s", 24, 14, 17)):
    cname, txt = gen_shake.verifier(name, n, a, k, True)
    files[cname + ".sol"] = txt
for fn, txt in files.items():
    p = os.path.join(HERE, "src", fn)
    if "--check" in sys.argv:
        assert open(p).read() == txt, fn
    else:
        open(p, "w").write(txt)
print("kf sources", "match" if "--check" in sys.argv else "written", sorted(files))
