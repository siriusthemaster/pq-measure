"""Regenerates the corpus with OpenSSL 3.5+ (deterministic SLH-DSA signing, pure, empty context).
Every signature is verified by OpenSSL and by the Python model (slh_ref.py) before it is written.
Usage: python3 gen_cases.py SET [--check]   SET in SHA2-192s, SHA2-128s, SHAKE-128s, SHAKE-192s
Writes ../cases_<set>.txt: "<id> <expected 1|0> 0x<key || msg32 || sig>"."""
import hashlib, subprocess, sys, tempfile, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from slh_ref import Scheme

def build(name):
    S = Scheme(name)
    rows = []
    d = tempfile.mkdtemp()
    for i in range(4):
        seed = hashlib.shake_256(f"pq-measure C-123 SLH-DSA-{name} key{i}".encode()).digest(3 * S.n)
        kp = os.path.join(d, f"k{i}.pem")
        subprocess.run(["openssl", "genpkey", "-algorithm", f"SLH-DSA-{name}", "-pkeyopt", "hexseed:" + seed.hex(), "-out", kp], check=True)
        pk = subprocess.run(["openssl", "pkey", "-in", kp, "-pubout", "-outform", "DER"], capture_output=True, check=True).stdout[-S.pkb:]
        for j in range(8):
            m = hashlib.sha256(f"pq-measure C-123 msg {i}.{j}".encode()).digest()
            mf, sf = os.path.join(d, "m.bin"), os.path.join(d, "s.bin")
            open(mf, "wb").write(m)
            subprocess.run(["openssl", "pkeyutl", "-sign", "-inkey", kp, "-in", mf, "-rawin", "-out", sf, "-pkeyopt", "deterministic:1"], check=True)
            s = open(sf, "rb").read()
            assert len(s) == S.sigb, len(s)
            subprocess.run(["openssl", "pkeyutl", "-verify", "-inkey", kp, "-in", mf, "-rawin", "-sigfile", sf], check=True, capture_output=True)
            assert S.verify(pk, b"\x00\x00" + m, s)[0], "python model rejects an OpenSSL signature"
            rows.append((f"valid-k{i}-m{j}", 1, pk + m + s))
    base = rows[0][2]
    other_key = rows[8][2][:S.pkb]  # key 1
    def flip(b, pos):
        b = bytearray(b); b[pos] ^= 1; return bytes(b)
    P = S.pkb
    neg = [("neg-sig-last-bit", flip(base, len(base) - 1)), ("neg-sig-first-bit", flip(base, P + 32)),
           ("neg-sig-fors-bit", flip(base, P + 32 + S.n + 5)), ("neg-sig-mid-bit", flip(base, P + 32 + S.sigb // 2)),
           ("neg-msg-bit", flip(base, P + 8)), ("neg-key-seed-bit", flip(base, 5)), ("neg-key-root-bit", flip(base, P - 1)),
           ("neg-other-key", other_key + base[P:]),
           ("neg-truncated", base[:-1]), ("neg-extended", base + b"\x00")]
    for cid, cd in neg:
        if len(cd) == P + 32 + S.sigb:
            assert not S.verify(cd[:P], b"\x00\x00" + cd[P:P + 32], cd[P + 32:])[0], cid
        rows.append((cid, 0, cd))
    return "\n".join(f"{a} {b} 0x{c.hex()}" for a, b, c in rows) + "\n"

if __name__ == "__main__":
    name = sys.argv[1]
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", f"cases_{name}.txt")
    out = build(name)
    if "--check" in sys.argv:
        assert open(path).read() == out, f"{path} differs from regenerated cases"
        print(f"cases_{name}.txt reproduced")
    else:
        open(path, "w").write(out); print("wrote", path, out.count("\n"), "cases")
