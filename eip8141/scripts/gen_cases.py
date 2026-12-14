"""Regenerates cases8141.txt with OpenSSL 3.5+ (deterministic SLH-DSA signing). --check compares with the committed file."""
import hashlib, subprocess, sys, tempfile, os

def build():
    rows = []
    d = tempfile.mkdtemp()
    for i in range(4):
        seed = hashlib.sha512(f"ephemeral pq-measure 8141 proof key{i}".encode()).digest()[:48]
        kp = os.path.join(d, f"k{i}.pem")
        subprocess.run(["openssl", "genpkey", "-algorithm", "SLH-DSA-SHA2-128s", "-pkeyopt", "hexseed:" + seed.hex(), "-out", kp], check=True)
        pk = subprocess.run(["openssl", "pkey", "-in", kp, "-pubout", "-outform", "DER"], capture_output=True, check=True).stdout[-32:]
        for j in range(8):
            m = hashlib.sha256(f"ephemeral pq-measure 8141 msg {i}.{j}".encode()).digest()
            mf, sf = os.path.join(d, "m.bin"), os.path.join(d, "s.bin")
            open(mf, "wb").write(m)
            subprocess.run(["openssl", "pkeyutl", "-sign", "-inkey", kp, "-in", mf, "-rawin", "-out", sf, "-pkeyopt", "deterministic:1"], check=True)
            s = open(sf, "rb").read()
            assert len(s) == 7856
            subprocess.run(["openssl", "pkeyutl", "-verify", "-inkey", kp, "-in", mf, "-rawin", "-sigfile", sf], check=True, capture_output=True)
            rows.append((f"valid-k{i}-m{j}", 1, pk + m + s))
    base = rows[0][2]
    def flip(b, pos):
        b = bytearray(b); b[pos] ^= 1; return bytes(b)
    rows += [("neg-sig-last-bit", 0, flip(base, len(base) - 1)), ("neg-sig-first-bit", 0, flip(base, 64)),
             ("neg-msg-bit", 0, flip(base, 40)), ("neg-key-bit", 0, flip(base, 5)),
             ("neg-truncated", 0, base[:-1]), ("neg-extended", 0, base + b"\x00")]
    return "\n".join(f"{a} {b} 0x{c.hex()}" for a, b, c in rows) + "\n"

if __name__ == "__main__":
    out = build()
    if "--check" in sys.argv:
        assert open("cases8141.txt").read() == out, "cases8141.txt differs from regenerated cases"
        print("cases8141.txt reproduced")
    else:
        open("cases8141.txt", "w").write(out)
