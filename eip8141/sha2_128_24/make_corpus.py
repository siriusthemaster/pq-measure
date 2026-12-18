"""SLH-DSA-SHA2-128-24 corpus signed with pycryptodome 4.8.0 (C-152; the C-143 make_corpus_128_24.py with the SHA2 set).

1. Known answer: rebuilds the ACVP sigGen case in acvp_sk_kat.json (tcId 412, deterministic, external, pure) from its sk and asserts the
   signature equals NIST's byte for byte.
2. Corpus: KEYS keys from fixed seeds times MSGS messages, deterministic signing, empty context. Every
   signature is verified by pycryptodome before it is written, in the slhdsa_shake_count.py layout:
   OUT/SLH-DSA-SHA2-128-24/k<i>.pk, k<i>_m<j>.msg, k<i>_m<j>.sig

Every key generation and every signature rebuilds the 2^22-leaf tree (d = 1), so each step takes minutes.
Usage: python3 -I make_corpus.py OUT [KEYS MSGS THREADS]   (defaults 1 4 4)
Throwaway seeded test keys only. Signs nothing on any network.
"""
import hashlib, json, os, sys, time

from Crypto import __version__ as PYCRYPTODOME
from Crypto.PublicKey import SLHDSA
from Crypto.Signature import slhdsa

HERE = os.path.dirname(os.path.abspath(__file__))
P = SLHDSA.SLH_DSA_SHA2_128_24
SET = "SLH-DSA-SHA2-128-24"


class SeededRNG:
    def __init__(self, label):
        self.buf, self.i = hashlib.shake_256(label.encode()).digest(4096), 0

    def __call__(self, n):
        out = self.buf[self.i:self.i + n]
        self.i += n
        return out


def log(*a):
    print(time.strftime("%H:%M:%S"), *a, flush=True)


def main():
    assert PYCRYPTODOME == "4.8.0", PYCRYPTODOME
    out = sys.argv[1]
    keys, msgs, threads = (int(x) for x in (sys.argv[2:5] + ["1", "4", "4"][len(sys.argv[2:5]):]))
    d = os.path.join(out, SET)
    os.makedirs(d, exist_ok=True)

    raw = json.load(open(os.path.join(HERE, "acvp_sk_kat.json")))
    kat = next(t for t in json.load(open(os.path.join(HERE, "acvp_sha2_128_24.json")))["tests"] if t["kind"] == "sigGen" and t["tcId"] == raw["tcId"])
    log(f"KAT tcId {raw['tcId']}: construct from sk")
    k = SLHDSA.construct(param_set=P, sk=bytes.fromhex(raw["sk"]), threads=threads)
    assert k.pk == bytes.fromhex(kat["pk"])
    sig = slhdsa.new(k, deterministic=True, threads=threads).sign(bytes.fromhex(kat["message"]))
    assert sig == bytes.fromhex(kat["signature"]), f"pycryptodome differs from ACVP sigGen tcId {raw['tcId']}"
    log(f"KAT tcId {raw['tcId']}: signature equal to NIST byte for byte")

    for i in range(keys):
        log(f"key {i}: generate")
        k = SLHDSA.generate(param_set=P, randfunc=SeededRNG(f"pq-measure C-152 {SET} key{i}"), threads=threads)
        open(os.path.join(d, f"k{i}.pk"), "wb").write(k.pk)
        signer = slhdsa.new(k, deterministic=True, threads=threads)
        verifier = slhdsa.new(k.public_key())
        for j in range(msgs):
            m = hashlib.sha256(f"pq-measure C-152 message {SET} {i} {j}".encode()).digest()
            s = signer.sign(m)
            assert len(s) == 3856
            verifier.verify(m, s)  # raises on failure
            open(os.path.join(d, f"k{i}_m{j}.msg"), "wb").write(m)
            open(os.path.join(d, f"k{i}_m{j}.sig"), "wb").write(s)
            log(f"key {i} msg {j}: signed, verified by pycryptodome, sig sha256 {hashlib.sha256(s).hexdigest()[:16]}")


if __name__ == "__main__":
    main()
