"""Builds the C-152 calldata cases for the SLH-DSA-SHA2-128-24 EVM verifier.

Sources:
  ../acvp_sha2_128_24.json            28 NIST ACVP vectors (sigVer tg 49, sigGen tg 49 and 103), external pure
  ../corpus/SLH-DSA-SHA2-128-24/      4 pycryptodome 4.8.0 signatures (1 key x 4 messages), empty context
Own negatives on the pycryptodome corpus, one per region and signature, as in C-150: a bit flip in R, in a FORS
secret value, in a FORS auth node, in a WOTS+ chain value, in an XMSS auth node, in the message, and a
non-empty context; plus two malformed calldata cases (no context byte, context longer than the tail).

Every case's expected verdict and SHA-256 call count come from the C-152 reference verifier
(../slhdsa_sha2_ref.py). For the ACVP cases they are also asserted equal to ../runs/acvp_counts.json; for the
corpus, to ../corpus/sha256_counts.json.
Writes cases_sha2_128_24.txt: id expected ref_sha256_calls calldata ("-" where the reference rejects on length).
Run: python3 -I make_cases.py [--check]
"""
import json, os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
S = os.path.join(HERE, "..")
sys.path.insert(0, S)
from slhdsa_sha2_ref import NAME, Counter, Verifier  # noqa: E402

N, SIGB = 16, 3856
FORS_OFF = N
HT_OFF = N + 6 * 25 * N


def ref(pk, sig, msg, ctx=b""):
    c = Counter()
    ok = Verifier(NAME, c).verify(msg, sig, pk, ctx)
    return ok, c.total


def calldata(pk, sig, msg, ctx=b""):
    return pk + sig + bytes([len(ctx)]) + ctx + msg


def flip(b, i):
    b = bytearray(b)
    b[i] ^= 0x01
    return bytes(b)


rows = []
acvp = json.load(open(os.path.join(S, "acvp_sha2_128_24.json")))
prev = {(r["kind"], r["tcId"]): r for r in json.load(open(os.path.join(S, "runs", "acvp_counts.json")))["rows"]}
for t in acvp["tests"]:
    pk, sig, msg, ctx = (bytes.fromhex(t[x]) for x in ("pk", "signature", "message", "context"))
    ok, p = ref(pk, sig, msg, ctx)
    r = prev[(t["kind"], t["tcId"])]
    assert ok == t["expected"] == r["verdict"] and p == r["sha256_calls"], (t["tcId"], ok, p)
    lenbad = len(sig) != SIGB
    rows.append((f"acvp-{t['kind']}-tg{t['tgId']}-tc{t['tcId']}", ok, "-" if lenbad else str(p), calldata(pk, sig, msg, ctx)))

cd = os.path.join(S, "corpus", NAME)
pc = {r["case"]: r["sha256_calls"] for r in json.load(open(os.path.join(S, "corpus", "sha256_counts.json")))["rows"]}
for case in sorted(pc):
    k = case.split("_")[0]
    pk = open(os.path.join(cd, k + ".pk"), "rb").read()
    sig = open(os.path.join(cd, case + ".sig"), "rb").read()
    msg = open(os.path.join(cd, case + ".msg"), "rb").read()
    ok, p = ref(pk, sig, msg)
    assert ok and p == pc[case], case
    rows.append((f"pyc-{case}", True, str(p), calldata(pk, sig, msg)))
    neg = {
        "R": (flip(sig, 0), msg, b""),
        "fors-sk": (flip(sig, FORS_OFF + 3), msg, b""),
        "fors-auth": (flip(sig, FORS_OFF + 2 * 25 * N + 5 * N), msg, b""),
        "wots": (flip(sig, HT_OFF + 10 * N), msg, b""),
        "xmss-auth": (flip(sig, SIGB - 1), msg, b""),
        "msg": (sig, flip(msg, 31), b""),
        "ctx": (sig, msg, b"\x00"),
    }
    for tag, (s2, m2, c2) in neg.items():
        ok2, p2 = ref(pk, s2, m2, c2)
        assert not ok2
        rows.append((f"neg-{case}-{tag}", False, str(p2), calldata(pk, s2, m2, c2)))
    if case == "k0_m0":
        rows.append(("neg-k0_m0-no-ctx-byte", False, "-", pk + sig))
        rows.append(("neg-k0_m0-ctx-too-long", False, "-", pk + sig + bytes([40]) + msg))

txt = "".join(f"{i} {int(ok)} {p} 0x{c.hex()}\n" for i, ok, p, c in rows)
out = os.path.join(HERE, "cases_sha2_128_24.txt")
if "--check" in sys.argv:
    assert open(out).read() == txt, out
else:
    open(out, "w").write(txt)
print(f"cases_sha2_128_24.txt {'reproduced' if '--check' in sys.argv else 'written'}: {len(rows)} cases, "
      f"{sum(r[1] for r in rows)} valid, {sum(not r[1] for r in rows)} invalid")
