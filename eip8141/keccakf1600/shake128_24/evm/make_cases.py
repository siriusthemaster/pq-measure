"""Builds the C-150 calldata cases for the SLH-DSA-SHAKE-128-24 EVM verifiers from the C-143 corpus.

Sources (all committed by C-143, nothing re-signed):
  ../acvp_shake128_24.json            28 NIST ACVP vectors (sigVer tg 43, sigGen tg 43 and 97), external pure
  ../corpus/SLH-DSA-SHAKE-128-24/     4 pycryptodome 4.8.0 signatures (1 key x 4 messages), empty context
Own negatives on the pycryptodome corpus, one per region and signature: a bit flip in R, in a FORS
secret value, in a FORS auth node, in a WOTS+ chain value, in an XMSS auth node, in the message, and a
non-empty context; plus two malformed calldata cases (no context byte, context longer than the tail).

Every case's expected verdict and permutation count come from the C-124 reference verifier
(../../slhdsa_shake_count.py, the C-143 counter). For the ACVP cases they are also asserted equal to the
C-143 run file ../runs/acvp_counts.json; for the corpus, to ../corpus/perm_counts.json.
Writes cases_128_24.txt: id expected ref_perms calldata (ref_perms "-" where the reference rejects on length).
Run: python3 -I make_cases.py [--check]
"""
import json, os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
S = os.path.join(HERE, "..")
sys.path.insert(0, os.path.join(S, ".."))
from slhdsa_shake_count import Counter, Verifier  # noqa: E402

NAME = "SLH-DSA-SHAKE-128-24"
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
acvp = json.load(open(os.path.join(S, "acvp_shake128_24.json")))
c143 = {(r["kind"], r["tcId"]): r for r in json.load(open(os.path.join(S, "runs", "acvp_counts.json")))["rows"]}
for t in acvp["tests"]:
    pk, sig, msg, ctx = (bytes.fromhex(t[x]) for x in ("pk", "signature", "message", "context"))
    ok, p = ref(pk, sig, msg, ctx)
    r = c143[(t["kind"], t["tcId"])]
    assert ok == t["expected"] == r["verdict"] and p == r["perms"], (t["tcId"], ok, p)
    lenbad = len(sig) != SIGB
    rows.append((f"acvp-{t['kind']}-tg{t['tgId']}-tc{t['tcId']}", ok, "-" if lenbad else str(p), calldata(pk, sig, msg, ctx)))

cd = os.path.join(S, "corpus", NAME)
pc = {r["case"]: r["perms"] for r in json.load(open(os.path.join(S, "corpus", "perm_counts.json")))[NAME]["rows"]}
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
out = os.path.join(HERE, "cases_128_24.txt")
if "--check" in sys.argv:
    assert open(out).read() == txt, out
else:
    open(out, "w").write(txt)
print(f"cases_128_24.txt {'reproduced' if '--check' in sys.argv else 'written'}: {len(rows)} cases, "
      f"{sum(r[1] for r in rows)} valid, {sum(not r[1] for r in rows)} invalid")
