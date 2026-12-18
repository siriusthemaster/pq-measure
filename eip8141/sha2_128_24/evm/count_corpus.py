"""Runs the C-152 reference verifier on the pycryptodome corpus (../corpus/SLH-DSA-SHA2-128-24/), with a one-bit
flip negative control per signature, and writes ../corpus/sha256_counts.json. Usage: python3 -I count_corpus.py"""
import json, os, statistics, sys
HERE = os.path.dirname(os.path.abspath(__file__))
S = os.path.join(HERE, "..")
sys.path.insert(0, S)
from slhdsa_sha2_ref import NAME, Counter, Verifier  # noqa: E402

d = os.path.join(S, "corpus", NAME)
rows = []
for fn in sorted(os.listdir(d)):
    if not fn.endswith(".sig"):
        continue
    stem = fn[:-4]
    sig = open(os.path.join(d, fn), "rb").read()
    msg = open(os.path.join(d, stem + ".msg"), "rb").read()
    pk = open(os.path.join(d, stem.split("_")[0] + ".pk"), "rb").read()
    c = Counter()
    assert Verifier(NAME, c).verify(msg, sig, pk), stem
    bad = bytearray(sig)
    bad[len(sig) // 2] ^= 1
    assert not Verifier(NAME, Counter()).verify(msg, bytes(bad), pk), stem
    rows.append({"case": stem, "sha256_calls": c.total, **{"calls_" + k: v for k, v in c.calls.items()},
                 "sha256_blocks": c.blocks, "precompile_gas": c.gas})
st = lambda k: [min(r[k] for r in rows), statistics.median(r[k] for r in rows), max(r[k] for r in rows)]
out = {"set": NAME, "n": len(rows), "sha256_calls": st("sha256_calls"), "sha256_blocks": st("sha256_blocks"),
       "precompile_gas": st("precompile_gas"), "rows": rows}
json.dump(out, open(os.path.join(S, "corpus", "sha256_counts.json"), "w"), indent=1)
print(f"{NAME} corpus n={len(rows)}: SHA-256 calls {out['sha256_calls']}, compressions {out['sha256_blocks']}, "
      f"precompile gas {out['precompile_gas']} (min, median, max); negative control rejected on every signature")
