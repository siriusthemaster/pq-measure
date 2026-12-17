"""Hash call counts per verify from the Python model (scripts/slh_ref.py) over each corpus.
Writes runs/hash_counts.txt. Label: measured, local (model run over the real corpus)."""
import os, sys, statistics
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from slh_ref import Scheme
here = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
out = []
for name in sys.argv[1:] or ["SHA2-192s", "SHAKE-128s", "SHAKE-192s"]:
    S = Scheme(name)
    rows = []
    for l in open(os.path.join(here, f"cases_{name}.txt")):
        cid, e, h = l.split()
        if e != "1": continue
        b = bytes.fromhex(h[2:]); P = S.pkb
        ok, c = S.verify(b[:P], b"\x00\x00" + b[P:P + 32], b[P + 32:])
        assert ok
        rows.append((cid, c))
        out.append(f"{name} {cid} sha256_calls {c.sha256_calls} sha512_calls {c.sha512_calls} sha512_blocks {c.sha512_blocks} "
                   f"sha512_blocks_with_midstate {c.sha512_blocks_midstate} shake_calls {c.shake_calls} keccak_perms {c.keccak_perms}")
    for f in ("sha256_calls", "sha512_blocks_midstate", "keccak_perms"):
        v = [getattr(c, f) for _, c in rows]
        out.append(f"{name} SUMMARY {f} min {min(v)} median {statistics.median(v)} max {max(v)} n {len(v)}")
open(os.path.join(here, "runs", "hash_counts.txt"), "w").write("\n".join(out) + "\n")
print("\n".join(l for l in out if "SUMMARY" in l))
