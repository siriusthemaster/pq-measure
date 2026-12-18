"""Summarizes runs/kf_<set>.txt: baseline versus KECCAKF1600 port, checks against C-123.
Usage: python3 summarize_kf.py"""
import os, statistics as st
HERE = os.path.dirname(os.path.abspath(__file__))
SLH = os.path.join(HERE, "..", "..", "slh192s", "runs")
UNIT, OP = 60772, 60
for name in ("SHAKE-128s", "SHAKE-192s"):
    c123 = {l.split()[0]: int(l.split()[2]) for l in open(os.path.join(SLH, f"geth_{name}.txt")) if l.split()[1] == "1"}
    hc = {}
    for l in open(os.path.join(SLH, "hash_counts.txt")):
        p = l.split()
        if p[0] == name and p[1] != "SUMMARY":
            hc[p[1]] = int(p[p.index("keccak_perms") + 1])
    rows, rej = [], []
    for l in open(os.path.join(HERE, "runs", f"kf_{name}.txt")):
        cid, exp, _, b, bp, _, k, kp = l.split()
        b, k, kp = int(b), int(k), int(kp)
        if exp == "1":
            assert c123[cid] == b, (cid, "baseline differs from C-123")
            assert hc[cid] == kp, (cid, "permutations differ from C-123 count", hc[cid], kp)
            rows.append((cid, b, k, kp))
        else:
            rej.append((b, k))
    d = [b - k for _, b, k, _ in rows]
    p = [kp for *_, kp in rows]
    # exact fit diff = s * perms + c over the 32 cases
    (c0, b0, k0, p0), (c1, b1, k1, p1) = min(rows, key=lambda r: r[3]), max(rows, key=lambda r: r[3])
    s = ((b1 - k1) - (b0 - k0)) / (p1 - p0)
    c = (b0 - k0) - s * p0
    exact = all((b - k) == s * pp + c for _, b, k, pp in rows)
    pred = [pp * (UNIT - OP) for pp in p]
    f = lambda xs: f"{min(xs):,} / {st.median(xs):,} / {max(xs):,}"
    print(f"== {name} (n={len(rows)} valid, {len(rej)} rejects)")
    print(f"baseline gas      min/median/max {f([r[1] for r in rows])}  (equal to C-123 geth on all {len(rows)})")
    print(f"keccakf1600 gas   min/median/max {f([r[2] for r in rows])}")
    print(f"difference        min/median/max {f(d)}")
    print(f"ratio baseline/kf min/median/max {min(r[1]/r[2] for r in rows):.2f} / {st.median(r[1]/r[2] for r in rows):.2f} / {max(r[1]/r[2] for r in rows):.2f}")
    print(f"permutations      min/median/max {f(p)}  (client counter, equal to C-123 count on all {len(rows)})")
    print(f"saved per permutation, diff/perms: min/median/max {min(x/y for x, y in zip(d, p)):,.1f} / {st.median(x/y for x, y in zip(d, p)):,.1f} / {max(x/y for x, y in zip(d, p)):,.1f}")
    print(f"exact fit diff = {s:,.0f} * perms + {c:,.0f}: {'holds on all cases' if exact else 'does NOT hold'}")
    print(f"check perms x (60,772 - 60): predicted median {st.median(pred):,}; measured/predicted min/median/max {min(x/y for x, y in zip(d, pred)):.4f} / {st.median(x/y for x, y in zip(d, pred)):.4f} / {max(x/y for x, y in zip(d, pred)):.4f}")
    print(f"kf gas per permutation (kf gas / perms) median {st.median(r[2]/r[3] for r in rows):,.1f}")
    print(f"rejects: baseline exec gas {min(x for x, _ in rej):,} to {max(x for x, _ in rej):,}; kf {min(y for _, y in rej):,} to {max(y for _, y in rej):,}")
    print(f"under EIP-7825 cap 16,777,216: baseline {sum(r[1] <= 16777216 for r in rows)} of {len(rows)}, kf {sum(r[2] <= 16777216 for r in rows)} of {len(rows)}")
