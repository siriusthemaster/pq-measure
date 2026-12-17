"""Builds runs/summary.txt from runs/revm_<set>.txt, runs/geth_<set>.txt, runs/hash_counts.txt and the corpora.
Gas per verify = smallest call gas that succeeds (binary search boundary), measured, local.
Calldata columns are computed from the real byte counts of the full input key || msg || sig."""
import os, statistics, sys
here = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
os.chdir(here)
tags = {"SHA2-192s": "SLH192S", "SHAKE-128s": "SLHSHAKE128S", "SHAKE-192s": "SLHSHAKE192S"}
def rng(v): return f"{min(v):,} to {max(v):,}" if min(v) != max(v) else f"{min(v):,}"
out = []
for name in sys.argv[1:] or tags:
    if not os.path.exists(f"runs/revm_{name}.txt"): continue
    g = [int(l.split()[3]) for l in open(f"runs/revm_{name}.txt") if l.split()[2:3] == ["1"]]
    rej = [int(l.split()[3]) for l in open(f"runs/geth_{name}.txt") if "reject_exec_gas" in l] if os.path.exists(f"runs/geth_{name}.txt") else []
    std, f7623, f7976, zs, lens = [], [], [], [], set()
    for l in open(f"cases_{name}.txt"):
        cid, e, h = l.split()
        if e != "1": continue
        b = bytes.fromhex(h[2:]); z = b.count(0); nz = len(b) - z
        lens.add(len(b)); zs.append(z)
        std.append(4 * z + 16 * nz); f7623.append(10 * (z + 4 * nz)); f7976.append(64 * len(b))
    hc = {}
    for l in open("runs/hash_counts.txt"):
        p = l.split()
        if p[0] == name and p[1] == "SUMMARY": hc[p[2]] = (int(p[4]), float(p[6]), int(p[8]))
    out.append(f"== {name}")
    out.append(f"valid n {len(g)}; verify gas min {min(g):,} median {statistics.median(g):,.0f} max {max(g):,} spread {max(g) - min(g):,}")
    out.append(f"reject exec gas (geth evm, {len(rej)} cases): " + (rng(rej) if rej else "not run"))
    out.append(f"input bytes {sorted(lens)}; zero bytes per input {rng(zs)}")
    out.append(f"calldata gas standard {rng(std)}; EIP-7623 floor {rng(f7623)}; EIP-7976 floor {rng(f7976)} (excl. 21,000)")
    for k, (a, m, b) in hc.items():
        out.append(f"{k} per verify min {a:,} median {m:,.1f} max {b:,}")
    out.append(f"exceeds EIP-7825 tx cap 16,777,216: {sum(x > 16777216 for x in g)} of {len(g)}; exceeds 60M block: {sum(x > 60_000_000 for x in g)} of {len(g)}")
open("runs/summary.txt", "w").write("\n".join(out) + "\n")
print("\n".join(out))
