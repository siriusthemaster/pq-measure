"""C-157 table from run files only. Writes runs/summary_c157.txt.
Inputs: runs/gas.<set>.<variant>.txt (this folder), and for the comparison rows
../../sha2_128_24/evm/runs/gas.tuned_opt200.txt and gas.tuned_noopt.txt (C-155 tuned SHA2-128-24),
../../sha2_128_24/evm/runs/check_128s.txt (C-155 tuned body on SHA2-128s, tuned_noopt),
../kfanalysis/runs/gas_SHAKE-128s.tuned_opt200.txt (C-132, C-123 calldata interface),
../../slh192s/runs/summary.txt (C-123 SHA2-192s, plain EVM SHA-512).
"""
import os, re, statistics
HERE = os.path.dirname(os.path.abspath(__file__))
R = os.path.join(HERE, "runs")
E = os.path.join(HERE, "..", "..")
med = statistics.median
SETS = ("SHAKE-128-24", "SHAKE-128s", "SHAKE-192s")
VARS = ("tuned_noopt", "tuned_opt200", "unrolled_noopt", "unrolled_opt200")


def load(path):
    rows = [l.split() for l in open(path) if l.split()[1] == "1"]
    return [int(r[2]) for r in rows], [int(r[3]) for r in rows]


def rej(path):
    g = [int(l.split()[2]) for l in open(path) if l.split()[1] == "0"]
    return f"{min(g):,} to {max(g):,}"


def rng(x):
    return f"{min(x):,} / {med(x):,.0f} / {max(x):,}"


out = ["== C-157: tuned SHAKE KECCAKF1600 body with the C-155 tuning steps, local patched go-ethereum evm (C-124 patch), Prague + EIP-8563",
       "calldata interface PK || SIG || len(ctx) || ctx || msg for every build (C-150); C-123 cases converted, nothing re-signed", ""]
M = {}
for s in SETS:
    allc = len(open(os.path.join(R, f"gas.{s}.tuned_noopt.txt")).read().split("\n")) - 1
    g0, p0 = load(os.path.join(R, f"gas.{s}.tuned_noopt.txt"))
    out.append(f"-- SLH-DSA-{s}: {allc} cases ({len(g0)} valid), permutations min/median/max {rng(p0)} (equal on every build)")
    out.append(f"   {'build':16s} {'verify gas min / median / max':36s} {'60 x perms (median)':>20s} {'overhead/perm (median)':>23s} {'rejects':>24s}")
    for v in VARS:
        g, p = load(os.path.join(R, f"gas.{s}.{v}.txt"))
        assert p == p0, (s, v)
        M[s, v] = g
        oh = med([(a - 60 * b) / b for a, b in zip(g, p)])
        out.append(f"   {v:16s} {rng(g):36s} {60 * med(p):>20,.0f} {oh:>23,.1f} {rej(os.path.join(R, f'gas.{s}.{v}.txt')):>24s}")
    for o in ("noopt", "opt200"):
        a, b = M[s, "tuned_" + o], M[s, "unrolled_" + o]
        out.append(f"   unrolled_{o} / tuned_{o} median {med(b) / med(a):.3f}, saved median {med(a) - med(b):,.0f}")
    out.append("")
sha = {v: load(os.path.join(E, "sha2_128_24", "evm", "runs", f"gas.{v}.txt"))[0] for v in ("tuned_noopt", "tuned_opt200")}
t = open(os.path.join(E, "sha2_128_24", "evm", "runs", "check_128s.txt")).read()
s128 = [int(re.findall(r"gas min/median/max [\d,]+ / ([\d,]+) / [\d,]+", t)[-1].replace(",", ""))]
c132 = load(os.path.join(HERE, "..", "kfanalysis", "runs", "gas_SHAKE-128s.tuned_opt200.txt"))[0]
out.append("== Like for like with the tuned SHA2 side (medians, each set on its own corpus)")
for o in ("noopt", "opt200"):
    out.append(f"   128-24 {o}: SHA2 tuned_{o} (C-155) {med(sha['tuned_' + o]):,.1f}; SHAKE tuned_{o} {med(M['SHAKE-128-24', 'tuned_' + o]):,.0f} "
               f"({med(M['SHAKE-128-24', 'tuned_' + o]) / med(sha['tuned_' + o]):.3f} x); SHAKE unrolled_{o} "
               f"{med(M['SHAKE-128-24', 'unrolled_' + o]):,.0f} ({med(M['SHAKE-128-24', 'unrolled_' + o]) / med(sha['tuned_' + o]):.3f} x)")
out.append(f"   128s: SHA2-128s tuned body (C-155 check_128s, tuned_noopt) median {s128[0]:,}; SHAKE-128s unrolled_noopt "
           f"{med(M['SHAKE-128s', 'unrolled_noopt']):,.0f} ({med(M['SHAKE-128s', 'unrolled_noopt']) / s128[0]:.3f} x), unrolled_opt200 "
           f"{med(M['SHAKE-128s', 'unrolled_opt200']):,.0f} ({med(M['SHAKE-128s', 'unrolled_opt200']) / s128[0]:.3f} x)")
out.append(f"   128s: C-132 tuned_opt200 on the C-123 interface median {med(c132):,.0f}; the same tuning on this interface {med(M['SHAKE-128s', 'tuned_opt200']):,.0f}")
out.append("")
open(os.path.join(R, "summary_c157.txt"), "w").write("\n".join(out))
print("\n".join(out))
