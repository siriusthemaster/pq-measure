"""C-150 table: SLH-DSA-SHAKE-128-24 verify gas, baseline against KECCAKF1600, plus calldata (C-125 rules).
Reads only run files and cases_128_24.txt. Writes runs/summary_c150.txt (also printed).

Calldata rules as in C-125 (pq-measure claude/c-C-125-calldata 3c4c95e, eip8141/calldata/calldata.py):
tokens = zero bytes + 4 x nonzero bytes; standard 4 per token (EIP-7623, EIP-7976); EIP-7623 floor 10 per
token; EIP-7976 floor 64 per byte; EIP-8141 proof frame 16 per byte flat. Total = 21,000 + max(standard +
execution, floor). Here each case is priced on its own full calldata (PK || SIG || ctx byte || ctx || msg)
paired with its own measured execution gas, not min + min as in C-125.
"""
import os, statistics
HERE = os.path.dirname(os.path.abspath(__file__))
R = os.path.join(HERE, "runs")
med = statistics.median
CAP = 16_777_216  # EIP-7825
SIGB = 3856
BUILDS = [
    ("base_noopt", "baseline: Keccak-f[1600] in EVM code, optimizer off (C-123 design)"),
    ("kf_noopt", "KECCAKF1600 straight port, optimizer off (C-124 design)"),
    ("kf_opt200", "KECCAKF1600 straight port, --optimize runs 200"),
    ("tuned_noopt", "KECCAKF1600 C-132 tuned sponge entry, optimizer off"),
    ("tuned_opt200", "KECCAKF1600 C-132 tuned sponge entry, --optimize runs 200"),
]


def rng(x):
    m = med(x)
    return f"{min(x):,} / {int(m):,} / {max(x):,}" if m == int(m) else f"{min(x):,} / {m:,.1f} / {max(x):,}"


cases = {l.split()[0]: l.split() for l in open(os.path.join(HERE, "cases_128_24.txt"))}
valid = [c for c, r in cases.items() if r[1] == "1"]
gas = {v: {l.split()[0]: l.split() for l in open(os.path.join(R, f"gas.{v}.txt"))} for v, _ in BUILDS}
L = []
P = L.append
P("== SLH-DSA-SHAKE-128-24 (NIST SP 800-230 ipd), local patched go-ethereum evm (C-124 patch), Prague + EIP-8563")
P(f"cases: {len(cases)} ({len(valid)} valid: 16 NIST ACVP, 4 pycryptodome 4.8.0; {len(cases) - len(valid)} invalid: 12 ACVP, 30 own)")
perms = [int(cases[c][2]) for c in valid]
for v, _ in BUILDS[1:]:
    assert [int(gas[v][c][3]) for c in valid] == perms, v
acvp = [int(cases[c][2]) for c in valid if c.startswith("acvp")]
pyc = [int(cases[c][2]) for c in valid if c.startswith("pyc")]
P(f"permutations per verify (client counter = C-143 reference count on every valid case and every full-length reject):")
P(f"  ACVP valid n={len(acvp)}: {rng(acvp)}   pycryptodome n={len(pyc)}: {rng(pyc)}   all n={len(perms)}: {rng(perms)}")
P("")
P("| Build | Verify gas min / median / max | Under EIP-7825 cap | Rejects gas range | Gas per perm (median) | Overhead per perm above 60 (median) |")
P("| --- | --- | ---: | --- | ---: | ---: |")
base = [int(gas["base_noopt"][c][2]) for c in valid]
for v, desc in BUILDS:
    g = [int(gas[v][c][2]) for c in valid]
    rej = [int(r[2]) for c, r in gas[v].items() if r[1] == "0"]
    per = [x / p for x, p in zip(g, perms)]
    P(f"| {v}: {desc} | {rng(g)} | {sum(x <= CAP for x in g)} of {len(g)} | {min(rej):,} to {max(rej):,} | {med(per):,.1f} | {med(per) - 60:,.1f} |")
P("")
P("| KECCAKF1600 build | Saved vs baseline min / median / max | Ratio baseline / build min / median / max | 60 x perms share of verify gas (median) |")
P("| --- | --- | --- | ---: |")
for v, _ in BUILDS[1:]:
    g = [int(gas[v][c][2]) for c in valid]
    d = [b - x for b, x in zip(base, g)]
    ra = [b / x for b, x in zip(base, g)]
    P(f"| {v} | {rng(d)} | {min(ra):.2f} / {med(ra):.2f} / {max(ra):.2f} | {med([60 * p / x for p, x in zip(perms, g)]) * 100:.1f} % |")
# saving per permutation. Not an exact linear fit as in C-124 (one patched byte there): baseline and port
# are compiled separately here, so left and right branches of the Merkle steps cost slightly different gas
# per build, and those counts vary per signature.
g = [int(gas["kf_noopt"][c][2]) for c in valid]
sp = [(b - x) / p for b, x, p in zip(base, g, perms)]
P(f"\n(baseline - kf_noopt) / perms min / median / max: {min(sp):,.1f} / {med(sp):,.1f} / {max(sp):,.1f} gas per permutation")
P("\n== Calldata (C-125 rules), per valid case on its own calldata, computed from measured bytes")
cols = []
for c in valid:
    b = bytes.fromhex(cases[c][3][2:])
    sig = b[32:32 + SIGB]
    z, nz = b.count(0), len(b) - b.count(0)
    t = z + 4 * nz
    cols.append(dict(len=len(b), z=z, sigz=sig.count(0), std=4 * t, f23=10 * t, f76=64 * len(b), p8141=16 * len(b)))
P(f"calldata bytes {rng([x['len'] for x in cols])} (signature {SIGB}, PK 32, ctx byte 1, msg 32 or 64)")
P(f"zero bytes in calldata {rng([x['z'] for x in cols])}, in the signature alone {rng([x['sigz'] for x in cols])}")
P(f"standard 4/16 {rng([x['std'] for x in cols])}; EIP-7623 floor 10/40 {rng([x['f23'] for x in cols])}; "
  f"EIP-7976 floor 64/byte {rng([x['f76'] for x in cols])}; EIP-8141 proof frame 16/byte {rng([x['p8141'] for x in cols])}")
P(f"signature alone, all-nonzero bound: standard {16 * SIGB:,}, EIP-7623 floor {40 * SIGB:,}, EIP-7976 floor {64 * SIGB:,}, EIP-8141 {16 * SIGB:,}")
P("")
P("| Build | Total EIP-7623 incl. 21,000 | Binding under 7623 | Total EIP-7976 incl. 21,000 | Binding under 7976 |")
P("| --- | --- | --- | --- | --- |")
for v, _ in BUILDS:
    g = [int(gas[v][c][2]) for c in valid]
    t23 = [21000 + max(x["std"] + e, x["f23"]) for x, e in zip(cols, g)]
    t76 = [21000 + max(x["std"] + e, x["f76"]) for x, e in zip(cols, g)]
    b23 = sum(x["std"] + e < x["f23"] for x, e in zip(cols, g))
    b76 = sum(x["std"] + e < x["f76"] for x, e in zip(cols, g))
    w = lambda k: "standard + execution in all" if k == 0 else (f"floor in all {k}" if k == len(g) else f"floor in {k} of {len(g)}")
    P(f"| {v} | {rng(t23)} | {w(b23)} | {rng(t76)} | {w(b76)} |")
open(os.path.join(R, "summary_c150.txt"), "w").write("\n".join(L) + "\n")
print("\n".join(L))
