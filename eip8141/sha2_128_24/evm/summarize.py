"""C-152 table: SLH-DSA-SHA2-128-24 verify gas (SHA-256 precompile path), plus calldata (C-125 rules).
Reads only run files and cases_sha2_128_24.txt. Writes runs/summary_c152.txt (the C-152 straight builds,
unchanged) and runs/summary_c155.txt (adds the C-155 tuned builds); prints the latter.

Calldata rules as in C-125 and C-150 (pq-measure claude/c-C-125-calldata 3c4c95e, eip8141/calldata/calldata.py):
tokens = zero bytes + 4 x nonzero bytes; standard 4 per token; EIP-7623 floor 10 per token; EIP-7976 floor 64
per byte; EIP-8141 proof frame 16 per byte flat. Total = 21,000 + max(standard + execution, floor). Each case
is priced on its own full calldata paired with its own measured execution gas.
SHAKE-128-24 comparison: C-150 run files in ../../keccakf1600/shake128_24/evm/runs/ (same 20-signature shape:
16 ACVP plus 4 pycryptodome, a different set of signatures).
"""
import os, statistics
HERE = os.path.dirname(os.path.abspath(__file__))
R = os.path.join(HERE, "runs")
C150 = os.path.join(HERE, "..", "..", "keccakf1600", "shake128_24", "evm", "runs")
med = statistics.median
CAP = 16_777_216  # EIP-7825
SIGB = 3856
C152 = [("noopt", "SHA-256 precompile, optimizer off"), ("opt200", "SHA-256 precompile, --optimize runs 200")]
C155 = C152 + [("tuned_noopt", "C-155 tuned call staging, optimizer off"), ("tuned_opt200", "C-155 tuned call staging, --optimize runs 200")]


def rng(x):
    m = med(x)
    return f"{min(x):,} / {int(m):,} / {max(x):,}" if m == int(m) else f"{min(x):,} / {m:,.1f} / {max(x):,}"


def pgas(length):
    return 60 + 12 * ((length + 31) // 32)


def summary(BUILDS):
    cases = {l.split()[0]: l.split() for l in open(os.path.join(HERE, "cases_sha2_128_24.txt"))}
    valid = [c for c, r in cases.items() if r[1] == "1"]
    gas = {v: {l.split()[0]: l.split() for l in open(os.path.join(R, f"gas.{v}.txt"))} for v, _ in BUILDS}
    L = []
    P = L.append
    P("== SLH-DSA-SHA2-128-24 (NIST SP 800-230 ipd), local go-ethereum evm run, Prague, SHA-256 precompile (0x02)")
    P(f"cases: {len(cases)} ({len(valid)} valid: 16 NIST ACVP, 4 pycryptodome 4.8.0; {len(cases) - len(valid)} invalid: 12 ACVP, 30 own)")
    calls = [int(cases[c][2]) for c in valid]
    for v, _ in BUILDS:
        assert [int(gas[v][c][3]) for c in valid] == calls, v
    acvp = [int(cases[c][2]) for c in valid if c.startswith("acvp")]
    pyc = [int(cases[c][2]) for c in valid if c.startswith("pyc")]
    P("SHA-256 precompile calls per verify (trace count = C-152 reference count on every valid case and every full-length reject):")
    P(f"  ACVP valid n={len(acvp)}: {rng(acvp)}   pycryptodome n={len(pyc)}: {rng(pyc)}   all n={len(calls)}: {rng(calls)}")
    P("")
    P("| Build | Verify gas min / median / max | Under EIP-7825 cap | Rejects gas range | Gas per SHA-256 call (median) |")
    P("| --- | --- | ---: | --- | ---: |")
    for v, desc in BUILDS:
        g = [int(gas[v][c][2]) for c in valid]
        rej = [int(r[2]) for c, r in gas[v].items() if r[1] == "0"]
        P(f"| {v}: {desc} | {rng(g)} | {sum(x <= CAP for x in g)} of {len(g)} | {min(rej):,} to {max(rej):,} | {med([x / p for x, p in zip(g, calls)]):,.1f} |")
    P("")
    P("Precompile charges inside a verify (computed: 60 + 12 x words per call, plus the 100 gas warm STATICCALL each):")
    P("  " + "; ".join(f"{k} {l:,} bytes {pgas(l)}" for k, l in [("F", 102), ("H", 118), ("T_k", 182), ("T_len", 1174), ("H_msg inner (64-byte msg, empty ctx)", 114), ("MGF1", 68)]))
    import json
    pg = {f"acvp-{r['kind']}-tg{r['tgId']}-tc{r['tcId']}": r["precompile_gas"] for r in json.load(open(os.path.join(HERE, "..", "runs", "acvp_counts.json")))["rows"]}
    pg.update({f"pyc-{r['case']}": r["precompile_gas"] for r in json.load(open(os.path.join(HERE, "..", "corpus", "sha256_counts.json")))["rows"]})
    fixed = [pg[c] + 100 * int(cases[c][2]) for c in valid]
    P(f"precompile charges per verify (computed from the reference call lengths): {rng([pg[c] for c in valid])}; plus 100 per STATICCALL: {rng(fixed)}")
    for v, _ in BUILDS:
        g = [int(gas[v][c][2]) for c in valid]
        P(f"  {v}: share of verify gas {med([f / x for f, x in zip(fixed, g)]) * 100:.1f} % (median); the rest, {rng([x - f for f, x in zip(fixed, g)])}, is EVM code around the calls")
    P("")
    P("== Against SHAKE-128-24 (C-150 run files, medians over each set's own 20 valid signatures)")
    s150 = {}
    for v in ("base_noopt", "kf_noopt", "tuned_noopt", "tuned_opt200"):
        rows = [l.split() for l in open(os.path.join(C150, f"gas.{v}.txt"))]
        s150[v] = med([int(r[2]) for r in rows if r[1] == "1"])
    for v, _ in BUILDS:
        m = med([int(gas[v][c][2]) for c in valid])
        P(f"  SHA2 {v} median {m:,.0f}: SHAKE base_noopt {s150['base_noopt']:,.0f} ({s150['base_noopt'] / m:.1f} x), "
          f"kf_noopt {s150['kf_noopt']:,.0f} ({s150['kf_noopt'] / m:.2f} x), tuned_noopt {s150['tuned_noopt']:,.0f} ({s150['tuned_noopt'] / m:.2f} x), "
          f"tuned_opt200 {s150['tuned_opt200']:,.0f} ({s150['tuned_opt200'] / m:.2f} x)")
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
    return L


open(os.path.join(R, "summary_c152.txt"), "w").write("\n".join(summary(C152)) + "\n")
L = summary(C155)
open(os.path.join(R, "summary_c155.txt"), "w").write("\n".join(L) + "\n")
print("\n".join(L))
