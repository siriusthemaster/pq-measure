"""Cross check of the generalised verifier body (gen_128_24.py) on a set with C-123 results.

Builds yul/check/SlhDsaShake128sVerifierKF.yul (the same body with SHAKE-128s parameters, straight port,
optimizer off), converts the 42 C-123 SHAKE-128s cases (key || msg || sig) to this interface
(key || sig || 0x00 || msg; the C-123 M' is 0x00 || 0x00 || msg), and asserts on the patched evm:
every verdict equals C-123's, every valid case has an exact boundary, and the client KECCAKF1600 counter
equals the C-123 reference count (eip8141/slh192s/runs/hash_counts.txt) on all 32 valid cases.
Writes runs/check_128s.txt. Usage: python3 -I check_128s.py EVM SOLC
"""
import os, statistics, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from measure import build, runner, R, SLH  # noqa: E402

evm, solc = sys.argv[1], sys.argv[2]
hexf = os.path.join(R, "check_128s.kf_noopt.runtime.hex")
build(solc, os.path.join(HERE, "yul", "check", "SlhDsaShake128sVerifierKF.yul"), [], hexf)
run = runner(evm, hexf)
hc = {}
for l in open(os.path.join(SLH, "runs", "hash_counts.txt")):
    p = l.split()
    if p[0] == "SHAKE-128s" and p[1] != "SUMMARY":
        hc[p[1]] = int(p[p.index("keccak_perms") + 1])
out, gas = [], []
for line in open(os.path.join(SLH, "cases_SHAKE-128s.txt")):
    cid, exp, cd = line.split()
    b = bytes.fromhex(cd[2:])
    new = "0x" + (b[:32] + b[64:] + b"\x00" + b[32:64]).hex()
    ok, used, perms = run(new, 30_000_000)
    assert ok == (exp == "1"), cid
    if ok:
        assert perms == hc[cid], (cid, perms, hc[cid])
        ok1, u1, _ = run(new, used)
        ok0, _, _ = run(new, used - 1)
        assert ok1 and u1 == used and not ok0, cid
        gas.append(used)
    out.append(f"{cid} {exp} {used} {perms}")
s = (f"SHAKE-128s through the generalised body: {len(out)} C-123 cases, verdicts equal, {len(gas)} valid with exact "
     f"boundary and permutations equal to C-123 hash_counts.txt; gas min/median/max {min(gas):,} / "
     f"{statistics.median(gas):,.0f} / {max(gas):,}")
open(os.path.join(R, "check_128s.txt"), "w").write("\n".join(out) + "\n" + s + "\n")
print(s)
