"""Cross check of the SHA2 verifier body (gen_sha2.py) on a set with earlier results: SLH-DSA-SHA2-128s.

Builds yul/check/SlhDsaSha2_128sVerifier.yul (the same body with FIPS 205 SHA2-128s parameters, optimizer off),
converts the 38 eip8141/cases8141.txt cases (OpenSSL signatures, PR 5 layout key || msg || sig, M' =
0x00 || 0x00 || msg) to this interface (key || sig || 0x00 || msg), and asserts on go-ethereum `evm run`:
every verdict equals the cases file and the C-152 reference verifier, every valid case has an exact boundary,
and the SHA-256 precompile call count equals the reference count on every full-length case.
Writes runs/check_128s.txt. Usage: python3 -I check_128s.py EVM SOLC
"""
import os, statistics, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, ".."))
from measure import build, runner, R  # noqa: E402
from slhdsa_sha2_ref import Counter, Verifier  # noqa: E402

evm, solc = sys.argv[1], sys.argv[2]
hexf = os.path.join(R, "check_128s.noopt.runtime.hex")
build(solc, os.path.join(HERE, "yul", "check", "SlhDsaSha2_128sVerifier.yul"), [], hexf)
run = runner(evm, hexf)
out, gas = [], []
for line in open(os.path.join(HERE, "..", "..", "cases8141.txt")):
    cid, exp, cd = line.split()
    b = bytes.fromhex(cd[2:])
    pk, msg, sig = b[:32], b[32:64], b[64:]
    c = Counter()
    rok = Verifier("SLH-DSA-SHA2-128s", c).verify(msg, sig, pk)
    assert rok == (exp == "1"), cid
    new = "0x" + (pk + sig + b"\x00" + msg).hex()
    ok, used, calls = run(new, 30_000_000, trace=True)
    assert ok == rok, cid
    if len(sig) == 7856:
        assert calls == c.total, (cid, calls, c.total)
    if ok:
        ok1, u1, _ = run(new, used)
        ok0, _, _ = run(new, used - 1)
        assert ok1 and u1 == used and not ok0, cid
        gas.append(used)
    out.append(f"{cid} {exp} {used} {calls}")
s = (f"SHA2-128s through the C-152 body: {len(out)} cases8141.txt cases, verdicts equal, {len(gas)} valid with exact "
     f"boundary and SHA-256 calls equal to the reference; gas min/median/max {min(gas):,} / "
     f"{statistics.median(gas):,.0f} / {max(gas):,}")
open(os.path.join(R, "check_128s.txt"), "w").write("\n".join(out) + "\n" + s + "\n")
print(s)
