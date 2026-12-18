"""Cross check of the SHA2 verifier bodies on a set with earlier results: SLH-DSA-SHA2-128s.

Builds yul/check/SlhDsaSha2_128sVerifier.yul (C-152 gen_sha2.py) and yul/check/SlhDsaSha2_128sVerifierTuned.yul
(C-155 gen_sha2_tuned.py), each the same body with FIPS 205 SHA2-128s parameters, optimizer off;
converts the 38 eip8141/cases8141.txt cases (OpenSSL signatures, PR 5 layout key || msg || sig, M' =
0x00 || 0x00 || msg) to this interface (key || sig || 0x00 || msg), and asserts on go-ethereum `evm run`:
for each build, every verdict equals the cases file and the C-152 reference verifier, every valid case has an
exact boundary, and the SHA-256 precompile call count equals the reference count on every full-length case.
Writes runs/check_128s.txt. Usage: python3 -I check_128s.py EVM SOLC
"""
import os, statistics, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, ".."))
from measure import build, runner, R  # noqa: E402
from slhdsa_sha2_ref import Counter, Verifier  # noqa: E402

evm, solc = sys.argv[1], sys.argv[2]
SRC = "cases8141.txt"
cases = [l.split() for l in open(os.path.join(HERE, "..", "..", SRC))]
nvalid = sum(c[1] == "1" for c in cases)
lines = []
for tag, yul in (("noopt", "SlhDsaSha2_128sVerifier"), ("tuned_noopt", "SlhDsaSha2_128sVerifierTuned")):
    hexf = os.path.join(R, f"check_128s.{tag}.runtime.hex")
    build(solc, os.path.join(HERE, "yul", "check", yul + ".yul"), [], hexf)
    run = runner(evm, hexf)
    out, gas = [], []
    for cid, exp, cd in cases:
        b = bytes.fromhex(cd[2:])
        pk, msg, sig = b[:32], b[32:64], b[64:]
        c = Counter()
        rok = Verifier("SLH-DSA-SHA2-128s", c).verify(msg, sig, pk)
        assert rok == (exp == "1"), cid
        new = "0x" + (pk + sig + b"\x00" + msg).hex()
        ok, used, calls = run(new, 30_000_000, trace=True)
        assert ok == rok, (tag, cid)
        if len(sig) == 7856:
            assert calls == c.total, (tag, cid, calls, c.total)
        if ok:
            ok1, u1, _ = run(new, used)
            ok0, _, _ = run(new, used - 1)
            assert ok1 and u1 == used and not ok0, (tag, cid)
            gas.append(used)
        out.append(f"{tag} {cid} {exp} {used} {calls}")
    lines += out
    lines.append(f"SHA2-128s, {tag} ({yul}.yul): {len(out)} cases from eip8141/{SRC} ({nvalid} valid, {len(out) - nvalid} invalid); "
                 f"every verdict equal to the file and the reference; {len(gas)} valid with exact boundary; SHA-256 calls equal "
                 f"to the reference on every full-length case; gas min/median/max {min(gas):,} / {statistics.median(gas):,.0f} / {max(gas):,}")
    print(lines[-1])
open(os.path.join(R, "check_128s.txt"), "w").write("\n".join(lines) + "\n")
