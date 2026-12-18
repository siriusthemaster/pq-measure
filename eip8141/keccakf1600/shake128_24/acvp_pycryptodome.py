"""Cross check: pycryptodome 4.8.0 verifies every ACVP SLH-DSA-SHAKE-128-24 vector in acvp_shake128_24.json
and must agree with NIST's expected verdict. Usage: python3 -I acvp_pycryptodome.py"""
import json, os
from Crypto import __version__ as V
from Crypto.PublicKey import SLHDSA
from Crypto.Signature import slhdsa

assert V == "4.8.0", V
v = json.load(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "acvp_shake128_24.json")))
agree = 0
for t in v["tests"]:
    key = SLHDSA.construct(param_set=SLHDSA.SLH_DSA_SHAKE_128_24, pk=bytes.fromhex(t["pk"]))
    try:
        slhdsa.new(key, context=bytes.fromhex(t["context"])).verify(bytes.fromhex(t["message"]), bytes.fromhex(t["signature"]))
        ok = True
    except ValueError:
        ok = False
    assert ok == t["expected"], (t["kind"], t["tcId"], ok)
    agree += 1
print(f"pycryptodome {V}: {agree} of {len(v['tests'])} ACVP SLH-DSA-SHAKE-128-24 vectors agree with the expected verdict")
