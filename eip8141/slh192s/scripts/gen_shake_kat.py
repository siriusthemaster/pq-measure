"""Writes ../shake256_kat.txt: first 64 bytes of SHAKE256 from Python hashlib for input lengths 0..400
(covers the rate boundaries 135/136/137 and 271/272/273)."""
import hashlib, os
rows = [hashlib.shake_256(b"skat%d" % i).digest(i) for i in range(401)]
p = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "shake256_kat.txt")
open(p, "w").write("".join(f"0x{r.hex()} 0x{hashlib.shake_256(r).hexdigest(64)}\n" for r in rows))
