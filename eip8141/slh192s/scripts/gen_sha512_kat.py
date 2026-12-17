"""Writes ../sha512_kat.txt: SHA-512 known answers from Python hashlib for every input length 0..300
(covers all padding boundaries 111/112 and 239/240) plus FIPS 180-4 "abc"."""
import hashlib, os
rows = [b"abc"] + [hashlib.shake_256(b"kat%d" % i).digest(i) for i in range(301)]
p = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "sha512_kat.txt")
open(p, "w").write("".join(f"0x{r.hex()} 0x{hashlib.sha512(r).hexdigest()}\n" for r in rows))
