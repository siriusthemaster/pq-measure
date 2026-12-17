"""Cross check the geth EIP-8563 patch results against keccakf_ref.py.

Usage: python3 -I crosscheck.py results.json
Recomputes, for every recorded case, the expected memory after KECCAKF1600
(zero extension to the new word size, [offset, offset + 200) permuted by the
independent Keccak-f, all other bytes unchanged) and the expected gas
60 + memory expansion (3 per word + words^2 // 512), then compares with
what the patched geth measured.
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from keccakf_ref import keccak_f1600, keccak256  # noqa: E402


def mem_cost(words):
    return 3 * words + words * words // 512


def expected_gas(msize_before, offset):
    w0 = msize_before // 32
    w1 = max(w0, (offset + 200 + 31) // 32)
    return 60 + mem_cost(w1) - mem_cost(w0), w1 * 32


def main(path):
    recs = json.load(open(path))
    ok = fail = 0
    for r in recs:
        name = r["name"]
        if name == "keccak256-equivalence":
            msg = bytes.fromhex(r["pre_mem_hex"])
            out = bytes.fromhex(r["post_mem_hex"])
            good = out[:32] == keccak256(msg) and out[32:] == keccak256(msg)
        elif name in ("vector1", "vector2", "word-boundary", "random") or name.startswith(("adjacent", "ok-")):
            off = int(r["offset"])
            pre = bytes.fromhex(r["pre_mem_hex"])
            post = bytes.fromhex(r["post_mem_hex"])
            gas, msize = expected_gas(len(pre), off)
            exp = bytearray(pre + bytes(msize - len(pre)))
            exp[off:off + 200] = keccak_f1600(bytes(exp[off:off + 200]))
            good = bytes(exp) == post and gas == r["op_gas"] and msize == r["msize_after"]
        elif name == "staticcall":
            good = bytes.fromhex(r["post_mem_hex"]) == keccak_f1600(bytes(200)) and r["op_gas"] == 81
        elif name.startswith("oog-") or name == "overflow-offset":
            good = r["pre_mem_hex"] == r["post_mem_hex"] and r["err"] in ("out of gas", "gas uint64 overflow")
        elif name == "stack-underflow":
            good = "stack underflow" in r["err"]
        else:
            print("unknown case", name)
            good = False
        if good:
            ok += 1
        else:
            fail += 1
            print("MISMATCH", name, r["offset"])
    print(f"crosscheck: {ok} cases agree with keccakf_ref.py, {fail} mismatches")
    return fail


if __name__ == "__main__":
    sys.exit(1 if main(sys.argv[1]) else 0)
