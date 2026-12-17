#!/usr/bin/env python3
"""C-131: compare own results with C-124 (../keccakf1600). Run only after
results.md was committed (commit e49edfd), so C-124 could not shape it.

  python3 compare_c124.py           print the comparison, exit 0 if no disagreement
  python3 compare_c124.py --write   also rewrite compare-c124.md

Three comparisons:
  A  permutation: both own implementations vs C-124 keccakf_ref.keccak_f1600
  B  gas and MSIZE: own gas_needed vs C-124 crosscheck.expected_gas
  C  the 118 cases the patched geth recorded for C-124
     (geth/conformance_results.json), recomputed with the own bit-level
     permutation and the own opcode model
"""
import importlib.util
import json
import os
import random
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
C124 = os.path.join(HERE, "..", "keccakf1600")
sys.path.insert(0, HERE)
from keccakf_fips202 import keccak_f1600_bits, keccak_f1600_lanes, sponge  # noqa: E402
from verify import gas_needed, run_opcode, diff_bytes  # noqa: E402


def load(name):
    spec = importlib.util.spec_from_file_location("c124_" + name, os.path.join(C124, name + ".py"))
    mod = importlib.util.module_from_spec(spec)
    sys.path.insert(0, C124)
    spec.loader.exec_module(mod)
    sys.path.remove(C124)
    return mod


def main():
    ref = load("keccakf_ref")
    cc = load("crosscheck")
    lines = []
    bad = 0

    # A: permutation
    rnd = random.Random(1310124)
    states = [bytes(200), b"\xff" * 200, bytes(range(200)),
              bytes([6] + [0] * 134 + [0x80] + [0] * 64)]
    states += [bytes(rnd.randrange(256) for _ in range(200)) for _ in range(96)]
    a_bad = 0
    for s in states:
        want = ref.keccak_f1600(s)
        for name, perm in (("bits", keccak_f1600_bits), ("lanes", keccak_f1600_lanes)):
            d = diff_bytes(want, perm(s))
            if d:
                a_bad += 1
                lines.append("A MISMATCH %s impl, state %s...: %s" % (name, s[:8].hex(), d))
    lines.append("A permutation: %d states x 2 own implementations vs C-124 keccakf_ref: %d disagree"
                 % (len(states), a_bad))
    bad += a_bad

    # B: gas and MSIZE
    b_n = b_bad = 0
    for ln in range(0, 4097, 32):
        for off in list(range(0, 2100)) + [2**16, 2**20 + 7, 2**32, 2**40 + 1]:
            mine, words = gas_needed(off, ln)
            theirs, msize = cc.expected_gas(ln, off)
            b_n += 1
            if (mine, words * 32) != (theirs, msize):
                b_bad += 1
                if b_bad <= 5:
                    lines.append("B MISMATCH offset %d len %d: own gas %d MSIZE %d, C-124 gas %d MSIZE %d"
                                 % (off, ln, mine, words * 32, theirs, msize))
    lines.append("B gas and MSIZE: %d (offset, len) pairs, own formula vs C-124 crosscheck.expected_gas: %d disagree"
                 % (b_n, b_bad))
    bad += b_bad

    # C: geth records
    recs = json.load(open(os.path.join(C124, "geth", "conformance_results.json")))
    per = {}
    for r in recs:
        name = r["name"]
        pre = bytes.fromhex(r["pre_mem_hex"])
        post = bytes.fromhex(r["post_mem_hex"])
        why = None
        if name == "keccak256-equivalence":
            want, _ = sponge(keccak_f1600_bits, 136, 0x01, pre, 32)
            if post[:32] != want or post[32:64] != want:
                why = diff_bytes(want + want, post[:64])
        elif name == "stack-underflow":
            if run_opcode([], pre, 10**6).status != "underflow" or "stack underflow" not in r["err"]:
                why = "geth err %r" % r["err"]
        elif name == "overflow-offset":
            a, _, b = r["offset"].partition("-")
            off = 2 ** int(a[2:]) - int(b or 0)
            m = run_opcode([off], pre, r["gas_given_to_op"])
            if not (m.status == "oog" and m.memory == post and r["err"]):
                why = "own %s, geth err %r, memory %s" % (m.status, r["err"], diff_bytes(m.memory, post))
        elif name.startswith("oog-"):
            m = run_opcode([int(r["offset"])], pre, r["gas_given_to_op"])
            if not (m.status == "oog" and m.memory == post and r["err"] == "out of gas"):
                why = "own %s, geth err %r" % (m.status, r["err"])
        else:  # success cases, staticcall included
            off = int(r["offset"])
            m = run_opcode([off], pre, 10**9, perm=keccak_f1600_bits)
            if name == "staticcall":
                d = diff_bytes(m.memory[:200], post[:200])
            else:
                d = diff_bytes(m.memory, post)
            if d or m.gas_used != r["op_gas"] or m.msize != r["msize_after"] or r["err"]:
                why = "%s; own gas %d MSIZE %d, geth gas %d MSIZE %d" % (
                    d, m.gas_used, m.msize, r["op_gas"], r["msize_after"])
        k = per.setdefault(name, [0, 0])
        k[0] += 1
        if why:
            k[1] += 1
            lines.append("C MISMATCH %s offset %s: %s" % (name, r["offset"], why))
    c_bad = sum(v[1] for v in per.values())
    for name, (n, nb) in per.items():
        lines.append("C geth record %-22s %3d cases, %d disagree" % (name, n, nb))
    lines.append("C total: %d recorded geth cases recomputed with the own bit-level permutation and model: %d disagree"
                 % (len(recs), c_bad))
    bad += c_bad
    lines.append("disagreements with C-124: %d" % bad)
    print("\n".join(lines))
    if "--write" in sys.argv:
        md = ["# C-131 versus C-124", "",
              "Generated by `python3 compare_c124.py --write`, after `results.md` was committed (e49edfd).",
              "C-124 files read: `../keccakf1600/keccakf_ref.py`, `crosscheck.py`, `vectors.md`, `geth/conformance_results.json`.",
              "", "```text"] + lines + ["```", ""]
        open(os.path.join(HERE, "compare-c124.md"), "w").write("\n".join(md))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
