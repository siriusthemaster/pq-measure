#!/usr/bin/env python3
"""C-131: independent check of every test case in ethereum/EIPs PR 12961
(EIP-8563, KECCAKF1600, opcode 0x21) at head commit d98dc1a.

  python3 verify.py            one line per PR case, exit 0 if all match
  python3 verify.py --write    also rewrite results.md
  python3 verify.py --external also recompute the KECCAK256 digests with
                               `cast keccak` and `openssl dgst -keccak-256`

The expected values are read from pr12961-test-cases.md, which is the
"Test Cases" section of EIPS/eip-8563.md cut verbatim from the PR diff.
The permutation is keccakf_fips202.py (two implementations written from
FIPS 202). The opcode is modelled here from the Specification section of
the EIP, steps 1 to 4, with unbounded integers. Gas is computed from the
EIP formula 60 + memory_expansion_cost with the standard EVM memory cost
3 * words + words^2 // 512. Nothing in this file reads
eip8141/keccakf1600/ (C-124).
"""
import hashlib
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from keccakf_fips202 import (keccak_f1600_bits, keccak_f1600_lanes,  # noqa: E402
                             sponge)

PR_HEAD = "d98dc1a49cdfe568e8b43e833198f4d7e14d0f88"
PR_FILE_SHA256 = "f6c1616dd583b4bb4136010ea2e1919c9b95d89ac839d4e8e7b6c19ad4497f01"
SECTION_SHA256 = "97ed7638785e900b9bc58e2a1f94dbe2ad38cd6c8b104b3fe0b9e8b226eb2e57"
SECTION = os.path.join(HERE, "pr12961-test-cases.md")

BASE_GAS = 60
U64_MAX = (1 << 64) - 1
U256 = 1 << 256


# ---------------------------------------------------------------- EVM model

def mem_cost(words):
    return 3 * words + words * words // 512


def words_for(size):
    return (size + 31) // 32


class Result:
    def __init__(self, status, memory, gas_used, need=None):
        self.status = status        # "ok", "oog", "underflow"
        self.memory = bytes(memory)
        self.gas_used = gas_used
        self.need = need            # gas the opcode needs (ok and oog)

    @property
    def msize(self):
        return len(self.memory)


def gas_needed(offset, mem_len):
    assert mem_len % 32 == 0
    new_words = max(words_for(offset + 200), mem_len // 32)
    return BASE_GAS + mem_cost(new_words) - mem_cost(mem_len // 32), new_words


def run_opcode(stack, memory, gas, perm=keccak_f1600_lanes, static=False):
    """EIP-8563 steps 1 to 4. `static` is accepted and has no effect: the
    opcode touches memory only, so the model has nothing to forbid."""
    memory = bytearray(memory)
    if not stack:
        return Result("underflow", memory, gas)
    offset = stack.pop()
    assert 0 <= offset < U256
    need, new_words = gas_needed(offset, len(memory))
    if gas < need:
        return Result("oog", memory, gas, need)
    if new_words * 32 > len(memory):
        memory.extend(bytes(new_words * 32 - len(memory)))
    memory[offset:offset + 200] = perm(memory[offset:offset + 200])
    return Result("ok", memory, need, need)


# ---------------------------------------------------------------- reporting

LINES = []
FAILED = []


def emit(case, ok, detail):
    line = "%-8s %-8s %s" % (case, "MATCH" if ok else "MISMATCH", detail)
    LINES.append((case, ok, detail))
    if not ok:
        FAILED.append(case)
    print(line)


def diff_bytes(expected, got):
    """None if equal, else text with the first differing byte offset."""
    if expected == got:
        return None
    if len(expected) != len(got):
        return "length expected %d got %d" % (len(expected), len(got))
    bad = [i for i in range(len(expected)) if expected[i] != got[i]]
    i = bad[0]
    return "first diff at byte offset %d: expected 0x%02x got 0x%02x (%d of %d bytes differ)" % (
        i, expected[i], got[i], len(bad), len(expected))


def cmp_bytes(case, what, expected, got):
    d = diff_bytes(expected, got)
    emit(case, d is None, "%s: %s" % (what, "%d bytes equal" % len(got) if d is None else d))


def cmp_val(case, what, expected, got):
    emit(case, expected == got, "%s: expected %s got %s" % (what, expected, got))


# ---------------------------------------------------------------- PR text

def load_pr():
    raw = open(SECTION, "rb").read()
    sha = hashlib.sha256(raw).hexdigest()
    text = raw.decode("ascii")
    blocks = re.findall(r"```text\n(.*?)```", text, re.S)
    vec = [bytes.fromhex("".join(b.split())) for b in blocks]
    return text, sha, vec


def need_text(text, snippet):
    """The check is only meaningful if the PR still says what we test."""
    if snippet not in text:
        raise SystemExit("PR text changed, snippet not found: %r" % snippet)


# ---------------------------------------------------------------- inputs

def eq_input(n):
    """Deterministic message for the KECCAK256 equivalence lengths (the PR
    names lengths only): byte i = (7 * i + 3) mod 256."""
    return bytes((7 * i + 3) & 0xFF for i in range(n))


# KECCAK256 of eq_input(n). Source: `cast keccak` (foundry) and
# `openssl dgst -keccak-256` (OpenSSL 4.1.1), both run locally on
# 17 Dec 2026, both gave the same four digests. --external reruns them.
KECCAK256_PINNED = {
    0: "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470",
    135: "00ef96af9cf4b24c7f269d922294444a197d0a33638c2e56634c57e892103a8f",
    136: "742061bcad767ed4c4f5883b1dcb1aad11afdcc140dc469d953759b127b9f9ed",
    300: "fa75f2293be9f9a14dcdeeff53f7b91ff6a2b1331b13886e69077ab1cf8252a9",
}


def external_keccak(n):
    msg = eq_input(n)
    a = subprocess.run(["cast", "keccak", "0x" + msg.hex()], capture_output=True,
                       text=True, check=True).stdout.strip()[2:]
    b = subprocess.run(["openssl", "dgst", "-keccak-256"], input=msg,
                       capture_output=True, check=True).stdout.decode().strip().split("= ")[1]
    return a, b


# ---------------------------------------------------------------- self checks

def self_checks():
    """Not PR cases: they show the permutation itself is right before it is
    used as the judge. Any failure here aborts."""
    import random
    rnd = random.Random(131)
    n_perm = 0
    for _ in range(40):
        s = bytes(rnd.randrange(256) for _ in range(200))
        assert keccak_f1600_bits(s) == keccak_f1600_lanes(s), "bits vs lanes"
        n_perm += 1
    n_hash = 0
    lengths = [0, 1, 71, 72, 73, 103, 104, 105, 135, 136, 137, 167, 168, 169, 199, 200, 300, 1000]
    for n in lengths:
        m = bytes(rnd.randrange(256) for _ in range(n))
        for rate, suffix, ref in (
                (136, 0x06, hashlib.sha3_256(m).digest()),
                (104, 0x06, hashlib.sha3_384(m).digest()),
                (72, 0x06, hashlib.sha3_512(m).digest()),
                (168, 0x1F, hashlib.shake_128(m).digest(400)),
                (136, 0x1F, hashlib.shake_256(m).digest(400))):
            got, _ = sponge(keccak_f1600_lanes, rate, suffix, m, len(ref))
            assert got == ref, "hashlib mismatch rate %d len %d" % (rate, n)
            n_hash += 1
    for n in (0, 135, 136):
        m = bytes(rnd.randrange(256) for _ in range(n))
        got, _ = sponge(keccak_f1600_bits, 136, 0x06, m, 32)
        assert got == hashlib.sha3_256(m).digest()
        n_hash += 1
    return n_perm, n_hash


# ---------------------------------------------------------------- cases

def main():
    write = "--write" in sys.argv
    external = "--external" in sys.argv
    text, sha, vec = load_pr()
    if sha != SECTION_SHA256:
        raise SystemExit("pr12961-test-cases.md changed: sha256 %s" % sha)
    if len(vec) != 2 or any(len(v) != 200 for v in vec):
        raise SystemExit("expected two 200-byte vectors in the PR text")
    v1_out, v2_out = vec

    n_perm, n_hash = self_checks()
    print("# PR 12961 head %s, section sha256 %s" % (PR_HEAD[:7], sha[:16]))
    print("# self checks: bits vs lanes on %d random states, %d hashlib SHA-3/SHAKE comparisons: ok"
          % (n_perm, n_hash))

    # ---- Vector 1
    need_text(text, "### Vector 1: All-zero state (`offset = 0`, `len(memory) = 0`, `MSIZE = 224`, gas = `81`)")
    for name, perm in (("bits", keccak_f1600_bits), ("lanes", keccak_f1600_lanes)):
        r = run_opcode([0], b"", 81, perm)
        cmp_bytes("V1.out", "memory[0:200], %s impl, status %s" % (name, r.status), v1_out, r.memory[:200])
    r = run_opcode([0], b"", 81)
    cmp_val("V1.msize", "MSIZE after", 224, r.msize)
    cmp_val("V1.gas", "gas charged (60 + mem 0 -> 7 words)", 81, r.gas_used)
    cmp_bytes("V1.tail", "memory[200:224] stays zero", bytes(24), r.memory[200:224])

    # ---- Vector 2
    need_text(text, "### Vector 2: Empty SHA3-256 block (`offset = 0`, `len(memory) = 160`, `MSIZE = 224`, gas = `66`)")
    need_text(text, "Input: `B[0] = 0x06`, `B[135] = 0x80`, all other bytes `0x00`.")
    m2 = bytearray(160)
    m2[0] = 0x06
    m2[135] = 0x80
    for name, perm in (("bits", keccak_f1600_bits), ("lanes", keccak_f1600_lanes)):
        r = run_opcode([0], m2, 66, perm)
        cmp_bytes("V2.out", "memory[0:200], %s impl, status %s" % (name, r.status), v2_out, r.memory[:200])
    r = run_opcode([0], m2, 66)
    cmp_val("V2.msize", "MSIZE after", 224, r.msize)
    cmp_val("V2.gas", "gas charged (60 + mem 5 -> 7 words)", 66, r.gas_used)
    cmp_bytes("V2.sha3", "first 32 bytes of the PR output vs hashlib SHA3-256(\"\")",
              hashlib.sha3_256(b"").digest(), v2_out[:32])

    # ---- Equivalence with KECCAK256
    need_text(text, "including lengths 0, 135 (`0x81` 1-byte pad), 136 (2-block boundary), and 300 bytes")
    for n in (0, 135, 136, 300):
        msg = eq_input(n)
        got, blocks = sponge(keccak_f1600_lanes, 136, 0x01, msg, 32)
        got_bits, _ = sponge(keccak_f1600_bits, 136, 0x01, msg, 32)
        ref = bytes.fromhex(KECCAK256_PINNED[n])
        note = ""
        if external:
            a, b = external_keccak(n)
            if a != KECCAK256_PINNED[n] or b != KECCAK256_PINNED[n]:
                raise SystemExit("external KECCAK256 disagrees with the pinned digest for len %d" % n)
            note = ", cast and openssl rerun agree"
        d = diff_bytes(ref, got) or diff_bytes(ref, got_bits)
        emit("EQ.%d" % n, d is None,
             "sponge over KECCAKF1600 vs KECCAK256, len %d, %d block(s): %s%s"
             % (n, blocks, "32 bytes equal" if d is None else d, note))
    # the 0x81 single pad byte at length 135 and the block count at 136
    st = bytearray(200)
    st[:135] = eq_input(135)
    st[135] ^= 0x01
    st[135] ^= 0x80
    cmp_val("EQ.pad", "pad byte at index 135 for len 135", "0x81", "0x%02x" % (st[135]))
    cmp_bytes("EQ.pad", "one permutation of that block, first 32 bytes vs KECCAK256",
              bytes.fromhex(KECCAK256_PINNED[135]), keccak_f1600_lanes(st)[:32])
    cmp_val("EQ.blk", "blocks for len 136 (2-block boundary)", 2,
            sponge(keccak_f1600_lanes, 136, 0x01, eq_input(136), 32)[1])

    # ---- Edge cases table
    need_text(text, "| Stack underflow | Empty stack | Halt with stack underflow |")
    r = run_opcode([], b"", 10**6)
    cmp_val("E1", "empty stack", "underflow", r.status)

    need_text(text, "| Out-of-gas | `offset = 0`, `len = 0`, `gas = 80` (or `len = 224`, `gas = 59`) | Halt with OOG; memory unchanged |")
    r = run_opcode([0], b"", 80)
    emit("E2a", r.status == "oog" and r.memory == b"" and r.need == 81,
         "offset 0, len 0, gas 80: status %s, needs %d, memory len %d (unchanged)" % (r.status, r.need, r.msize))
    pre = bytes((i * 5 + 1) & 0xFF for i in range(224))
    r = run_opcode([0], pre, 59)
    emit("E2b", r.status == "oog" and r.memory == pre and r.need == 60,
         "offset 0, len 224, gas 59: status %s, needs %d, memory %s" % (
             r.status, r.need, "unchanged" if r.memory == pre else diff_bytes(pre, r.memory)))

    need_text(text, "| Word boundary | `offset = 24` vs. `25`, `len = 0` | `MSIZE = 224` (81 gas) vs. `256` (84 gas) |")
    for case, off, msize, gas in (("E3a", 24, 224, 81), ("E3b", 25, 256, 84)):
        r = run_opcode([off], b"", gas)
        below = run_opcode([off], b"", gas - 1)
        ok = (r.status == "ok" and r.msize == msize and r.gas_used == gas and below.status == "oog"
              and r.memory[off:off + 200] == v1_out
              and r.memory[:off] == bytes(off) and r.memory[off + 200:] == bytes(msize - off - 200))
        emit(case, ok, "offset %d, len 0: expected MSIZE %d gas %d, got MSIZE %d gas %d; gas %d gives %s; "
             "memory[%d:%d] equals the Vector 1 output, rest zero" % (
                 off, msize, gas, r.msize, r.gas_used, gas - 1, below.status, off, off + 200))

    need_text(text, "| Adjacent bytes | `offset = 25`, `len = 256`, `0xFF` outside `[25, 225)` | Surrounding `0xFF` bytes unchanged |")
    fills = (("zero", bytes(200), v1_out),
             ("V2 input", bytes(m2) + bytes(40), v2_out),
             ("0xFF", b"\xff" * 200, None))
    for name, inner, want in fills:
        pre = bytearray(b"\xff" * 256)
        pre[25:225] = inner
        r = run_opcode([25], pre, 60)
        if want is None:
            want = keccak_f1600_bits(inner)
        outside_ok = r.memory[:25] == b"\xff" * 25 and r.memory[225:] == b"\xff" * 31
        d = diff_bytes(want, r.memory[25:225])
        emit("E4", r.status == "ok" and outside_ok and d is None and r.gas_used == 60 and r.msize == 256,
             "offset 25, len 256, state %s: bytes 0..24 and 225..255 %s, memory[25:225] %s, gas %d, MSIZE %d"
             % (name, "all 0xFF" if outside_ok else "CHANGED", "as expected" if d is None else d,
                r.gas_used, r.msize))

    need_text(text, "| Overflow bounds | `offset` in `{2^64 - 200, 2^64, 2^256 - 231, 2^256 - 200, 2^256 - 1}` | Halt with OOG; memory unchanged |")
    pre = bytes((i * 3 + 7) & 0xFF for i in range(224))
    for label, off in (("2^64-200", 2**64 - 200), ("2^64", 2**64), ("2^256-231", 2**256 - 231),
                       ("2^256-200", 2**256 - 200), ("2^256-1", 2**256 - 1)):
        need, _ = gas_needed(off, 0)
        outcomes = []
        for mem in (b"", pre):
            for gas in (81, 30_000_000, U64_MAX):
                r = run_opcode([off], mem, gas)
                outcomes.append(r.status == "oog" and r.memory == mem)
        emit("E5", all(outcomes) and need > U64_MAX,
             "offset %s: OOG with memory unchanged at gas 81, 30000000 and 2^64-1 (len 0 and len 224); "
             "exact cost has %d bits" % (label, need.bit_length()))

    need_text(text, "| `STATICCALL` | `offset = 0`, `len = 0`, `gas >= 81` | Succeeds identically to Vector 1 |")
    r = run_opcode([0], b"", 81, static=True)
    emit("E6", r.status == "ok" and r.memory[:200] == v1_out and r.msize == 224 and r.gas_used == 81,
         "static frame, offset 0, len 0, gas 81: status %s, output equals Vector 1, MSIZE %d, gas %d "
         "(model only: the opcode writes memory, no state; a client run is needed to prove the static rule)"
         % (r.status, r.msize, r.gas_used))

    # ---- numbers stated in the Rationale and Security sections of the PR
    cmp_val("P1", "KECCAK256(0, 135) gas = 30 + 6 * ceil(135 / 32)", 60, 30 + 6 * words_for(135))
    cmp_val("P2", "200-byte MCOPY gas = 3 + 3 * ceil(200 / 32)", 24, 3 + 3 * words_for(200))
    cmp_val("P3", "FIPS 202 rates 72, 104, 136, 168 mod 32", [8, 8, 8, 8], [x % 32 for x in (72, 104, 136, 168)])
    cmp_val("P4", "single pad bytes (suffix | 0x80) for 0x01, 0x06, 0x1F", ["0x81", "0x86", "0x9f"],
            [hex(x | 0x80) for x in (0x01, 0x06, 0x1F)])

    n_cases = len({c for c, _, _ in LINES})
    print("# %d lines, %d case ids, %d mismatch" % (len(LINES), n_cases, len(FAILED)))
    if write:
        write_results(v1_out, v2_out, m2)
    return 1 if FAILED else 0


# ---------------------------------------------------------------- results.md

def hexdump(b, width=32):
    return "\n".join(b[i:i + width].hex() for i in range(0, len(b), width))


def gas_table_rows():
    rows = []
    cfgs = [(0, 0), (0, 160), (0, 192), (0, 224), (24, 0), (25, 0), (25, 224), (25, 256), (56, 0), (57, 0),
            (536, 0), (537, 0), (1000, 0), (1000, 1216), (2**16, 0), (2**32, 0)]
    for off, ln in cfgs:
        need, nw = gas_needed(off, ln)
        if off <= 2**16:   # larger rows are cost only: no 4 GiB buffer
            assert run_opcode([off], bytes(ln), need).status == "ok"
        low = run_opcode([off], bytes(ln), need - 1)
        rows.append((off, ln, nw, nw * 32, need - BASE_GAS, need, low.status))
    return rows


def write_results(v1_out, v2_out, m2):
    out = []
    w = out.append
    w("# C-131 results: independent check of ethereum/EIPs PR 12961 test cases")
    w("")
    w("Generated by `python3 verify.py --write`. PR head commit `%s`," % PR_HEAD)
    w("`EIPS/eip-8563.md` sha256 `%s`," % PR_FILE_SHA256)
    w("Test Cases section sha256 `%s`." % SECTION_SHA256)
    w("All gas figures are local model values computed from the EIP formula, not client measurements.")
    w("")
    w("## One line per check")
    w("")
    w("| case | result | detail |")
    w("| --- | --- | --- |")
    for case, ok, detail in LINES:
        w("| %s | %s | %s |" % (case, "match" if ok else "MISMATCH", detail.replace("|", "\\|")))
    w("")
    w("## Own vectors")
    w("")
    w("### Keccak-f[1600] of 200 zero bytes")
    w("")
    w("```text\n%s\n```" % hexdump(keccak_f1600_bits(bytes(200))))
    w("")
    w("### Keccak-f[1600] of the empty SHA3-256 block (B[0] = 0x06, B[135] = 0x80)")
    w("")
    w("```text\n%s\n```" % hexdump(keccak_f1600_bits(bytes(m2) + bytes(40))))
    w("")
    for title, pre in (
            ("offset = 25, len = 0, gas 84 (full 256-byte memory after)", b""),
            ("offset = 25, len = 256, 0xFF outside [25, 225), zero state inside (full memory after)",
             b"\xff" * 25 + bytes(200) + b"\xff" * 31),
            ("offset = 25, len = 256, 0xFF outside [25, 225), empty SHA3-256 block inside (full memory after)",
             b"\xff" * 25 + bytes(m2) + bytes(40) + b"\xff" * 31),
            ("offset = 25, len = 256, all 256 bytes 0xFF (full memory after)", b"\xff" * 256)):
        r = run_opcode([25], pre, 84)
        w("### %s" % title)
        w("")
        w("status %s, gas %d, MSIZE %d" % (r.status, r.gas_used, r.msize))
        w("")
        w("```text\n%s\n```" % hexdump(r.memory))
        w("")
    w("## Gas and OOG table (EIP formula, unbounded integers)")
    w("")
    w("gas = 60 + C(new_words) - C(old_words), C(n) = 3 n + n^2 // 512, new_words = max(old_words, ceil((offset + 200) / 32)).")
    w("")
    w("| offset | len before | words after | MSIZE after | expansion | gas needed | result at gas needed - 1 |")
    w("| --- | --- | --- | --- | --- | --- | --- |")
    for off, ln, nw, msize, exp, need, low in gas_table_rows():
        w("| %d | %d | %d | %d | %d | %d | %s |" % (off, ln, nw, msize, exp, need, low))
    w("")
    w("### Overflow offsets")
    w("")
    w("Exact cost from len 0, and what fixed-width arithmetic would see if a client let it wrap.")
    w("")
    w("| offset | offset + 200 (exact) | exact gas needed | (offset + 200) mod 2^64 | (offset + 200) mod 2^256 | round up to 32 wraps mod 2^256 |")
    w("| --- | --- | --- | --- | --- | --- |")
    for label, off in (("2^64 - 200", 2**64 - 200), ("2^64", 2**64), ("2^256 - 231", 2**256 - 231),
                       ("2^256 - 200", 2**256 - 200), ("2^256 - 1", 2**256 - 1)):
        end = off + 200
        need, _ = gas_needed(off, 0)
        e = end.bit_length() - 1
        end_txt = "2^%d" % e if end == 1 << e else ("2^%d + %d" % (e, end - (1 << e)) if end - (1 << e) < 1000
                                                   else "2^%d - %d" % (e + 1, (1 << (e + 1)) - end))
        wraps = ((end % U256) + 31) >= U256 or end >= U256
        w("| %s | %s | about 2^%d | %d | %s | %s |" % (
            label, end_txt, need.bit_length() - 1, end % 2**64,
            (end % U256) if end % U256 < 10**6 else "no wrap", "yes" if wraps else "no"))
    w("")
    open(os.path.join(HERE, "results.md"), "w").write("\n".join(out))
    print("# wrote results.md")


if __name__ == "__main__":
    sys.exit(main())
