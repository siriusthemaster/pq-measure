"""SLH-DSA-SHA2-128-24 (NIST SP 800-230 ipd) reference verifier with SHA-256 call counters (C-152).

The FIPS 205 Algorithms 4 to 25 structure is the C-143 verifier in ../keccakf1600/slhdsa_shake_count.py,
reused unchanged; only the hash instantiation is swapped for the SHA2 one of FIPS 205 Section 11.2.1
(security category 1, n = 16), which SP 800-230 keeps for its SHA2 sets:
  F, H, T_l(PK.seed, ADRS, M) = Trunc_n(SHA-256(PK.seed || toByte(0, 64 - n) || ADRSc || M))
  H_msg(R, PK.seed, PK.root, M) = MGF1-SHA-256(R || PK.seed || SHA-256(R || PK.seed || PK.root || M), m)
ADRSc is the 22-byte compressed address: layer (1) || tree (8) || type (1) || the last 12 bytes.

Every SHA-256 call is counted with its message length, so the cost of a verifier that calls the SHA-256
precompile once per hash can be computed: 60 + 12 * ceil(len / 32) gas each (Yellow Paper, unchanged by
Prague). Compressions per call are ceil((len + 9) / 64).
"""
import hashlib, os, sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "keccakf1600"))
from slhdsa_shake_count import PARAMS as SHAKE_PARAMS, Verifier as _V, len2_of  # noqa: E402

NAME = "SLH-DSA-SHA2-128-24"
# SP 800-230 ipd Table 1: the SHA2 and SHAKE 128-24 sets share n, h, d, h', a, k, lg_w, m.
# Same values in pycryptodome v4.8.0 and usnistgov/ACVP-Server AttributesHelper.cs.
PARAMS = {NAME: SHAKE_PARAMS["SLH-DSA-SHAKE-128-24"],
          # FIPS 205 Table 2, only for the generator cross check on eip8141/cases8141.txt (check_128s.py)
          "SLH-DSA-SHA2-128s": SHAKE_PARAMS["SLH-DSA-SHAKE-128s"]}


def precompile_gas(length):
    return 60 + 12 * ((length + 31) // 32)


class Counter:
    def __init__(self):
        self.calls = {"F": 0, "H": 0, "T": 0, "H_msg": 0}
        self.blocks = 0       # SHA-256 compressions
        self.gas = 0          # sum of SHA-256 precompile charges if each call is one precompile call
        self.lengths = {}

    @property
    def total(self):
        return sum(self.calls.values())

    def sha256(self, kind, data):
        self.calls[kind] += 1
        self.blocks += (len(data) + 9 + 63) // 64
        self.gas += precompile_gas(len(data))
        self.lengths[len(data)] = self.lengths.get(len(data), 0) + 1
        return hashlib.sha256(data).digest()


def adrs_c(a):
    return bytes([a[3]]) + bytes(a[8:16]) + bytes([a[19]]) + bytes(a[20:32])


class Verifier(_V):
    def __init__(self, name, ctr):
        self.n, self.h, self.d, self.hp, self.a, self.k, self.lgw, self.m = PARAMS[name]
        self.w = 1 << self.lgw
        self.len1 = (8 * self.n + self.lgw - 1) // self.lgw
        self.len2 = len2_of(self.n, self.lgw)
        self.len = self.len1 + self.len2
        self.c = ctr

    def _t(self, kind, seed, adrs, m):
        return self.c.sha256(kind, seed + bytes(64 - self.n) + adrs_c(adrs.a) + m)[:self.n]

    def F(self, seed, adrs, m): return self._t("F", seed, adrs, m)
    def H(self, seed, adrs, m): return self._t("H", seed, adrs, m)
    def T(self, seed, adrs, m): return self._t("T", seed, adrs, m)

    def verify(self, msg, sig, pk, ctx=b""):
        # Same as the C-143 verify; only H_msg differs. The parent calls self.c.shake("H_msg", ...),
        # so route it here.
        self.c.shake = self._hmsg
        return super().verify(msg, sig, pk, ctx)

    def _hmsg(self, kind, data, out_len):
        assert kind == "H_msg" and out_len == self.m
        n = self.n
        r, seed = data[:n], data[n:2 * n]
        inner = self.c.sha256("H_msg", data)
        out, ctr = b"", 0
        while len(out) < out_len:
            out += self.c.sha256("H_msg", r + seed + inner + ctr.to_bytes(4, "big"))
            ctr += 1
        return out[:out_len]
