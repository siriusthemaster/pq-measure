"""Independent Python model of FIPS 205 Algorithm 20 (slh_verify_internal) for the SHA2 and SHAKE
parameter sets used in this folder, with hash call counters.

Used for two things only: (1) to count hash calls (SHA-256 calls, SHA-512 compressions, Keccak-f[1600]
permutations) per verify, and (2) as a second check that the corpus is valid besides OpenSSL.
It is a model, not the measured verifier. Parameters from FIPS 205 Table 2 (checked against the
NIST PDF, see README).
"""
import hashlib, struct

PARAMS = {
    # name: n, h, d, h', a, k, lg_w, m, pk bytes, sig bytes  (FIPS 205 Table 2)
    "SHA2-128s": (16, 63, 7, 9, 12, 14, 4, 30, 32, 7856),
    "SHA2-192s": (24, 63, 7, 9, 14, 17, 4, 39, 48, 16224),
    "SHAKE-128s": (16, 63, 7, 9, 12, 14, 4, 30, 32, 7856),
    "SHAKE-192s": (24, 63, 7, 9, 14, 17, 4, 39, 48, 16224),
}

class Counter:
    def __init__(self):
        self.sha256_calls = 0      # SHA-256 calls (precompile 0x02 calls in an EVM verifier)
        self.sha256_blocks = 0     # SHA-256 compressions inside those calls
        self.sha512_calls = 0
        self.sha512_blocks = 0     # SHA-512 compressions, counted from the full message length
        self.sha512_blocks_midstate = 0  # same, when the PK.seed block of H and T is precomputed once
        self.keccak_perms = 0      # Keccak-f[1600] permutations (SHAKE256, rate 136)
        self.shake_calls = 0

def _sha256(c, b):
    c.sha256_calls += 1; c.sha256_blocks += (len(b) + 9 + 63) // 64
    return hashlib.sha256(b).digest()

def _sha512(c, b, seed_block=False):
    c.sha512_calls += 1
    blocks = (len(b) + 17 + 127) // 128
    c.sha512_blocks += blocks
    c.sha512_blocks_midstate += blocks - 1 if seed_block else blocks
    return hashlib.sha512(b).digest()

def _shake(c, b, outlen):
    c.shake_calls += 1
    # SHAKE256 rate 136: absorb ceil((L+1)/136) permutations; squeeze needs more only past 136 bytes.
    c.keccak_perms += (len(b) + 1 + 135) // 136 + max(0, (outlen - 1) // 136)
    return hashlib.shake_256(b).digest(outlen)

def adrs_c(layer, tree, typ, kp, ch, hs):  # 22-byte compressed address (FIPS 205 Section 11.2)
    return bytes([layer]) + tree.to_bytes(8, "big") + bytes([typ]) + kp.to_bytes(4, "big") + ch.to_bytes(4, "big") + hs.to_bytes(4, "big")

def adrs_full(layer, tree, typ, kp, ch, hs):  # 32-byte address (FIPS 205 Section 4.2)
    return layer.to_bytes(4, "big") + tree.to_bytes(12, "big") + typ.to_bytes(4, "big") + kp.to_bytes(4, "big") + ch.to_bytes(4, "big") + hs.to_bytes(4, "big")

class Scheme:
    def __init__(self, name):
        self.name = name
        self.n, self.h, self.d, self.hp, self.a, self.k, self.lgw, self.m, self.pkb, self.sigb = PARAMS[name]
        self.w = 1 << self.lgw
        self.len1 = (8 * self.n + self.lgw - 1) // self.lgw
        import math
        self.len2 = math.floor(math.log2(self.len1 * (self.w - 1)) / self.lgw) + 1
        self.len = self.len1 + self.len2
        self.shake = name.startswith("SHAKE")
        self.cat1 = self.n == 16
        assert self.sigb == self.n * (1 + self.k * (1 + self.a) + self.h + self.d * self.len)
        assert self.pkb == 2 * self.n

    def _adrs(self, *a):
        return adrs_full(*a) if self.shake else adrs_c(*a)

    def F(self, c, seed, ad, x):
        if self.shake: return _shake(c, seed + self._adrs(*ad) + x, self.n)
        return _sha256(c, seed + bytes(64 - self.n) + adrs_c(*ad) + x)[: self.n]

    def H(self, c, seed, ad, x):  # H and T_l share the instantiation
        if self.shake: return _shake(c, seed + self._adrs(*ad) + x, self.n)
        if self.cat1: return _sha256(c, seed + bytes(64 - self.n) + adrs_c(*ad) + x)[: self.n]
        return _sha512(c, seed + bytes(128 - self.n) + adrs_c(*ad) + x, seed_block=True)[: self.n]

    def Hmsg(self, c, R, seed, root, M):
        if self.shake: return _shake(c, R + seed + root + M, self.m)
        if self.cat1:
            inner = _sha256(c, R + seed + root + M); hf, hl = _sha256, 32
        else:
            inner = _sha512(c, R + seed + root + M); hf, hl = _sha512, 64
        out = b""; ctr = 0
        while len(out) < self.m:
            out += hf(c, R + seed + inner + ctr.to_bytes(4, "big")); ctr += 1
        return out[: self.m]

    def verify(self, pk, Mp, sig, c=None):
        c = c or Counter()
        n = self.n
        if len(pk) != self.pkb or len(sig) != self.sigb: return False, c
        seed, root = pk[:n], pk[n:]
        R = sig[:n]
        dig = self.Hmsg(c, R, seed, root, Mp)
        mdlen = (self.k * self.a + 7) // 8
        tlen = (self.h - self.h // self.d + 7) // 8
        llen = (self.h // self.d + 7) // 8
        md = dig[:mdlen]
        tree = int.from_bytes(dig[mdlen:mdlen + tlen], "big") % (1 << (self.h - self.h // self.d))
        leaf = int.from_bytes(dig[mdlen + tlen:mdlen + tlen + llen], "big") % (1 << (self.h // self.d))
        # FORS (Algorithm 17)
        mdint = int.from_bytes(md, "big"); totbits = 8 * mdlen
        roots = b""; off = n
        for i in range(self.k):
            idx = (mdint >> (totbits - self.a * (i + 1))) & ((1 << self.a) - 1)
            sk = sig[off:off + n]; off += n
            ti = (i << self.a) + idx
            node = self.F(c, seed, (0, tree, 3, leaf, 0, ti), sk)
            for j in range(self.a):
                auth = sig[off:off + n]; off += n
                ti >>= 1
                pair = node + auth if ((idx >> j) & 1) == 0 else auth + node
                node = self.H(c, seed, (0, tree, 3, leaf, j + 1, ti), pair)
            roots += node
        x = self.H(c, seed, (0, tree, 4, leaf, 0, 0), roots)
        # hypertree (Algorithm 13)
        for layer in range(self.d):
            # WOTS pk from sig (Algorithm 8)
            msg = [(b >> s) & 15 for b in x for s in (4, 0)]
            csum = sum(self.w - 1 - v for v in msg)
            csum <<= (8 - (self.len2 * self.lgw) % 8) % 8
            cb = csum.to_bytes((self.len2 * self.lgw + 7) // 8, "big")
            cd = [(b >> s) & 15 for b in cb for s in (4, 0)][: self.len2]
            digits = msg + cd
            tmp = b""
            for i in range(self.len):
                v = sig[off:off + n]; off += n
                for j in range(digits[i], self.w - 1):
                    v = self.F(c, seed, (layer, tree, 0, leaf, i, j), v)
                tmp += v
            x = self.H(c, seed, (layer, tree, 1, leaf, 0, 0), tmp)
            ti = leaf
            for j in range(self.hp):
                auth = sig[off:off + n]; off += n
                pair = x + auth if ((ti >> j) & 1) == 0 else auth + x
                x = self.H(c, seed, (layer, tree, 2, 0, j + 1, ti >> (j + 1)), pair)
            leaf = tree & ((1 << self.hp) - 1)
            tree >>= self.hp
        assert off == self.sigb
        return x == root, c
