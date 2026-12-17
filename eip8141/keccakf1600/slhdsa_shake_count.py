"""Keccak-f[1600] permutations per SLH-DSA-SHAKE verify (FIPS 205), counted.

An instrumented reference verifier written from FIPS 205 (Algorithms 4 to 25,
SHAKE instantiation of Section 11.1), pure SLH-DSA with the empty context.
Every SHAKE256 call is counted with the sponge rule: ceil((L + 1) / 136)
absorb permutations plus one more per extra 136 squeezed bytes. A sample of
calls is recomputed through keccakf_ref.sponge to check the rule and the
hash output.

Usage:
  python3 -I slhdsa_shake_count.py corpus_dir   # corpus written by make_corpus.sh
  python3 -I slhdsa_shake_count.py --worst      # closed form worst case only
"""
import hashlib
import json
import os
import statistics
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from keccakf_ref import sponge  # noqa: E402

RATE = 136

# FIPS 205 Table 2 (SHAKE sets): n, h, d, h', a, k, lg_w, m
PARAMS = {
    "SLH-DSA-SHAKE-128s": (16, 63, 7, 9, 12, 14, 4, 30),
    "SLH-DSA-SHAKE-128f": (16, 66, 22, 3, 6, 33, 4, 34),
    "SLH-DSA-SHAKE-192s": (24, 63, 7, 9, 14, 17, 4, 39),
    "SLH-DSA-SHAKE-192f": (24, 66, 22, 3, 8, 33, 4, 42),
    "SLH-DSA-SHAKE-256s": (32, 64, 8, 8, 14, 22, 4, 47),
    "SLH-DSA-SHAKE-256f": (32, 68, 17, 4, 9, 35, 4, 49),
    # NIST SP 800-230 ipd (April 2026) Table 1, limited to 2^24 signatures per key (added for C-143).
    # Same values in pycryptodome v4.8.0 lib/Crypto/PublicKey/SLHDSA.py and usnistgov/ACVP-Server AttributesHelper.cs.
    "SLH-DSA-SHAKE-128-24": (16, 22, 1, 22, 24, 6, 2, 21),
}


def len2_of(n, lgw):
    """FIPS 205 Equation 5.3: len2 = floor(log2(len1 (w - 1)) / lg_w) + 1. 3 for lg_w 4; 4 for 128-24 (lg_w 2)."""
    len1 = (8 * n + lgw - 1) // lgw
    return ((len1 * ((1 << lgw) - 1)).bit_length() - 1) // lgw + 1


def perms(in_len, out_len):
    return (in_len + 1 + RATE - 1) // RATE + max(0, (out_len + RATE - 1) // RATE - 1)


class Counter:
    def __init__(self, check_every=0):
        self.total = 0
        self.by = {"F": 0, "H": 0, "T": 0, "H_msg": 0}
        self.calls = {"F": 0, "H": 0, "T": 0, "H_msg": 0}
        self.check_every = check_every
        self.checked = 0

    def shake(self, kind, data, out_len):
        p = perms(len(data), out_len)
        self.total += p
        self.by[kind] += p
        self.calls[kind] += 1
        out = hashlib.shake_256(data).digest(out_len)
        if self.check_every and self.calls[kind] % self.check_every == 1:
            assert sponge(data, RATE, 0x1F, out_len) == out
            self.checked += 1
        return out


class Adrs:
    def __init__(self):
        self.a = bytearray(32)

    def copy(self):
        c = Adrs()
        c.a = bytearray(self.a)
        return c

    def _w(self, off, size, v):
        self.a[off:off + size] = v.to_bytes(size, "big")

    def layer(self, v): self._w(0, 4, v)
    def tree(self, v): self._w(4, 12, v)

    def type_clear(self, t):
        self._w(16, 4, t)
        self.a[20:32] = bytes(12)

    def keypair(self, v): self._w(20, 4, v)
    def get_keypair(self): return int.from_bytes(self.a[20:24], "big")
    def chain(self, v): self._w(24, 4, v)
    def tree_height(self, v): self._w(24, 4, v)
    def hash(self, v): self._w(28, 4, v)
    def tree_index(self, v): self._w(28, 4, v)
    def get_tree_index(self): return int.from_bytes(self.a[28:32], "big")


WOTS_HASH, WOTS_PK, TREE, FORS_TREE, FORS_ROOTS = 0, 1, 2, 3, 4


def base_2b(x, b, out_len):
    i = bits = total = 0
    out = []
    for _ in range(out_len):
        while bits < b:
            total = (total << 8) + x[i]
            i += 1
            bits += 8
        bits -= b
        out.append((total >> bits) % (1 << b))
    return out


class Verifier:
    def __init__(self, name, ctr):
        self.n, self.h, self.d, self.hp, self.a, self.k, self.lgw, self.m = PARAMS[name]
        self.w = 1 << self.lgw
        self.len1 = (8 * self.n + self.lgw - 1) // self.lgw
        self.len2 = len2_of(self.n, self.lgw)
        self.len = self.len1 + self.len2
        self.c = ctr

    def F(self, seed, adrs, m): return self.c.shake("F", seed + bytes(adrs.a) + m, self.n)
    def H(self, seed, adrs, m): return self.c.shake("H", seed + bytes(adrs.a) + m, self.n)
    def T(self, seed, adrs, m): return self.c.shake("T", seed + bytes(adrs.a) + m, self.n)

    def chain(self, x, i, s, seed, adrs):
        for j in range(i, i + s):
            adrs.hash(j)
            x = self.F(seed, adrs, x)
        return x

    def wots_pk_from_sig(self, sig, msg, seed, adrs):
        n, w = self.n, self.w
        digits = base_2b(msg, self.lgw, self.len1)
        csum = sum(w - 1 - x for x in digits)
        csum <<= (8 - ((self.len2 * self.lgw) % 8)) % 8
        digits += base_2b(csum.to_bytes((self.len2 * self.lgw + 7) // 8, "big"), self.lgw, self.len2)
        tmp = b""
        for i in range(self.len):
            adrs.chain(i)
            tmp += self.chain(sig[i * n:(i + 1) * n], digits[i], w - 1 - digits[i], seed, adrs)
        pk_adrs = adrs.copy()
        pk_adrs.type_clear(WOTS_PK)
        pk_adrs.keypair(adrs.get_keypair())
        return self.T(seed, pk_adrs, tmp)

    def xmss_pk_from_sig(self, idx, sig, msg, seed, adrs):
        n = self.n
        adrs.type_clear(WOTS_HASH)
        adrs.keypair(idx)
        node = self.wots_pk_from_sig(sig[:self.len * n], msg, seed, adrs)
        auth = sig[self.len * n:]
        adrs.type_clear(TREE)
        adrs.tree_index(idx)
        for j in range(self.hp):
            adrs.tree_height(j + 1)
            a = auth[j * n:(j + 1) * n]
            if (idx >> j) % 2 == 0:
                adrs.tree_index(adrs.get_tree_index() // 2)
                node = self.H(seed, adrs, node + a)
            else:
                adrs.tree_index((adrs.get_tree_index() - 1) // 2)
                node = self.H(seed, adrs, a + node)
        return node

    def ht_verify(self, msg, sig, seed, idx_tree, idx_leaf, root):
        n, hp = self.n, self.hp
        step = (hp + self.len) * n
        adrs = Adrs()
        adrs.tree(idx_tree)
        node = self.xmss_pk_from_sig(idx_leaf, sig[:step], msg, seed, adrs)
        for j in range(1, self.d):
            idx_leaf = idx_tree % (1 << hp)
            idx_tree >>= hp
            adrs.layer(j)
            adrs.tree(idx_tree)
            node = self.xmss_pk_from_sig(idx_leaf, sig[j * step:(j + 1) * step], node, seed, adrs)
        return node == root

    def fors_pk_from_sig(self, sig, md, seed, adrs):
        n, a, k = self.n, self.a, self.k
        idx = base_2b(md, a, k)
        roots = b""
        for i in range(k):
            base = i * (a + 1) * n
            adrs.tree_height(0)
            adrs.tree_index(i * (1 << a) + idx[i])
            node = self.F(seed, adrs, sig[base:base + n])
            auth = sig[base + n:base + (a + 1) * n]
            for j in range(a):
                adrs.tree_height(j + 1)
                aj = auth[j * n:(j + 1) * n]
                if (idx[i] >> j) % 2 == 0:
                    adrs.tree_index(adrs.get_tree_index() // 2)
                    node = self.H(seed, adrs, node + aj)
                else:
                    adrs.tree_index((adrs.get_tree_index() - 1) // 2)
                    node = self.H(seed, adrs, aj + node)
            roots += node
        pk_adrs = adrs.copy()
        pk_adrs.type_clear(FORS_ROOTS)
        pk_adrs.keypair(adrs.get_keypair())
        return self.T(seed, pk_adrs, roots)

    def verify(self, msg, sig, pk, ctx=b""):
        n, h, d, a, k = self.n, self.h, self.d, self.a, self.k
        if len(sig) != (1 + k * (1 + a) + h + d * self.len) * n or len(pk) != 2 * n:
            return False
        mp = bytes([0, len(ctx)]) + ctx + msg
        seed, root = pk[:n], pk[n:]
        r = sig[:n]
        sig_fors = sig[n:n + k * (1 + a) * n]
        sig_ht = sig[n + k * (1 + a) * n:]
        digest = self.c.shake("H_msg", r + seed + root + mp, self.m)
        ka = (k * a + 7) // 8
        tb = (h - h // d + 7) // 8
        lb = (h // d + 7) // 8
        md = digest[:ka]
        idx_tree = int.from_bytes(digest[ka:ka + tb], "big") % (1 << (h - h // d))
        idx_leaf = int.from_bytes(digest[ka + tb:ka + tb + lb], "big") % (1 << (h // d))
        adrs = Adrs()
        adrs.tree(idx_tree)
        adrs.type_clear(FORS_TREE)
        adrs.keypair(idx_leaf)
        pk_fors = self.fors_pk_from_sig(sig_fors, md, seed, adrs)
        return self.ht_verify(pk_fors, sig_ht, seed, idx_tree, idx_leaf, root)


def worst_case(name):
    """Closed form as in EIP-8562: F = k + d * W, H = k a + d h', T = 1 + d.

    W is the largest number of chain steps a WOTS+ verify can take under the
    checksum, found by search over the message digit sum.
    """
    n, h, d, hp, a, k, lgw, m = PARAMS[name]
    w = 1 << lgw
    len1 = (8 * n + lgw - 1) // lgw
    l2 = len2_of(n, lgw)
    W = 0
    for s in range(0, len1 * (w - 1) + 1):  # s = sum of message digits
        csum = (len1 * (w - 1) - s) << ((8 - (l2 * lgw) % 8) % 8)
        cd = base_2b(csum.to_bytes((l2 * lgw + 7) // 8, "big"), lgw, l2)
        W = max(W, (len1 * (w - 1) - s) + sum(w - 1 - x for x in cd))
    f = (k + d * W) * perms(2 * n + 32, n)
    hh = (k * a + d * hp) * perms(3 * n + 32, n)
    t = perms(n + 32 + k * n, n) + d * perms(n + 32 + (len1 + l2) * n, n)
    return {"F": f, "H": hh, "T": t, "W": W, "T_k": perms(n + 32 + k * n, n), "T_len": perms(n + 32 + (len1 + l2) * n, n)}


def main():
    if len(sys.argv) > 1 and sys.argv[1] == "--worst":
        for name in PARAMS:
            wc = worst_case(name)
            print(name, wc)
        return
    corpus = sys.argv[1]
    out = {}
    for name in PARAMS:
        d = os.path.join(corpus, name)
        if not os.path.isdir(d):
            continue
        totals, rows = [], []
        checked = 0
        for fn in sorted(os.listdir(d)):
            if not fn.endswith(".sig"):
                continue
            stem = fn[:-4]
            sig = open(os.path.join(d, fn), "rb").read()
            msg = open(os.path.join(d, stem + ".msg"), "rb").read()
            pk = open(os.path.join(d, stem.split("_")[0] + ".pk"), "rb").read()
            ctr = Counter(check_every=500)
            ok = Verifier(name, ctr).verify(msg, sig, pk)
            assert ok, f"{name} {stem}: valid signature rejected"
            # negative control: one bit flipped in the signature must fail
            bad = bytearray(sig)
            bad[len(sig) // 2] ^= 1
            assert not Verifier(name, Counter()).verify(msg, bytes(bad), pk)
            checked += ctr.checked
            totals.append(ctr.total)
            rows.append({"case": stem, "perms": ctr.total, **{"perm_" + k: v for k, v in ctr.by.items()},
                         **{"calls_" + k: v for k, v in ctr.calls.items()}})
        wc = worst_case(name)
        out[name] = {
            "n": len(totals), "sig_bytes": len(sig),
            "perms_min": min(totals), "perms_median": statistics.median(totals), "perms_max": max(totals),
            "worst_case_closed_form": wc["F"] + wc["H"] + wc["T"] + 1,
            "worst_case_detail": wc, "sponge_rule_samples_checked": checked, "rows": rows,
        }
        print(f"{name}: n={len(totals)} sig={len(sig)} B perms min {min(totals)} median {statistics.median(totals)} "
              f"max {max(totals)}; worst case closed form {wc['F'] + wc['H'] + wc['T'] + 1} (F {wc['F']}, H {wc['H']}, T {wc['T']}, H_msg 1); "
              f"{checked} sampled calls recomputed with keccakf_ref")
    json.dump(out, open(os.path.join(corpus, "perm_counts.json"), "w"), indent=1)


if __name__ == "__main__":
    main()
