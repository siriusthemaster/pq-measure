#!/usr/bin/env python3
"""Keccak-f[1600] written from the text of FIPS 202 (August 2015), C-131.

Written without opening or copying eip8141/keccakf1600/keccakf_ref.py
(C-124) or its vectors. Two implementations with different structure
live here so that each can check the other:

  keccak_f1600_bits   the state is 1600 separate bits A[x][y][z] and the
                      five step mappings are coded as the per-bit
                      formulas of FIPS 202 Sections 3.2.1 to 3.2.5. No
                      table of rotation offsets or round constants is
                      typed in: the offsets come from the rho loop
                      (Algorithm 2) and the constants from the rc LFSR
                      (Algorithm 5).
  keccak_f1600_lanes  the state is 25 integers of 64 bits, with offsets
                      and constants derived at import time by the same
                      two algorithms.

Byte to bit convention (FIPS 202 Section 3.1.2 and Appendix B.1): the
bit string S has S[8*i + j] = bit j of byte i, least significant bit
first, and A[x][y][z] = S[64*(5*y + x) + z]. So byte i of the 200-byte
buffer belongs to lane (x, y) with 5*y + x = i // 8, little-endian.
"""

W = 64          # lane size w for b = 1600
L = 6           # l = log2(w)
NR = 24         # 12 + 2*l rounds


# --------------------------------------------------------------------
# Implementation 1: bit level, straight from the step mapping formulas
# --------------------------------------------------------------------

def _bytes_to_state(buf):
    """200 bytes to A[x][y][z] (Section 3.1.2, Appendix B.1 h2b order)."""
    assert len(buf) == 200
    s = [(buf[i >> 3] >> (i & 7)) & 1 for i in range(1600)]
    return [[[s[W * (5 * y + x) + z] for z in range(W)]
             for y in range(5)] for x in range(5)]


def _state_to_bytes(a):
    """A[x][y][z] to 200 bytes (Section 3.1.3, Appendix B.1 b2h order)."""
    s = [0] * 1600
    for x in range(5):
        for y in range(5):
            for z in range(W):
                s[W * (5 * y + x) + z] = a[x][y][z]
    out = bytearray(200)
    for i in range(1600):
        out[i >> 3] |= s[i] << (i & 7)
    return bytes(out)


def _new_state():
    return [[[0] * W for _ in range(5)] for _ in range(5)]


def _theta(a):
    # Algorithm 1
    c = [[a[x][0][z] ^ a[x][1][z] ^ a[x][2][z] ^ a[x][3][z] ^ a[x][4][z]
          for z in range(W)] for x in range(5)]
    d = [[c[(x - 1) % 5][z] ^ c[(x + 1) % 5][(z - 1) % W]
          for z in range(W)] for x in range(5)]
    return [[[a[x][y][z] ^ d[x][z] for z in range(W)]
             for y in range(5)] for x in range(5)]


def _rho(a):
    # Algorithm 2
    out = _new_state()
    for z in range(W):
        out[0][0][z] = a[0][0][z]
    x, y = 1, 0
    for t in range(24):
        shift = (t + 1) * (t + 2) // 2
        for z in range(W):
            out[x][y][z] = a[x][y][(z - shift) % W]
        x, y = y, (2 * x + 3 * y) % 5
    return out


def _pi(a):
    # Algorithm 3
    return [[[a[(x + 3 * y) % 5][x][z] for z in range(W)]
             for y in range(5)] for x in range(5)]


def _chi(a):
    # Algorithm 4
    return [[[a[x][y][z] ^ ((a[(x + 1) % 5][y][z] ^ 1) & a[(x + 2) % 5][y][z])
              for z in range(W)] for y in range(5)] for x in range(5)]


def rc_bit(t):
    """Algorithm 5: rc(t)."""
    if t % 255 == 0:
        return 1
    r = [1, 0, 0, 0, 0, 0, 0, 0]
    for _ in range(t % 255):
        r = [0] + r
        r[0] ^= r[8]
        r[4] ^= r[8]
        r[5] ^= r[8]
        r[6] ^= r[8]
        r = r[:8]
    return r[0]


def _iota(a, ir):
    # Algorithm 6
    rc = [0] * W
    for j in range(L + 1):
        rc[(1 << j) - 1] = rc_bit(j + 7 * ir)
    out = [[lane[:] for lane in col] for col in a]
    for z in range(W):
        out[0][0][z] ^= rc[z]
    return out


def keccak_f1600_bits(buf):
    """KECCAK-p[1600, 24] on a 200-byte buffer (Algorithm 7), bit level."""
    a = _bytes_to_state(bytes(buf))
    for ir in range(12 + 2 * L - NR, 12 + 2 * L):
        a = _iota(_chi(_pi(_rho(_theta(a)))), ir)
    return _state_to_bytes(a)


# --------------------------------------------------------------------
# Implementation 2: lane level, tables derived (not typed in)
# --------------------------------------------------------------------

MASK = (1 << W) - 1


def _derive_rho_offsets():
    off = [[0] * 5 for _ in range(5)]
    x, y = 1, 0
    for t in range(24):
        off[x][y] = ((t + 1) * (t + 2) // 2) % W
        x, y = y, (2 * x + 3 * y) % 5
    return off


def _derive_round_constants():
    out = []
    for ir in range(NR):
        v = 0
        for j in range(L + 1):
            v |= rc_bit(j + 7 * ir) << ((1 << j) - 1)
        out.append(v)
    return out


RHO_OFFSETS = _derive_rho_offsets()
ROUND_CONSTANTS = _derive_round_constants()


def _rotl(v, n):
    n %= W
    return ((v << n) | (v >> (W - n))) & MASK if n else v


def keccak_f1600_lanes(buf):
    """KECCAK-p[1600, 24] on a 200-byte buffer, 64-bit lane level."""
    buf = bytes(buf)
    assert len(buf) == 200
    a = [[int.from_bytes(buf[8 * (5 * y + x):8 * (5 * y + x) + 8], "little")
          for y in range(5)] for x in range(5)]
    for ir in range(NR):
        c = [a[x][0] ^ a[x][1] ^ a[x][2] ^ a[x][3] ^ a[x][4] for x in range(5)]
        d = [c[(x - 1) % 5] ^ _rotl(c[(x + 1) % 5], 1) for x in range(5)]
        a = [[a[x][y] ^ d[x] for y in range(5)] for x in range(5)]
        r = [[_rotl(a[x][y], RHO_OFFSETS[x][y]) for y in range(5)]
             for x in range(5)]
        p = [[r[(x + 3 * y) % 5][x] for y in range(5)] for x in range(5)]
        a = [[p[x][y] ^ ((p[(x + 1) % 5][y] ^ MASK) & p[(x + 2) % 5][y])
              for y in range(5)] for x in range(5)]
        a[0][0] ^= ROUND_CONSTANTS[ir]
    out = bytearray(200)
    for x in range(5):
        for y in range(5):
            out[8 * (5 * y + x):8 * (5 * y + x) + 8] = a[x][y].to_bytes(8, "little")
    return bytes(out)


# --------------------------------------------------------------------
# Sponge on top of a permutation (FIPS 202 Section 4, Algorithm 8)
# --------------------------------------------------------------------

def sponge(perm, rate, suffix, msg, outlen):
    """Byte-aligned sponge. `suffix` is the domain byte that already holds
    the first pad bit: 0x01 Keccak (pad10*1 only), 0x06 SHA-3, 0x1f SHAKE.
    """
    state = bytearray(200)
    msg = bytes(msg)
    blocks = 0
    while len(msg) >= rate:
        for i in range(rate):
            state[i] ^= msg[i]
        state = bytearray(perm(state))
        blocks += 1
        msg = msg[rate:]
    for i, b in enumerate(msg):
        state[i] ^= b
    state[len(msg)] ^= suffix
    state[rate - 1] ^= 0x80
    state = bytearray(perm(state))
    blocks += 1
    out = b""
    while True:
        out += bytes(state[:rate])
        if len(out) >= outlen:
            return out[:outlen], blocks
        state = bytearray(perm(state))


if __name__ == "__main__":
    z = bytes(200)
    a = keccak_f1600_bits(z)
    b = keccak_f1600_lanes(z)
    print("bits :", a.hex())
    print("lanes:", b.hex())
    print("agree:", a == b)
