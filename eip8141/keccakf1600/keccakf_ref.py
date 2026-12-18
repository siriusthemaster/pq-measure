"""Independent Keccak-f[1600] written from FIPS 202 Sections 3.2 to 3.4.

No table of round constants or rotation offsets is copied: rho offsets come
from Algorithm 2 and round constants from the rc(t) LFSR of Algorithm 5.
Checked at import against Python hashlib (OpenSSL) SHA3-256, SHA3-512,
SHAKE128 and SHAKE256 through a plain sponge.
"""
import hashlib

W = 64
MASK = (1 << W) - 1


def _rc_bit(t):
    # FIPS 202 Algorithm 5
    if t % 255 == 0:
        return 1
    r = [1, 0, 0, 0, 0, 0, 0, 0]
    for _ in range(1, t % 255 + 1):
        r = [0] + r
        r[0] ^= r[8]
        r[4] ^= r[8]
        r[5] ^= r[8]
        r[6] ^= r[8]
        r = r[:8]
    return r[0]


def _round_constant(ir):
    rc = 0
    for j in range(7):  # l = 6
        rc |= _rc_bit(j + 7 * ir) << ((1 << j) - 1)
    return rc


RC = [_round_constant(i) for i in range(24)]

# FIPS 202 Algorithm 2: rho offsets
RHO = [[0] * 5 for _ in range(5)]
_x, _y = 1, 0
for _t in range(24):
    RHO[_x][_y] = ((_t + 1) * (_t + 2) // 2) % W
    _x, _y = _y, (2 * _x + 3 * _y) % 5


def _rot(v, n):
    n %= W
    return ((v << n) | (v >> (W - n))) & MASK


def keccak_f1600(state: bytes) -> bytes:
    """Permute a 200 byte state; lanes little endian, lane index x + 5y."""
    assert len(state) == 200
    A = [[int.from_bytes(state[8 * (x + 5 * y):8 * (x + 5 * y) + 8], "little")
          for y in range(5)] for x in range(5)]
    for ir in range(24):
        C = [A[x][0] ^ A[x][1] ^ A[x][2] ^ A[x][3] ^ A[x][4] for x in range(5)]
        D = [C[(x - 1) % 5] ^ _rot(C[(x + 1) % 5], 1) for x in range(5)]
        A = [[A[x][y] ^ D[x] for y in range(5)] for x in range(5)]  # theta
        A = [[_rot(A[x][y], RHO[x][y]) for y in range(5)] for x in range(5)]  # rho
        A = [[A[(x + 3 * y) % 5][x] for y in range(5)] for x in range(5)]  # pi
        A = [[A[x][y] ^ ((A[(x + 1) % 5][y] ^ MASK) & A[(x + 2) % 5][y])
              for y in range(5)] for x in range(5)]  # chi
        A[0][0] ^= RC[ir]  # iota
    out = bytearray(200)
    for x in range(5):
        for y in range(5):
            out[8 * (x + 5 * y):8 * (x + 5 * y) + 8] = A[x][y].to_bytes(8, "little")
    return bytes(out)


def sponge(msg: bytes, rate: int, suffix: int, outlen: int) -> bytes:
    """FIPS 202 sponge with pad10*1 and a domain suffix byte (0x01 Keccak, 0x06 SHA3, 0x1f SHAKE)."""
    p = bytearray(msg)
    p.append(suffix)
    while len(p) % rate:
        p.append(0)
    p[-1] |= 0x80
    s = bytes(200)
    for i in range(0, len(p), rate):
        blk = p[i:i + rate] + bytes(200 - rate)
        s = keccak_f1600(bytes(a ^ b for a, b in zip(s, blk)))
    out = b""
    while True:
        out += s[:rate]
        if len(out) >= outlen:
            return out[:outlen]
        s = keccak_f1600(s)


def keccak256(msg: bytes) -> bytes:
    return sponge(msg, 136, 0x01, 32)


def _self_check():
    for m in [b"", b"abc", bytes(range(256)) * 2, b"\x00" * 135, b"\x01" * 136, b"x" * 300]:
        assert sponge(m, 136, 0x06, 32) == hashlib.sha3_256(m).digest()
        assert sponge(m, 72, 0x06, 64) == hashlib.sha3_512(m).digest()
        assert sponge(m, 168, 0x1F, 200) == hashlib.shake_128(m).digest(200)
        assert sponge(m, 136, 0x1F, 300) == hashlib.shake_256(m).digest(300)
    # Keccak-256 (Ethereum) known answer for the empty string
    assert keccak256(b"").hex() == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"


_self_check()

if __name__ == "__main__":
    print("keccakf_ref self check ok: SHA3-256, SHA3-512, SHAKE128, SHAKE256 vs hashlib; keccak256('') KAT")
    print("RC[0], RC[23] =", hex(RC[0]), hex(RC[23]))
