"""Keccak-f[1600] round constants and rotation offsets derived from FIPS 202 Section 3.2 (not typed in),
plus a plain Python permutation checked against hashlib.shake_256."""
import hashlib

def rc_bit(t):
    if t % 255 == 0: return 1
    R = 1
    for _ in range(t % 255):
        R <<= 1
        if R & 0x100: R ^= 0x171
    return R & 1

RC = []
for ir in range(24):
    v = 0
    for j in range(7):
        if rc_bit(j + 7 * ir): v |= 1 << ((1 << j) - 1)
    RC.append(v)

ROT = [[0] * 5 for _ in range(5)]  # ROT[x][y]
x, y = 1, 0
for t in range(24):
    ROT[x][y] = ((t + 1) * (t + 2) // 2) % 64
    x, y = y, (2 * x + 3 * y) % 5

M = (1 << 64) - 1
def rotl(v, n): return ((v << n) | (v >> (64 - n))) & M if n else v

def keccak_f(A):  # A[x + 5y]
    for r in range(24):
        C = [A[x] ^ A[x + 5] ^ A[x + 10] ^ A[x + 15] ^ A[x + 20] for x in range(5)]
        D = [C[(x - 1) % 5] ^ rotl(C[(x + 1) % 5], 1) for x in range(5)]
        B = [0] * 25
        for x in range(5):
            for y in range(5):
                B[y + 5 * ((2 * x + 3 * y) % 5)] = rotl(A[x + 5 * y] ^ D[x], ROT[x][y])
        A = [B[x + 5 * y] ^ (~B[(x + 1) % 5 + 5 * y] & B[(x + 2) % 5 + 5 * y]) for y in range(5) for x in range(5)]
        A = [A[i] for i in range(25)]
        A[0] ^= RC[r]
    return A

def shake256(msg, outlen):
    rate = 136
    p = bytearray(msg) + b"\x1f" + bytes((-len(msg) - 1) % rate)
    p[-1] ^= 0x80
    A = [0] * 25
    for off in range(0, len(p), rate):
        for i in range(rate // 8):
            A[i] ^= int.from_bytes(p[off + 8 * i: off + 8 * i + 8], "little")
        A = keccak_f(A)
    out = b"".join(a.to_bytes(8, "little") for a in A)[:rate]
    assert outlen <= rate
    return out[:outlen]

if __name__ == "__main__":
    for L in (0, 1, 135, 136, 137, 300):
        m = bytes(range(256))[:L] * 1 if L <= 256 else bytes(L)
        assert shake256(m, 64) == hashlib.shake_256(m).digest(64), L
    assert RC[0] == 1 and RC[23] == 0x8000000080008008 and ROT[1][0] == 1 and ROT[4][4] == 14
    print("keccak tables ok")
