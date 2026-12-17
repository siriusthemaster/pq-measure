"""Generates src/SlhDsaSha2_192sVerifier.sol and src/Sha512Probe.sol.

SHA-512 is written in EVM code (Yul, fully unrolled 80 rounds, constants from FIPS 180-4 Section 4.2.3),
because the EVM has no SHA-512 precompile. SHA-256 (F) uses the precompile at address 0x02.
Run: python3 scripts/gen_verifier.py   (from eip8141/slh192s). --check compares with the committed files.
"""
import os, sys

K = [
    0x428a2f98d728ae22, 0x7137449123ef65cd, 0xb5c0fbcfec4d3b2f, 0xe9b5dba58189dbbc, 0x3956c25bf348b538, 0x59f111f1b605d019,
    0x923f82a4af194f9b, 0xab1c5ed5da6d8118, 0xd807aa98a3030242, 0x12835b0145706fbe, 0x243185be4ee4b28c, 0x550c7dc3d5ffb4e2,
    0x72be5d74f27b896f, 0x80deb1fe3b1696b1, 0x9bdc06a725c71235, 0xc19bf174cf692694, 0xe49b69c19ef14ad2, 0xefbe4786384f25e3,
    0x0fc19dc68b8cd5b5, 0x240ca1cc77ac9c65, 0x2de92c6f592b0275, 0x4a7484aa6ea6e483, 0x5cb0a9dcbd41fbd4, 0x76f988da831153b5,
    0x983e5152ee66dfab, 0xa831c66d2db43210, 0xb00327c898fb213f, 0xbf597fc7beef0ee4, 0xc6e00bf33da88fc2, 0xd5a79147930aa725,
    0x06ca6351e003826f, 0x142929670a0e6e70, 0x27b70a8546d22ffc, 0x2e1b21385c26c926, 0x4d2c6dfc5ac42aed, 0x53380d139d95b3df,
    0x650a73548baf63de, 0x766a0abb3c77b2a8, 0x81c2c92e47edaee6, 0x92722c851482353b, 0xa2bfe8a14cf10364, 0xa81a664bbc423001,
    0xc24b8b70d0f89791, 0xc76c51a30654be30, 0xd192e819d6ef5218, 0xd69906245565a910, 0xf40e35855771202a, 0x106aa07032bbd1b8,
    0x19a4c116b8d2d0c8, 0x1e376c085141ab53, 0x2748774cdf8eeb99, 0x34b0bcb5e19b48a8, 0x391c0cb3c5c95a63, 0x4ed8aa4ae3418acb,
    0x5b9cca4f7763e373, 0x682e6ff3d6b2b8a3, 0x748f82ee5defb2fc, 0x78a5636f43172f60, 0x84c87814a1f0ab72, 0x8cc702081a6439ec,
    0x90befffa23631e28, 0xa4506cebde82bde9, 0xbef9a3f7b2c67915, 0xc67178f2e372532b, 0xca273eceea26619c, 0xd186b8c721c0c207,
    0xeada7dd6cde0eb1e, 0xf57d4f7fee6ed178, 0x06f067aa72176fba, 0x0a637dc5a2c898a6, 0x113f9804bef90dae, 0x1b710b35131c471b,
    0x28db77f523047d84, 0x32caab7b40c72493, 0x3c9ebe0a15c9bebc, 0x431d67c49c100d4c, 0x4cc5d4becb3e42b6, 0x597f299cfc657e2a,
    0x5fcb6fab3ad6faec, 0x6c44198c4a475817]
IV = [0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
      0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179]
M64 = "0xffffffffffffffff"
# Fixed memory map (the fallback never returns to Solidity code, so absolute addresses are safe).
WA, ST, S0 = 0x1000, 0x0900, 0x0800   # message schedule (80 words), working state (8 words), PK.seed midstate

def compress():
    """function c512(blk): ST <- SHA-512 compression of ST with the 128-byte block at blk."""
    L = ["            function c512(blk) {"]
    for j in range(16):
        L.append(f"                mstore({WA + 32 * j:#x}, shr(192, mload(add(blk, {8 * j}))))")
    for j in range(16, 80):
        w = lambda t: f"mload({WA + 32 * t:#x})"
        L.append("                {")
        L.append(f"                    let x := {w(j - 2)} let y := {w(j - 15)}")
        L.append("                    let xx := or(x, shl(64, x)) let yy := or(y, shl(64, y))")
        L.append(f"                    mstore({WA + 32 * j:#x}, and(add(add(xor(xor(shr(19, xx), shr(61, xx)), shr(6, x)), {w(j - 7)}), "
                 f"add(xor(xor(shr(1, yy), shr(8, yy)), shr(7, y)), {w(j - 16)})), {M64}))")
        L.append("                }")
    names = list("abcdefgh")
    for i, nm in enumerate(names):
        L.append(f"                let {nm} := mload({ST + 32 * i:#x})")
    v = names[:]
    for t in range(80):
        a, b, c, d, e, f, g, h = v
        L.append("                {")
        L.append(f"                    let ee := or({e}, shl(64, {e}))")
        L.append(f"                    let t1 := add(add(add({h}, xor(xor(shr(14, ee), shr(18, ee)), shr(41, ee))), xor({g}, and({e}, xor({f}, {g})))), "
                 f"add({K[t]:#018x}, mload({WA + 32 * t:#x})))")
        L.append(f"                    {d} := and(add({d}, t1), {M64})")
        L.append(f"                    let aa := or({a}, shl(64, {a}))")
        L.append(f"                    {h} := and(add(t1, add(xor(xor(shr(28, aa), shr(34, aa)), shr(39, aa)), or(and({a}, {b}), and({c}, or({a}, {b}))))), {M64})")
        L.append("                }")
        v = [h, a, b, c, d, e, f, g]
    for i in range(8):
        L.append(f"                mstore({ST + 32 * i:#x}, and(add(mload({ST + 32 * i:#x}), {v[i]}), {M64}))")
    L.append("            }")
    return "\n".join(L)

def helpers():
    iv = "\n".join(f"                mstore({ST + 32 * i:#x}, {IV[i]:#018x})" for i in range(8))
    cp = "\n".join(f"                mstore({ST + 32 * i:#x}, mload({S0 + 32 * i:#x}))" for i in range(8))
    sv = "\n".join(f"                mstore({S0 + 32 * i:#x}, mload({ST + 32 * i:#x}))" for i in range(8))
    return f"""            function setIV() {{
{iv}
            }}
            function fromSeed() {{
{cp}
            }}
            function saveSeed() {{
{sv}
            }}
            // First n = 24 bytes of the SHA-512 output, left aligned in a word, low 8 bytes zero.
            function out24() -> r {{
                r := or(or(shl(192, mload({ST:#x})), shl(128, mload({ST + 32:#x}))), shl(64, mload({ST + 64:#x})))
            }}"""

HEADER = """// SPDX-License-Identifier: MIT
// GENERATED by scripts/gen_verifier.py. Do not edit by hand.
pragma solidity =0.8.28;
"""

def verifier():
    return HEADER + f"""
/// @title SLH-DSA-SHA2-192s verifier, plain EVM code (research baseline, no independent review)
/// @notice EIP-8141 contract verifier shape: calldata = key (48 B) || msg (32 B) || sig (16,224 B).
/// Pure SLH-DSA with empty context, M' = 0x00 || 0x00 || msg. Succeeds (empty return) iff the signature
/// verifies under FIPS 205 Algorithm 20; reverts otherwise.
/// @dev FIPS 205 Section 11.2.2: F and PRF use SHA-256 (precompile 0x02); H_msg, H and T_l use SHA-512,
/// written here in EVM code. The PK.seed || toByte(0, 104) block of H and T_l is compressed once per
/// verify and reused as a midstate. Parameters (FIPS 205 Table 2): n = 24, h = 63, d = 7, h' = 9,
/// a = 14, k = 17, lg_w = 4, m = 39, len = 51.
contract SlhDsaSha2_192sVerifier {{
    fallback() external {{
        assembly {{
{compress()}
{helpers()}
            // F(PK.seed, ADRS, x) = Trunc_24(SHA-256(PK.seed || 0^40 || ADRSc || x)), buffer at 0x0b00
            function ff(adrs, x) -> r {{
                mstore(0x0b40, shl(80, adrs))
                mstore(0x0b56, x)
                if iszero(staticcall(gas(), 2, 0x0b00, 110, 0, 32)) {{ revert(0, 0) }}
                r := and(mload(0), not(0xffffffffffffffff))
            }}
            // H(PK.seed, ADRS, l || r): one SHA-512 compression after the midstate, block at 0x0a00
            function hh(adrs, l, rr) -> r {{
                fromSeed()
                mstore(0x0a00, shl(80, adrs))
                mstore(0x0a16, l)
                mstore(0x0a2e, or(rr, 0x8000000000000000))
                c512(0x0a00)
                r := out24()
            }}
            if iszero(eq(calldatasize(), 16304)) {{ revert(0, 0) }}
            let nm := not(0xffffffffffffffff)
            let root := and(calldataload(24), nm)
            // H block template: bytes 78..119 zero, length (128 + 70) * 8 = 1584 bits
            mstore(0x0a60, 1584)
            // midstate of PK.seed || toByte(0, 104)
            setIV()
            mstore(0x0c00, and(calldataload(0), nm))
            c512(0x0c00)
            saveSeed()
            // F buffer prefix: PK.seed || 0^40
            mstore(0x0b00, and(calldataload(0), nm))
            // H_msg inner: SHA-512(R || PK.seed || PK.root || 0x0000 || msg), 106 bytes, one block at 0x0c00
            mstore(0x0c00, 0) mstore(0x0c20, 0) mstore(0x0c40, 0)
            mstore(0x0c60, 848)
            calldatacopy(0x0c00, 80, 24)
            calldatacopy(0x0c18, 0, 48)
            mstore(0x0c48, 0)
            calldatacopy(0x0c4a, 48, 32)
            mstore8(0x0c6a, 0x80)
            setIV()
            c512(0x0c00)
            // MGF1-SHA-512(R || PK.seed || inner, 39): input 116 bytes, two blocks at 0x0d00
            mstore(0x0de0, 928)
            calldatacopy(0x0d00, 80, 24)
            calldatacopy(0x0d18, 0, 24)
            for {{ let i := 0 }} lt(i, 8) {{ i := add(i, 1) }} {{
                mstore(add(0x0d30, mul(8, i)), shl(192, mload(add({ST:#x}, mul(32, i)))))
            }}
            mstore(0x0d70, 0)
            mstore8(0x0d74, 0x80)
            setIV()
            c512(0x0d00)
            c512(0x0d80)
            let md := or(or(shl(192, mload({ST:#x})), shl(128, mload({ST + 32:#x}))), or(shl(64, mload({ST + 64:#x})), mload({ST + 96:#x})))
            let comb := or(shl(64, mload({ST + 96:#x})), mload({ST + 128:#x}))
            let tree := and(shr(24, comb), 0x3fffffffffffff)
            let leaf := and(shr(8, comb), 511)
            // FORS (Algorithm 17): k = 17 trees of height a = 14; roots into T_k buffer at 0x2600
            {{
                let fbase := or(shl(104, tree), or(shl(96, 3), shl(64, leaf)))
                mstore(0x2600, shl(80, or(shl(104, tree), or(shl(96, 4), shl(64, leaf)))))
                for {{ let i := 0 }} lt(i, 17) {{ i := add(i, 1) }} {{
                    let idx := and(shr(sub(256, mul(14, add(i, 1))), md), 0x3fff)
                    let off := add(104, mul(360, i))
                    let ti := or(shl(14, i), idx)
                    let x := ff(or(fbase, ti), and(calldataload(off), nm))
                    for {{ let j := 0 }} lt(j, 14) {{ j := add(j, 1) }} {{
                        let au := and(calldataload(add(off, add(24, mul(24, j)))), nm)
                        let right := and(ti, 1)
                        ti := shr(1, ti)
                        let ad := or(fbase, or(shl(32, add(j, 1)), ti))
                        switch right
                        case 0 {{ x := hh(ad, x, au) }}
                        default {{ x := hh(ad, au, x) }}
                    }}
                    mstore(add(0x2616, mul(24, i)), x)
                }}
                mstore8(0x27ae, 0x80)
                mstore(0x27e0, 4464)
                fromSeed()
                c512(0x2600) c512(0x2680) c512(0x2700) c512(0x2780)
            }}
            let x := out24()
            // Hypertree (Algorithm 13): d = 7 XMSS layers, WOTS len = 51, T_len buffer at 0x2000
            mstore(0x24e0, 10992)
            for {{ let layer := 0 }} lt(layer, 7) {{ layer := add(layer, 1) }} {{
                let base := or(shl(168, layer), shl(104, tree))
                let wb := or(base, shl(64, leaf))
                let hoff := add(6224, mul(1440, layer))
                mstore(0x2000, shl(80, or(wb, shl(96, 1))))
                let digits := shr(64, x)
                let csum := 0
                for {{ let i := 0 }} lt(i, 48) {{ i := add(i, 1) }} {{
                    csum := add(csum, sub(15, and(shr(sub(188, mul(4, i)), digits), 15)))
                }}
                digits := or(shl(12, digits), csum)
                for {{ let i := 0 }} lt(i, 51) {{ i := add(i, 1) }} {{
                    let start := and(shr(sub(200, mul(4, i)), digits), 15)
                    mstore(0x0b40, shl(80, or(wb, shl(32, i))))
                    mstore(0x0b56, and(calldataload(add(hoff, mul(24, i))), nm))
                    for {{ let j := start }} lt(j, 15) {{ j := add(j, 1) }} {{
                        mstore8(0x0b55, j)
                        if iszero(staticcall(gas(), 2, 0x0b00, 110, 0x0b56, 32)) {{ revert(0, 0) }}
                    }}
                    mstore(add(0x2016, mul(24, i)), and(mload(0x0b56), nm))
                }}
                mstore8(0x24de, 0x80)
                fromSeed()
                for {{ let b := 0 }} lt(b, 10) {{ b := add(b, 1) }} {{ c512(add(0x2000, mul(128, b))) }}
                x := out24()
                let tb := or(base, shl(96, 2))
                for {{ let j := 0 }} lt(j, 9) {{ j := add(j, 1) }} {{
                    let au := and(calldataload(add(hoff, add(1224, mul(24, j)))), nm)
                    let ad := or(tb, or(shl(32, add(j, 1)), shr(add(j, 1), leaf)))
                    switch and(shr(j, leaf), 1)
                    case 0 {{ x := hh(ad, x, au) }}
                    default {{ x := hh(ad, au, x) }}
                }}
                leaf := and(tree, 511)
                tree := shr(9, tree)
            }}
            if iszero(eq(x, root)) {{ revert(0, 0) }}
            return(0, 0)
        }}
    }}
}}
"""

def probe():
    return HEADER + f"""
/// @notice Test probe: returns SHA-512(calldata) using the same compression code as the verifier.
contract Sha512Probe {{
    fallback() external {{
        assembly {{
{compress()}
{helpers()}
            let len := calldatasize()
            let nb := div(add(len, 144), 128)
            let buf := 0x4000
            mstore(add(buf, sub(mul(nb, 128), 32)), mul(len, 8))
            calldatacopy(buf, 0, len)
            mstore8(add(buf, len), 0x80)
            setIV()
            for {{ let b := 0 }} lt(b, nb) {{ b := add(b, 1) }} {{ c512(add(buf, mul(128, b))) }}
            for {{ let i := 0 }} lt(i, 8) {{ i := add(i, 1) }} {{ mstore(mul(8, i), shl(192, mload(add({ST:#x}, mul(32, i))))) }}
            return(0, 64)
        }}
    }}
}}
"""

if __name__ == "__main__":
    root = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src")
    files = {"SlhDsaSha2_192sVerifier.sol": verifier(), "Sha512Probe.sol": probe()}
    for fn, txt in files.items():
        p = os.path.join(root, fn)
        if "--check" in sys.argv:
            assert open(p).read() == txt, f"{fn} differs from the generator output"
        else:
            open(p, "w").write(txt)
    print("verifier sources", "match" if "--check" in sys.argv else "written")
