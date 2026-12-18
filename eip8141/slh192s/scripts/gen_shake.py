"""Generates the SLH-DSA-SHAKE baseline verifiers (Keccak-f[1600] written in EVM code) and a SHAKE256 probe.

Swap point for C-124: the Yul function kf(ptr) permutes the 200-byte state at memory[ptr : ptr + 200]
in place, 25 little-endian 64-bit lanes, which is the KECCAKF1600 (EIP-8563, PR 12961) interface.
Every SHAKE256 call in the verifier goes through shake(src, len) -> kf, so replacing the body of kf
with the opcode changes nothing else. Note: solc accepts verbatim only in strict Yul, not in inline
assembly, so an opcode build needs a Yul object or a bytecode patch (left to C-124).
Run: python3 scripts/gen_shake.py [--check]
"""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from keccak_tables import RC, ROT

M64 = "0xffffffffffffffff"
ST, A, A2, RCT = 0x0100, 0x0200, 0x0600, 0x0a00
MB, HB, TFB, TB = 0x0e00, 0x0f00, 0x1000, 0x1400

def round_code(src, dst):
    L = ["                    let d0, d1, d2, d3, d4", "                    {"]
    for x in range(5):
        L.append(f"                        let c{x} := xor(xor(xor(mload({src + 32*x:#x}), mload({src + 32*(x+5):#x})), xor(mload({src + 32*(x+10):#x}), mload({src + 32*(x+15):#x}))), mload({src + 32*(x+20):#x}))")
    for x in range(5):
        cp, cn = (x - 1) % 5, (x + 1) % 5
        L.append(f"                        d{x} := xor(c{cp}, and(or(shl(1, c{cn}), shr(63, c{cn})), {M64}))")
    L.append("                    }")
    for Y in range(5):
        L.append("                    {")
        for X in range(5):
            yp = X
            xp = ((Y - 3 * X) * 3) % 5
            r = ROT[xp][yp]
            src_lane = f"xor(mload({src + 32*(xp + 5*yp):#x}), d{xp})"
            if r == 0:
                L.append(f"                        let b{X} := {src_lane}")
            else:
                L.append(f"                        let b{X} {{ let t := {src_lane} b{X} := and(or(shl({r}, t), shr({64 - r}, t)), {M64}) }}")
        for X in range(5):
            v = f"xor(b{X}, and(not(b{(X+1)%5}), b{(X+2)%5}))"
            if X == 0 and Y == 0:
                v = f"xor({v}, mload(add({RCT:#x}, shl(5, r))))"
            L.append(f"                        mstore({dst + 32*(X + 5*Y):#x}, {v})")
        L.append("                    }")
    return "\n".join(L)

def kf_code(opcode):
    m1 = "0x00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff"
    m2 = "0x0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff"
    m3 = "0x00000000ffffffff00000000ffffffff00000000ffffffff00000000ffffffff"
    rcs = "\n".join(f"                mstore({RCT + 32*i:#x}, {RC[i]:#018x})" for i in range(24))
    unpack = []
    for w in range(6):
        unpack.append(f"                {{ let x := bsw(mload(add(ptr, {32*w}))) mstore({A + 32*(4*w):#x}, shr(192, x)) mstore({A + 32*(4*w+1):#x}, and(shr(128, x), {M64})) mstore({A + 32*(4*w+2):#x}, and(shr(64, x), {M64})) mstore({A + 32*(4*w+3):#x}, and(x, {M64})) }}")
    unpack.append(f"                mstore({A + 32*24:#x}, shr(192, bsw(mload(add(ptr, 192)))))")
    pack = []
    for w in range(6):
        pack.append(f"                mstore(add(ptr, {32*w}), bsw(or(or(shl(192, mload({A + 32*(4*w):#x})), shl(128, mload({A + 32*(4*w+1):#x}))), or(shl(64, mload({A + 32*(4*w+2):#x})), mload({A + 32*(4*w+3):#x})))))")
    pack.append(f"                mstore(add(ptr, 192), or(bsw(shl(192, mload({A + 32*24:#x}))), and(mload(add(ptr, 192)), 0xffffffffffffffffffffffffffffffffffffffffffffffff)))")
    nl = "\n"
    return f"""            function initRC() {{
{rcs}
            }}
            // byte swap inside each 64-bit quarter of a word (little-endian lanes <-> integers)
            function bsw(x) -> y {{
                y := or(and(shr(8, x), {m1}), shl(8, and(x, {m1})))
                y := or(and(shr(16, y), {m2}), shl(16, and(y, {m2})))
                y := or(and(shr(32, y), {m3}), shl(32, and(y, {m3})))
            }}
            // Keccak-f[1600] in place on memory[ptr : ptr + 200], 25 little-endian lanes (EIP-8563 layout).
            function kf(ptr) {{
{nl.join(unpack)}
                for {{ let r := 0 }} lt(r, 24) {{ r := add(r, 2) }} {{
                {{
{round_code(A, A2)}
                }}
                {{
                    let r1 := add(r, 1)
{round_code(A2, A).replace("shl(5, r)", "shl(5, r1)")}
                }}
                }}
{nl.join(pack)}
            }}"""

def sponge():
    return f"""            // SHAKE256(memory[src : src + len]) -> state at {ST:#x}; output = first bytes of the state.
            function shake(src, len) {{
                for {{ let i := 0 }} lt(i, 224) {{ i := add(i, 32) }} {{ mstore(add({ST:#x}, i), 0) }}
                for {{ }} iszero(lt(len, 136)) {{ }} {{
                    xorIn(src, 136)
                    kf({ST:#x})
                    src := add(src, 136)
                    len := sub(len, 136)
                }}
                xorIn(src, len)
                let p := add({ST:#x}, len)
                mstore8(p, xor(byte(0, mload(p)), 0x1f))
                mstore8({ST + 135:#x}, xor(byte(0, mload({ST + 135:#x})), 0x80))
                kf({ST:#x})
            }}
            function xorIn(src, len) {{
                for {{ let o := 0 }} lt(o, len) {{ o := add(o, 32) }} {{
                    let c := mload(add(src, o))
                    let rem := sub(len, o)
                    if lt(rem, 32) {{ c := and(c, not(shr(mul(8, rem), not(0)))) }}
                    mstore(add({ST:#x}, o), xor(mload(add({ST:#x}, o)), c))
                }}
            }}"""

HEADER = """// SPDX-License-Identifier: MIT
// GENERATED by scripts/gen_shake.py. Do not edit by hand.
pragma solidity =0.8.28;
"""

def verifier(name, n, a, k, opcode):
    len1 = 2 * n
    len2 = 3
    ln = len1 + len2
    mdlen = (k * a + 7) // 8
    sigb = n * (1 + k * (1 + a) + 63 + 7 * ln)
    cd = 2 * n + 32 + sigb
    nm = f"not({hex((1 << (256 - 8*n)) - 1)})"
    fors_off = 2 * n + 32 + n
    ht_off = fors_off + k * (1 + a) * n
    layer_b = (ln + 9) * n
    kind = "KECCAKF1600 opcode 0x21 (EIP-8563 draft, needs a client fork)" if opcode else "Keccak-f[1600] in EVM code"
    cname = f"SlhDsaShake{n*8}sVerifier" + ("KF" if opcode else "")
    txt = HEADER + f"""
/// @title SLH-DSA-{name} verifier, {kind} (research baseline, no independent review)
/// @notice EIP-8141 contract verifier shape: calldata = key ({2*n} B) || msg (32 B) || sig ({sigb} B).
/// Pure SLH-DSA with empty context, M' = 0x00 || 0x00 || msg. Succeeds (empty return) iff the signature
/// verifies under FIPS 205 Algorithm 20 with the SHAKE instantiation of Section 11.1; reverts otherwise.
/// Parameters (FIPS 205 Table 2): n = {n}, h = 63, d = 7, h' = 9, a = {a}, k = {k}, lg_w = 4, len = {ln}.
contract {cname} {{
    fallback() external {{
        assembly {{
{kf_code(opcode)}
{sponge()}
            if iszero(eq(calldatasize(), {cd})) {{ revert(0, 0) }}
            initRC()
            let nm := {nm}
            let seed := and(calldataload(0), nm)
            let root := and(calldataload({n}), nm)
            // H_msg = SHAKE256(R || PK.seed || PK.root || 0x0000 || msg, 8m)
            calldatacopy({HB:#x}, {2*n + 32}, {n})
            calldatacopy({HB + n:#x}, 0, {2*n})
            mstore({HB + 3*n:#x}, 0)
            calldatacopy({HB + 3*n + 2:#x}, {2*n}, 32)
            shake({HB:#x}, {3*n + 34})
            let md := mload({ST:#x})
            let tree := and(shr(200, mload({ST + mdlen:#x})), 0x3fffffffffffff)
            let leaf := and(shr(240, mload({ST + mdlen + 7:#x})), 511)
            mstore({MB:#x}, seed)
            // FORS (Algorithm 17)
            {{
                let fb := or(shl(128, tree), or(shl(96, 3), shl(64, leaf)))
                mstore({TFB:#x}, seed)
                mstore({TFB + n:#x}, or(shl(128, tree), or(shl(96, 4), shl(64, leaf))))
                for {{ let i := 0 }} lt(i, {k}) {{ i := add(i, 1) }} {{
                    let idx := and(shr(sub(256, mul({a}, add(i, 1))), md), {(1 << a) - 1})
                    let off := add({fors_off}, mul({(1 + a) * n}, i))
                    let ti := or(shl({a}, i), idx)
                    mstore({MB + n:#x}, or(fb, ti))
                    mstore({MB + n + 32:#x}, and(calldataload(off), nm))
                    shake({MB:#x}, {2*n + 32})
                    let x := and(mload({ST:#x}), nm)
                    for {{ let j := 0 }} lt(j, {a}) {{ j := add(j, 1) }} {{
                        let au := and(calldataload(add(off, add({n}, mul({n}, j)))), nm)
                        let right := and(ti, 1)
                        ti := shr(1, ti)
                        mstore({MB + n:#x}, or(fb, or(shl(32, add(j, 1)), ti)))
                        switch right
                        case 0 {{ mstore({MB + n + 32:#x}, x) mstore({MB + 2*n + 32:#x}, au) }}
                        default {{ mstore({MB + n + 32:#x}, au) mstore({MB + 2*n + 32:#x}, x) }}
                        shake({MB:#x}, {3*n + 32})
                        x := and(mload({ST:#x}), nm)
                    }}
                    mstore(add({TFB + n + 32:#x}, mul({n}, i)), x)
                }}
                shake({TFB:#x}, {n + 32 + k*n})
            }}
            let x := and(mload({ST:#x}), nm)
            mstore({TB:#x}, seed)
            for {{ let layer := 0 }} lt(layer, 7) {{ layer := add(layer, 1) }} {{
                let base := or(shl(224, layer), shl(128, tree))
                let wb := or(base, shl(64, leaf))
                let hoff := add({ht_off}, mul({layer_b}, layer))
                mstore({TB + n:#x}, or(wb, shl(96, 1)))
                let digits := shr({256 - 8*n}, x)
                let csum := 0
                for {{ let i := 0 }} lt(i, {len1}) {{ i := add(i, 1) }} {{
                    csum := add(csum, sub(15, and(shr(sub({4*(len1-1)}, mul(4, i)), digits), 15)))
                }}
                digits := or(shl(12, digits), csum)
                for {{ let i := 0 }} lt(i, {ln}) {{ i := add(i, 1) }} {{
                    let start := and(shr(sub({4*(ln-1)}, mul(4, i)), digits), 15)
                    mstore({MB + n:#x}, or(wb, shl(32, i)))
                    let v := and(calldataload(add(hoff, mul({n}, i))), nm)
                    for {{ let j := start }} lt(j, 15) {{ j := add(j, 1) }} {{
                        mstore8({MB + n + 31:#x}, j)
                        mstore({MB + n + 32:#x}, v)
                        shake({MB:#x}, {2*n + 32})
                        v := and(mload({ST:#x}), nm)
                    }}
                    mstore(add({TB + n + 32:#x}, mul({n}, i)), v)
                }}
                shake({TB:#x}, {n + 32 + ln*n})
                x := and(mload({ST:#x}), nm)
                let tb := or(base, shl(96, 2))
                for {{ let j := 0 }} lt(j, 9) {{ j := add(j, 1) }} {{
                    let au := and(calldataload(add(hoff, add({ln*n}, mul({n}, j)))), nm)
                    mstore({MB + n:#x}, or(tb, or(shl(32, add(j, 1)), shr(add(j, 1), leaf))))
                    switch and(shr(j, leaf), 1)
                    case 0 {{ mstore({MB + n + 32:#x}, x) mstore({MB + 2*n + 32:#x}, au) }}
                    default {{ mstore({MB + n + 32:#x}, au) mstore({MB + 2*n + 32:#x}, x) }}
                    shake({MB:#x}, {3*n + 32})
                    x := and(mload({ST:#x}), nm)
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
    # nm is a constant: inline it to keep the Yul stack shallow
    txt = txt.replace(f"            let nm := {nm}\n", "").replace(", nm)", f", {nm})")
    return cname, txt

def probe():
    return HEADER + f"""
/// @notice Test probe: returns the first 64 bytes of SHAKE256(calldata), same sponge and kf as the verifiers.
contract Shake256Probe {{
    fallback() external {{
        assembly {{
{kf_code(False)}
{sponge()}
            initRC()
            calldatacopy(0x4000, 0, calldatasize())
            shake(0x4000, calldatasize())
            return({ST:#x}, 64)
        }}
    }}
}}
"""

if __name__ == "__main__":
    root = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src")
    op = False
    files = {}
    for name, n, a, k in (("SHAKE-128s", 16, 12, 14), ("SHAKE-192s", 24, 14, 17)):
        cname, txt = verifier(name, n, a, k, op)
        files[cname + ".sol"] = txt
    if not op:
        files["Shake256Probe.sol"] = probe()
    for fn, txt in files.items():
        p = os.path.join(root, fn)
        if "--check" in sys.argv:
            assert open(p).read() == txt, f"{fn} differs from the generator output"
        else:
            open(p, "w").write(txt)
    print("shake sources", "match" if "--check" in sys.argv else "written", sorted(files))
