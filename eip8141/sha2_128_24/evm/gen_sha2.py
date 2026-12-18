"""Generates the SLH-DSA-SHA2-128-24 EVM verifier (NIST SP 800-230 ipd) as a strict Yul object (C-152).

The verifier body is the C-150 generalised body (../../keccakf1600/shake128_24/evm/gen_128_24.py body():
any FIPS 205 parameters, len2 from Equation 5.3, digest split from Algorithm 20, same calldata interface and
same loop structure), with the hash instantiation swapped for the SHA2 one of FIPS 205 Section 11.2.1
(security category 1, n = 16). Every hash is one call to the SHA-256 precompile (address 0x02); there is no
Keccak-f and no KECCAKF1600, so there is one build per optimizer setting and no baseline/port pair.

  F, H, T_l = Trunc_n(SHA-256(PK.seed || toByte(0, 64 - n) || ADRSc || M))
  H_msg     = MGF1-SHA-256(R || PK.seed || SHA-256(R || PK.seed || PK.root || M'), m)   (m <= 32: one block)

Memory: MB holds PK.seed || 0^(64-n) || ADRSc (22 bytes at MB + 64) || M (at MB + 86) for F and H; TB the same
prefix for the two T_l calls (k FORS roots, len WOTS+ ends); HB the H_msg input. ADRSc is written as one word
at +64 (its last 10 bytes are overwritten by M right after), the WOTS+ chain step only rewrites the hash byte,
and the precompile writes its output straight to MB + 86, the next F input.

Calldata interface (C-150): PK.seed || PK.root || SIG || len(ctx) (1 byte) || ctx || msg, M' = 0x00 || tail.
Empty return iff the signature verifies; reverts otherwise.

--check compares with the committed yul/ files. The same body is also generated for SHA2-128s into yul/check/,
a cross check of the generalisation on the 38 eip8141/cases8141.txt cases (see check_128s.py).
Run: python3 -I gen_sha2.py [--check]
"""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
from slhdsa_sha2_ref import PARAMS, len2_of  # noqa: E402

MB, TB, HB = 0x100, 0x200, None


def body(name):
    n, h, d, hp, a, k, lgw, m = PARAMS["SLH-DSA-" + name]
    assert n == 16 and m <= 32, "category 1 SHA2 instantiation only"
    w = 1 << lgw
    len1 = (8 * n + lgw - 1) // lgw
    len2 = len2_of(n, lgw)
    ln = len1 + len2
    sigb = n * (1 + k * (1 + a) + h + d * ln)
    mdlen = (k * a + 7) // 8
    tbytes = (h - hp + 7) // 8
    lbytes = (hp + 7) // 8
    assert mdlen + tbytes + lbytes == m and k * a <= 256 and 8 * n + len2 * lgw <= 256 and len1 * (w - 1) < (1 << (len2 * lgw))
    assert w - 1 < 256 and tbytes <= 8
    nm = f"not({hex((1 << (256 - 8 * n)) - 1)})"
    fors_off = 3 * n
    ht_off = fors_off + k * (1 + a) * n
    layer_b = (ln + hp) * n
    tail = 2 * n + sigb
    P = 64 + 22  # M offset inside a hash buffer
    t_end = TB + P + max(k, ln) * n
    hb = (t_end + 0xff) // 0x100 * 0x100
    assert MB + P + 2 * n <= TB
    tree_expr = "0" if tbytes == 0 else f"and(shr({256 - 8 * tbytes}, mload({hb + 64 + mdlen:#x})), {hex((1 << (h - hp)) - 1)})"

    def adrs(layer, tree, typ, kp, ch, hs):  # ADRSc word: layer 1 || tree 8 || type 1 || kp 4 || ch 4 || hs 4, 10 bytes free
        parts = [f"shl(248, {layer})" if layer != "0" else None, f"shl(184, {tree})" if tree != "0" else None,
                 f"shl(176, {typ})" if typ != 0 else None, f"shl(144, {kp})" if kp != "0" else None,
                 f"shl(112, {ch})" if ch != "0" else None, f"shl(80, {hs})" if hs != "0" else None]
        parts = [p for p in parts if p]
        e = parts[0] if parts else "0"
        for p in parts[1:]:
            e = f"or({e}, {p})"
        return e

    def sha(src, ln_, dst):
        return f"if iszero(staticcall(gas(), 2, {src}, {ln_}, {dst}, 32)) {{ revert(0, 0) }}"

    txt = f"""
            if lt(calldatasize(), {tail + 1}) {{ revert(0, 0) }}
            if lt(calldatasize(), add({tail + 1}, byte(0, calldataload({tail})))) {{ revert(0, 0) }}
            let seed := and(calldataload(0), {nm})
            let root := and(calldataload({n}), {nm})
            // H_msg: inner = SHA-256(R || PK.seed || PK.root || M'), M' = 0x00 || len(ctx) || ctx || msg
            calldatacopy({hb:#x}, {2 * n}, {n})
            calldatacopy({hb + n:#x}, 0, {2 * n})
            mstore8({hb + 3 * n:#x}, 0)
            calldatacopy({hb + 3 * n + 1:#x}, {tail}, sub(calldatasize(), {tail}))
            {sha(f"{hb:#x}", f"add({3 * n + 1}, sub(calldatasize(), {tail}))", f"{hb + 2 * n:#x}")}
            // MGF1 block 0: SHA-256(R || PK.seed || inner || I2OSP(0, 4)), first m = {m} bytes used
            mstore({hb + 4 * n:#x}, 0)
            {sha(f"{hb:#x}", 4 * n + 4, f"{hb + 64:#x}")}
            let md := mload({hb + 64:#x})
            let tree := {tree_expr}
            let leaf := and(shr({256 - 8 * lbytes}, mload({hb + 64 + mdlen + tbytes:#x})), {hex((1 << hp) - 1)})
            mstore({MB:#x}, seed)
            mstore({MB + 32:#x}, 0)
            mstore({TB:#x}, seed)
            mstore({TB + 32:#x}, 0)
            // FORS (Algorithm 17)
            {{
                mstore({TB + 64:#x}, {adrs("0", "tree", 4, "leaf", "0", "0")})
                for {{ let i := 0 }} lt(i, {k}) {{ i := add(i, 1) }} {{
                    let idx := and(shr(sub(256, mul({a}, add(i, 1))), md), {hex((1 << a) - 1)})
                    let off := add({fors_off}, mul({(1 + a) * n}, i))
                    let ti := or(shl({a}, i), idx)
                    mstore({MB + 64:#x}, {adrs("0", "tree", 3, "leaf", "0", "ti")})
                    mstore({MB + P:#x}, calldataload(off))
                    {sha(f"{MB:#x}", P + n, f"{MB + P:#x}")}
                    let x := and(mload({MB + P:#x}), {nm})
                    for {{ let j := 0 }} lt(j, {a}) {{ j := add(j, 1) }} {{
                        let au := and(calldataload(add(off, add({n}, mul({n}, j)))), {nm})
                        let right := and(ti, 1)
                        ti := shr(1, ti)
                        mstore({MB + 64:#x}, {adrs("0", "tree", 3, "leaf", "add(j, 1)", "ti")})
                        switch right
                        case 0 {{ mstore({MB + P:#x}, x) mstore({MB + P + n:#x}, au) }}
                        default {{ mstore({MB + P:#x}, au) mstore({MB + P + n:#x}, x) }}
                        {sha(f"{MB:#x}", P + 2 * n, f"{MB + P:#x}")}
                        x := and(mload({MB + P:#x}), {nm})
                    }}
                    mstore(add({TB + P:#x}, mul({n}, i)), x)
                }}
                {sha(f"{TB:#x}", P + k * n, f"{TB + P:#x}")}
            }}
            let x := and(mload({TB + P:#x}), {nm})
            for {{ let layer := 0 }} lt(layer, {d}) {{ layer := add(layer, 1) }} {{
                let hoff := add({ht_off}, mul({layer_b}, layer))
                let digits := shr({256 - 8 * n}, x)
                let csum := 0
                for {{ let i := 0 }} lt(i, {len1}) {{ i := add(i, 1) }} {{
                    csum := add(csum, sub({w - 1}, and(shr(sub({lgw * (len1 - 1)}, mul({lgw}, i)), digits), {w - 1})))
                }}
                digits := or(shl({len2 * lgw}, digits), csum)
                // WOTS_PK address first: its word store would overwrite the start of the first chain value
                mstore({TB + 64:#x}, {adrs("layer", "tree", 1, "leaf", "0", "0")})
                for {{ let i := 0 }} lt(i, {ln}) {{ i := add(i, 1) }} {{
                    let start := and(shr(sub({lgw * (ln - 1)}, mul({lgw}, i)), digits), {w - 1})
                    mstore({MB + 64:#x}, {adrs("layer", "tree", 0, "leaf", "i", "0")})
                    mstore({MB + P:#x}, calldataload(add(hoff, mul({n}, i))))
                    for {{ let j := start }} lt(j, {w - 1}) {{ j := add(j, 1) }} {{
                        mstore8({MB + 85:#x}, j)
                        {sha(f"{MB:#x}", P + n, f"{MB + P:#x}")}
                    }}
                    mstore(add({TB + P:#x}, mul({n}, i)), and(mload({MB + P:#x}), {nm}))
                }}
                {sha(f"{TB:#x}", P + ln * n, f"{TB + P:#x}")}
                x := and(mload({TB + P:#x}), {nm})
                for {{ let j := 0 }} lt(j, {hp}) {{ j := add(j, 1) }} {{
                    let au := and(calldataload(add(hoff, add({ln * n}, mul({n}, j)))), {nm})
                    mstore({MB + 64:#x}, {adrs("layer", "tree", 2, "0", "add(j, 1)", "shr(add(j, 1), leaf)")})
                    switch and(shr(j, leaf), 1)
                    case 0 {{ mstore({MB + P:#x}, x) mstore({MB + P + n:#x}, au) }}
                    default {{ mstore({MB + P:#x}, au) mstore({MB + P + n:#x}, x) }}
                    {sha(f"{MB:#x}", P + 2 * n, f"{MB + P:#x}")}
                    x := and(mload({MB + P:#x}), {nm})
                }}
                leaf := and(tree, {hex((1 << hp) - 1)})
                tree := shr({hp}, tree)
            }}
            if iszero(eq(x, root)) {{ revert(0, 0) }}
            return(0, 0)
"""
    info = dict(n=n, h=h, d=d, hp=hp, a=a, k=k, lgw=lgw, m=m, len1=len1, len2=len2, sigb=sigb, HB=hb)
    return txt, info


def obj(cname, code, info, name):
    hdr = (f"// GENERATED by sha2_128_24/evm/gen_sha2.py. Do not edit by hand.\n"
           f"// SLH-DSA-{name} verifier, SHA-256 precompile (0x02) for every hash. Research build, no independent review.\n"
           f"// Parameters: n {info['n']}, h {info['h']}, d {info['d']}, h' {info['hp']}, a {info['a']}, k {info['k']}, "
           f"lg_w {info['lgw']}, m {info['m']}, len1 {info['len1']}, len2 {info['len2']}, |SIG| {info['sigb']}.\n"
           f"// Calldata: PK (2n) || SIG || len(ctx) || ctx || msg. Empty return iff valid, revert otherwise.\n")
    return hdr + f"object \"{cname}\" {{\n    code {{\n{code}\n    }}\n}}\n"


def sources(name):
    b, info = body(name)
    cname = "SlhDsa" + name.replace("SHA2-", "Sha2_").replace("-", "_") + "Verifier"
    return {cname: obj(cname, b, info, name)}, info


if __name__ == "__main__":
    jobs = [("SHA2-128-24", "yul"), ("SHA2-128s", os.path.join("yul", "check"))]
    for name, sub in jobs:
        out, info = sources(name)
        os.makedirs(os.path.join(HERE, sub), exist_ok=True)
        for cname, txt in out.items():
            p = os.path.join(HERE, sub, cname + ".yul")
            if "--check" in sys.argv:
                assert open(p).read() == txt, p
            else:
                open(p, "w").write(txt)
        print(name, info, "match" if "--check" in sys.argv else "written", sorted(out))
