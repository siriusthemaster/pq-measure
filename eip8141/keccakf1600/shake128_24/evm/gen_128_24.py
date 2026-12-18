"""Generates the SLH-DSA-SHAKE-128-24 EVM verifiers (NIST SP 800-230 ipd) as strict Yul objects.

Three sources, one verifier body:
  yul/SlhDsaShake128_24Verifier.yul        baseline: Keccak-f[1600] in EVM code (C-123 kf_code, unchanged)
  yul/SlhDsaShake128_24VerifierKF.yul      straight port: kf(ptr) is KECCAKF1600 (0x21) through verbatim,
                                           the C-132 gen_yul.py kf body, initRC empty (C-124 design)
  yul/SlhDsaShake128_24VerifierKFTuned.yul tuned: the C-132 tuned sponge entry (CALLDATACOPY zeroing, MCOPY
                                           first block), the C-132 gen_yul.py SHAKE_OLD -> SHAKE_NEW rewrite

Reused unchanged: eip8141/slh192s/scripts/gen_shake.py (kf_code, sponge, memory map) and
eip8141/keccakf1600/kfanalysis/gen_yul.py (KECCAKF1600 kf body and tuned sponge strings; imported in
--check mode, so its own yul/ files are asserted unchanged and not rewritten).

The verifier body is the C-123 verifier() generalised to every FIPS 205 parameter (h, d, h', lg_w, len2 from
FIPS 205 Equation 5.3, digest split from Algorithm 20), because C-123 hard-codes h 63, d 7, h' 9 and lg_w 4.
Parameters are pinned to NIST SP 800-230 ipd (April 2026) Table 1 through PARAMS in ../../slhdsa_shake_count.py
(C-143), which matches pycryptodome 4.8.0 and the NIST ACVP-Server AttributesHelper.cs.

Calldata interface (differs from C-123, which fixes a 32-byte message and the empty context):
  PK.seed || PK.root (2n) || SIG (fixed length) || len(ctx) (1 byte) || ctx || msg
so that M' = 0x00 || calldata[2n + |SIG| :] (FIPS 205 Algorithm 24, pure). Empty return iff the signature
verifies; reverts otherwise. Wrong signature lengths cannot be told apart from another message in this
layout: they are rejected by the hash check (or by the ctx length check), not by a length check.

--set SHAKE-128s generates the same body for SHAKE-128s into yul/check/ (KF build only), a cross check of
the generalisation against the C-123 corpus (see check_128s.py).
Run: python3 -I gen_128_24.py [--check]
"""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
KF = os.path.join(HERE, "..", "..")
sys.path.insert(0, os.path.join(KF, "..", "slh192s", "scripts"))
sys.path.insert(0, os.path.join(KF, "kfanalysis"))
sys.path.insert(0, KF)
import gen_shake  # noqa: E402
from slhdsa_shake_count import PARAMS, len2_of  # noqa: E402

_argv = sys.argv
sys.argv = ["gen_yul.py", "--check"]  # import the C-132 generator without letting it rewrite its files
import gen_yul  # noqa: E402
sys.argv = _argv

ST, MB, TFB, TB = gen_shake.ST, gen_shake.MB, gen_shake.TFB, gen_shake.TB
assert ST == 0x100


def body(name):
    n, h, d, hp, a, k, lgw, m = PARAMS["SLH-DSA-" + name]
    w = 1 << lgw
    len1 = (8 * n + lgw - 1) // lgw
    len2 = len2_of(n, lgw)
    ln = len1 + len2
    sigb = n * (1 + k * (1 + a) + h + d * ln)
    mdlen = (k * a + 7) // 8
    tbytes = (h - hp + 7) // 8
    lbytes = (hp + 7) // 8
    assert mdlen + tbytes + lbytes == m and k * a <= 256 and 8 * n + len2 * lgw <= 256 and len1 * (w - 1) < (1 << (len2 * lgw))
    nm = f"not({hex((1 << (256 - 8 * n)) - 1)})"
    fors_off = 3 * n
    ht_off = fors_off + k * (1 + a) * n
    layer_b = (ln + hp) * n
    tail = 2 * n + sigb
    tb_end = TB + n + 32 + ln * n
    HB = (tb_end + 0xff) // 0x100 * 0x100
    assert MB + 3 * n + 32 <= TFB - 0x100 + 0x100 and TFB + n + 32 + k * n <= TB
    tree_expr = "0" if tbytes == 0 else f"and(shr({256 - 8 * tbytes}, mload({ST + mdlen:#x})), {hex((1 << (h - hp)) - 1)})"
    txt = f"""
            if lt(calldatasize(), {tail + 1}) {{ revert(0, 0) }}
            if lt(calldatasize(), add({tail + 1}, byte(0, calldataload({tail})))) {{ revert(0, 0) }}
            initRC()
            let seed := and(calldataload(0), {nm})
            let root := and(calldataload({n}), {nm})
            // H_msg = SHAKE256(R || PK.seed || PK.root || M', 8m), M' = 0x00 || len(ctx) || ctx || msg
            calldatacopy({HB:#x}, {2 * n}, {n})
            calldatacopy({HB + n:#x}, 0, {2 * n})
            mstore8({HB + 3 * n:#x}, 0)
            calldatacopy({HB + 3 * n + 1:#x}, {tail}, sub(calldatasize(), {tail}))
            shake({HB:#x}, add({3 * n + 1}, sub(calldatasize(), {tail})))
            let md := mload({ST:#x})
            let tree := {tree_expr}
            let leaf := and(shr({256 - 8 * lbytes}, mload({ST + mdlen + tbytes:#x})), {hex((1 << hp) - 1)})
            mstore({MB:#x}, seed)
            // FORS (Algorithm 17)
            {{
                let fb := or(shl(128, tree), or(shl(96, 3), shl(64, leaf)))
                mstore({TFB:#x}, seed)
                mstore({TFB + n:#x}, or(shl(128, tree), or(shl(96, 4), shl(64, leaf))))
                for {{ let i := 0 }} lt(i, {k}) {{ i := add(i, 1) }} {{
                    let idx := and(shr(sub(256, mul({a}, add(i, 1))), md), {hex((1 << a) - 1)})
                    let off := add({fors_off}, mul({(1 + a) * n}, i))
                    let ti := or(shl({a}, i), idx)
                    mstore({MB + n:#x}, or(fb, ti))
                    mstore({MB + n + 32:#x}, and(calldataload(off), {nm}))
                    shake({MB:#x}, {2 * n + 32})
                    let x := and(mload({ST:#x}), {nm})
                    for {{ let j := 0 }} lt(j, {a}) {{ j := add(j, 1) }} {{
                        let au := and(calldataload(add(off, add({n}, mul({n}, j)))), {nm})
                        let right := and(ti, 1)
                        ti := shr(1, ti)
                        mstore({MB + n:#x}, or(fb, or(shl(32, add(j, 1)), ti)))
                        switch right
                        case 0 {{ mstore({MB + n + 32:#x}, x) mstore({MB + 2 * n + 32:#x}, au) }}
                        default {{ mstore({MB + n + 32:#x}, au) mstore({MB + 2 * n + 32:#x}, x) }}
                        shake({MB:#x}, {3 * n + 32})
                        x := and(mload({ST:#x}), {nm})
                    }}
                    mstore(add({TFB + n + 32:#x}, mul({n}, i)), x)
                }}
                shake({TFB:#x}, {n + 32 + k * n})
            }}
            let x := and(mload({ST:#x}), {nm})
            mstore({TB:#x}, seed)
            for {{ let layer := 0 }} lt(layer, {d}) {{ layer := add(layer, 1) }} {{
                let base := or(shl(224, layer), shl(128, tree))
                let wb := or(base, shl(64, leaf))
                let hoff := add({ht_off}, mul({layer_b}, layer))
                mstore({TB + n:#x}, or(wb, shl(96, 1)))
                let digits := shr({256 - 8 * n}, x)
                let csum := 0
                for {{ let i := 0 }} lt(i, {len1}) {{ i := add(i, 1) }} {{
                    csum := add(csum, sub({w - 1}, and(shr(sub({lgw * (len1 - 1)}, mul({lgw}, i)), digits), {w - 1})))
                }}
                digits := or(shl({len2 * lgw}, digits), csum)
                for {{ let i := 0 }} lt(i, {ln}) {{ i := add(i, 1) }} {{
                    let start := and(shr(sub({lgw * (ln - 1)}, mul({lgw}, i)), digits), {w - 1})
                    mstore({MB + n:#x}, or(wb, shl(32, i)))
                    let v := and(calldataload(add(hoff, mul({n}, i))), {nm})
                    for {{ let j := start }} lt(j, {w - 1}) {{ j := add(j, 1) }} {{
                        mstore8({MB + n + 31:#x}, j)
                        mstore({MB + n + 32:#x}, v)
                        shake({MB:#x}, {2 * n + 32})
                        v := and(mload({ST:#x}), {nm})
                    }}
                    mstore(add({TB + n + 32:#x}, mul({n}, i)), v)
                }}
                shake({TB:#x}, {n + 32 + ln * n})
                x := and(mload({ST:#x}), {nm})
                let tb := or(base, shl(96, 2))
                for {{ let j := 0 }} lt(j, {hp}) {{ j := add(j, 1) }} {{
                    let au := and(calldataload(add(hoff, add({ln * n}, mul({n}, j)))), {nm})
                    mstore({MB + n:#x}, or(tb, or(shl(32, add(j, 1)), shr(add(j, 1), leaf))))
                    switch and(shr(j, leaf), 1)
                    case 0 {{ mstore({MB + n + 32:#x}, x) mstore({MB + 2 * n + 32:#x}, au) }}
                    default {{ mstore({MB + n + 32:#x}, au) mstore({MB + 2 * n + 32:#x}, x) }}
                    shake({MB:#x}, {3 * n + 32})
                    x := and(mload({ST:#x}), {nm})
                }}
                leaf := and(tree, {hex((1 << hp) - 1)})
                tree := shr({hp}, tree)
            }}
            if iszero(eq(x, root)) {{ revert(0, 0) }}
            return(0, 0)
"""
    info = dict(n=n, h=h, d=d, hp=hp, a=a, k=k, lgw=lgw, m=m, len1=len1, len2=len2, sigb=sigb, HB=HB)
    return txt, info


KF_OPCODE = """            function initRC() {
            }
""" + gen_yul.NEW


def obj(cname, kind, code, info, name):
    hdr = (f"// GENERATED by shake128_24/evm/gen_128_24.py. Do not edit by hand.\n"
           f"// SLH-DSA-{name} verifier, {kind}. Research build, no independent review.\n"
           f"// Parameters: n {info['n']}, h {info['h']}, d {info['d']}, h' {info['hp']}, a {info['a']}, k {info['k']}, "
           f"lg_w {info['lgw']}, m {info['m']}, len1 {info['len1']}, len2 {info['len2']}, |SIG| {info['sigb']}.\n"
           f"// Calldata: PK (2n) || SIG || len(ctx) || ctx || msg. Empty return iff valid, revert otherwise.\n")
    return hdr + f"object \"{cname}\" {{\n    code {{\n{code}\n    }}\n}}\n"


def sources(name, which):
    b, info = body(name)
    tag = name.replace("SHAKE-", "Shake").replace("-", "_")
    out = {}
    if "base" in which:
        out[f"SlhDsa{tag}Verifier"] = obj(f"SlhDsa{tag}Verifier", "Keccak-f[1600] in EVM code (C-123 kf_code)",
                                          gen_shake.kf_code(False) + "\n" + gen_shake.sponge() + "\n" + b, info, name)
    kfsrc = KF_OPCODE + "\n" + gen_shake.sponge() + "\n" + b
    if "kf" in which:
        out[f"SlhDsa{tag}VerifierKF"] = obj(f"SlhDsa{tag}VerifierKF", "KECCAKF1600 0x21 (EIP-8563 draft), straight port", kfsrc, info, name)
    if "tuned" in which:
        assert kfsrc.count(gen_yul.SHAKE_OLD) == 1
        out[f"SlhDsa{tag}VerifierKFTuned"] = obj(f"SlhDsa{tag}VerifierKFTuned", "KECCAKF1600 0x21 (EIP-8563 draft), C-132 tuned sponge entry",
                                                 kfsrc.replace(gen_yul.SHAKE_OLD, gen_yul.SHAKE_NEW), info, name)
    return out, info


if __name__ == "__main__":
    jobs = [("SHAKE-128-24", ("base", "kf", "tuned"), "yul"), ("SHAKE-128s", ("kf",), os.path.join("yul", "check"))]
    for name, which, sub in jobs:
        out, info = sources(name, which)
        os.makedirs(os.path.join(HERE, sub), exist_ok=True)
        for cname, txt in out.items():
            p = os.path.join(HERE, sub, cname + ".yul")
            if "--check" in sys.argv:
                assert open(p).read() == txt, p
            else:
                open(p, "w").write(txt)
        print(name, info, "match" if "--check" in sys.argv else "written", sorted(out))
