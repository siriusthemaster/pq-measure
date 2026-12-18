"""Generates the tuned SLH-DSA-SHA2-128-24 EVM verifier (C-155) as a strict Yul object.

Same hashes, same calls, same calldata interface as the C-152 straight build (gen_sha2.py, reused unchanged:
this file imports it for the parameters and the object header and leaves its yul/ files alone). Only the code
around the SHA-256 precompile calls changes, in the spirit of the C-132 SHAKE tuning (input staging, memory
reuse, call setup):

  1. Address word stored low-aligned at buf + 54, so ADRSc ends at buf + 86 and the word store never touches the
     message area. The top 10 bytes of that word land in the zero padding (buf + 54 .. 64), which stays zero.
  2. Output steering: every precompile call writes its 32-byte output straight to where the next hash reads it.
     A Merkle node goes to the left or right half of the next H input (chosen by the next index bit), the last
     node of a FORS tree or a WOTS+ chain goes to its slot in the T_l input, and the sibling is then copied
     from calldata with CALLDATACOPY next to it. No MLOAD, mask and MSTORE between calls.
  3. Call status: ok := and(ok, staticcall(...)), checked once at the end together with the root compare,
     in place of an ISZERO + JUMPI per call. A failed call leaves ok at 0, so the verify still reverts.
  4. WOTS+ checksum: sum of the len1 message digits by SWAR folding (a few shifts and masks) in place of a
     loop of len1 iterations; csum = len1 (w - 1) - sum.
  5. WOTS+ chains: a chain with no steps is one CALLDATACOPY into its T_l slot; otherwise the value is copied
     once, the steps rewrite only the hash byte of the address, and the last step writes into the T_l slot.

--check compares with the committed files. yul/check/ also gets the tuned body for SHA2-128s (check_128s.py).
Run: python3 -I gen_sha2_tuned.py [--check]
"""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import gen_sha2  # noqa: E402
from gen_sha2 import PARAMS, len2_of  # noqa: E402

MB, TB = 0x100, 0x200
A = 54          # low-aligned address word: ADRSc at +64 .. +86
P = 86          # message offset in a hash buffer


def swar_sum(var, bits, lgw):
    """Yul statements that turn var (< 2^bits) into the sum of its bits/lgw digits of lgw bits each."""
    out, wd = [], lgw
    while wd < bits:
        mask = 0
        for i in range(0, 256, 2 * wd):
            mask |= ((1 << wd) - 1) << i
        out.append(f"{var} := add(and({var}, {hex(mask)}), and(shr({wd}, {var}), {hex(mask)}))")
        wd *= 2
    return out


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
    assert w >= 2 and tbytes <= 8 and a >= 2 and hp >= 2 and 8 * n % lgw == 0
    nm = f"not({hex((1 << (256 - 8 * n)) - 1)})"
    fors_off = 3 * n
    ht_off = fors_off + k * (1 + a) * n
    layer_b = (ln + hp) * n
    tail = 2 * n + sigb
    hb = (TB + P + (max(k, ln) + 1) * n + 32 + 0xff) // 0x100 * 0x100
    assert MB + P + 2 * n + 32 <= TB
    tree_expr = "0" if tbytes == 0 else f"and(shr({256 - 8 * tbytes}, mload({hb + 64 + mdlen:#x})), {hex((1 << (h - hp)) - 1)})"

    def adrs(layer, tree, typ, kp, ch, hs):  # low-aligned: layer 1 || tree 8 || type 1 || kp 4 || ch 4 || hs 4
        parts = [f"shl(168, {layer})" if layer != "0" else None, f"shl(104, {tree})" if tree != "0" else None,
                 f"shl(96, {typ})" if typ != 0 else None, f"shl(64, {kp})" if kp != "0" else None,
                 f"shl(32, {ch})" if ch != "0" else None, hs if hs != "0" else None]
        parts = [p for p in parts if p]
        e = parts[0] if parts else "0"
        for p in parts[1:]:
            e = f"or({e}, {p})"
        return e

    def call(src, ln_, dst):
        return f"ok := and(ok, staticcall(gas(), 2, {src}, {ln_}, {dst}, 32))"

    def slot(base, bit):  # left (bit 0) or right (bit 1) half of an H input
        return f"add({base + P:#x}, shl(4, {bit}))"

    def sib(base, bit):   # the other half
        return f"sub({base + P + n:#x}, shl(4, {bit}))"

    swar = ("\n" + " " * 16).join(swar_sum("s", 8 * n, lgw))

    def steps(base_var, off_var, first, last, tag):  # unrolled Merkle steps at heights first..last
        out = []
        for j in range(first, last + 1):
            out += [f"calldatacopy({sib(MB, 'and(ti, 1)')}, add({off_var}, {(j if tag == 'fors' else ln + j - 1) * n}), {n})",
                    "ti := shr(1, ti)",
                    f"mstore({MB + A:#x}, or({base_var}, or({hex(j << 32)}, ti)))",
                    call(f"{MB:#x}", P + 2 * n, slot(MB, "and(ti, 1)"))]
        return out
    fors_steps = ("\n" + " " * 20).join(steps("fb", "off", 1, a - 1, "fors"))
    xmss_steps = ("\n" + " " * 16).join(steps("tb", "hoff", 1, hp - 1, "xmss"))
    cases = []
    for st in range(w):
        if st == w - 1:
            body_ = f"calldatacopy(dst, src, {n})"
        else:
            lines = [f"mstore({MB + A:#x}, or(wb, or(shl(32, i), {st})))", f"calldatacopy({MB + P:#x}, src, {n})"]
            for j in range(st, w - 2):
                lines += [call(f"{MB:#x}", P + n, f"{MB + P:#x}"), f"mstore8({MB + 85:#x}, {j + 1})"]
            lines.append(call(f"{MB:#x}", P + n, "dst"))
            body_ = (" ").join(lines)
        cases.append(f"case {st} {{ {body_} }}" if st < w - 1 else f"default {{ {body_} }}")
    chain_cases = ("\n" + " " * 20).join(cases)
    txt = f"""
            if lt(calldatasize(), {tail + 1}) {{ revert(0, 0) }}
            if lt(calldatasize(), add({tail + 1}, byte(0, calldataload({tail})))) {{ revert(0, 0) }}
            let ok := 1
            // H_msg: inner = SHA-256(R || PK.seed || PK.root || M'), M' = 0x00 || len(ctx) || ctx || msg
            calldatacopy({hb:#x}, {2 * n}, {n})
            calldatacopy({hb + n:#x}, 0, {2 * n})
            mstore8({hb + 3 * n:#x}, 0)
            calldatacopy({hb + 3 * n + 1:#x}, {tail}, sub(calldatasize(), {tail}))
            {call(f"{hb:#x}", f"add({3 * n + 1}, sub(calldatasize(), {tail}))", f"{hb + 2 * n:#x}")}
            // MGF1 block 0: SHA-256(R || PK.seed || inner || I2OSP(0, 4)), first m = {m} bytes used
            mstore({hb + 4 * n:#x}, 0)
            {call(f"{hb:#x}", 4 * n + 4, f"{hb + 64:#x}")}
            let md := mload({hb + 64:#x})
            let tree := {tree_expr}
            let leaf := and(shr({256 - 8 * lbytes}, mload({hb + 64 + mdlen + tbytes:#x})), {hex((1 << hp) - 1)})
            // PK.seed || 0^48 prefix of both hash buffers (written once)
            calldatacopy({MB:#x}, 0, {n})
            calldatacopy({TB:#x}, 0, {n})
            // FORS (Algorithm 17); the root of tree i goes straight to T_k slot i
            {{
                let fb := {adrs("0", "tree", 3, "leaf", "0", "0")}
                mstore({TB + A:#x}, {adrs("0", "tree", 4, "leaf", "0", "0")})
                for {{ let i := 0 }} lt(i, {k}) {{ i := add(i, 1) }} {{
                    let off := add({fors_off}, mul({(1 + a) * n}, i))
                    let ti := or(shl({a}, i), and(shr(sub(256, mul({a}, add(i, 1))), md), {hex((1 << a) - 1)}))
                    mstore({MB + A:#x}, or(fb, ti))
                    calldatacopy({MB + P:#x}, off, {n})
                    {call(f"{MB:#x}", P + n, slot(MB, "and(ti, 1)"))}
                    {fors_steps}
                    calldatacopy({sib(MB, "and(ti, 1)")}, add(off, {a * n}), {n})
                    ti := shr(1, ti)
                    mstore({MB + A:#x}, or(fb, or({hex(a << 32)}, ti)))
                    {call(f"{MB:#x}", P + 2 * n, f"add({TB + P:#x}, shl(4, i))")}
                }}
                {call(f"{TB:#x}", P + k * n, "0")}
            }}
            let x := and(mload(0), {nm})
            for {{ let layer := 0 }} lt(layer, {d}) {{ layer := add(layer, 1) }} {{
                let hoff := add({ht_off}, mul({layer_b}, layer))
                let digits := shr({256 - 8 * n}, x)
                let s := digits
                {swar}
                let csum := sub({len1 * (w - 1)}, s)
                digits := or(shl({len2 * lgw}, digits), csum)
                let wb := {adrs("layer", "tree", 0, "leaf", "0", "0")}
                mstore({TB + A:#x}, {adrs("layer", "tree", 1, "leaf", "0", "0")})
                for {{ let i := 0 }} lt(i, {ln}) {{ i := add(i, 1) }} {{
                    let start := and(shr(sub({lgw * (ln - 1)}, mul({lgw}, i)), digits), {w - 1})
                    let dst := add({TB + P:#x}, shl(4, i))
                    let src := add(hoff, shl(4, i))
                    switch start
                    {chain_cases}
                }}
                // WOTS+ public key straight into the first XMSS H input
                {call(f"{TB:#x}", P + ln * n, slot(MB, "and(leaf, 1)"))}
                let tb := {adrs("layer", "tree", 2, "0", "0", "0")}
                let ti := leaf
                {xmss_steps}
                calldatacopy({sib(MB, "and(ti, 1)")}, add(hoff, {(ln + hp - 1) * n}), {n})
                mstore({MB + A:#x}, or(tb, {hex(hp << 32)}))
                {call(f"{MB:#x}", P + 2 * n, "0")}
                x := and(mload(0), {nm})
                leaf := and(tree, {hex((1 << hp) - 1)})
                tree := shr({hp}, tree)
            }}
            if iszero(and(ok, eq(x, and(calldataload({n}), {nm})))) {{ revert(0, 0) }}
            return(0, 0)
"""
    info = dict(n=n, h=h, d=d, hp=hp, a=a, k=k, lgw=lgw, m=m, len1=len1, len2=len2, sigb=sigb, HB=hb)
    return txt, info


def sources(name):
    b, info = body(name)
    cname = "SlhDsa" + name.replace("SHA2-", "Sha2_").replace("-", "_") + "VerifierTuned"
    txt = gen_sha2.obj(cname, b, info, name).replace(
        "// GENERATED by sha2_128_24/evm/gen_sha2.py.", "// GENERATED by sha2_128_24/evm/gen_sha2_tuned.py (C-155).").replace(
        "for every hash. Research build", "for every hash, tuned call staging. Research build")
    return {cname: txt}, info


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
