"""Generates the C-157 SLH-DSA-SHAKE verifiers: the C-132 tuned KECCAKF1600 body plus the C-155 tuning steps.

Starting point: the C-150 generalised body with the C-132 tuned sponge entry
(../shake128_24/evm/gen_128_24.py, sources(name, ("tuned",)), imported and not rewritten). Same calldata
interface (PK || SIG || len(ctx) || ctx || msg), same hashes, same permutation count per verify. Only the code
around the permutations changes, step by step as C-155 did on the SHA2 side (../../sha2_128_24/evm/gen_sha2_tuned.py):

  1. Input staging in the state (C-155 steps 1 and 2, outputs straight into the next input). Every F and H
     input fits in one 136-byte block, so the hash is built directly in the KECCAKF1600 state at 0x100: one
     MCOPY of a 200-byte template (PK.seed || 0^32 || 0^L || 0x1f pad || 0x80 at byte 135 || zero capacity,
     written once per verify), one MSTORE of the 32-byte ADRS, the previous output read from the state and
     stored as the message (the 0x1f pad byte ORed into the same word), the sibling copied from calldata
     with CALLDATACOPY, then the opcode. No zeroing loop, no XOR absorb, no padding read-modify-write, and
     no MLOAD/mask/MSTORE into a separate message buffer. The last F of a WOTS+ chain and the last H of a
     FORS tree store their output straight into its T_l / T_k slot.
  2. C-155 step 3 (check call results once at the end) has no SHAKE counterpart: KECCAKF1600 is an opcode,
     not a call, and has no result to check. The root compare stays the only check.
  3. WOTS+ checksum: SWAR digit sum (C-155 swar_sum, imported) in place of the len1 iteration loop.
  4. FORS and XMSS Merkle steps unrolled (a and h' steps), WOTS+ chains unrolled per start digit (switch over
     the w - 1 start values; a chain with no steps is one CALLDATACOPY into its T_l slot).
The multi-block hashes (H_msg, T_k, T_len) keep the C-132 tuned shake() unchanged.

Writes yul/SlhDsa<Set>VerifierKFUnrolled.yul for SHAKE-128-24, SHAKE-128s and SHAKE-192s, and
yul/SlhDsa<Set>VerifierKFTuned.yul (the unchanged C-150 / C-132 tuned body, the like-for-like reference on
the same interface). Run: python3 -I gen_unrolled.py [--check]
"""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
KF = os.path.join(HERE, "..")
sys.path.insert(0, os.path.join(KF, "shake128_24", "evm"))
sys.path.insert(0, os.path.join(KF, "..", "sha2_128_24", "evm"))
_argv = sys.argv
sys.argv = ["gen_128_24.py", "--check"]
import gen_128_24  # noqa: E402  (imports C-123 gen_shake and C-132 gen_yul in check mode)
sys.argv = _argv
import gen_sha2_tuned  # noqa: E402  (C-155: swar_sum)
from gen_128_24 import gen_shake, gen_yul, PARAMS, len2_of  # noqa: E402

ST, MB, TFB, TB = gen_shake.ST, gen_shake.MB, gen_shake.TFB, gen_shake.TB
TPL_F, TPL_H = 0x200, 0x300   # unused by the KECCAKF1600 builds (the C-123 kf_code scratch area)
KF_OP = f'verbatim_1i_0o(hex"21", {ST:#x})'
SETS = ("SHAKE-128-24", "SHAKE-128s", "SHAKE-192s")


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
    assert mdlen + tbytes + lbytes == m and 8 * n % lgw == 0 and len1 * (w - 1) < (1 << (len2 * lgw))
    assert 3 * n + 32 < 135 and TPL_F + 200 <= TPL_H and TPL_H + 200 <= MB and n < 32
    nm = f"not({hex((1 << (256 - 8 * n)) - 1)})"
    pad = hex(0x1f << (8 * (31 - n)))   # 0x1f at byte n of a word stored at the message start
    fors_off = 3 * n
    ht_off = fors_off + k * (1 + a) * n
    layer_b = (ln + hp) * n
    tail = 2 * n + sigb
    tb_end = TB + n + 32 + ln * n
    HB = (tb_end + 32 + 0xff) // 0x100 * 0x100
    assert TFB + n + 32 + k * n + 32 <= TB
    tree_expr = "0" if tbytes == 0 else f"and(shr({256 - 8 * tbytes}, mload({ST + mdlen:#x})), {hex((1 << (h - hp)) - 1)})"
    mul_n = (lambda e: f"shl({n.bit_length() - 1}, {e})") if n & (n - 1) == 0 else (lambda e: f"mul({n}, {e})")

    def merkle(adrs, auth, ind):  # one H step: node in the state, sibling from calldata at offset auth
        return [f"{{",
                f"    let bit := and(ti, 1)",
                f"    ti := shr(1, ti)",
                f"    let v := and(mload({ST:#x}), {nm})",
                f"    mcopy({ST:#x}, {TPL_H:#x}, 200)",
                f"    mstore({ST + n:#x}, {adrs})",
                f"    mstore(add({ST + n + 32:#x}, {mul_n('bit')}), or(v, {pad}))",
                f"    calldatacopy(sub({ST + 2 * n + 32:#x}, {mul_n('bit')}), {auth}, {n})",
                f"    {KF_OP}",
                f"}}"]

    def ind(lines, sp):
        return ("\n" + " " * sp).join(lines)

    fors = []
    for j in range(1, a + 1):
        fors += merkle(f"or(fb, or({hex(j << 32)}, ti))", f"add(off, {j * n})", 0)
    xmss = []
    for j in range(1, hp + 1):
        xmss += merkle(f"or(tb, or({hex(j << 32)}, ti))", f"add(hoff, {(ln + j - 1) * n})", 0)
    cases = []
    for st in range(w - 1):
        ls = [f"mcopy({ST:#x}, {TPL_F:#x}, 200)", f"mstore({ST + n:#x}, or(cw, {st}))",
              f"calldatacopy({ST + n + 32:#x}, src, {n})", KF_OP]
        for j in range(st + 1, w - 1):
            ls += [f"{{ let v := and(mload({ST:#x}), {nm})", f"mcopy({ST:#x}, {TPL_F:#x}, 200)",
                   f"mstore({ST + n:#x}, or(cw, {j}))", f"mstore({ST + n + 32:#x}, or(v, {pad})) }}", KF_OP]
        ls.append(f"mstore(dst, and(mload({ST:#x}), {nm}))")
        cases.append(f"case {st} {{\n" + " " * 24 + ind(ls, 24) + "\n" + " " * 20 + "}")
    cases.append(f"default {{ calldatacopy(dst, src, {n}) }}")
    swar = ind(gen_sha2_tuned.swar_sum("s", 8 * n, lgw), 16)
    txt = f"""
            if lt(calldatasize(), {tail + 1}) {{ revert(0, 0) }}
            if lt(calldatasize(), add({tail + 1}, byte(0, calldataload({tail})))) {{ revert(0, 0) }}
            initRC()
            let seed := and(calldataload(0), {nm})
            let root := and(calldataload({n}), {nm})
            // one-block templates: PK.seed || ADRS slot || message slot || 0x1f || ... || 0x80 at 135 || zero capacity
            mstore({TPL_F:#x}, seed)
            mstore8({TPL_F + 2 * n + 32:#x}, 0x1f)
            mstore8({TPL_F + 135:#x}, 0x80)
            mstore({TPL_H:#x}, seed)
            mstore8({TPL_H + 3 * n + 32:#x}, 0x1f)
            mstore8({TPL_H + 135:#x}, 0x80)
            // H_msg = SHAKE256(R || PK.seed || PK.root || M', 8m), M' = 0x00 || len(ctx) || ctx || msg
            calldatacopy({HB:#x}, {2 * n}, {n})
            calldatacopy({HB + n:#x}, 0, {2 * n})
            mstore8({HB + 3 * n:#x}, 0)
            calldatacopy({HB + 3 * n + 1:#x}, {tail}, sub(calldatasize(), {tail}))
            shake({HB:#x}, add({3 * n + 1}, sub(calldatasize(), {tail})))
            let md := mload({ST:#x})
            let tree := {tree_expr}
            let leaf := and(shr({256 - 8 * lbytes}, mload({ST + mdlen + tbytes:#x})), {hex((1 << hp) - 1)})
            // FORS (Algorithm 17): leaf F, then {a} unrolled H steps; the root goes straight to T_k slot i
            {{
                let fb := or(shl(128, tree), or(shl(96, 3), shl(64, leaf)))
                mstore({TFB:#x}, seed)
                mstore({TFB + n:#x}, or(shl(128, tree), or(shl(96, 4), shl(64, leaf))))
                for {{ let i := 0 }} lt(i, {k}) {{ i := add(i, 1) }} {{
                    let off := add({fors_off}, mul({(1 + a) * n}, i))
                    let ti := or(shl({a}, i), and(shr(sub(256, mul({a}, add(i, 1))), md), {hex((1 << a) - 1)}))
                    mcopy({ST:#x}, {TPL_F:#x}, 200)
                    mstore({ST + n:#x}, or(fb, ti))
                    calldatacopy({ST + n + 32:#x}, off, {n})
                    {KF_OP}
                    {ind(fors, 20)}
                    mstore(add({TFB + n + 32:#x}, {mul_n('i')}), and(mload({ST:#x}), {nm}))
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
                let s := digits
                {swar}
                digits := or(shl({len2 * lgw}, digits), sub({len1 * (w - 1)}, s))
                for {{ let i := 0 }} lt(i, {ln}) {{ i := add(i, 1) }} {{
                    let cw := or(wb, shl(32, i))
                    let src := add(hoff, {mul_n('i')})
                    let dst := add({TB + n + 32:#x}, {mul_n('i')})
                    switch and(shr(sub({lgw * (ln - 1)}, mul({lgw}, i)), digits), {w - 1})
                    {ind(cases, 20)}
                }}
                shake({TB:#x}, {n + 32 + ln * n})
                let tb := or(base, shl(96, 2))
                let ti := leaf
                {ind(xmss, 16)}
                x := and(mload({ST:#x}), {nm})
                leaf := and(tree, {hex((1 << hp) - 1)})
                tree := shr({hp}, tree)
            }}
            if iszero(eq(x, root)) {{ revert(0, 0) }}
            return(0, 0)
"""
    info = dict(n=n, h=h, d=d, hp=hp, a=a, k=k, lgw=lgw, m=m, len1=len1, len2=len2, sigb=sigb, HB=HB)
    return txt, info


def sources(name):
    b, info = body(name)
    tag = name.replace("SHAKE-", "Shake").replace("-", "_")
    src = gen_128_24.KF_OPCODE + "\n" + gen_shake.sponge() + "\n" + b
    assert src.count(gen_yul.SHAKE_OLD) == 1
    src = src.replace(gen_yul.SHAKE_OLD, gen_yul.SHAKE_NEW)
    cname = f"SlhDsa{tag}VerifierKFUnrolled"
    txt = gen_128_24.obj(cname, "KECCAKF1600 0x21 (EIP-8563 draft), C-132 tuned sponge plus C-155 tuning steps (C-157)",
                         src, info, name).replace("// GENERATED by shake128_24/evm/gen_128_24.py.",
                                                  "// GENERATED by shake_unrolled/gen_unrolled.py (C-157).")
    out = {cname: txt}
    ref, _ = gen_128_24.sources(name, ("tuned",))
    out.update(ref)
    return out, info


if __name__ == "__main__":
    os.makedirs(os.path.join(HERE, "yul"), exist_ok=True)
    for name in SETS:
        out, info = sources(name)
        for cname, txt in out.items():
            p = os.path.join(HERE, "yul", cname + ".yul")
            if "--check" in sys.argv:
                assert open(p).read() == txt, p
            else:
                open(p, "w").write(txt)
        print(name, info, "match" if "--check" in sys.argv else "written", sorted(out))
