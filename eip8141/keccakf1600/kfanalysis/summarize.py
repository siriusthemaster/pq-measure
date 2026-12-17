"""C-132 table: KECCAKF1600 SHAKE verifiers, 60 x permutations plus remaining overhead, against
SLH-DSA-SHA2-128s (PR 5 contract verifier). Reads only run files:
  ../kfport/runs/kf_<set>.txt          C-124 Phase 2 build (Solidity inline assembly, optimizer off, POP patched to 0x21)
  runs/gas_<set>.<variant>.txt         this folder's Yul builds (measure_build.py)
  ../../runs/proof_geth.txt            SHA2-128s verifier gas, local go-ethereum evm (PR 5)
  ../../runs/hegota_geth_consensus.txt SHA2-128s smallest proof frame limit, local go-ethereum hegota-devnet-0 client
Writes runs/summary_c132.txt (also printed).
"""
import os, re, statistics
HERE = os.path.dirname(os.path.abspath(__file__))
R = os.path.join(HERE, "runs")
med = statistics.median

def rng(x):
    return f"{min(x):,} / {med(x):,.0f} / {max(x):,}"

def sha2():
    v = [int(l.split()[2]) for l in open(os.path.join(HERE, "..", "..", "runs", "proof_geth.txt")) if l.startswith("valid")]
    f = [int(x) for x in re.findall(r"min_proof_limit=(\d+)", open(os.path.join(HERE, "..", "..", "runs", "hegota_geth_consensus.txt")).read())]
    return v, f

def load(name, variant):
    if variant == "c124":
        rows = [l.split() for l in open(os.path.join(HERE, "..", "kfport", "runs", f"kf_{name}.txt")) if l.split()[1] == "1"]
        return [int(r[6]) for r in rows], [int(r[7]) for r in rows]
    rows = [l.split() for l in open(os.path.join(R, f"gas_{name}.{variant}.txt")) if l.split()[1] == "1"]
    return [int(r[2]) for r in rows], [int(r[3]) for r in rows]

BUILDS = [("c124", "C-124 port: Solidity inline assembly, optimizer off, POP patched to 0x21"),
          ("noopt", "same Yul as strict Yul object, verbatim 0x21, optimizer off"),
          ("opt200", "same, optimizer on (runs 200; runs 10000 gives identical bytecode)"),
          ("tuned_noopt", "tuned sponge entry, optimizer off"),
          ("tuned_opt200", "tuned sponge entry, optimizer on (runs 200)")]
v, f = sha2()
out = ["SLH-DSA-SHA2-128s reference (PR 5, glaux-eth verifier, solc 0.8.28 optimizer 10,000 runs, 32 signatures, own corpus):",
       f"  verifier execution gas, local go-ethereum evm (runs/proof_geth.txt) min/median/max {rng(v)}",
       f"  smallest proof frame limit = verifier gas + 3,000 cold entry (EIP-8038), local go-ethereum hegota-devnet-0 client consensus path (runs/hegota_geth_consensus.txt) min/median/max {rng(f)}",
       ""]
for name in ("SHAKE-128s", "SHAKE-192s"):
    out.append(f"== SLH-DSA-{name} with KECCAKF1600, 32 valid signatures (C-123 corpus), local patched go-ethereum evm, Prague + EIP-8563")
    for variant, desc in BUILDS:
        g, p = load(name, variant)
        oh = [a - 60 * b for a, b in zip(g, p)]
        ohp = [o / b for o, b in zip(oh, p)]
        share = [60 * b / a for a, b in zip(g, p)]
        out.append(f"-- {variant}: {desc}")
        out.append(f"   verify gas min/median/max            {rng(g)}")
        out.append(f"   permutations min/median/max          {rng(p)}")
        out.append(f"   60 x permutations min/median/max     {rng([60 * b for b in p])}")
        out.append(f"   remaining overhead min/median/max    {rng(oh)}")
        out.append(f"   overhead per permutation min/med/max {min(ohp):,.1f} / {med(ohp):,.1f} / {max(ohp):,.1f}")
        out.append(f"   opcode share 60 x perms / gas        {100 * min(share):.2f}% / {100 * med(share):.2f}% / {100 * max(share):.2f}%")
        if name == "SHAKE-128s":
            out.append(f"   versus SHA2-128s verifier gas, median / median {med(g) / med(v):.3f}; min / min {min(g) / min(v):.3f}; max / max {max(g) / max(v):.3f}")
            out.append(f"   proof frame limit if it ran in a proof frame (gas + 3,000, computed) {rng([x + 3000 for x in g])}; SHA2-128s measured {rng(f)}")
            out.append(f"   cases below the SHA2-128s median verifier gas ({med(v):,.0f}): {sum(x < med(v) for x in g)} of {len(g)}")
    out.append("")
open(os.path.join(R, "summary_c132.txt"), "w").write("\n".join(out))
print("\n".join(out))
