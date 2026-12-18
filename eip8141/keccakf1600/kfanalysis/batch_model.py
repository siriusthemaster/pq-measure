"""Cost model: one KECCAKF1600 per state (EIP-8563 as written) against a HYPOTHETICAL batched
variant that permutes `count` contiguous in-place states in one invocation. No client implements a
batched variant; everything about it here is computed (PAPER) from these measured run files:
  runs/gas_<set>.<variant>.txt       verify gas and client permutation counter per case
  runs/profile_<set>.<variant>.txt   dispatch gas around the opcode, overhead, largest memory size
  runs/batch_depth_<set>.txt         invocations a lockstep batched verifier would need per case
Assumptions of the hypothetical variant (stated, not measured): pops (offset, count), charges
60 x count + memory expansion (same per-state price as EIP-8563), state i at offset + 200 i.
Memory expansion uses the EVM rule 3 w + floor(w^2 / 512) for w words.
Writes runs/batch_model.txt. Usage: python3 batch_model.py
"""
import os, re, statistics
HERE = os.path.dirname(os.path.abspath(__file__))
R = os.path.join(HERE, "runs")
med = statistics.median

def mem(words):
    return 3 * words + words * words // 512

def num(pat, text):
    return float(re.search(pat, text).group(1).replace(",", ""))

out = ["All batched figures are PAPER (computed) for a hypothetical variant; inputs are measured, local.", ""]
for name, maxw in (("SHAKE-128s", 35), ("SHAKE-192s", 51)):
    depth = [l.split() for l in open(os.path.join(R, f"batch_depth_{name}.txt")) if not l.startswith("summary")]
    P = {d[0]: int(d[2]) for d in depth}
    B = {d[0]: int(d[4]) for d in depth}
    prof = open(os.path.join(R, f"profile_{name}.noopt.txt")).read()
    disp_fn = num(r"call site \+ kf function\): ([\d.]+) gas", prof)
    msize = int(num(r"largest memory size during the run: ([\d,]+) bytes", open(os.path.join(R, f"profile_{name}.tuned_opt200.txt")).read()))
    tuned = {l.split()[0]: int(l.split()[2]) for l in open(os.path.join(R, f"gas_{name}.tuned_opt200.txt")) if l.split()[1] == "1"}
    cases = sorted(P)
    p_med, b_med, g_med = med(P[c] for c in cases), med(B[c] for c in cases), med(tuned[c] for c in cases)
    out.append(f"== {name}: 32 valid cases, permutations median {p_med:,.0f}, batched invocations median {b_med:,.0f} "
               f"(runs/batch_depth_{name}.txt), tuned_opt200 verify gas median {g_med:,.0f} (runs/gas_{name}.tuned_opt200.txt)")
    for label, d in (("inline opcode, dispatch = one PUSH of the offset (3 gas, static from the EVM gas table)", 3),
                     (f"opcode behind a Yul function, dispatch measured {disp_fn:.1f} gas (runs/profile_{name}.noopt.txt)", disp_fn),
                     ("precompile-style call (PAPER): warm STATICCALL 100 (EIP-2929) + 6 argument pushes 18 = 118 gas", 118)):
        single = [P[c] * (60 + d) for c in cases]
        batched = [P[c] * 60 + B[c] * (d + 3) for c in cases]
        saved = [s - b for s, b in zip(single, batched)]
        out.append(f"  {label}:")
        out.append(f"    N single calls: permutation charge + dispatch, median {med(single):,.0f}")
        out.append(f"    batched: 60 x states + (dispatch + 3 for the count operand) per invocation, median {med(batched):,.0f}")
        out.append(f"    saved before memory layout, median {med(saved):,.0f} = {100 * med(saved) / g_med:.2f}% of tuned_opt200 verify gas")
    w0 = (msize + 31) // 32
    w1 = w0 + (200 * maxw + 31) // 32
    out.append(f"  memory for {maxw} contiguous states (largest WOTS+ round, len = {maxw}) above the current {msize:,} B: "
               f"{200 * maxw:,} B, expansion {mem(w1) - mem(w0):,} gas once per verify (words {w0} -> {w1})")
    out.append(f"  extra per-state layout work a batched verifier needs: each state needs its own ADRS and input copy, "
               f"the same sponge glue as today ({(g_med - 60 * p_med) / p_med:,.1f} gas per permutation in tuned_opt200), not removed by batching")
    out.append("")
open(os.path.join(R, "batch_model.txt"), "w").write("\n".join(out))
print("\n".join(out))
