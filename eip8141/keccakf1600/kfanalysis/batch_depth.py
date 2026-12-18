"""Lockstep batch depth of SLH-DSA-SHAKE verify: how many KECCAKF1600 invocations a verifier would
need if it permuted every group of independent states in one call (a hypothetical batched opcode),
against one invocation per permutation (EIP-8563 as written).

Runs the instrumented FIPS 205 verifier ../slhdsa_shake_count.py (unchanged, imported) on the C-123
valid cases (eip8141/slh192s/cases_<set>.txt) and records the dependency structure:
  H_msg               sequential, perms(H_msg) invocations
  FORS                k independent trees, a + 1 sequential steps each -> a + 1 rounds of k states
  T_k (FORS roots)    one multi-block sponge, sequential
  per hypertree layer WOTS+: len independent chains, chain i takes s_i sequential F calls
                      -> max_i s_i rounds (round r holds the chains with s_i > r);
                      T_len: one multi-block sponge, sequential; h' auth path H calls, sequential
Asserts the verifier accepts and that the permutation total equals the client counter in
runs/gas_<set>.noopt.txt. Writes runs/batch_depth_<set>.txt. Usage: python3 batch_depth.py SET
"""
import os, statistics, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
import slhdsa_shake_count as m  # noqa: E402
SLH = os.path.join(HERE, "..", "..", "slh192s")
name = sys.argv[1]
full = "SLH-DSA-" + name
n = m.PARAMS[full][0]
client = {r.split()[0]: int(r.split()[3]) for r in open(os.path.join(HERE, "runs", f"gas_{name}.noopt.txt"))}

class Rec(m.Verifier):
    def __init__(self, *a):
        super().__init__(*a)
        self.layers = []
    def wots_pk_from_sig(self, sig, msg, seed, adrs):
        self.cur = []
        r = super().wots_pk_from_sig(sig, msg, seed, adrs)
        self.layers.append(self.cur)
        return r
    def chain(self, x, i, s, seed, adrs):
        self.cur.append(s)
        return super().chain(x, i, s, seed, adrs)

out, P, B, W = [], [], [], []
for line in open(os.path.join(SLH, f"cases_{name}.txt")):
    cid, exp, cd = line.split()
    if exp != "1":
        continue
    b = bytes.fromhex(cd[2:])
    pk, msg, sig = b[:2 * n], b[2 * n:2 * n + 32], b[2 * n + 32:]
    c = m.Counter()
    v = Rec(full, c)
    assert v.verify(msg, sig, pk), cid
    assert c.total == client[cid], (cid, c.total, client[cid])
    k, a, hp = v.k, v.a, v.hp
    t_k = m.perms(n + 32 + k * n, n)
    t_len = m.perms(n + 32 + v.len * n, n)
    hmsg = m.perms(n + 2 * n + 2 + 32, v.m)
    rounds = hmsg + (a + 1) + t_k + sum(max(L) + t_len + hp for L in v.layers)
    # states permuted in batched rounds (rounds with more than one state)
    wide = k * (a + 1) + sum(sum(L) for L in v.layers)
    wide_rounds = (a + 1) + sum(max(L) for L in v.layers)
    out.append(f"{cid} perms {c.total} invocations_batched {rounds} batched_rounds {wide_rounds} "
               f"states_in_batched_rounds {wide} wots_max_steps {[max(L) for L in v.layers]}")
    P.append(c.total); B.append(rounds); W.append(wide / wide_rounds)
med = lambda x: statistics.median(x)
out.append(f"summary {name}: n={len(P)} permutations min/median/max {min(P)}/{med(P)}/{max(P)}; "
           f"invocations if batched min/median/max {min(B)}/{med(B)}/{max(B)}; "
           f"mean states per batched round median {med(W):.1f}; "
           f"fixed: H_msg {hmsg}, FORS rounds {a + 1} of {k} states, T_k {t_k}, per layer T_len {t_len} + auth {hp}")
open(os.path.join(HERE, "runs", f"batch_depth_{name}.txt"), "w").write("\n".join(out) + "\n")
print(out[0]); print(out[-1])
