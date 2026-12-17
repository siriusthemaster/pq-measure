"""Calldata cost of SLH-DSA signatures under EIP-7623, EIP-7976 and the EIP-8141 proof frame rule.

Generates 32 SLH-DSA signatures per parameter set with OpenSSL (4 keys from fixed seeds times 8 messages,
deterministic signing, empty context), verifies each with OpenSSL, counts zero and nonzero bytes, and
computes the calldata gas columns from those counts. Writes corpus.json (per-signature counts) and
tables.md (the README tables).

Usage:
  python3 calldata.py            regenerate corpus.json and tables.md
  python3 calldata.py --check    regenerate in memory and compare with the committed files

Research code, no independent review. Signs nothing on any network; keys are throwaway seeds.
"""
import hashlib, json, os, statistics, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)  # eip8141/

# FIPS 205 (13 Aug 2024) Table 2: n, h, d, a, k, lg_w, pk bytes, sig bytes.
FIPS205 = {
    "128s": (16, 63, 7, 12, 14, 4, 32, 7856),
    "192s": (24, 63, 7, 14, 17, 4, 48, 16224),
    "256s": (32, 64, 8, 14, 22, 4, 64, 29792),
    "256f": (32, 68, 17, 9, 35, 4, 64, 49856),
}
# NIST SP 800-230 ipd (April 2026) Table 1: SLH-DSA-{SHA2,SHAKE}-128-24.
SP800_230 = {"128-24": (16, 22, 1, 24, 6, 2, 32, 3856)}

SETS = [  # (OpenSSL name, size key, family)
    ("SLH-DSA-SHA2-128s", "128s", "SHA2"),
    ("SLH-DSA-SHA2-192s", "192s", "SHA2"),
    ("SLH-DSA-SHAKE-128s", "128s", "SHAKE"),
    ("SLH-DSA-SHAKE-192s", "192s", "SHAKE"),
    ("SLH-DSA-SHAKE-256s", "256s", "SHAKE"),
    ("SLH-DSA-SHAKE-256f", "256f", "SHAKE"),
]

# Gas rules (ethereum/EIPs pins in README.md).
STANDARD_TOKEN_COST = 4          # EIP-7623, EIP-7976
FLOOR_PER_TOKEN_7623 = 10        # EIP-7623 TOTAL_COST_FLOOR_PER_TOKEN
FLOOR_PER_BYTE_7976 = 64         # EIP-7976 TOTAL_COST_FLOOR_PER_TOKEN 16 times 4 floor tokens per byte
TX_BASE = 21000                  # EIP-7623 / EIP-7976 tx.gasUsed formula

# Sourced execution gas: eip8141/runs/proof_osaka.txt (PR 5), SLH-DSA-SHA2-128s contract verifier, per signature.
PR5_RUN = os.path.join(ROOT, "runs", "proof_osaka.txt")
# Sourced: EIP-8562 (ethereum/EIPs PR 12945 head ea99442) protocol verifier gas constants.
EIP8562_GAS = {"SLH-DSA-SHAKE-256s": 215700, "SLH-DSA-SHAKE-256f": 447500}
# Sourced execution gas, min / median / max over 32 valid signatures of their own corpus (seeds differ from this one).
# Baseline: C-123, pq-measure branch claude/c-C-123-slhdsa-192s-baseline 8349e2e, eip8141/slh192s/runs/summary.txt
#   (revm and go-ethereum agree; contracts compiled with the optimizer off, so upper bounds).
# keccak-f: C-124, branch claude/c-C-124-keccakf1600 4a73b63, eip8141/keccakf1600/kfport/runs/summary_kf.txt
#   (patched go-ethereum evm with EIP-8563 KECCAKF1600, local fork only, optimizer off).
BASE_SRC = "C-123 8349e2e, eip8141/slh192s/runs/summary.txt"
KF_SRC = "C-124 4a73b63, eip8141/keccakf1600/kfport/runs/summary_kf.txt"
SOURCED_EXEC = {
    "SLH-DSA-SHA2-192s": ((11379440, 11451170, 11505110), None),
    "SLH-DSA-SHAKE-128s": ((116434536, 129758036, 135975816), (2306280, 2555030, 2671260)),
    "SLH-DSA-SHAKE-192s": ((174916882, 184714737, 192731032), (3898936, 4108641, 4280086)),
}
TX_CAP = 16777216  # EIP-7825


def sig_len(n, h, d, a, k, lgw):
    """FIPS 205 signature size: (1 + k(1 + a) + h + d * len) * n."""
    w = 1 << lgw
    len1 = (8 * n + lgw - 1) // lgw
    len2 = ((len1 * (w - 1)).bit_length() - 1) // lgw + 1
    return (1 + k * (1 + a) + h + d * (len1 + len2)) * n


def tokens(z, nz):
    return z + 4 * nz


def gas_columns(z, nz):
    t = tokens(z, nz)
    return {
        "std": STANDARD_TOKEN_COST * t,              # 4 per zero, 16 per nonzero byte
        "floor7623": FLOOR_PER_TOKEN_7623 * t,       # 10 per zero, 40 per nonzero byte
        "floor7976": FLOOR_PER_BYTE_7976 * (z + nz), # 64 per byte
        "proof8141": STANDARD_TOKEN_COST * 4 * (z + nz),  # EIP-8141 floor_tokens_in on a proof: 16 per byte
    }


def seed_for(name, i, nbytes):
    if name == "SLH-DSA-SHA2-128s":  # same seeds as eip8141/scripts/gen_cases.py (PR 5 corpus)
        return hashlib.sha512(f"ephemeral pq-measure 8141 proof key{i}".encode()).digest()[:48]
    return hashlib.shake_256(f"pq-measure C-125 calldata {name} key{i}".encode()).digest(nbytes)


def msg_for(name, i, j):
    if name == "SLH-DSA-SHA2-128s":
        return hashlib.sha256(f"ephemeral pq-measure 8141 msg {i}.{j}".encode()).digest()
    return hashlib.sha256(f"pq-measure C-125 calldata {name} msg {i}.{j}".encode()).digest()


def run(*args):
    return subprocess.run(list(args), check=True, capture_output=True).stdout


def build_set(name, size):
    print("signing", name, file=sys.stderr, flush=True)
    n, h, d, a, k, lgw, pkb, sigb = FIPS205[size]
    assert sig_len(n, h, d, a, k, lgw) == sigb, name
    tmp = tempfile.mkdtemp()
    rows = []
    for i in range(4):
        kp = os.path.join(tmp, f"k{i}.pem")
        run("openssl", "genpkey", "-algorithm", name, "-pkeyopt", "hexseed:" + seed_for(name, i, 3 * n).hex(), "-out", kp)
        pk = run("openssl", "pkey", "-in", kp, "-pubout", "-outform", "DER")[-pkb:]
        for j in range(8):
            mf, sf = os.path.join(tmp, "m.bin"), os.path.join(tmp, "s.bin")
            m = msg_for(name, i, j)
            open(mf, "wb").write(m)
            run("openssl", "pkeyutl", "-sign", "-inkey", kp, "-in", mf, "-rawin", "-out", sf, "-pkeyopt", "deterministic:1")
            s = open(sf, "rb").read()
            assert len(s) == sigb, (name, len(s))
            run("openssl", "pkeyutl", "-verify", "-inkey", kp, "-in", mf, "-rawin", "-sigfile", sf)
            rows.append({
                "case": f"valid-k{i}-m{j}",
                "sig_sha256": hashlib.sha256(s).hexdigest(),
                "sig_bytes": len(s), "sig_zero": s.count(0),
                "pk_bytes": len(pk), "pk_zero": pk.count(0),
                "_sig": s, "_pk": pk, "_m": m,
            })
    return rows


def pr5_exec_gas():
    gas = {}
    for line in open(PR5_RUN):
        p = line.split()
        if len(p) >= 4 and p[0] == "PROOF" and p[1].startswith("valid-"):
            gas[p[1]] = int(p[3])
    return gas


def check_pr5_corpus(rows):
    """The SHA2-128s signatures must equal the committed PR 5 corpus (cases8141.txt) byte for byte."""
    committed = {}
    for line in open(os.path.join(ROOT, "cases8141.txt")):
        c, ok, hx = line.split()
        if c.startswith("valid-"):
            committed[c] = bytes.fromhex(hx[2:])
    for r in rows:
        assert committed[r["case"]] == r["_pk"] + r["_m"] + r["_sig"], r["case"]


def mmm(xs):
    return (min(xs), int(statistics.median(xs)), max(xs))


def fmt(t):
    lo, med, hi = t
    return f"{lo:,}" if lo == hi else f"{lo:,} / {med:,} / {hi:,}"


def build():
    corpus, tables = {}, []
    pr5 = pr5_exec_gas()
    ossl = run("openssl", "version").decode().strip()
    tables.append(f"Generated by eip8141/calldata/calldata.py with {ossl}. Values are min / median / max over 32 signatures; one value when all 32 agree.\n")

    # Table 1: bytes and calldata gas of the signature alone.
    t1 = ["| Parameter set | Family | Signature bytes (FIPS 205, = measured) | Valid n, OpenSSL verified | Zero bytes in signature | Calldata gas standard, 4/16 (computed) | EIP-7623 floor, 10/40 (computed) | EIP-7976 floor, 64/64 (computed) | EIP-8141 proof frame standard side, 16 per byte (computed) |",
          "| --- | --- | ---: | ---: | --- | --- | --- | --- | --- |"]
    # Table 2: totals for a transaction that carries only the signature as calldata.
    t2 = ["| Parameter set | Execution gas baseline | Execution gas keccak-f | EIP-7623 break-even execution gas (floor binds below) | Total baseline, EIP-7623 (incl. 21,000) | Total baseline, EIP-7976 (incl. 21,000) | Total keccak-f | Binding term |",
          "| --- | --- | --- | --- | --- | --- | --- | --- |"]
    per_set = {}
    for name, size, fam in SETS:
        rows = build_set(name, size)
        if name == "SLH-DSA-SHA2-128s":
            check_pr5_corpus(rows)
        cols = [gas_columns(r["sig_zero"], r["sig_bytes"] - r["sig_zero"]) for r in rows]
        g = {key: mmm([c[key] for c in cols]) for key in cols[0]}
        zero = mmm([r["sig_zero"] for r in rows])
        sigb = rows[0]["sig_bytes"]
        per_set[name] = (rows, cols)
        t1.append(f"| {name} | {fam} | {sigb:,} | {len(rows)} | {fmt(zero)} | {fmt(g['std'])} | {fmt(g['floor7623'])} | {fmt(g['floor7976'])} | {fmt(g['proof8141'])} |")
        be = mmm([c["floor7623"] - c["std"] for c in cols])
        if name == "SLH-DSA-SHA2-128s":
            ex = [pr5[r["case"]] for r in rows]
            tot23 = [TX_BASE + max(c["std"] + e, c["floor7623"]) for c, e in zip(cols, ex)]
            tot76 = [TX_BASE + max(c["std"] + e, c["floor7976"]) for c, e in zip(cols, ex)]
            bind = "standard + execution (floor does not bind in any of 32 cases)" if all(c["std"] + e >= c["floor7976"] for c, e in zip(cols, ex)) else "mixed"
            t2.append(f"| {name} | {fmt(mmm(ex))} (sourced: PR 5, eip8141/runs/proof_osaka.txt, measured local) | not applicable (SHA2, KECCAKF1600 does not apply) | {fmt(be)} | {fmt(mmm(tot23))} | {fmt(mmm(tot76))} | not applicable | {bind} |")
            for r, c, e in zip(rows, cols, ex):
                r["exec_gas_pr5"] = e
        elif name in SOURCED_EXEC:
            base, kfg = SOURCED_EXEC[name]
            # Different corpora (C-123 seeds versus these): combine as min + min, median + median, max + max.
            fl76_hi = max(c["floor7976"] - c["std"] for c in cols)
            def total(e):
                assert e[0] >= fl76_hi, name  # standard side binds under both floors for every case
                t = tuple(TX_BASE + s + x for s, x in zip(g["std"], e))
                cap = " (over the EIP-7825 cap of 16,777,216)" if t[0] > TX_CAP else (" (partly over the EIP-7825 cap)" if t[2] > TX_CAP else "")
                return fmt(t) + cap
            kcol = f"{fmt(kfg)} (sourced: {KF_SRC}, measured local fork)" if kfg else "not applicable (SHA2, KECCAKF1600 does not apply)"
            ktot = total(kfg) if kfg else "not applicable"
            t2.append(f"| {name} | {fmt(base)} (sourced: {BASE_SRC}, measured local) | {kcol} | {fmt(be)} | {total(base)} | {total(base)} | {ktot} | standard + execution (floor cannot bind: minimum execution is above both break-evens) |")
        else:
            # SHAKE-256s/256f: only EIP-8562 protocol verifiers exist; no contract verifier was built (C-123/C-124 scope).
            nm = "not measured (no contract verifier built; EIP-8562 protocol verifier, see Table 3)"
            t2.append(f"| {name} | {nm} | {nm} | {fmt(be)} | 21,000 + {fmt(g['std'])} + execution, if execution is at least the break-even | same with the EIP-7976 break-even {fmt(mmm([c['floor7976'] - c['std'] for c in cols]))} | not measured yet | not known until execution gas is measured |")
        corpus[name] = [{k: v for k, v in r.items() if not k.startswith("_")} for r in rows]

    # 128-24: sourced size only, no signer.
    n, h, d, a, k, lgw, pkb, sigb = SP800_230["128-24"]
    assert sig_len(n, h, d, a, k, lgw) == sigb
    hi = gas_columns(0, sigb)
    lo = gas_columns(sigb, 0)
    t1.append(f"| SLH-DSA-SHA2-128-24 / SHAKE-128-24 | both | {sigb:,} (SP 800-230 ipd, not measured) | 0, no signer available | not measured | at most {hi['std']:,} (all nonzero bound) | at most {hi['floor7623']:,} (bound) | {hi['floor7976']:,} | {hi['proof8141']:,} |")
    t2.append(f"| SLH-DSA-128-24 | not measured yet | not measured yet | at most {hi['floor7623'] - hi['std']:,} (bound) | not measured yet | not measured yet | not measured yet | not known |")
    corpus["SLH-DSA-128-24"] = {"sig_bytes": sigb, "source": "NIST SP 800-230 ipd Table 1", "signatures": 0}

    # Table 3: EIP-8562 cross check, proof = pk || signature, protocol verifier constant as execution.
    t3 = ["| Parameter set | Proof bytes (pk + sig) | Zero bytes in proof | EIP-7976 floor on proof, 64 per byte (computed) | EIP-8141 proof frame standard side, 16 per byte (computed) | Verifier gas (sourced, EIP-8562) | Standard side + verifier | Binding term |",
          "| --- | ---: | --- | ---: | ---: | ---: | ---: | --- |"]
    for name in EIP8562_GAS:
        rows, _ = per_set[name]
        pb = rows[0]["pk_bytes"] + rows[0]["sig_bytes"]
        z = mmm([r["pk_zero"] + r["sig_zero"] for r in rows])
        fl, sd = FLOOR_PER_BYTE_7976 * pb, 16 * pb
        v = EIP8562_GAS[name]
        t3.append(f"| {name} | {pb:,} | {fmt(z)} | {fl:,} | {sd:,} | {v:,} | {sd + v:,} | {'floor' if fl > sd + v else 'standard'} |")

    tables += ["### Table 1. Signature bytes and calldata gas of the signature alone (intrinsic 21,000 excluded)\n", "\n".join(t1),
               "\n### Table 2. Transaction totals, signature as the only calldata (intrinsic 21,000 included)\n", "\n".join(t2),
               "\n### Table 3. EIP-8562 cross check, protocol verifiers (not re-priced)\n", "\n".join(t3)]
    return json.dumps(corpus, indent=1, sort_keys=True) + "\n", "\n".join(tables) + "\n"


if __name__ == "__main__":
    cj, md = build()
    pj, pm = os.path.join(HERE, "corpus.json"), os.path.join(HERE, "tables.md")
    if "--check" in sys.argv:
        assert open(pj).read() == cj, "corpus.json differs"
        assert open(pm).read() == md, "tables.md differs"
        print("corpus.json and tables.md reproduced")
    else:
        open(pj, "w").write(cj)
        open(pm, "w").write(md)
        print(md)
