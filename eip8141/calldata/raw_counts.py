"""Per-signature raw calldata byte counts and floor versus standard for SLH-DSA-SHA2-128s and SLH-DSA-SHAKE-128s.

Unlike calldata.py (which signs its own corpus and keeps only zero counts and min / median / max), this script
reads the corpora whose execution gas was actually measured, so every signature is paired with its own
execution gas:

  SHA2-128s:  eip8141/cases8141.txt (PR 5 corpus) and eip8141/runs/proof_osaka.txt (PR 5 execution gas).
  SHAKE-128s: eip8141/slh192s/cases_SHAKE-128s.txt (C-123 corpus) and
              eip8141/keccakf1600/kfport/runs/kf_SHAKE-128s.txt (C-124 baseline and KECCAKF1600 gas),
              both read with `git show` from the pinned commit C124_COMMIT, sha256 asserted.

Every valid signature is verified again with OpenSSL (pure, empty context) before it is counted.
For each signature it stores zero and nonzero counts of the signature alone and of the whole verifier input
(pk || msg32 || sig), the EIP-7623 and EIP-7976 gas sides, and which side binds.

Usage:
  python3 -I raw_counts.py           write counts_128s.json and counts_128s.md
  python3 -I raw_counts.py --check   recompute in memory and compare with the committed files

Needs the C-124 commit in the local clone: `git fetch origin claude/c-C-124-keccakf1600`.
Research code, no independent review. Signs nothing; sends nothing.
"""
import hashlib, json, os, statistics, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)               # eip8141/
REPO = os.path.dirname(ROOT)

C124_COMMIT = "4a73b630c20eaab02a3a52268fb8fefb7550ec54"  # pq-measure claude/c-C-124-keccakf1600 (contains the C-123 corpus 8349e2e unchanged)
PINS = {  # path -> source (worktree or commit); sha256 of each is recorded in counts_128s.json
    "eip8141/cases8141.txt": ("worktree",),
    "eip8141/runs/proof_osaka.txt": ("worktree",),
    "eip8141/slh192s/cases_SHAKE-128s.txt": (C124_COMMIT,),
    "eip8141/keccakf1600/kfport/runs/kf_SHAKE-128s.txt": (C124_COMMIT,),
}

PK, MSG, SIG = 32, 32, 7856  # FIPS 205 Table 2, 128s
STD, F7623, F7976, BASE = 4, 10, 64, 21000


SHA256 = {  # asserted on every read
    "eip8141/cases8141.txt": "4b1218a0112ce36512ae6fc094536eb02edbe52695e09faa5095aaedf8d78e56",
    "eip8141/runs/proof_osaka.txt": "e032bd18a274bbba55ca084b94afb9db9b3661ccaac42081c88c7abfe1bad18c",
    "eip8141/slh192s/cases_SHAKE-128s.txt": "af2bfe5c30978363bdd904e7eb0934f89f8076aa5c3f2b73cf673997731934ea",
    "eip8141/keccakf1600/kfport/runs/kf_SHAKE-128s.txt": "e98b5c929ae0c1203c91e9cacdc5a95fbd9f8f6569b5b036e68d70317a1f393f",
}


def read(path):
    src = PINS[path][0]
    if src == "worktree":
        b = open(os.path.join(REPO, path), "rb").read()
    else:
        b = subprocess.run(["git", "-C", REPO, "show", f"{src}:{path}"], check=True, capture_output=True).stdout
    assert hashlib.sha256(b).hexdigest() == SHA256[path], f"{path} sha256 differs from the pin"
    return b


def counts(b):
    z = b.count(0)
    return z, len(b) - z


def sides(z, nz):
    t = z + 4 * nz
    return {"tokens": t, "standard": STD * t, "floor_7623": F7623 * t, "floor_7976": F7976 * (z + nz)}


def ossl_verify(alg, pk, m, s, tmp):
    """Verify with OpenSSL: wrap the raw key in the SPKI prefix OpenSSL itself emits for this algorithm."""
    pfx_path = os.path.join(tmp, alg + ".prefix")
    if not os.path.exists(pfx_path):
        kp = os.path.join(tmp, "throwaway.pem")
        subprocess.run(["openssl", "genpkey", "-algorithm", alg, "-out", kp], check=True, capture_output=True)
        der = subprocess.run(["openssl", "pkey", "-in", kp, "-pubout", "-outform", "DER"], check=True, capture_output=True).stdout
        open(pfx_path, "wb").write(der[:-PK])
    pub = os.path.join(tmp, "pub.der")
    open(pub, "wb").write(open(pfx_path, "rb").read() + pk)
    mf, sf = os.path.join(tmp, "m.bin"), os.path.join(tmp, "s.bin")
    open(mf, "wb").write(m)
    open(sf, "wb").write(s)
    subprocess.run(["openssl", "pkeyutl", "-verify", "-pubin", "-keyform", "DER", "-inkey", pub, "-in", mf, "-rawin", "-sigfile", sf],
                   check=True, capture_output=True)


def corpus(path):
    rows = []
    for line in read(path).decode().splitlines():
        c, ok, hx = line.split()
        if ok == "1":
            b = bytes.fromhex(hx[2:])
            assert len(b) == PK + MSG + SIG, (path, c, len(b))
            rows.append((c, b))
    assert len(rows) == 32, (path, len(rows))
    return rows


def exec_pr5():
    g = {}
    for line in read("eip8141/runs/proof_osaka.txt").decode().splitlines():
        p = line.split()
        if len(p) >= 4 and p[0] == "PROOF" and p[1].startswith("valid-"):
            g[p[1]] = {"baseline": int(p[3])}
    return g


def exec_c124():
    g = {}
    for line in read("eip8141/keccakf1600/kfport/runs/kf_SHAKE-128s.txt").decode().splitlines():
        p = line.split()  # case ok base <gas> <fail> kf <gas> <perms>
        if p and p[0].startswith("valid-"):
            assert p[2] == "base" and p[5] == "kf", line
            g[p[0]] = {"baseline": int(p[3]), "keccakf1600": int(p[6])}
    return g


def binding(std, floor, ex):
    lhs = std + ex
    return {"total": BASE + max(lhs, floor), "binds": "standard+execution" if lhs >= floor else "floor", "margin": lhs - floor}


def one_set(name, alg, cpath, ex, tmp):
    out = []
    for c, b in corpus(cpath):
        pk, m, s = b[:PK], b[PK:PK + MSG], b[PK + MSG:]
        ossl_verify(alg, pk, m, s, tmp)
        sz, snz = counts(s)
        iz, inz = counts(b)
        sig, inp = sides(sz, snz), sides(iz, inz)
        r = {"case": c, "sig_sha256": hashlib.sha256(s).hexdigest(), "sig_bytes": len(s), "sig_zero": sz, "sig_nonzero": snz,
             "input_bytes": len(b), "input_zero": iz, "input_nonzero": inz, "sig_gas": sig, "input_gas": inp, "exec_gas": ex[c]}
        for variant, e in ex[c].items():
            for model, sd in (("sig", sig), ("input", inp)):
                r[f"{model}_{variant}_7623"] = binding(sd["standard"], sd["floor_7623"], e)
                r[f"{model}_{variant}_7976"] = binding(sd["standard"], sd["floor_7976"], e)
        out.append(r)
    return out


def mmm(xs):
    return f"{min(xs):,} / {int(statistics.median(xs)):,} / {max(xs):,}"


def build():
    tmp = tempfile.mkdtemp()
    data = {
        "SLH-DSA-SHA2-128s": one_set("SLH-DSA-SHA2-128s", "SLH-DSA-SHA2-128s", "eip8141/cases8141.txt", exec_pr5(), tmp),
        "SLH-DSA-SHAKE-128s": one_set("SLH-DSA-SHAKE-128s", "SLH-DSA-SHAKE-128s", "eip8141/slh192s/cases_SHAKE-128s.txt", exec_c124(), tmp),
    }
    files = {p: hashlib.sha256(read(p)).hexdigest() for p in PINS}
    meta = {"generator": "eip8141/calldata/raw_counts.py", "c124_commit": C124_COMMIT, "inputs_sha256": files,
            "rules": "standard 4*tokens, tokens = zero + 4*nonzero; EIP-7623 floor 10*tokens; EIP-7976 floor 64*bytes; total = 21000 + max(standard + execution, floor)",
            "openssl": subprocess.run(["openssl", "version"], check=True, capture_output=True).stdout.decode().split()[1]}
    js = json.dumps({"meta": meta, "sets": data}, indent=1, sort_keys=True) + "\n"

    md = [f"Generated by eip8141/calldata/raw_counts.py (OpenSSL {meta['openssl']} re-verified every signature). Signature alone, 7,856 bytes; intrinsic 21,000 excluded from the side columns.\n"]
    for name, rows in data.items():
        variants = list(rows[0]["exec_gas"])
        hdr = "| Case | Sig sha256 (first 8) | Zero | Nonzero | Tokens | Standard | EIP-7623 floor | EIP-7976 floor | " + " | ".join(
            f"Exec {v} | 7623 binds ({v}) | 7976 binds ({v})" for v in variants) + " |"
        md += [f"### {name}\n", hdr, "| " + " | ".join(["---"] * (8 + 3 * len(variants))) + " |"]
        for r in rows:
            g = r["sig_gas"]
            cells = [r["case"], r["sig_sha256"][:8], str(r["sig_zero"]), f"{r['sig_nonzero']:,}", f"{g['tokens']:,}", f"{g['standard']:,}",
                     f"{g['floor_7623']:,}", f"{g['floor_7976']:,}"]
            for v in variants:
                cells += [f"{r['exec_gas'][v]:,}", r[f"sig_{v}_7623"]["binds"], r[f"sig_{v}_7976"]["binds"]]
            md.append("| " + " | ".join(cells) + " |")
        md.append("")
        md.append(f"Summary {name} (min / median / max over 32): zero {mmm([r['sig_zero'] for r in rows])}; nonzero {mmm([r['sig_nonzero'] for r in rows])}; "
                  f"input (pk || msg || sig, 7,920 bytes) zero {mmm([r['input_zero'] for r in rows])}.")
        for v in variants:
            for rule in ("7623", "7976"):
                for model in ("sig", "input"):
                    k = f"{model}_{v}_{rule}"
                    nf = sum(r[k]["binds"] == "floor" for r in rows)
                    md.append(f"- {v}, EIP-{rule}, {'signature alone' if model == 'sig' else 'whole input'}: floor binds in {nf} of 32; "
                              f"margin standard+execution minus floor {mmm([r[k]['margin'] for r in rows])}; total incl. 21,000 {mmm([r[k]['total'] for r in rows])}.")
        md.append("")
    md.append("Inputs (sha256): " + "; ".join(f"{p} {h}" for p, h in files.items()) + f". SHAKE-128s inputs read from commit {C124_COMMIT}.")
    return js, "\n".join(md) + "\n"


if __name__ == "__main__":
    js, md = build()
    pj, pm = os.path.join(HERE, "counts_128s.json"), os.path.join(HERE, "counts_128s.md")
    if "--check" in sys.argv:
        assert open(pj).read() == js, "counts_128s.json differs"
        assert open(pm).read() == md, "counts_128s.md differs"
        print("counts_128s.json and counts_128s.md reproduced")
    else:
        open(pj, "w").write(js)
        open(pm, "w").write(md)
        print(md)
