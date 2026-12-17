#!/usr/bin/env python3
"""Check the constructed worst-case SLH-DSA-SHA2-128s signatures with upstream code, not our own model.

Upstream: andreolf/mldsa-gas-bench at 4328ebd (MIT).
  upstream_slh_hash_count.py  verbatim copy of analysis/slh_hash_count.py (counting FIPS 205 verifier)
  slhdsa_sha2_128s_32.rsp, slhdsa_sha2_128s_32_worst.rsp  verbatim copies of vectors/
Second check: OpenSSL 3.5 SLH-DSA-SHA2-128s verification.
Solidity gas: gas-GlauxPure-{prague,osaka}.log, the BENCH lines of a local `make reproduce` run of
glaux-eth/fips205-evm-bench at 063fc5d (pure Solidity verifier GlauxPure, isolated STATICCALL frame).

Writes results.json. Standard library only. Usage: python3 measure/worst-case/constructed/check.py
--check compares every recorded count, verdict, gas value and file hash with a fresh run and fails on
any difference. Tool versions (the OpenSSL version string) are printed next to the recorded ones but
not compared, so the check is portable across OpenSSL releases.
"""
import hashlib, json, os, statistics, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from upstream_slh_hash_count import verify, PARAMS  # noqa: E402

SIGLEN = PARAMS["128s"][7]
SPKI_PREFIX = bytes.fromhex("3030300b0609608648016503040314032100")  # id-slh-dsa-sha2-128s


def rsp(name):
    recs, cur = [], {}
    for line in open(os.path.join(HERE, name)):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        k, v = [x.strip() for x in line.split("=", 1)]
        cur[k] = v
        if k == "sm":
            recs.append(cur)
            cur = {}
    return recs


def openssl_accepts(pk, msg, sig):
    with tempfile.TemporaryDirectory() as t:
        open(f"{t}/pk.der", "wb").write(SPKI_PREFIX + pk)
        open(f"{t}/msg", "wb").write(msg)
        open(f"{t}/sig", "wb").write(sig)
        p = subprocess.run(["openssl", "pkeyutl", "-verify", "-pubin", "-keyform", "DER", "-inkey", f"{t}/pk.der",
                            "-rawin", "-in", f"{t}/msg", "-sigfile", f"{t}/sig"], capture_output=True, text=True)
        return p.returncode == 0


def sha256(name):
    return hashlib.sha256(open(os.path.join(HERE, name), "rb").read()).hexdigest()


def bench_gas():
    gas = {}
    for fork in ("prague", "osaka"):
        path = os.path.join(HERE, f"gas-GlauxPure-{fork}.log")
        if not os.path.exists(path):
            return None
        for line in open(path):
            p = line.split()
            if len(p) >= 7 and p[0] == "BENCH" and p[1].startswith("andreolf-") and p[2] == "GlauxPure":
                gas[(fork, p[1])] = {"accepted": p[4] == "1", "gas": int(p[6])}
    return gas


TOOL_VERSION_KEYS = ("openssl",)  # recorded for provenance, reported but not compared


def diff_paths(a, b, path=""):
    if isinstance(a, dict) and isinstance(b, dict):
        out = []
        for k in sorted(set(a) | set(b)):
            out += diff_paths(a.get(k), b.get(k), f"{path}.{k}" if path else k) if k in a and k in b else [f"{path}.{k}" if path else k]
        return out
    if isinstance(a, list) and isinstance(b, list) and len(a) == len(b):
        return [d for i, (x, y) in enumerate(zip(a, b)) for d in diff_paths(x, y, f"{path}[{i}]")]
    return [] if a == b else [path]


def check(doc):
    """Compare counts, verdicts, gas and file hashes with results.json; report tool versions separately."""
    recorded = json.load(open(os.path.join(HERE, "results.json")))
    for k in TOOL_VERSION_KEYS:
        r, now = recorded.get(k), doc.get(k)
        print(f"tool {k}: recorded {r!r}, this machine {now!r}" + ("" if r == now else " (differs, not compared)"))
    strip = lambda d: {k: v for k, v in d.items() if k not in TOOL_VERSION_KEYS}
    diffs = diff_paths(strip(recorded), strip(doc))
    if diffs:
        print("results.json differs in measured values:")
        for d in diffs:
            print(f"  {d}")
        return 1
    print("results.json current (counts, verdicts, gas and file hashes match)")
    return 0


def main():
    valid, worst = rsp("slhdsa_sha2_128s_32.rsp")[:5], rsp("slhdsa_sha2_128s_32_worst.rsp")
    assert len(worst) == 5
    gas = bench_gas()
    pairs = []
    for i, (v, w) in enumerate(zip(valid, worst, strict=True)):
        row = {"pair": i}
        for kind, r in (("valid", v), ("worst", w)):
            pk, msg, sig = bytes.fromhex(r["pk"]), bytes.fromhex(r["msg"]), bytes.fromhex(r["sm"])[:SIGLEN]
            ok, hs = verify("sha2", "128s", pk, msg, sig)
            row[kind] = {"upstreamVerifierAccepts": ok, "opensslAccepts": openssl_accepts(pk, msg, sig),
                         "hashCalls": sum(hs.calls.values())}
            if "hash_calls" in r:
                row[kind]["hashCallsInFile"] = int(r["hash_calls"])
                assert row[kind]["hashCallsInFile"] == row[kind]["hashCalls"]
            if gas is not None:
                g = gas[("prague", f"andreolf-{kind}-{i}")]
                row[kind]["solidityGas"] = g["gas"]
                row[kind]["solidityAccepts"] = g["accepted"]
                row[kind]["osakaGas"] = gas[("osaka", f"andreolf-{kind}-{i}")]["gas"]
        assert row["valid"]["upstreamVerifierAccepts"] and row["valid"]["opensslAccepts"]
        assert not row["worst"]["upstreamVerifierAccepts"] and not row["worst"]["opensslAccepts"]
        row["callsRatio"] = round(row["worst"]["hashCalls"] / row["valid"]["hashCalls"], 6)
        if gas is not None:
            row["gasRatio"] = round(row["worst"]["solidityGas"] / row["valid"]["solidityGas"], 6)
        pairs.append(row)
    wc = [p["worst"]["hashCalls"] for p in pairs]
    vc = [p["valid"]["hashCalls"] for p in pairs]
    summary = {"worstHashCalls": {"min": min(wc), "max": max(wc), "mean": statistics.mean(wc)},
               "validHashCalls": {"min": min(vc), "max": max(vc), "mean": statistics.mean(vc)},
               "callsRatioOfMeans": round(statistics.mean(wc) / statistics.mean(vc), 6)}
    if gas is not None:
        wg = [p["worst"]["solidityGas"] for p in pairs]
        vg = [p["valid"]["solidityGas"] for p in pairs]
        summary.update({"worstSolidityGas": {"min": min(wg), "max": max(wg), "mean": statistics.mean(wg)},
                        "validSolidityGas": {"min": min(vg), "max": max(vg), "mean": statistics.mean(vg)},
                        "gasRatioOfMeans": round(statistics.mean(wg) / statistics.mean(vg), 6),
                        "gasRatioOfMedians": round(statistics.median(wg) / statistics.median(vg), 6),
                        "gasPerExtraChainHash": sorted({(w - v) / (c2 - c1) for w, v, c2, c1 in zip(wg, vg, wc, vc)}),
                        "pragueEqualsOsaka": all(p[k]["solidityGas"] == p[k]["osakaGas"] for p in pairs for k in ("valid", "worst"))})
    doc = {"version": "slhdsa-constructed-worst-case/v1", "set": "SLH-DSA-SHA2-128s",
           "sources": ["https://ethresear.ch/t/26443/8", "https://ethereum-magicians.org/t/30620/15",
                        "https://github.com/andreolf/mldsa-gas-bench/tree/4328ebd719831016b83fc9b93e60bf671aeece7d",
                        "https://github.com/glaux-eth/fips205-evm-bench/tree/063fc5d2f076c235aee2cda9a4e82915bf6fcd78"],
           "files": {n: sha256(n) for n in ("slhdsa_sha2_128s_32.rsp", "slhdsa_sha2_128s_32_worst.rsp", "upstream_slh_hash_count.py")},
           "openssl": subprocess.run(["openssl", "version"], capture_output=True, text=True).stdout.strip(),
           "pairs": pairs, "summary": summary}
    text = json.dumps(doc, indent=2, sort_keys=True) + "\n"
    if "--check" in sys.argv:
        sys.exit(check(doc))
    open(os.path.join(HERE, "results.json"), "w").write(text)
    print(json.dumps(summary, indent=1))


if __name__ == "__main__":
    main()
