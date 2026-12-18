"""SLH-DSA-SHA2-128-24 (NIST SP 800-230 ipd): NIST ACVP vectors through the C-152 reference verifier.

Source: usnistgov/ACVP-Server commit ACVP_COMMIT (the C-143 pin), gen-val/json-files/SLH-DSA-sigVer-FIPS205-tr1
and SLH-DSA-sigGen-FIPS205-tr1, internalProjection.json (sha256 pinned below, equal to C-143). Only the
external, pure groups of SLH-DSA-SHA2-128-24 are used (sigVer tgId 49, sigGen tgId 49 deterministic and
103 hedged). The sk of the first deterministic sigGen case is kept in acvp_sk_kat.json (NIST public test key)
for the pycryptodome known answer in make_corpus.py.

Usage:
  python3 -I acvp_sha2_128_24.py --extract DIR   DIR holds the two downloaded files, named as in extract()
  python3 -I acvp_sha2_128_24.py                 run the reference on every vector, write runs/acvp_counts.json
  python3 -I acvp_sha2_128_24.py --check         same, compare with the committed runs/acvp_counts.json
"""
import hashlib, json, os, statistics, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from slhdsa_sha2_ref import NAME, Counter, Verifier  # noqa: E402

ACVP_COMMIT = "c719d09ba78c58c8a2083f0967c23fafb2e088bc"
FILES = {
    "sigVer": ("SLH-DSA-sigVer-FIPS205-tr1/internalProjection.json", "b966888070594b425041e85884ecf27f93281944abb3d9dcf6663a7168791be5", (49,)),
    "sigGen": ("SLH-DSA-sigGen-FIPS205-tr1/internalProjection.json", "bb677c87bd41b20fb1ce429585dc83eddecf9676ada59a54ae2d56bc8094607f", (49, 103)),
}
VEC = os.path.join(HERE, "acvp_sha2_128_24.json")
SK = os.path.join(HERE, "acvp_sk_kat.json")
OUT = os.path.join(HERE, "runs", "acvp_counts.json")


def extract(d):
    out = {"source": f"usnistgov/ACVP-Server {ACVP_COMMIT} gen-val/json-files", "tests": []}
    kat = None
    for kind, (path, sha, tgs) in FILES.items():
        raw = open(os.path.join(d, path.replace("SLH-DSA-", "").replace("/", "_")), "rb").read()
        assert hashlib.sha256(raw).hexdigest() == sha, path
        for g in json.loads(raw)["testGroups"]:
            if g["parameterSet"] == NAME and g["tgId"] in tgs:
                assert g["signatureInterface"] == "external" and g["preHash"] == "pure"
                for t in g["tests"]:
                    out["tests"].append({"kind": kind, "tgId": g["tgId"], "tcId": int(t["tcId"]), "pk": t["pk"], "message": t["message"],
                                         "context": t["context"], "signature": t["signature"],
                                         "expected": t["testPassed"] in (True, "True") if kind == "sigVer" else True,
                                         "reason": t.get("reason", "sigGen output")})
                    if kind == "sigGen" and g["deterministic"] and kat is None:
                        kat = {"source": f"usnistgov/ACVP-Server {ACVP_COMMIT} {path} tgId {g['tgId']} tcId {t['tcId']}",
                               "tcId": int(t["tcId"]), "sk": t["sk"]}
    json.dump(out, open(VEC, "w"), indent=1)
    json.dump(kat, open(SK, "w"), indent=1)
    print("wrote", VEC, len(out["tests"]), "tests;", SK, "tcId", kat["tcId"])


def run():
    v = json.load(open(VEC))
    rows = []
    for t in v["tests"]:
        c = Counter()
        ok = Verifier(NAME, c).verify(bytes.fromhex(t["message"]), bytes.fromhex(t["signature"]), bytes.fromhex(t["pk"]), bytes.fromhex(t["context"]))
        assert ok == t["expected"], (t["kind"], t["tcId"], ok, t["reason"])
        rows.append({"kind": t["kind"], "tgId": t["tgId"], "tcId": t["tcId"], "verdict": ok, "reason": t["reason"],
                     "sha256_calls": c.total, **{"calls_" + k: x for k, x in c.calls.items()},
                     "sha256_blocks": c.blocks, "precompile_gas": c.gas})
    valid = [r for r in rows if r["verdict"]]
    st = lambda key: [min(r[key] for r in valid), statistics.median(r[key] for r in valid), max(r[key] for r in valid)]
    summary = {"set": NAME, "source": v["source"], "tests": len(rows), "agree_with_expected": len(rows), "valid_n": len(valid),
               "sha256_calls": st("sha256_calls"), "sha256_blocks": st("sha256_blocks"), "precompile_gas": st("precompile_gas")}
    return json.dumps({"summary": summary, "rows": rows}, indent=1) + "\n", summary


if __name__ == "__main__":
    if sys.argv[1:2] == ["--extract"]:
        extract(sys.argv[2])
        sys.exit()
    js, s = run()
    if "--check" in sys.argv:
        assert open(OUT).read() == js, "runs/acvp_counts.json differs"
        print("runs/acvp_counts.json reproduced")
    else:
        os.makedirs(os.path.dirname(OUT), exist_ok=True)
        open(OUT, "w").write(js)
    print(f"{NAME} ACVP: {s['tests']} tests agree with the expected verdict; valid n={s['valid_n']}; SHA-256 calls "
          f"{s['sha256_calls']}, compressions {s['sha256_blocks']}, precompile gas {s['precompile_gas']} (min, median, max)")
