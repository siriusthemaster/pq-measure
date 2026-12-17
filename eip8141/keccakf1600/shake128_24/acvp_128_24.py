"""SLH-DSA-SHAKE-128-24 (NIST SP 800-230 ipd): Keccak-f[1600] permutations per verify on NIST ACVP vectors.

Source: usnistgov/ACVP-Server commit ACVP_COMMIT, gen-val/json-files/SLH-DSA-sigVer-FIPS205-tr1 and
SLH-DSA-sigGen-FIPS205-tr1, internalProjection.json (sha256 pinned below). Only the external, pure
groups of SLH-DSA-SHAKE-128-24 are used (sigVer tgId 43, sigGen tgId 43 deterministic and 97 hedged).

Usage:
  python3 -I acvp_128_24.py --extract DIR   DIR holds the two downloaded files; writes acvp_shake128_24.json
  python3 -I acvp_128_24.py                 run the C-124 counter on every vector, write runs/acvp_counts.json
  python3 -I acvp_128_24.py --check         same, compare with the committed runs/acvp_counts.json
"""
import hashlib, json, os, statistics, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
from slhdsa_shake_count import Counter, Verifier, worst_case  # noqa: E402

NAME = "SLH-DSA-SHAKE-128-24"
ACVP_COMMIT = "c719d09ba78c58c8a2083f0967c23fafb2e088bc"
FILES = {
    "sigVer": ("SLH-DSA-sigVer-FIPS205-tr1/internalProjection.json", "b966888070594b425041e85884ecf27f93281944abb3d9dcf6663a7168791be5", (43,)),
    "sigGen": ("SLH-DSA-sigGen-FIPS205-tr1/internalProjection.json", "bb677c87bd41b20fb1ce429585dc83eddecf9676ada59a54ae2d56bc8094607f", (43, 97)),
}
VEC = os.path.join(HERE, "acvp_shake128_24.json")
OUT = os.path.join(HERE, "runs", "acvp_counts.json")


def extract(d):
    out = {"source": f"usnistgov/ACVP-Server {ACVP_COMMIT} gen-val/json-files", "tests": []}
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
    json.dump(out, open(VEC, "w"), indent=1)
    print("wrote", VEC, len(out["tests"]), "tests")


def run():
    v = json.load(open(VEC))
    rows = []
    for t in v["tests"]:
        c = Counter(check_every=50)
        ok = Verifier(NAME, c).verify(bytes.fromhex(t["message"]), bytes.fromhex(t["signature"]), bytes.fromhex(t["pk"]), bytes.fromhex(t["context"]))
        assert ok == t["expected"], (t["kind"], t["tcId"], ok, t["reason"])
        rows.append({"kind": t["kind"], "tgId": t["tgId"], "tcId": t["tcId"], "verdict": ok, "reason": t["reason"],
                     "perms": c.total, **{"perm_" + k: x for k, x in c.by.items()}, "sponge_checks": c.checked})
    valid = [r["perms"] for r in rows if r["verdict"]]
    wc = worst_case(NAME)
    summary = {"set": NAME, "source": v["source"], "tests": len(rows), "agree_with_expected": len(rows),
               "valid_n": len(valid), "perms_min": min(valid), "perms_median": statistics.median(valid), "perms_max": max(valid),
               "worst_case_closed_form": wc["F"] + wc["H"] + wc["T"] + 1, "worst_case_detail": wc}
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
    print(f"{NAME} ACVP: {s['tests']} tests agree with the expected verdict; valid n={s['valid_n']} perms min {s['perms_min']} "
          f"median {s['perms_median']} max {s['perms_max']}; worst case closed form {s['worst_case_closed_form']}")
