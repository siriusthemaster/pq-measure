"""C-133: compare the hegota-devnet-0 results with C-123's local column. Reads only files in ../runs.
Writes ../runs/c133_summary.txt.

Intrinsic gas on hegota-devnet-0 (Amsterdam rules, geth hegota-devnet-0 189a6185,
core/state_transition.go IntrinsicGas and FloorDataGas):
  base     = 12,000 (EIP-2780 TX_BASE_COST) + 3,000 (cold touch of tx.to, no value) = 15,000
  standard = base + 4 per zero byte + 16 per nonzero byte
  floor    = base + 64 per byte (EIP-7976: 4 tokens per byte, any value, 16 gas per token)
  gasUsed  = max(standard + execution, floor)
"""
import json, os, statistics as st

HERE = os.path.dirname(os.path.abspath(__file__))
R = os.path.join(HERE, "..", "runs")
BASE = 15_000

cases = {}
for line in open(os.path.join(HERE, "..", "cases_SHA2-192s.txt")):
    n, v, d = line.split()
    b = bytes.fromhex(d[2:])
    z = b.count(0)
    cases[n] = {"valid": v, "len": len(b), "std": BASE + 4 * z + 16 * (len(b) - z), "floor": BASE + 64 * len(b)}

local = {}
for line in open(os.path.join(R, "geth_SHA2-192s.txt")):
    p = line.split()
    local[p[0]] = int(p[-1])

out = []
calls = json.load(open(os.path.join(R, "c133_devnet0_calls.json")))
out.append(f"verifier {calls['verifier']} (calls started {calls['time']})")
out.append("client | valid ok (eth_call) | invalid reverted | meter verifier gas == local (42 cases) | estimateGas min / median / max (32 valid) | estimate - max(standard + local exec, floor)")
by = {}
for r in calls["rows"]:
    by.setdefault(r["client"], []).append(r)
for c, rows in by.items():
    vok = sum(1 for r in rows if r["valid"] == "1" and r["call"] == "ok")
    irev = sum(1 for r in rows if r["valid"] == "0" and r["call"] != "ok")
    same = sum(1 for r in rows if r.get("verifier_gas") == local[r["case"]] and r.get("meter_success") == int(r["valid"]))
    est = [r["estimate"] for r in rows if r["valid"] == "1" and r.get("estimate")]
    diffs = sorted({r["estimate"] - max(cases[r["case"]]["std"] + local[r["case"]], cases[r["case"]]["floor"]) for r in rows if r["valid"] == "1" and r.get("estimate")})
    est_s = f"{min(est):,} / {int(st.median(est)):,} / {max(est):,}" if est else "none"
    out.append(f"{c} ({rows[0]['version']}) | {vok}/32 | {irev}/10 | {same}/42 | {est_s} | {diffs if len(diffs) < 6 else (diffs[0], diffs[-1])}")

out.append("")
out.append("receipts (devnet): case | tx | block | status | gasUsed | standard + local exec | floor | gasUsed - max(...)")
for f in ("c133_devnet0_deploy.json", "c133_devnet0_verify_txs.json"):
    for t in json.load(open(os.path.join(R, f)))["txs"]:
        s = t["summary"]
        if t["name"] == "deploy":
            out.append(f"deploy | {t['hash']} | {s['block']} | {s['status']} | {s['gasUsed']:,} | contract {s['contractAddress']}")
            continue
        c = cases[t["name"]]
        exp = max(c["std"] + local[t["name"]], c["floor"])
        out.append(f"{t['name']} | {t['hash']} | {s['block']} | {s['status']} | {s['gasUsed']:,} | {c['std'] + local[t['name']]:,} | {c['floor']:,} | {s['gasUsed'] - exp}")
open(os.path.join(R, "c133_summary.txt"), "w").write("\n".join(out) + "\n")
print("\n".join(out))
