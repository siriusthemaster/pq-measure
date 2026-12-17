"""C-121: send the base gas case transactions to a hegota devnet and keep the raw receipts.

Usage: python3 devnet_send_basegas.py TXS_FILE OUT_JSON
Env: RPC_URL (required), EXPECT_CHAIN_ID (required). The script refuses to
send unless eth_chainId equals EXPECT_CHAIN_ID and the id is not a mainnet or
public testnet id. TXS_FILE comes from TestPQMeasureBaseGasDevnetTxs (signed
raw transactions only, no key here). Lines marked "reject" are expected to be
refused, "after" lines are sent after their partner is included.
"""
import json, os, subprocess, sys, time

DENY = {1, 10, 56, 137, 8453, 42161, 11155111, 17000, 560048, 84532}
rpc = os.environ["RPC_URL"]
want = int(os.environ["EXPECT_CHAIN_ID"])


def call(method, params):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
    out = subprocess.run(["curl", "-s", "-m", "60", "-X", "POST", "-H", "content-type: application/json", "--data", "@-", rpc],
                         input=body, capture_output=True, text=True).stdout
    try:
        return json.loads(out)
    except Exception:
        return {"raw": out}


cid = int(call("eth_chainId", [])["result"], 16)
if cid != want or cid in DENY:
    sys.exit(f"chain id guard: rpc {cid}, expected {want}; refusing to send")
log = {"rpc_chain_id": cid, "client": call("web3_clientVersion", []).get("result"), "start": time.time(), "txs": []}


def wait_receipt(h, timeout=240):
    t0 = time.time()
    while time.time() - t0 < timeout:
        r = call("eth_getTransactionReceipt", [h]).get("result")
        if r:
            return r
        time.sleep(3)
    return None


def summary(r):
    frames = r.get("frameReceipts") or []
    fsum = sum(int(f["gasUsed"], 16) for f in frames)
    used = int(r["gasUsed"], 16)
    return {"gasUsed": used, "status": int(r["status"], 16), "block": int(r["blockNumber"], 16),
            "frameGas": [int(f["gasUsed"], 16) for f in frames], "frameStatus": [int(f["status"], 16) for f in frames],
            "residual": used - fsum if frames else None}


for line in open(sys.argv[1]):
    p = line.split()
    if len(p) < 6:
        continue
    name, expect = p[0], p[1]
    kv = dict(x.split("=", 1) for x in p[2:])
    entry = {"name": name, "expect": expect, "nonce": int(kv["nonce"]), "hash": kv["hash"], "sighash": kv["sighash"]}
    resp = call("eth_sendRawTransaction", [kv["raw"]])
    entry["send_response"] = resp
    if expect == "include":
        r = wait_receipt(kv["hash"])
        entry["receipt"] = r
        entry["summary"] = summary(r) if r else None
    else:
        time.sleep(24)
        entry["receipt_after_24s"] = call("eth_getTransactionReceipt", [kv["hash"]]).get("result")
        entry["by_hash_after_24s"] = call("eth_getTransactionByHash", [kv["hash"]]).get("result")
    print(name, expect, kv["hash"], json.dumps(entry.get("summary") or entry["send_response"])[:300], flush=True)
    log["txs"].append(entry)
    json.dump(log, open(sys.argv[2], "w"), indent=1)
log["end"] = time.time()
json.dump(log, open(sys.argv[2], "w"), indent=1)
