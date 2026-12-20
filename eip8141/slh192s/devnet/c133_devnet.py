"""C-133: SLH-DSA-SHA2-192s verifier (C-123) on hegota-devnet-0 (chain id 705632405).

Usage:
  python3 -I c133_devnet.py probe OUT_JSON
  python3 -I c133_devnet.py calls VERIFIER_ADDR OUT_JSON
  python3 -I c133_devnet.py send TXS_FILE OUT_JSON

RPC: the public eRPC endpoint https://rpc.hegota-devnet-0.ethpandaops.io. A request is pinned to one
execution client with the header "X-ERPC-Use-Upstream: *<client>*"; the upstream that answered is
read back from the "x-erpc-upstream" response header and kept in the log.

probe: per client, web3_clientVersion, latest block number, block gas limit and base fee.
calls: per client and per case of ../cases_SHA2-192s.txt (32 valid, 10 invalid):
  - eth_call to the deployed verifier (gas 16,000,000): success or revert;
  - eth_estimateGas (from the funder address, no gas given);
  - a meter via state override (the PR 5 meter, eip8141/geth-hegota/devnet_meter.py): GAS, STATICCALL
    verifier, GAS. verifier execution gas = delta - 3,015 (3,000 cold account access under EIP-8038,
    15 gas of meter opcodes).
  Nothing is signed or sent.
send: TXS_FILE lines "name expect hash=0x.. raw=0x.." (signed by signtx, no key here). Before every
  send the funder's latest nonce must equal its pending nonce. Waits for each receipt.
Every mode refuses to run unless eth_chainId is 705632405.
"""
import json, os, subprocess, sys, time

RPC = "https://rpc.hegota-devnet-0.ethpandaops.io"
CHAIN_ID = 705632405
FUNDER = "0xcA9e069b0CbDd9243D7A6f759f7A6b56436A3e8B"
CLIENTS = ["geth", "reth", "besu", "nethermind", "erigon", "ethrex", "nimbusel"]
HERE = os.path.dirname(os.path.abspath(__file__))
METER_ADDR = "0x6d00000000000000000000000000000000006d00"


def call(method, params, client=None):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
    cmd = ["curl", "-s", "-i", "-m", "120", "-X", "POST", "-H", "content-type: application/json", "--data", "@-"]
    if client:
        cmd += ["-H", f"X-ERPC-Use-Upstream: *{client}*"]
    out = subprocess.run(cmd + [RPC], input=body, capture_output=True, text=True).stdout
    head, _, payload = out.partition("\n\n")
    while payload.startswith("HTTP/"):  # 100 continue and similar
        head, _, payload = payload.partition("\n\n")
    up = None
    for line in head.splitlines():
        if line.lower().startswith("x-erpc-upstream:"):
            up = line.split(":", 1)[1].strip().split("#")[0]
    try:
        r = json.loads(payload)
    except Exception:
        r = {"raw": payload[:300]}
    r["_upstream"] = up
    return r


def guard():
    cid = int(call("eth_chainId", [])["result"], 16)
    if cid != CHAIN_ID:
        sys.exit(f"chain id guard: rpc says {cid}, expected {CHAIN_ID}; refusing")


def cases():
    out = []
    for line in open(os.path.join(HERE, "..", "cases_SHA2-192s.txt")):
        p = line.split()
        if len(p) == 3:
            out.append((p[0], p[1], p[2]))
    return out


def calldata_std(hexdata):
    b = bytes.fromhex(hexdata[2:])
    z = b.count(0)
    return 4 * z + 16 * (len(b) - z)


def probe(out):
    guard()
    res = {"chain_id": CHAIN_ID, "time": time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime()), "clients": {}}
    for c in CLIENTS:
        v = call("web3_clientVersion", [], c)
        b = call("eth_getBlockByNumber", ["latest", False], c)
        blk = b.get("result") or {}
        res["clients"][c] = {"upstream": v["_upstream"], "version": v.get("result"),
                             "block": int(blk["number"], 16) if blk else None,
                             "gasLimit": int(blk["gasLimit"], 16) if blk else None,
                             "baseFee": int(blk["baseFeePerGas"], 16) if blk else None}
        print(c, json.dumps(res["clients"][c]), flush=True)
    json.dump(res, open(out, "w"), indent=1)


def calls(addr, out):
    guard()
    v = addr[2:].lower()
    meter = "0x365f5f375a5f5f365f73" + v + "5afa5a9190602052035f5260405ff3"
    ov = {METER_ADDR: {"code": meter}}
    res = {"verifier": addr, "time": time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime()), "rows": []}
    for c in CLIENTS:
        blk = call("eth_getBlockByNumber", ["latest", False], c)["result"]
        bn = blk["number"]
        ver = call("web3_clientVersion", [], c)
        print("client", c, ver.get("result"), ver["_upstream"], "block", int(bn, 16), flush=True)
        for name, valid, data in cases():
            row = {"client": c, "version": ver.get("result"), "block": int(bn, 16), "case": name, "valid": valid,
                   "calldata_std": calldata_std(data)}
            r = call("eth_call", [{"from": FUNDER, "to": addr, "data": data, "gas": hex(16_000_000)}, bn], c)
            row["call_upstream"] = r["_upstream"]
            row["call"] = "ok" if "result" in r else (r.get("error") or r.get("raw"))
            r = call("eth_estimateGas", [{"from": FUNDER, "to": addr, "data": data}, bn], c)
            row["est_upstream"] = r["_upstream"]
            row["estimate"] = int(r["result"], 16) if "result" in r else None
            if "result" not in r:
                row["estimate_error"] = r.get("error") or r.get("raw")
            r = call("eth_call", [{"from": FUNDER, "to": METER_ADDR, "data": data, "gas": hex(16_000_000)}, bn, ov], c)
            row["meter_upstream"] = r["_upstream"]
            if "result" in r and len(r["result"]) >= 130:
                h = r["result"][2:]
                d, ok = int(h[:64], 16), int(h[64:128], 16)
                row["meter_delta"], row["meter_success"], row["verifier_gas"] = d, ok, d - 3015
            else:
                row["meter_error"] = r.get("error") or r.get("raw") or r.get("result")
            print(json.dumps({k: row.get(k) for k in ("client", "case", "call", "estimate", "verifier_gas", "meter_success", "meter_error", "estimate_error")})[:400], flush=True)
            res["rows"].append(row)
            json.dump(res, open(out, "w"), indent=1)


def wait_receipt(h, timeout=300):
    t0 = time.time()
    while time.time() - t0 < timeout:
        r = call("eth_getTransactionReceipt", [h]).get("result")
        if r:
            return r
        time.sleep(4)
    return None


def send(txs, out):
    guard()
    log = {"time": time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime()), "txs": []}
    for line in open(txs):
        p = line.split()
        if len(p) < 4:
            continue
        name, expect = p[0], p[1]
        kv = dict(x.split("=", 1) for x in p[2:])
        lat = call("eth_getTransactionCount", [FUNDER, "latest"])
        pen = call("eth_getTransactionCount", [FUNDER, "pending"])
        if lat.get("result") != pen.get("result"):
            sys.exit(f"funder latest {lat.get('result')} != pending {pen.get('result')}; stop")
        entry = {"name": name, "expect": expect, "hash": kv["hash"], "funder_nonce_latest": int(lat["result"], 16)}
        r = call("eth_sendRawTransaction", [kv["raw"]])
        entry["send_response"] = r
        rc = wait_receipt(kv["hash"])
        entry["receipt"] = rc
        if rc:
            entry["summary"] = {"status": int(rc["status"], 16), "gasUsed": int(rc["gasUsed"], 16), "block": int(rc["blockNumber"], 16),
                                "effectiveGasPrice": int(rc["effectiveGasPrice"], 16), "contractAddress": rc.get("contractAddress")}
        print(name, expect, kv["hash"], json.dumps(entry.get("summary") or r)[:300], flush=True)
        log["txs"].append(entry)
        json.dump(log, open(out, "w"), indent=1)
        if not rc:
            sys.exit("no receipt within 300 s; stop")


if __name__ == "__main__":
    mode = sys.argv[1]
    if mode == "probe":
        probe(sys.argv[2])
    elif mode == "calls":
        calls(sys.argv[2], sys.argv[3])
    elif mode == "send":
        send(sys.argv[2], sys.argv[3])
    else:
        sys.exit(__doc__)
