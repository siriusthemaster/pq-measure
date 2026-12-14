"""Read-only: run the SLH-DSA-SHA2-128s adapter on the live hegota-devnet-0 RPC.

eth_call with a state override places the adapter and a small meter contract
(GAS; STATICCALL adapter with the calldata; GAS; return gas delta and success).
Delta = verifier execution + 3,000 cold access (EIP-8038 value under Amsterdam) + 15 gas of meter opcodes.
Nothing is signed or sent.
"""
import json, subprocess, os
here = os.path.dirname(os.path.abspath(__file__))
rpc = os.environ.get("RPC_URL", "https://rpc.hegota-devnet-0.ethpandaops.io")
code = open(os.path.join(here, "SlhProofVerifier8141.runtime.hex")).read().strip()
cases = [l.split() for l in open(os.path.join(here, "..", "cases8141.txt")) if len(l.split()) == 3]
V = "5100000000000000000000000000000000005100"
M = "0x6d00000000000000000000000000000000006d00"
meter = "0x365f5f375a5f5f365f73" + V + "5afa5a9190602052035f5260405ff3"

def call(method, params):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
    out = subprocess.run(["curl", "-s", "-m", "60", "-X", "POST", "-H", "content-type: application/json", "--data", "@-", rpc],
                         input=body, capture_output=True, text=True).stdout
    return json.loads(out)

print("client", call("web3_clientVersion", [])["result"])
print("chainId", int(call("eth_chainId", [])["result"], 16))
blk = call("eth_getBlockByNumber", ["latest", False])["result"]
print("block", int(blk["number"], 16), blk["hash"], "timestamp", int(blk["timestamp"], 16))
ov = {"0x" + V: {"code": code}, M: {"code": meter}}
for name, valid, inp in cases:
    r = call("eth_call", [{"from": "0x00000000000000000000000000000000000000aa", "to": M, "data": inp, "gas": hex(3_000_000)}, blk["hash"], ov])
    h = r["result"][2:]
    delta, ok = int(h[:64], 16), int(h[64:128], 16)
    print(name, valid, "meter_delta", delta, "verifier_gas", delta - 3015, "success", ok)
