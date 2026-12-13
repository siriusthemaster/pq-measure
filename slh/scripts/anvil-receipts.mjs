// Local anvil receipts for a few corpus rows: deploy GlauxSlhVerifier and send verifyPure as plain transactions.
// Uses anvil's unlocked default account through eth_sendTransaction (no key handling). Never points at a public RPC.
// Usage: anvil --port 8547 --hardfork prague &  then  node slh/scripts/anvil-receipts.mjs
import { readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const RPC = process.env.RPC ?? "http://127.0.0.1:8547";
if (!/^http:\/\/(127\.0\.0\.1|localhost)/.test(RPC)) throw new Error("local anvil only");
let id = 0;
const rpc = async (method, params) => {
  const r = await (await fetch(RPC, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: ++id, method, params }) })).json();
  if (r.error) throw new Error(method + ": " + JSON.stringify(r.error));
  return r.result;
};
const chainId = parseInt(await rpc("eth_chainId", []), 16);
if (chainId !== 31337) throw new Error("expected anvil chain 31337");
const [from] = await rpc("eth_accounts", []);
const art = JSON.parse(readFileSync(join(root, "out/GlauxSlhVerifier.sol/GlauxSlhVerifier.json"), "utf8"));
const wait = async (h) => { for (;;) { const r = await rpc("eth_getTransactionReceipt", [h]); if (r) return r; await new Promise((s) => setTimeout(s, 50)); } };
const dep = await wait(await rpc("eth_sendTransaction", [{ from, data: art.bytecode.object, gas: "0x1000000" }]));
const verifier = dep.contractAddress;
const code = await rpc("eth_getCode", [verifier, "latest"]);
const corpus = JSON.parse(readFileSync(join(root, "corpus/corpus.json"), "utf8"));
const pick = (process.env.IDS ?? "ours-ctx32-bound,ours-ctx32-flip-last,ours-ctx255-extended-00,context-255-bound").split(",");
const enc = (h) => { const b = h.slice(2); const len = b.length / 2; const pad = b + "0".repeat((64 - (b.length % 64)) % 64); return len.toString(16).padStart(64, "0") + pad; };
const out = [];
for (const cid of pick) {
  const c = corpus.cases.find((x) => x.id === cid);
  const parts = [c.pk, c.ctx, c.message, c.sig].map(enc);
  let off = 4 * 32; const heads = []; for (const p of parts) { heads.push(off.toString(16).padStart(64, "0")); off += p.length / 2; }
  const data = "0x3187b2d4" + heads.join("") + parts.join("");
  const ret = await rpc("eth_call", [{ from, to: verifier, data }, "latest"]);
  const r = await wait(await rpc("eth_sendTransaction", [{ from, to: verifier, data, gas: "0x1C9C380" }]));
  const bytes = (data.length - 2) / 2; let zeros = 0; for (let i = 2; i < data.length; i += 2) if (data.slice(i, i + 2) === "00") zeros++;
  out.push({ id: cid, expected: c.expected, eth_call: ret === "0x" + "0".repeat(63) + "1", status: r.status, gasUsed: parseInt(r.gasUsed, 16), calldataBytes: bytes, zeroBytes: zeros });
}
const res = { chainId, block: parseInt(await rpc("eth_blockNumber", []), 16), verifier, runtimeBytes: (code.length - 2) / 2, receipts: out };
writeFileSync(join(root, "results/anvil-receipts.json"), JSON.stringify(res, null, 1) + "\n");
console.log(JSON.stringify(res, null, 1));
