// Builds slh/corpus/corpus.json for the standalone glaux SLH-DSA verifier benchmark.
// 1) Upstream rows: the four pinned jsonl files from glaux-eth/fips205-evm-bench (SHA256SUMS checked).
// 2) Our own context-negative corpus: keys and signatures made with @noble/post-quantum (a second, independent
//    SLH-DSA-SHA2-128s implementation, deterministic signing), then each signature is mutated only in the context /
//    message boundary. Every row's expected verdict is checked against noble, so the corpus has two oracles.
// Output is canonical JSON (fixed order, no timestamps): two runs give the same bytes.
// Usage: node slh/scripts/build-corpus.mjs [--check]
import { readFileSync, writeFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { slh_dsa_sha2_128s as slh } from "noble-pq/slh-dsa.js";

const here = dirname(fileURLToPath(import.meta.url));
const root = join(here, "..");
const up = join(root, "corpus", "upstream");
const hex = (b) => "0x" + Buffer.from(b).toString("hex");
const unhex = (h) => Uint8Array.from(Buffer.from(h.slice(2), "hex"));
const sha256 = (b) => createHash("sha256").update(b).digest("hex");

// 1. upstream, pinned
const sums = Object.fromEntries(readFileSync(join(up, "SHA256SUMS"), "utf8").trim().split("\n").map((l) => l.split(/\s+/).reverse()));
const FILES = ["pure-empty.jsonl", "pure-context.jsonl", "domain-negatives.jsonl", "malformed.jsonl"];
const cases = [];
const nobleOk = (r) => {
  try {
    const ctx = unhex(r.ctx);
    if (ctx.length > 255) return false;
    return slh.verify(unhex(r.sig), unhex(r.message), unhex(r.pk), { context: ctx });
  } catch {
    return false;
  }
};
let disagree = [];
for (const f of FILES) {
  const raw = readFileSync(join(up, f));
  if (sha256(raw) !== sums[f]) throw new Error("pin mismatch " + f);
  for (const line of raw.toString("utf8").trim().split("\n")) {
    const r = JSON.parse(line);
    // domain-negatives has rows made for Algorithm 20 / prehash; Pure verify is what both oracles answer here
    const n = nobleOk(r);
    if (n !== r.expected) disagree.push(r.id);
    cases.push({ id: r.id, group: "upstream/" + f.replace(".jsonl", ""), pk: r.pk, ctx: r.ctx, message: r.message, sig: r.sig, expected: r.expected });
  }
}

// 2. ours: deterministic keys from fixed seeds, deterministic signatures (extraEntropy false)
const seed = (tag) => createHash("sha512").update("ephemeral pq-measure slh corpus " + tag).digest().subarray(0, 48);
const msg32 = Uint8Array.from({ length: 32 }, (_, i) => (i * 7 + 3) & 0xff);
const ctxOf = (n) => Uint8Array.from({ length: n }, (_, i) => (0xa5 ^ i) & 0xff);
const cat = (...a) => { const o = new Uint8Array(a.reduce((s, x) => s + x.length, 0)); let p = 0; for (const x of a) { o.set(x, p); p += x.length; } return o; };
const flip = (b, i) => { const c = Uint8Array.from(b); c[i] ^= 0x01; return c; };
const own = [];
for (const n of [0, 1, 32, 255]) {
  const { secretKey, publicKey } = slh.keygen(seed("ctx" + n));
  const ctx = ctxOf(n);
  const sig = slh.sign(msg32, secretKey, { context: ctx, extraEntropy: false });
  const add = (id, c, m, expected) => own.push({ id: "ours-ctx" + n + "-" + id, group: "ours/context", pk: hex(publicKey), ctx: hex(c), message: hex(m), sig: hex(sig), expected });
  add("bound", ctx, msg32, true);
  if (n === 0) {
    add("inject-00", Uint8Array.of(0), msg32, false);
    add("inject-01", Uint8Array.of(1), msg32, false);
    add("prefix-as-message", new Uint8Array(0), cat(Uint8Array.of(0, 0), msg32), false);
    continue;
  }
  add("stripped", new Uint8Array(0), msg32, false);
  add("flip-first", flip(ctx, 0), msg32, false);
  add("flip-last", flip(ctx, n - 1), msg32, false);
  add("truncated", ctx.subarray(0, n - 1), msg32, false);
  add("extended-00", cat(ctx, Uint8Array.of(0)), msg32, false);
  add("ctx-into-message", new Uint8Array(0), cat(ctx, msg32), false);
  add("boundary-left", ctx.subarray(0, n - 1), cat(ctx.subarray(n - 1), msg32), false);
  add("boundary-right", cat(ctx, msg32.subarray(0, 1)), msg32.subarray(1), false);
  add("length-byte-in-message", new Uint8Array(0), cat(Uint8Array.of(n), ctx, msg32), false);
}
for (const c of own) {
  const n = nobleOk(c);
  if (n !== c.expected) throw new Error("noble disagrees on " + c.id);
}
cases.push(...own);

const out = {
  version: 1,
  scheme: "SLH-DSA-SHA2-128s Pure (FIPS 205 Algorithm 24 via verifyPure)",
  upstream: { repo: "glaux-eth/fips205-evm-bench", commit: "e15300af6f12f29402d8407f20c05352ca03f2d3", files: Object.fromEntries(FILES.map((f) => [f, sums[f]])) },
  oracle: "@noble/post-quantum 0.5.4 slh_dsa_sha2_128s.verify, ctx > 255 bytes counted as false",
  nobleDisagreesWithUpstreamExpected: disagree,
  counts: { total: cases.length, upstream: cases.length - own.length, ours: own.length, expectedTrue: cases.filter((c) => c.expected).length },
  cases,
};
const text = JSON.stringify(out, null, 1) + "\n";
const dst = join(root, "corpus", "corpus.json");
const oursText = JSON.stringify({ version: 1, scheme: out.scheme, oracle: out.oracle, counts: { ours: own.length }, cases: own }, null, 1) + "\n";
const oursDst = join(root, "corpus", "context-negatives.json");
if (process.argv.includes("--check")) {
  if (readFileSync(oursDst, "utf8") !== oursText) { console.error("context-negatives.json drift"); process.exit(1); }
  console.log("context-negatives.json up to date, sha256", sha256(Buffer.from(oursText)));
} else {
  writeFileSync(dst, text); // generated, gitignored: upstream rows + ours, read by the Foundry test
  writeFileSync(oursDst, oursText); // committed
  console.log(JSON.stringify(out.counts), "noble vs upstream disagreements:", disagree.length ? disagree.join(",") : "none", "context-negatives.json sha256", sha256(Buffer.from(oursText)));
}
