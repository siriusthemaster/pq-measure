// Mutation run for the pq-recover reference checker (src/recover.ts).
//
// Each mutant is one small text edit of src/recover.ts. For each mutant the script copies the repo
// files the tests need into a fresh temp directory, applies the edit there (never in src/), runs
// test/recover.test.ts and test/fuzz.test.ts with the TAP reporter, and records which tests fail.
// A mutant is killed if at least one test fails. Results go to stdout as a Markdown table.
//
//   node mutation/mutants.mjs                 # all mutants
//   node mutation/mutants.mjs M03 M17         # only these
//   MUTANT_TMP=/some/dir node mutation/mutants.mjs   # parent dir for the temp copies
//
// Needs `npm ci` first (node_modules is linked into the temp copy, not copied).
import { cpSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { spawnSync } from "node:child_process";

const ROOT = resolve(new URL("..", import.meta.url).pathname);
const SRC = "src/recover.ts";
const COPY = ["src", "test", "vendor", "vectors.json", "package.json", "SPEC.md", "README.md"];
const FILES = ["test/recover.test.ts", "test/fuzz.test.ts"];
// Tests that read vectors.json: a kill by one of these is a kill by the vectors.
const VECTOR_TESTS = new Set([
  "vectors.json is reproducible",
  "R1: every scheme 1 vector verifies",
  "R3: the ERC-8441 vector verifies with the master as witness",
  "reject vectors fail at exactly the expected check",
  "vectors.json: unique names, a why on every reject vector, expect is ok or a reason the checker can return",
  "SPEC.md section 6 lists exactly the accept and reject vectors in vectors.json",
]);

// [id, what it breaks, find, replace]. `find` must occur exactly once in src/recover.ts.
export const MUTANTS = [
  ["M01", "r_spend length: accept more than 32 bytes", "r.length !== 32) return { ok: false, reason: \"r_spend length\" }", "r.length < 32) return { ok: false, reason: \"r_spend length\" }"],
  ["M02", "commitment: check skipped", "if (pub.commitment !== undefined && !sameHex", "if (false && !sameHex"],
  ["M03", "commitment: wrong domain separator", "hex(sha256(concatBytes(utf8ToBytes(DS.commit), r)))", "hex(sha256(concatBytes(utf8ToBytes(DS.spendKey), r)))"],
  ["M04", "p_spend: r_spend used as p_spend (no hash)", "try { pSpend = hashToScalar(DS.spendKey, r); }", "try { pSpend = BigInt(hex(r)) % N; }"],
  ["M05", "p_spend range: hashToScalar accepts 0", "if (v === 0n || v >= N) throw", "if (v >= N) throw"],
  ["M06", "p_view range: 0 accepted", "if (pViewInt === 0n || pViewInt >= N)", "if (pViewInt >= N)"],
  ["M07", "p_view range: n accepted", "if (pViewInt === 0n || pViewInt >= N)", "if (pViewInt === 0n || pViewInt > N)"],
  ["M08", "ephemeral key: length check relaxed to >= 33", "pe.length !== 33) return { ok: false, reason: \"ephemeral key\" }", "pe.length < 33) return { ok: false, reason: \"ephemeral key\" }"],
  ["M09", "k: not reduced mod n", "const k = (pSpend + BigInt(hex(sh))) % N;", "const k = (pSpend + BigInt(hex(sh)));"],
  ["M10", "k: p_spend - H(shared) instead of +", "const k = (pSpend + BigInt(hex(sh))) % N;", "const k = (((pSpend - BigInt(hex(sh))) % N) + N) % N;"],
  ["M11", "k = 0: check removed", "if (k === 0n) return { ok: false, reason: \"k = 0\" };", ""],
  ["M12", "R1 address: check skipped", "if (!sameHex(A, pub.stealthAddress)) return { ok: false, reason: \"address\" };\n  return checkClaim(pub, 1);", "return checkClaim(pub, 1);"],
  ["M13", "R1: claim check skipped", "  return checkClaim(pub, 1);", "  return { ok: true };"],
  ["M14", "claim: scheme id check removed", "if (pub.schemeId !== schemeId) return { ok: false, reason: \"scheme id\" };", ""],
  ["M15", "claim: destination check removed", "if (!isHexBytes(pub.destination, 20)) return { ok: false, reason: \"destination\" };", ""],
  ["M16", "claim: message check removed", "if (!sameHex(claimMessage(pub), pub.message)) return { ok: false, reason: \"message\" };", ""],
  ["M17", "claim: chain id and claim nonce checks swapped (reason order)", "  if (!isU256(pub.chainId)) return { ok: false, reason: \"chain id\" };\n  if (!isU256(pub.claimNonce)) return { ok: false, reason: \"claim nonce\" };", "  if (!isU256(pub.claimNonce)) return { ok: false, reason: \"claim nonce\" };\n  if (!isU256(pub.chainId)) return { ok: false, reason: \"chain id\" };"],
  ["M18", "isU256: no upper bound", "v >= 0n && v < 1n << 256n", "v >= 0n"],
  ["M19", "isU256: negatives accepted", "v >= 0n && v < 1n << 256n", "v < 1n << 256n"],
  ["M20", "sameHex: case-sensitive", "lower(computed) === lower(given)", "computed === given"],
  ["M21", "claimMessage: stealth address and destination swapped", "addr20(p.stealthAddress), addr20(p.destination)", "addr20(p.destination), addr20(p.stealthAddress)"],
  ["M22", "claimMessage: chain id not bound", "u256(BigInt(p.schemeId)), u256(p.chainId),", "u256(BigInt(p.schemeId)),"],
  ["M23", "claimMessage: other domain separator", "claim: \"ephemeral/pq-recover/v1/claim\"", "claim: \"ephemeral/pq-recover/v2/claim\""],
  ["M24", "R1: null public inputs not handled", "  pub = pub ?? ({} as Public1);\n", ""],
  ["M25", "R3: keygen index ignored (always 0)", "k = keysFromMaster(master, w.keygenIndex);", "k = keysFromMaster(master, 0);"],
  ["M26", "R3 meta-address: check skipped", "if (pub.metaAddressHash !== undefined && !sameHex", "if (false && !sameHex"],
  ["M27", "R3 offset: null check removed", "if (sk === null) return { ok: false, reason: \"offset\" };", ""],
  ["M28", "R3 address: check skipped", "if (!sameHex(A, pub.stealthAddress)) return { ok: false, reason: \"address\" };\n  return checkClaim(pub, 3);", "return checkClaim(pub, 3);"],
  ["M29", "R3: claim checked with scheme id 1", "  return checkClaim(pub, 3);", "  return checkClaim(pub, 1);"],
  ["M30", "R3 master length: 31 bytes accepted", "master.length !== 32) return { ok: false, reason: \"master length\" }", "master.length < 31) return { ok: false, reason: \"master length\" }"],
];

function failingTests(dir, file) {
  const tsx = join(ROOT, "node_modules/.bin/tsx");
  const res = spawnSync(tsx, ["--test", "--test-reporter=tap", file], { cwd: dir, encoding: "utf8", maxBuffer: 64 << 20, timeout: 600_000 });
  const out = (res.stdout ?? "") + (res.stderr ?? "");
  const failed = [...out.matchAll(/^not ok \d+ - (.*)$/gm)].map((m) => m[1].trim());
  if (res.status !== 0 && failed.length === 0) failed.push(`(file failed to run: exit ${res.status}${res.signal ? " " + res.signal : ""})`);
  return failed;
}

function short(name) {
  return name.replace(/: \d+ malformed inputs never throw.*$/, "").replace(/\s+\(seed \d+\)$/, "");
}

const only = new Set(process.argv.slice(2));
const original = readFileSync(join(ROOT, SRC), "utf8");
const rows = [];
for (const [id, what, find, replace] of MUTANTS) {
  if (only.size && !only.has(id)) continue;
  const n = original.split(find).length - 1;
  if (n !== 1) throw new Error(`${id}: pattern found ${n} times, expected once`);
  const dir = mkdtempSync(join(process.env.MUTANT_TMP ?? tmpdir(), `pq-mutant-${id}-`));
  try {
    for (const f of COPY) cpSync(join(ROOT, f), join(dir, f), { recursive: true });
    symlinkSync(join(ROOT, "node_modules"), join(dir, "node_modules"));
    writeFileSync(join(dir, SRC), original.replace(find, replace));
    const byFile = Object.fromEntries(FILES.map((f) => [f, failingTests(dir, f)]));
    const all = Object.values(byFile).flat();
    const vec = all.filter((t) => VECTOR_TESTS.has(t));
    rows.push({ id, what, byFile, killed: all.length > 0, byVectors: vec.length > 0 });
    process.stderr.write(`${id} ${all.length ? "killed" : "SURVIVED"} (${all.length} failing tests)\n`);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

const cell = (xs) => (xs.length ? xs.map((x) => short(x)).join("; ") : "none");
console.log("| id | mutant | killed | by a vector test | failing tests in test/recover.test.ts | failing tests in test/fuzz.test.ts |");
console.log("|---|---|---|---|---|---|");
for (const r of rows) {
  console.log(`| ${r.id} | ${r.what} | ${r.killed ? "yes" : "**no**"} | ${r.byVectors ? "yes" : "no"} | ${cell(r.byFile[FILES[0]])} | ${cell(r.byFile[FILES[1]])} |`);
}
const k = rows.filter((r) => r.killed).length;
const kv = rows.filter((r) => r.byVectors).length;
console.log(`\n${rows.length} mutants, ${k} killed, ${rows.length - k} survived; ${kv} killed by at least one vector test.`);
