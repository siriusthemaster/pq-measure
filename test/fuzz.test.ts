/**
 * Seeded fuzz of checkR1 and checkR3 with malformed inputs: they never throw and always return a
 * verdict, { ok: true } or { ok: false, reason } with a reason from the published reason set.
 *
 * The run is deterministic. FUZZ_SEED (an integer) picks another run, FUZZ_R1 and FUZZ_R3 the number
 * of iterations. A failure prints the seed, the iteration and the input, so it can be replayed.
 * What is fuzzed: the value of every field of the public inputs and of the witness, including wrong
 * JavaScript types for a field, and the two arguments themselves: null, undefined or another value
 * that is not a plain object (number, string, array, ...).
 * An `ok` verdict is checked against an oracle: the input must equal the valid claim up to the letter
 * case of hex strings and a missing optional field (`commitment`, `metaAddressHash`).
 */
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { checkR1, checkR3, R1_REASONS, R3_REASONS, CLAIM_REASONS, type Verdict } from "../src/recover.ts";

const V = JSON.parse(readFileSync(new URL("../vectors.json", import.meta.url), "utf8"));
const big = (p: any) => ({ ...p, chainId: BigInt(p.chainId), claimNonce: BigInt(p.claimNonce) });
const vec = (name: string) => V.vectors.find((x: any) => x.name === name);

const SEED = Number(process.env.FUZZ_SEED ?? 20261216);
const N_R1 = Number(process.env.FUZZ_R1 ?? 3000);
const N_R3 = Number(process.env.FUZZ_R3 ?? 400);

/** mulberry32: small seeded generator, good enough to pick test inputs. */
function rng(seed: number) {
  let a = seed >>> 0;
  const next = () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
  const int = (n: number) => Math.floor(next() * n);
  const pick = <T>(xs: readonly T[]): T => xs[int(xs.length)];
  const bytes = (n: number) => { let s = ""; for (let i = 0; i < n; i++) s += int(256).toString(16).padStart(2, "0"); return s; };
  return { next, int, pick, bytes };
}
type R = ReturnType<typeof rng>;

const SECP_N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const h64 = (v: bigint) => "0x" + v.toString(16).padStart(64, "0");

/** A hex-like field that should be `len` bytes: wrong lengths, bad hex, random bytes, wrong types. */
function badHex(r: R, len: number, valid: string): unknown {
  return r.pick<() => unknown>([
    () => "0x" + r.bytes(len), // random bytes of the right length
    () => "0x" + r.bytes(r.pick([0, 1, len - 1, len + 1, 2 * len, r.int(70), 200 + r.int(1200)])), // wrong length
    () => "0x" + r.bytes(len) + "0", // odd number of digits
    () => "0x" + "zz".repeat(len), // not hex
    () => r.bytes(len), // no 0x prefix
    () => "0x0x" + r.bytes(len),
    () => "",
    () => "0x",
    () => "0x" + "00".repeat(len),
    () => "0x" + "ff".repeat(len),
    () => valid.toUpperCase().replace(/^0X/, "0x"), // same value, other case
    () => valid + "00",
    () => valid.slice(0, -2),
    () => { const i = 2 + r.int(valid.length - 2); const c = valid[i] === "0" ? "1" : "0"; return valid.slice(0, i) + c + valid.slice(i + 1); }, // one digit changed
    () => " " + valid,
    () => undefined,
    () => null,
    () => r.int(1000),
    () => BigInt(r.int(1000)),
    () => ({}),
    () => [valid],
    () => true,
  ])();
}

/** chainId and claimNonce: zero, huge, negative, and not a bigint at all. */
function badU256(r: R): unknown {
  return r.pick<() => unknown>([
    () => 0n,
    () => 1n,
    () => BigInt(r.int(2 ** 31)),
    () => (1n << 64n) + BigInt(r.int(1000)),
    () => (1n << 256n) - 1n,
    () => 1n << 256n,
    () => (1n << 256n) + 1n,
    () => 1n << 260n, // 66 hex digits
    () => 1n << 300n,
    () => BigInt("0x" + r.bytes(40)),
    () => -1n,
    () => -BigInt(r.int(2 ** 31)) - 1n,
    () => r.int(100),
    () => 1.5,
    () => NaN,
    () => "1",
    () => "0x01",
    () => undefined,
    () => null,
    () => ({}),
  ])();
}

/** p_view: out of range scalars first, then the generic malformed hex. */
function badPView(r: R, valid: string): unknown {
  return r.pick<() => unknown>([
    () => h64(0n),
    () => h64(SECP_N),
    () => h64(SECP_N + 1n),
    () => h64(SECP_N - 1n),
    () => h64((1n << 256n) - 1n),
    () => h64(1n),
    () => badHex(r, 32, valid),
  ])();
}

function badKeygenIndex(r: R): unknown {
  return r.pick<unknown>([-1, 0, 1, 2, 2 ** 31, 2 ** 32, 2 ** 53, 2 ** 64, 1.5, NaN, Infinity, -Infinity, "0", "1", "x", "", "0x0", " 0", undefined, null, 0n, 1n, -1n, {}, [], [0], false, true, -0, r.int(2 ** 31)]);
}

function badSchemeId(r: R): unknown {
  return r.pick<unknown>([0, 1, 2, 3, 4, -1, 1.5, NaN, "1", "3", 1n, 3n, undefined, null, {}]);
}

/** A whole argument (public inputs or witness) that is not a plain object with fields. */
function badArg(r: R, valid: any): unknown {
  return r.pick<() => unknown>([
    () => null,
    () => undefined,
    () => r.int(1000),
    () => NaN,
    () => BigInt(r.int(1000)),
    () => true,
    () => "",
    () => "0x" + r.bytes(32),
    () => [],
    () => [valid],
    () => Object.values(valid),
    () => ({}),
    () => Object.create(null),
    () => () => valid,
    () => Symbol("arg"),
  ])();
}

const SHAPE1 = { pub: ["schemeId", "chainId", "stealthAddress", "ephemeralPublicKey", "destination", "claimNonce", "commitment", "message"], wit: ["rSpend", "pView"] } as const;
const SHAPE3 = { pub: ["schemeId", "chainId", "stealthAddress", "ephemeralPubKey", "destination", "claimNonce", "metaAddressHash", "message"], wit: ["master", "keygenIndex"] } as const;

const LEN: Record<string, number> = {
  stealthAddress: 20, destination: 20, message: 32, commitment: 32, metaAddressHash: 32,
  ephemeralPublicKey: 33, ephemeralPubKey: 33 + 1088, rSpend: 32, master: 32,
};

/** A malformed value for one field. `valid` is the value of the base vector (or a stand-in of the right length). */
function mutate(r: R, field: string, valid: unknown): unknown {
  if (field === "chainId" || field === "claimNonce") return badU256(r);
  if (field === "schemeId") return badSchemeId(r);
  if (field === "keygenIndex") return badKeygenIndex(r);
  const v = typeof valid === "string" ? valid : "0x" + "11".repeat(LEN[field]);
  if (field === "pView") return badPView(r, v);
  return badHex(r, LEN[field], v);
}

const show = (o: unknown) => JSON.stringify(o, (_k, v) => (typeof v === "bigint" ? v.toString() + "n" : v === undefined ? "<undefined>" : typeof v === "symbol" || typeof v === "function" ? "<" + typeof v + ">" : typeof v === "number" && !Number.isFinite(v) ? String(v) : typeof v === "string" && v.length > 140 ? v.slice(0, 140) + "...(" + v.length + ")" : v));

/** Optional public inputs: leaving them out is a benign change. */
const OPTIONAL = new Set(["commitment", "metaAddressHash"]);

/**
 * Oracle for an `ok` verdict: the input must be the valid claim up to letter case of hex strings and
 * an absent optional field. Returns the first field that differs in a way that matters, or null.
 * Without it the fuzz would only check that a verdict exists, not that a malformed claim is rejected.
 */
function notBenign(base: { pub: any; witness: any }, pub: any, wit: any, shape: { pub: readonly string[]; wit: readonly string[] }): string | null {
  const same = (a: unknown, b: unknown) => a === b || (typeof a === "string" && typeof b === "string" && a.toLowerCase() === b.toLowerCase());
  if (pub === null || typeof pub !== "object" || wit === null || typeof wit !== "object") return "argument";
  for (const f of shape.pub) {
    if (OPTIONAL.has(f) && pub[f] === undefined) continue;
    if (!same(pub[f], base.pub[f])) return f;
  }
  for (const f of shape.wit) if (!same(wit[f], base.witness[f])) return f;
  return null;
}

function fuzz(name: string, check: (pub: any, w: any) => Verdict, reasons: readonly string[], shape: { pub: readonly string[]; wit: readonly string[] }, bases: { pub: any; witness: any }[], iterations: number, seed: number) {
  const r = rng(seed);
  const reasonSet = new Set<string>(reasons);
  const seen = new Map<string, number>();
  for (let i = 0; i < iterations; i++) {
    const base = r.pick(bases);
    let pub: any = { ...base.pub };
    let wit: any = { ...base.witness };
    const changed: string[] = [];
    const change = (side: "pub" | "wit", field: string) => {
      const o = side === "pub" ? pub : wit;
      o[field] = mutate(r, field, o[field]);
      changed.push(field);
    };
    const mode = r.int(12);
    if (mode >= 10) {
      // the public inputs, the witness or both are not an object with fields at all
      const which = r.int(3);
      if (which !== 1) { pub = badArg(r, pub); changed.push("public inputs"); }
      if (which !== 0) { wit = badArg(r, wit); changed.push("witness"); }
    } else if (mode < 5) {
      // one field of a valid claim is malformed: the checks before it pass, so deep checks are reached
      const all = [...shape.pub.map((f) => ["pub", f] as const), ...shape.wit.map((f) => ["wit", f] as const)];
      const [side, field] = r.pick(all);
      change(side, field);
    } else if (mode < 8) {
      // two or three fields
      const k = 2 + r.int(2);
      for (let j = 0; j < k; j++) (r.int(4) === 0 ? change("wit", r.pick(shape.wit)) : change("pub", r.pick(shape.pub)));
    } else {
      // every field is malformed, some fields are missing
      for (const f of shape.pub) (r.int(8) === 0 ? delete pub[f] : change("pub", f));
      for (const f of shape.wit) (r.int(8) === 0 ? delete wit[f] : change("wit", f));
    }
    const where = () => `${name} seed ${seed} iteration ${i} changed [${changed.join(", ")}]\npublic  ${show(pub)}\nwitness ${show(wit)}`;
    let verdict: Verdict;
    try {
      verdict = check(pub, wit);
    } catch (e) {
      assert.fail(`threw ${(e as Error)?.message ?? e}\n${where()}`);
    }
    assert.ok(verdict !== null && typeof verdict === "object", `no verdict\n${where()}`);
    if (verdict.ok === true) {
      assert.deepEqual(verdict, { ok: true }, where());
      const diff = notBenign(base, pub, wit, shape);
      assert.equal(diff, null, `ok for an input that differs from the valid claim in ${diff}\n${where()}`);
      seen.set("ok", (seen.get("ok") ?? 0) + 1);
    } else {
      assert.equal(verdict.ok, false, where());
      assert.deepEqual(Object.keys(verdict).sort(), ["ok", "reason"], where());
      assert.ok(reasonSet.has(verdict.reason), `reason "${verdict.reason}" is not in the reason set\n${where()}`);
      seen.set(verdict.reason, (seen.get(verdict.reason) ?? 0) + 1);
    }
  }
  return seen;
}

const bases1 = ["R1-1", "R1-2"].map((n) => ({ pub: big(vec(n).public), witness: vec(n).witness }));
const bases3 = ["R3-1"].map((n) => ({ pub: big(vec(n).public), witness: vec(n).witness }));

test("reason sets: unique strings, the claim reasons are shared, every reject vector uses a known reason", () => {
  for (const set of [R1_REASONS, R3_REASONS]) {
    assert.equal(new Set(set).size, set.length);
    for (const c of CLAIM_REASONS) assert.ok((set as readonly string[]).includes(c));
  }
  for (const v of V.vectors.filter((x: any) => x.expect !== "ok")) {
    const set: readonly string[] = v.public.schemeId === 1 ? R1_REASONS : R3_REASONS;
    assert.ok(set.includes(v.expect), v.name);
  }
});

test(`fuzz R1: ${N_R1} malformed inputs never throw and always return a verdict with a known reason (seed ${SEED})`, () => {
  const seen = fuzz("checkR1", checkR1, R1_REASONS, SHAPE1, bases1, N_R1, SEED);
  // The run is only worth something if it reaches the checks. With the default seed and count it must
  // reach every reason except the two that need a hash of about 2^-128 probability.
  if (process.env.FUZZ_SEED === undefined && process.env.FUZZ_R1 === undefined) {
    for (const reason of R1_REASONS) {
      if (reason === "p_spend range" || reason === "k = 0") continue;
      assert.ok((seen.get(reason) ?? 0) > 0, `the fuzz never produced "${reason}"; reached: ${show(Object.fromEntries(seen))}`);
    }
    assert.ok((seen.get("ok") ?? 0) > 0, "benign changes (letter case, an absent optional field) still verify");
  }
});

test(`fuzz R3: ${N_R3} malformed inputs never throw and always return a verdict with a known reason (seed ${SEED})`, () => {
  const seen = fuzz("checkR3", checkR3, R3_REASONS, SHAPE3, bases3, N_R3, SEED + 1);
  if (process.env.FUZZ_SEED === undefined && process.env.FUZZ_R3 === undefined) {
    for (const reason of R3_REASONS) {
      if (reason === "offset") continue; // needs a hash outside 1..n-1, about 2^-128
      assert.ok((seen.get(reason) ?? 0) > 0, `the fuzz never produced "${reason}"; reached: ${show(Object.fromEntries(seen))}`);
    }
  }
});

test("fuzz is deterministic: the same seed gives the same verdict counts", () => {
  const a = fuzz("checkR1", checkR1, R1_REASONS, SHAPE1, bases1, 300, 7);
  const b = fuzz("checkR1", checkR1, R1_REASONS, SHAPE1, bases1, 300, 7);
  assert.deepEqual([...a.entries()].sort(), [...b.entries()].sort());
});

test("malformed destination, chainId, claimNonce, schemeId and message get a verdict, not a throw (R1 and R3)", () => {
  const cases: [string, unknown, string][] = [
    ["destination", "0x12", "destination"],
    ["destination", "not hex", "destination"],
    ["destination", undefined, "destination"],
    ["destination", "0x" + "ba".repeat(21), "destination"],
    ["chainId", -1n, "chain id"],
    ["chainId", 1n << 256n, "chain id"],
    ["chainId", 1, "chain id"],
    ["chainId", undefined, "chain id"],
    ["claimNonce", undefined, "claim nonce"],
    ["claimNonce", -1n, "claim nonce"],
    ["claimNonce", 1n << 256n, "claim nonce"],
    ["claimNonce", (1n << 256n) + 1n, "claim nonce"],
    ["claimNonce", "0", "claim nonce"],
    ["schemeId", 2, "scheme id"],
    ["schemeId", undefined, "scheme id"],
    ["message", "0x", "message"],
    ["message", undefined, "message"],
    ["message", 5, "message"],
    ["stealthAddress", undefined, "address"],
    ["stealthAddress", "0x12", "address"],
  ];
  for (const [field, value, reason] of cases) {
    assert.deepEqual(checkR1({ ...bases1[0].pub, [field]: value }, bases1[0].witness), { ok: false, reason }, `R1 ${field} ${show(value)}`);
    assert.deepEqual(checkR3({ ...bases3[0].pub, [field]: value }, bases3[0].witness), { ok: false, reason }, `R3 ${field} ${show(value)}`);
  }
  // a claim for the other scheme is not accepted by this scheme's checker
  assert.deepEqual(checkR1({ ...bases1[0].pub, schemeId: 3 } as any, bases1[0].witness), { ok: false, reason: "scheme id" });
  assert.deepEqual(checkR3({ ...bases3[0].pub, schemeId: 1 } as any, bases3[0].witness), { ok: false, reason: "scheme id" });
  // zero and the largest value are valid numbers: the claim is then simply about another nonce or chain
  assert.deepEqual(checkR1({ ...bases1[1].pub, claimNonce: 0n }, bases1[1].witness), { ok: false, reason: "message" });
  assert.deepEqual(checkR1({ ...bases1[0].pub, claimNonce: (1n << 256n) - 1n }, bases1[0].witness), { ok: false, reason: "message" });
  assert.deepEqual(checkR3({ ...bases3[0].pub, chainId: 0n }, bases3[0].witness), { ok: false, reason: "message" });
  assert.deepEqual(checkR1({ ...bases1[1].pub, commitment: 7 } as any, bases1[1].witness), { ok: false, reason: "commitment" });
  assert.deepEqual(checkR3({ ...bases3[0].pub, metaAddressHash: 7 } as any, bases3[0].witness), { ok: false, reason: "meta-address" });
});

test("null, undefined or non-object public inputs and witness get a verdict, not a throw (R1 and R3)", () => {
  // A missing argument reads as an object with every field missing, the same verdict as a number,
  // string or array argument already got: the first check that fails. No new reason.
  const args: [string, unknown][] = [["null", null], ["undefined", undefined], ["number", 5], ["string", "0x00"], ["array", []], ["bigint", 1n], ["boolean", true], ["empty object", {}], ["null prototype", Object.create(null)], ["function", () => 1], ["symbol", Symbol("s")]];
  for (const [label, a] of args) {
    assert.deepEqual(checkR1(a as any, bases1[0].witness), { ok: false, reason: "ephemeral key" }, `R1 public ${label}`);
    assert.deepEqual(checkR1(bases1[1].pub, a as any), { ok: false, reason: "r_spend length" }, `R1 witness ${label}`);
    assert.deepEqual(checkR1(a as any, a as any), { ok: false, reason: "r_spend length" }, `R1 both ${label}`);
    assert.deepEqual(checkR3(a as any, bases3[0].witness), { ok: false, reason: "ephemeral key" }, `R3 public ${label}`);
    assert.deepEqual(checkR3(bases3[0].pub, a as any), { ok: false, reason: "master length" }, `R3 witness ${label}`);
    assert.deepEqual(checkR3(a as any, a as any), { ok: false, reason: "master length" }, `R3 both ${label}`);
  }
});

test("R3: a keygenIndex that BigInt() would read as 0 is rejected with keygen, not accepted as index 0", () => {
  const v = vec("R3-1");
  const pub = big(v.public);
  assert.equal(v.witness.keygenIndex, 0);
  assert.deepEqual(checkR3(pub, v.witness), { ok: true });
  assert.deepEqual(checkR3(pub, { ...v.witness, keygenIndex: -0 }), { ok: true }); // -0 is the number 0
  for (const idx of ["0", "", " 0", "0x0", 0n, [], [0], false, null, undefined, 0.5, -1, 2 ** 53, NaN, Infinity]) {
    assert.deepEqual(checkR3(pub, { ...v.witness, keygenIndex: idx as any }), { ok: false, reason: "keygen" }, show(idx));
  }
});
