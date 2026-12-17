import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { randomBytes } from "@noble/hashes/utils";
import { checkR1, checkR3, claim1, claimMessage, recoveryReadyKeys, senderDerive1, keysFromMaster, R1_REASONS, R3_REASONS, CLAIM_REASONS } from "../src/recover.ts";
import { buildVectors } from "../src/vectors.ts";
import { generateStealthKeys, scanAnnouncement } from "../vendor/stealth-receive/index.ts";
import { generateStealthAddress } from "../vendor/kohaku-stealth/sender.ts";

const V = JSON.parse(readFileSync(new URL("../vectors.json", import.meta.url), "utf8"));
const big = (p: any) => ({ ...p, chainId: BigInt(p.chainId), claimNonce: BigInt(p.claimNonce) });
const DEST = "0x1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b";

test("vectors.json is reproducible", () => {
  assert.deepEqual(JSON.parse(JSON.stringify(buildVectors())), V);
});

test("R1: every scheme 1 vector verifies", () => {
  for (const v of V.vectors.filter((x: any) => x.public.schemeId === 1 && x.expect === "ok")) assert.deepEqual(checkR1(big(v.public), v.witness), { ok: true }, v.name);
});

test("R1: recovery-ready keys are ordinary scheme 1 keys for senders and scanners", () => {
  const seed = randomBytes(32);
  const keys = recoveryReadyKeys(seed);
  const pay = senderDerive1(keys.metaAddress);
  const hit: any = scanAnnouncement({ pView: keys.pView, pSpend: keys.pSpend, PSpend: keys.PSpend, ephemeralPublicKey: pay.ephemeralPublicKey, expectedTag: pay.viewTag });
  assert.equal(hit.match, true);
  assert.equal(hit.stealthAddress, pay.stealthAddress);
});

test("R1: a quantum attacker who knows p_spend, p_view and the one-time key still has no witness", () => {
  const v = V.vectors[0];
  const pub = big(v.public);
  // Shor gives the attacker these from P_spend, P_view and (after a spend) the one-time pubkey:
  const { pSpend, pView } = v.keys;
  assert.equal(checkR1(pub, { rSpend: pSpend, pView }).ok, false); // the spend key is not its own preimage
  for (let i = 0; i < 64; i++) assert.equal(checkR1(pub, { rSpend: "0x" + Buffer.from(randomBytes(32)).toString("hex"), pView }).ok, false);
  // the attacker's own seed only ever proves the attacker's own addresses
  const mine = claim1(randomBytes(32), { chainId: 1n, stealthAddress: pub.stealthAddress, ephemeralPublicKey: pub.ephemeralPublicKey, destination: DEST, claimNonce: 0n });
  assert.deepEqual(checkR1(mine.pub, mine.witness), { ok: false, reason: "address" });
});

test("R1: wallets with random keys (0.3.0 generateStealthKeys) cannot use R1; sweep before Q-day", () => {
  const k = generateStealthKeys();
  const pay = senderDerive1(k.metaAddress);
  const pub: any = { schemeId: 1, chainId: 1n, stealthAddress: pay.stealthAddress, ephemeralPublicKey: pay.ephemeralPublicKey, destination: DEST, claimNonce: 0n };
  pub.message = claimMessage(pub);
  assert.equal(checkR1(pub, { rSpend: k.pSpend, pView: k.pView }).ok, false);
});

test("R1: commitment, destination and chain are bound", () => {
  const v = V.vectors[1];
  const pub = big(v.public);
  assert.ok(pub.commitment);
  assert.deepEqual(checkR1({ ...pub, commitment: "0x" + "00".repeat(32) }, v.witness), { ok: false, reason: "commitment" });
  assert.deepEqual(checkR1({ ...pub, destination: "0x" + "ba".repeat(20) }, v.witness), { ok: false, reason: "message" });
  assert.deepEqual(checkR1({ ...pub, chainId: 10n }, v.witness), { ok: false, reason: "message" });
  const moved = { ...pub, destination: "0x" + "ba".repeat(20) };
  moved.message = claimMessage(moved);
  assert.deepEqual(checkR1(moved, v.witness), { ok: true }); // a new proof for a new destination needs the witness
});

test("R3: the ERC-8441 vector verifies with the master as witness", () => {
  const v = V.vectors.find((x: any) => x.name === "R3-1");
  assert.deepEqual(checkR3(big(v.public), v.witness), { ok: true });
});

test("R3: tracking key + quantum-derived spending key is not enough; wrong index, meta and message fail", () => {
  const v = V.vectors.find((x: any) => x.name === "R3-1");
  const pub = big(v.public);
  // A scanning service holds the tracking key; with Shor it also gets spending_sk. R3 has no slot for either.
  assert.equal(checkR3(pub, { master: "0x" + Buffer.from(randomBytes(32)).toString("hex"), keygenIndex: 0 }).ok, false);
  assert.equal(checkR3(pub, { ...v.witness, keygenIndex: 1 }).ok, false);
  assert.deepEqual(checkR3({ ...pub, metaAddressHash: "0x" + "00".repeat(32) }, v.witness), { ok: false, reason: "meta-address" });
  assert.deepEqual(checkR3({ ...pub, destination: "0x" + "ba".repeat(20) }, v.witness), { ok: false, reason: "message" });
});

test("R3: fresh random payment to a master-derived meta-address round-trips", () => {
  const master = randomBytes(32);
  const k = keysFromMaster(master, 0);
  const g = generateStealthAddress(k.metaAddress);
  const pub: any = { schemeId: 3, chainId: 1n, stealthAddress: g.stealthAddress, ephemeralPubKey: "0x" + Buffer.from(g.ephemeralPubKey).toString("hex"), destination: DEST, claimNonce: 7n };
  pub.message = claimMessage(pub);
  assert.deepEqual(checkR3(pub, { master: "0x" + Buffer.from(master).toString("hex"), keygenIndex: 0 }), { ok: true });
});

test("reject vectors fail at exactly the expected check", () => {
  const rej = V.vectors.filter((x: any) => x.expect !== "ok");
  assert.equal(rej.length, 9);
  for (const v of rej) {
    const r: any = v.public.schemeId === 1 ? checkR1(big(v.public), v.witness) : checkR3(big(v.public), v.witness);
    assert.deepEqual(r, { ok: false, reason: v.expect }, v.name);
  }
});

test("vectors.json: unique names, a why on every reject vector, expect is ok or a reason the checker can return", () => {
  const names = V.vectors.map((x: any) => x.name);
  assert.equal(new Set(names).size, names.length, "duplicate vector name");
  const reasons: Record<number, readonly string[]> = { 1: R1_REASONS, 3: R3_REASONS };
  for (const v of V.vectors) {
    assert.ok(typeof v.name === "string" && v.name.length > 0, "vector without a name");
    const allowed = reasons[v.public.schemeId];
    assert.ok(allowed, `${v.name}: unknown schemeId ${v.public.schemeId}`);
    assert.ok(v.expect === "ok" || allowed.includes(v.expect), `${v.name}: expect "${v.expect}" is not ok or a scheme ${v.public.schemeId} reason`);
    // Accept vectors carry no why; a reject vector must say why it is rejected.
    if (v.expect !== "ok" || "why" in v) assert.ok(typeof v.why === "string" && v.why.trim().length > 0, `${v.name}: empty why`);
  }
});

test("SPEC.md section 6 lists exactly the accept and reject vectors in vectors.json", () => {
  const spec = readFileSync(new URL("../SPEC.md", import.meta.url), "utf8");
  const sec = spec.match(/^## 6\. Test vectors\n([\s\S]*?)^## 7\./m);
  assert.ok(sec, "SPEC.md section 6 not found");
  const [acceptPart, rejectPart] = sec[1].split(/^\* Reject/m);
  assert.ok(rejectPart !== undefined, "SPEC.md section 6 has no Reject list");
  const listed = (t: string) => [...t.matchAll(/`(R[13]-[A-Za-z0-9-]+)`/g)].map((m) => m[1]).sort();
  const inJson = (rej: boolean) => V.vectors.filter((x: any) => (x.expect !== "ok") === rej).map((x: any) => x.name).sort();
  assert.deepEqual(listed(acceptPart), inJson(false), "accept list in SPEC.md section 6 differs from vectors.json");
  assert.deepEqual(listed(rejectPart), inJson(true), "reject list in SPEC.md section 6 differs from vectors.json");
});

test("R1/R3: malformed inputs get a verdict, not a throw", () => {
  const v1 = V.vectors.find((x: any) => x.name === "R1-1");
  const p1 = big(v1.public);
  const offCurve = "0x02" + "00".repeat(32); // x = 0 has no point on secp256k1
  const uncompressed = "0x04" + "11".repeat(64);
  for (const ephemeralPublicKey of [offCurve, "0x", "0xabc", uncompressed, p1.ephemeralPublicKey + "00"]) {
    assert.deepEqual(checkR1({ ...p1, ephemeralPublicKey }, v1.witness), { ok: false, reason: "ephemeral key" }, ephemeralPublicKey);
  }
  for (const pView of ["0x" + "00".repeat(32), "0x" + "ff".repeat(32), "0xabc", "0x" + "01".repeat(31)]) {
    assert.deepEqual(checkR1(p1, { ...v1.witness, pView }), { ok: false, reason: "p_view range" }, pView);
  }
  assert.deepEqual(checkR1(p1, { ...v1.witness, rSpend: "0xabc" }), { ok: false, reason: "r_spend length" });

  const v3 = V.vectors.find((x: any) => x.name === "R3-1");
  const p3 = big(v3.public);
  assert.deepEqual(checkR3(p3, { ...v3.witness, master: "0xabc" }), { ok: false, reason: "master length" });
  assert.deepEqual(checkR3({ ...p3, ephemeralPubKey: "0xabc" }, v3.witness), { ok: false, reason: "ephemeral key" });
  assert.deepEqual(checkR3({ ...p3, ephemeralPubKey: "0x" + p3.ephemeralPubKey.slice(4) }, v3.witness), { ok: false, reason: "ephemeral key" });
});

test("exact reasons: r_spend and master of the wrong length fail at the length check, not later", () => {
  const v1 = V.vectors.find((x: any) => x.name === "R1-1");
  const p1 = big(v1.public);
  for (const rSpend of [v1.witness.rSpend + "00", v1.witness.rSpend.slice(0, -2)]) {
    assert.deepEqual(checkR1(p1, { ...v1.witness, rSpend }), { ok: false, reason: "r_spend length" }, rSpend);
  }
  const v3 = V.vectors.find((x: any) => x.name === "R3-1");
  const p3 = big(v3.public);
  for (const master of [v3.witness.master + "00", v3.witness.master.slice(0, -2)]) {
    assert.deepEqual(checkR3(p3, { ...v3.witness, master }), { ok: false, reason: "master length" }, master);
  }
});

test("exact reasons: with chainId and claimNonce both malformed the verdict is chain id (SPEC.md 5.1 order)", () => {
  for (const name of ["R1-1", "R3-1"]) {
    const v = V.vectors.find((x: any) => x.name === name);
    const p = big(v.public);
    const check = (q: any) => (p.schemeId === 1 ? checkR1(q, v.witness) : checkR3(q, v.witness));
    assert.deepEqual(check({ ...p, chainId: -1n, claimNonce: -1n }), { ok: false, reason: "chain id" }, name);
    assert.deepEqual(check({ ...p, chainId: 1n << 256n, claimNonce: 1n << 256n }), { ok: false, reason: "chain id" }, name);
    assert.deepEqual(check({ ...p, claimNonce: -1n }), { ok: false, reason: "claim nonce" }, name);
  }
});

test("hex fields are compared case-insensitively: every accept vector with upper-case hex digits verifies", () => {
  const up = (x: unknown): unknown =>
    typeof x === "string" && /^0x[0-9a-fA-F]*$/.test(x) ? "0x" + x.slice(2).toUpperCase()
    : x !== null && typeof x === "object" ? Object.fromEntries(Object.entries(x).map(([k, y]) => [k, up(y)]))
    : x;
  const acc = V.vectors.filter((x: any) => x.expect === "ok");
  assert.equal(acc.length, 3);
  for (const v of acc) {
    const p: any = up(big(v.public));
    const w: any = up(v.witness);
    assert.notDeepEqual(p, big(v.public), `${v.name}: no hex field changed case`);
    const r = v.public.schemeId === 1 ? checkR1(p, w) : checkR3(p, w);
    assert.deepEqual(r, { ok: true }, v.name);
  }
});

test("every reason string exported by src/recover.ts appears in SPEC.md section 5.1 and in README.md", () => {
  const spec = readFileSync(new URL("../SPEC.md", import.meta.url), "utf8");
  const sec = spec.split(/^### 5\.1 /m)[1]?.split(/^## /m)[0];
  assert.ok(sec, "SPEC.md section 5.1 not found");
  const readme = readFileSync(new URL("../README.md", import.meta.url), "utf8");
  const all = new Set<string>([...R1_REASONS, ...R3_REASONS, ...CLAIM_REASONS]);
  assert.ok(all.size >= 16, "reason sets unexpectedly small");
  for (const r of all) {
    assert.ok(sec.includes("`" + r + "`"), `reason "${r}" missing from SPEC.md section 5.1`);
    assert.ok(readme.includes("`" + r + "`"), `reason "${r}" missing from README.md`);
  }
});
