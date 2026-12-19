// Deterministic test vectors for R1 and R3. `npm run vectors > vectors.json`.
import { sha256 } from "@noble/hashes/sha256";
import { utf8ToBytes } from "@noble/hashes/utils";
import { claim1, claim3, hex, keysFromMaster, recoveryReadyKeys, senderDerive1 } from "./recover.ts";
import { generateStealthAddress } from "../vendor/kohaku-stealth/sender.ts";
import { concatBytes } from "@noble/hashes/utils";

const tv = (s: string) => sha256(utf8ToBytes("pq_recover test vector / " + s));
const DEST = "0x1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b";
const ser = (o: unknown) => JSON.parse(JSON.stringify(o, (_k, v) => (typeof v === "bigint" ? v.toString() : v)));

export function buildVectors() {
  const out: Record<string, unknown>[] = [];
  for (const i of [1, 2]) {
    const seed = tv(`scheme1 seed ${i}`);
    const keys = recoveryReadyKeys(seed);
    const pay = senderDerive1(keys.metaAddress, tv(`scheme1 ephemeral ${i}`));
    const { pub, witness } = claim1(seed, { chainId: 1n, stealthAddress: pay.stealthAddress, ephemeralPublicKey: pay.ephemeralPublicKey, destination: DEST, claimNonce: BigInt(i - 1), withCommitment: i === 2 });
    out.push(ser({ name: `R1-${i}`, seed: hex(seed), ephemeralPrivateKey: hex(tv(`scheme1 ephemeral ${i}`)), keys: { ...keys }, public: pub, witness, expect: "ok" }));
  }
  const master = tv("scheme3 master 1");
  const k3 = keysFromMaster(master, 0);
  const g = generateStealthAddress(k3.metaAddress, { ephemeralSecretKey: tv("scheme3 esk 1"), encapsulationRandomness: tv("scheme3 m 1") });
  const c3 = claim3(master, 0, { chainId: 1n, stealthAddress: g.stealthAddress, ephemeralPubKey: hex(g.ephemeralPubKey), destination: DEST, claimNonce: 0n, withMetaHash: true });
  out.push(ser({
    name: "R3-1", master: hex(master), keygenIndex: 0, esk: hex(tv("scheme3 esk 1")), encapsulationRandomness: hex(tv("scheme3 m 1")),
    metaAddressSha256: hex(sha256(k3.metaAddress)), spendingPublicKey: hex(k3.metaAddress.slice(0, 33)), viewTag: g.viewTag,
    public: c3.pub, witness: c3.witness, expect: "ok",
  }));
  // Reject vectors: the inputs a vacuity check needs (the statement must say no to each).
  const r1 = out[0] as any, r1c = out[1] as any, r3 = out[2] as any;
  const rej: Record<string, unknown>[] = [
    { name: "R1-reject-quantum-attacker", public: r1.public, witness: { rSpend: r1.keys.pSpend, pView: r1.keys.pView }, expect: "address", why: "knows p_spend and p_view (Shor), not the preimage" },
    { name: "R1-reject-redirect", public: { ...r1.public, destination: "0x" + "ba".repeat(20) }, witness: r1.witness, expect: "message", why: "proof inputs say one destination, claim says another" },
    { name: "R1-reject-commitment", public: { ...r1c.public, commitment: "0x" + "00".repeat(32) }, witness: r1c.witness, expect: "commitment", why: "preimage does not open the published commitment" },
    { name: "R1-reject-other-ephemeral", public: { ...r1.public, ephemeralPublicKey: (out[1] as any).public.ephemeralPublicKey }, witness: r1.witness, expect: "address", why: "right seed, announcement of a different payment" },
    { name: "R1-reject-ephemeral-key", public: { ...r1.public, ephemeralPublicKey: "0x02" + "00".repeat(32) }, witness: r1.witness, expect: "ephemeral key", why: "P_e is not a point on secp256k1 (x = 0 has no point); the checker rejects it before any derivation" },
    { name: "R1-reject-p-view-range", public: r1.public, witness: { ...r1.witness, pView: "0x" + "00".repeat(32) }, expect: "p_view range", why: "p_view = 0 is not a scalar in 1..n-1; the checker rejects it before any ECDH" },
    { name: "R3-reject-scanner", public: r3.public, witness: { master: hex(tv("scheme3 not the master")), keygenIndex: 0 }, expect: "meta-address", why: "tracking key and spending_sk are not a witness; only the master is" },
    { name: "R3-reject-index", public: r3.public, witness: { ...r3.witness, keygenIndex: 1 }, expect: "meta-address", why: "same master, other keygen index" },
    { name: "R3-reject-meta", public: { ...r3.public, metaAddressHash: "0x" + "00".repeat(32) }, witness: r3.witness, expect: "meta-address", why: "keys do not match the registered meta-address" },
    { name: "R3-reject-ephemeral-key", public: { ...r3.public, ephemeralPubKey: "0x" + r3.public.ephemeralPubKey.slice(4) }, witness: r3.witness, expect: "ephemeral key", why: "ephemeralPubKey is truncated by its first byte, so it is not a 33-byte P_e followed by an ML-KEM-768 ciphertext; right master, no shared secret" },
  ];
  return { version: "pq-recover/v1", note: "Throwaway keys. Statement: SPEC.md sections 4 and 5. expect = ok or the first failing check.", vectors: [...out, ...rej] };
}

if (import.meta.url === `file://${process.argv[1]}`) console.log(JSON.stringify(buildVectors(), null, 2));
void concatBytes;
