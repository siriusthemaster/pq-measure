/**
 * Reference checker for the quantum recovery statement of ERC-5564 stealth addresses.
 * This is the relation a zkVM guest (or a Lean-verified circuit) would prove in zero knowledge.
 * It is plain TypeScript, not a prover. See SPEC.md.
 *
 *   R1 (scheme 1, secp256k1):   witness (r_spend, p_view)   public (chainId, A, P_e, dest, claimNonce, [C])
 *   R3 (scheme 3, ERC-8441):    witness (master, keygenIndex) public (chainId, A, epk||ct, dest, claimNonce, [H(meta)])
 */
import { secp256k1 } from "@noble/curves/secp256k1";
import { hkdf } from "@noble/hashes/hkdf";
import { sha256 } from "@noble/hashes/sha256";
import { keccak_256 } from "@noble/hashes/sha3";
import { bytesToHex, concatBytes, hexToBytes, utf8ToBytes } from "@noble/hashes/utils";

// scheme 1 primitives from @ephmoney/stealth-receive 0.3.0 (same derivation the wallet uses)
import { encodeMetaAddress, deriveStealthAddress } from "../vendor/stealth-receive/index.ts";
import { hashSharedSecret, pointFromHex, sharedSecretCompressed, publicKeyToAddress } from "../vendor/stealth-receive/meta.ts";
// scheme 3 primitives from the ERC-8441 Kohaku package
import { deriveKeygenSeed, SCHEME_NAME } from "../vendor/kohaku-stealth/derive.ts";
import { generateKeys } from "../vendor/kohaku-stealth/keys.ts";
import { createScanner, sharedSecretOf } from "../vendor/kohaku-stealth/scanner.ts";
import { deriveStealthKey } from "../vendor/kohaku-stealth/stealth.ts";
import { decodeMetaAddress } from "../vendor/kohaku-stealth/meta.ts";

export const DS = {
  spendPreimage: "ephemeral/pq-recover/v1/spend-preimage",
  viewPreimage: "ephemeral/pq-recover/v1/view-preimage",
  spendKey: "ephemeral/pq-recover/v1/spend-key",
  viewKey: "ephemeral/pq-recover/v1/view-key",
  commit: "ephemeral/pq-recover/v1/commit",
  claim: "ephemeral/pq-recover/v1/claim",
} as const;

const N = secp256k1.CURVE.n;
export const hex = (b: Uint8Array) => "0x" + bytesToHex(b);
export const unhex = (h: string) => hexToBytes(h.replace(/^0x/, ""));
/** unhex for untrusted checker inputs: null instead of a throw on malformed hex. */
const tryUnhex = (h: string): Uint8Array | null => {
  try { return unhex(h); } catch { return null; }
};
const u256 = (v: bigint) => unhex(v.toString(16).padStart(64, "0"));
const addr20 = (a: string) => {
  const b = unhex(a);
  if (b.length !== 20) throw new Error("address must be 20 bytes");
  return b;
};
const lower = (a: string) => a.toLowerCase();
/** Checks for untrusted public inputs: a hex string of exactly n bytes, and an integer in 0..2^256-1. */
const isHexBytes = (h: unknown, n: number): h is string => {
  if (typeof h !== "string") return false;
  const b = tryUnhex(h);
  return b !== null && b.length === n;
};
const isU256 = (v: unknown): v is bigint => typeof v === "bigint" && v >= 0n && v < 1n << 256n;
/** Case-insensitive equality with an untrusted field; false if the field is not a string. */
const sameHex = (computed: string, given: unknown) => typeof given === "string" && lower(computed) === lower(given);

/** Hash to a nonzero scalar below n. Fails with probability about 2^-128; then the wallet bumps its index. */
function hashToScalar(ds: string, x: Uint8Array): bigint {
  const v = BigInt(hex(sha256(concatBytes(utf8ToBytes(ds), x))));
  if (v === 0n || v >= N) throw new Error("hash outside 1..n-1");
  return v;
}
const scalarHex = (v: bigint) => "0x" + v.toString(16).padStart(64, "0");

// ---------------- scheme 1: recovery-ready key derivation ----------------

export type RecoveryReadyKeys = {
  rSpend: string; // spend preimage. The PQ secret. Never leaves the wallet.
  pSpend: string;
  pView: string;
  PSpend: string;
  PView: string;
  metaAddress: string;
  commitment: string; // C = SHA-256(DS_commit || r_spend), optional to publish before Q-day
};

/**
 * Scheme 1 keys whose spend key is a hash of a preimage: p_spend = SHA-256(DS || r_spend) mod n,
 * r_spend = HKDF-SHA256(seed, info DS). Plain ERC-5564 scheme 1 on chain; nothing changes for senders.
 */
export function recoveryReadyKeys(seed: Uint8Array): RecoveryReadyKeys {
  if (seed.length !== 32) throw new Error("seed must be 32 bytes");
  const rSpend = hkdf(sha256, seed, undefined, utf8ToBytes(DS.spendPreimage), 32);
  const rView = hkdf(sha256, seed, undefined, utf8ToBytes(DS.viewPreimage), 32);
  const pSpend = hashToScalar(DS.spendKey, rSpend);
  const pView = hashToScalar(DS.viewKey, rView);
  const PSpend = hex(secp256k1.getPublicKey(unhex(scalarHex(pSpend)), true));
  const PView = hex(secp256k1.getPublicKey(unhex(scalarHex(pView)), true));
  return {
    rSpend: hex(rSpend), pSpend: scalarHex(pSpend), pView: scalarHex(pView), PSpend, PView,
    metaAddress: encodeMetaAddress(PSpend, PView),
    commitment: hex(sha256(concatBytes(utf8ToBytes(DS.commit), rSpend))),
  };
}

/** What the proof is about: move the funds of `stealthAddress` to `destination` on `chainId`, once. */
export function claimMessage(p: { chainId: bigint; stealthAddress: string; destination: string; claimNonce: bigint; schemeId: 1 | 3 }): string {
  return hex(keccak_256(concatBytes(utf8ToBytes(DS.claim), u256(BigInt(p.schemeId)), u256(p.chainId), addr20(p.stealthAddress), addr20(p.destination), u256(p.claimNonce))));
}

export type Public1 = {
  schemeId: 1;
  chainId: bigint;
  stealthAddress: string;
  ephemeralPublicKey: string; // 33 bytes, from the Announcement log
  destination: string;
  claimNonce: bigint;
  commitment?: string; // if the owner published C before Q-day
  message: string;
};
export type Witness1 = { rSpend: string; pView: string };
export type Verdict = { ok: true } | { ok: false; reason: string };

/** Every reason checkR1 and checkR3 can return, in the order the checks run. */
export const CLAIM_REASONS = ["scheme id", "destination", "chain id", "claim nonce", "message"] as const;
export const R1_REASONS = ["r_spend length", "commitment", "p_spend range", "p_view range", "ephemeral key", "k = 0", "address", ...CLAIM_REASONS] as const;
export const R3_REASONS = ["master length", "keygen", "meta-address", "ephemeral key", "offset", "address", ...CLAIM_REASONS] as const;

/**
 * Last step of R1 and R3: the claim message. The fields that go into it are checked first, so a
 * malformed destination, chainId or claimNonce gets a verdict instead of a throw from claimMessage.
 */
function checkClaim(pub: Public1 | Public3, schemeId: 1 | 3): Verdict {
  if (pub.schemeId !== schemeId) return { ok: false, reason: "scheme id" };
  if (!isHexBytes(pub.destination, 20)) return { ok: false, reason: "destination" };
  if (!isU256(pub.chainId)) return { ok: false, reason: "chain id" };
  if (!isU256(pub.claimNonce)) return { ok: false, reason: "claim nonce" };
  if (!sameHex(claimMessage(pub), pub.message)) return { ok: false, reason: "message" };
  return { ok: true };
}

/** R1. Every step is fixed size: 2 SHA-256, 1 keccak (ECDH hash), 1 ECDH, 1 scalar mult, 1 keccak (address), 1 keccak (message). */
export function checkR1(pub: Public1, w: Witness1): Verdict {
  // A null or undefined argument reads as an object with every field missing, as a number, string or
  // array argument already does, so the verdict is the first check that fails (SPEC.md section 5.1).
  pub = pub ?? ({} as Public1);
  w = w ?? ({} as Witness1);
  const r = tryUnhex(w.rSpend);
  if (r === null || r.length !== 32) return { ok: false, reason: "r_spend length" };
  if (pub.commitment !== undefined && !sameHex(hex(sha256(concatBytes(utf8ToBytes(DS.commit), r))), pub.commitment)) return { ok: false, reason: "commitment" };
  let pSpend: bigint;
  try { pSpend = hashToScalar(DS.spendKey, r); } catch { return { ok: false, reason: "p_spend range" }; }
  // Malformed inputs get a verdict, not a throw (as R3 does): p_view must be a scalar in 1..n-1,
  // P_e a valid 33-byte compressed point (SPEC.md section 4).
  const pv = tryUnhex(w.pView);
  if (pv === null || pv.length !== 32) return { ok: false, reason: "p_view range" };
  const pViewInt = BigInt(hex(pv));
  if (pViewInt === 0n || pViewInt >= N) return { ok: false, reason: "p_view range" };
  const pe = tryUnhex(pub.ephemeralPublicKey);
  if (pe === null || pe.length !== 33) return { ok: false, reason: "ephemeral key" };
  let Pe: ReturnType<typeof pointFromHex>;
  try { Pe = pointFromHex(hex(pe)); } catch { return { ok: false, reason: "ephemeral key" }; }
  const sh = hashSharedSecret(sharedSecretCompressed(pv, Pe));
  const k = (pSpend + BigInt(hex(sh))) % N;
  if (k === 0n) return { ok: false, reason: "k = 0" };
  const A = publicKeyToAddress(secp256k1.ProjectivePoint.BASE.multiply(k));
  if (!sameHex(A, pub.stealthAddress)) return { ok: false, reason: "address" };
  return checkClaim(pub, 1);
}

/** Wallet side: build public inputs and witness for R1 from the seed and the announcement. */
export function claim1(seed: Uint8Array, a: { chainId: bigint; stealthAddress: string; ephemeralPublicKey: string; destination: string; claimNonce: bigint; withCommitment?: boolean }): { pub: Public1; witness: Witness1 } {
  const keys = recoveryReadyKeys(seed);
  const pub: Public1 = {
    schemeId: 1, chainId: a.chainId, stealthAddress: a.stealthAddress, ephemeralPublicKey: a.ephemeralPublicKey,
    destination: a.destination, claimNonce: a.claimNonce, message: "",
    ...(a.withCommitment ? { commitment: keys.commitment } : {}),
  };
  pub.message = claimMessage(pub);
  return { pub, witness: { rSpend: keys.rSpend, pView: keys.pView } };
}

export { deriveStealthAddress as senderDerive1 };

// ---------------- scheme 3: ERC-8441 hybrid ----------------

export type Public3 = {
  schemeId: 3;
  chainId: bigint;
  stealthAddress: string;
  ephemeralPubKey: string; // epk(33) || ct(1088), from the Announcement log
  destination: string;
  claimNonce: bigint;
  metaAddressHash?: string; // SHA-256 of the registered 1250-byte meta-address, optional
  message: string;
};
export type Witness3 = { master: string; keygenIndex: number };

export function keysFromMaster(master: Uint8Array, keygenIndex: number) {
  return generateKeys(deriveKeygenSeed(master, 3, SCHEME_NAME, keygenIndex, 128));
}

/**
 * R3. The witness is the 32-byte master, not the spending key or the tracking key: a quantum
 * attacker can compute spending_sk from spending_pk, and a scanning service holds the tracking key,
 * so neither alone (nor both together) may count as ownership. Only the HKDF preimage does.
 * Cost: HKDF-SHA256 (5 blocks), ML-KEM-768 KeyGen + Decaps, 1 ECDH, SHA3-256 over 2.4 KB, 1 scalar mult, keccak.
 */
export function checkR3(pub: Public3, w: Witness3): Verdict {
  pub = pub ?? ({} as Public3); // as in checkR1: a missing argument has every field missing
  w = w ?? ({} as Witness3);
  const master = tryUnhex(w.master);
  if (master === null || master.length !== 32) return { ok: false, reason: "master length" };
  // keygenIndex is a u64 in the spec; here it must be a JS number that is a safe integer >= 0. Without
  // this, BigInt() inside the keygen-seed derivation reads [], "0", "", false or 0n as index 0.
  if (!Number.isSafeInteger(w.keygenIndex) || w.keygenIndex < 0) return { ok: false, reason: "keygen" };
  let k;
  try {
    k = keysFromMaster(master, w.keygenIndex);
  } catch {
    return { ok: false, reason: "keygen" };
  }
  if (pub.metaAddressHash !== undefined && !sameHex(hex(sha256(k.metaAddress)), pub.metaAddressHash)) return { ok: false, reason: "meta-address" };
  const meta = decodeMetaAddress(k.metaAddress);
  const epk = tryUnhex(pub.ephemeralPubKey);
  if (epk === null) return { ok: false, reason: "ephemeral key" };
  const ss = sharedSecretOf(createScanner(k.trackingKey, meta.spendingPublicKey), epk);
  if (ss === null) return { ok: false, reason: "ephemeral key" };
  const sk = deriveStealthKey(k.masterKey, ss);
  if (sk === null) return { ok: false, reason: "offset" };
  const A = publicKeyToAddress(secp256k1.ProjectivePoint.fromPrivateKey(sk));
  if (!sameHex(A, pub.stealthAddress)) return { ok: false, reason: "address" };
  return checkClaim(pub, 3);
}

export function claim3(master: Uint8Array, keygenIndex: number, a: { chainId: bigint; stealthAddress: string; ephemeralPubKey: string; destination: string; claimNonce: bigint; withMetaHash?: boolean }): { pub: Public3; witness: Witness3 } {
  const keys = keysFromMaster(master, keygenIndex);
  const pub: Public3 = {
    schemeId: 3, chainId: a.chainId, stealthAddress: a.stealthAddress, ephemeralPubKey: a.ephemeralPubKey,
    destination: a.destination, claimNonce: a.claimNonce, message: "",
    ...(a.withMetaHash ? { metaAddressHash: hex(sha256(keys.metaAddress)) } : {}),
  };
  pub.message = claimMessage(pub);
  return { pub, witness: { master: hex(master), keygenIndex } };
}
