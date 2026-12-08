/**
 * 0.3.0: move funds out of a one-time stealth address that holds no ETH.
 *
 * Two paths, both signed only by the recovered one-time key (`spendPrivateKey` from a scan hit):
 *  1. ERC-2612 permit sweep (any chain, no fork features): the key signs a permit to the
 *     PermitSweeper contract plus a PermitSweep intent that fixes destination and fee. A relayer
 *     submits and pays gas. Works only for tokens that implement ERC-2612.
 *  2. EIP-7702 sweep (Pectra and later): the key signs a 7702 authorization delegating its EOA to
 *     StealthSweep7702, plus an EIP-712 Sweep. A sponsor sends one type-4 tx that sets the code and
 *     calls sweep(); any ERC-20s and ETH go to `to`, the sponsor is paid `fee` from the funds.
 *
 * Neither path hides the link between the stealth address and `to` from the chain. See SWEEP_LIMITS.
 */
import { secp256k1 } from "@noble/curves/secp256k1";
import { checksumAddress, concat, keccak256, pad32, parseHex, selector, strip0x, toHex } from "./hex.js";
import { publicKeyToAddress } from "./meta.js";

export const SWEEP_LIMITS =
  "A sweep links the stealth address to its destination on chain. The sponsor or relayer sees the stealth address, the destination, the amount and your IP, " +
  "and can refuse or delay. Sweeping right after the payment lands links them by timing. Sweep to a shielded pool deposit, not your public main address, " +
  "wait a random delay, and do not sweep several stealth addresses in one tx or to the same destination back to back. " +
  "The ECDSA signatures reveal the one-time public key, which matters once secp256k1 is broken (see pq_recover/SPEC.md).";

const enc = new TextEncoder();
const N = secp256k1.CURVE.n;
const word = (v: bigint | number) => pad32(BigInt(v).toString(16));
const addrWord = (a: string) => pad32(strip0x(checksumAddress(a)).toLowerCase());
const boolWord = (b: boolean) => word(b ? 1 : 0);
const h = (s: string) => toHex(keccak256(enc.encode(s)));

export type Signature = { v: number; yParity: 0 | 1; r: string; s: string; serialized: string };

/** Sign a 32-byte digest (no prefix), low-s, with the recovery bit. */
export function signDigest(privateKey: string, digest: string | Uint8Array): Signature {
  const d = typeof digest === "string" ? parseHex(digest) : digest;
  if (d.length !== 32) throw new Error("digest must be 32 bytes");
  const sig = secp256k1.sign(d, parseHex(privateKey), { lowS: true });
  const r = "0x" + word(sig.r), s = "0x" + word(sig.s);
  const yParity = sig.recovery as 0 | 1;
  return { v: 27 + yParity, yParity, r, s, serialized: r + s.slice(2) + (27 + yParity).toString(16) };
}

export function addressOfPrivateKey(privateKey: string): string {
  return publicKeyToAddress(secp256k1.ProjectivePoint.fromPrivateKey(parseHex(privateKey)));
}

// ---------- EIP-712 ----------

export type Domain = { name: string; version: string; chainId: bigint | number; verifyingContract: string };
const DOMAIN_TYPEHASH = h("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");

export function domainSeparator(d: Domain): string {
  return toHex(keccak256(DOMAIN_TYPEHASH + h(d.name).slice(2) + h(d.version).slice(2) + word(d.chainId) + addrWord(d.verifyingContract)));
}

function typedDigest(domain: Domain, structHash: string): string {
  return toHex(keccak256(concat(parseHex("0x1901"), parseHex(domainSeparator(domain)), parseHex(structHash))));
}

// ---------- 1. ERC-2612 permit sweep ----------

export const PERMIT_TYPEHASH = h("Permit(address owner,address spender,uint256 value,uint256 nonce,uint256 deadline)");
export const PERMIT_SWEEP_TYPEHASH = h(
  "PermitSweep(address token,address owner,address to,uint256 value,uint256 fee,address feeRecipient,uint256 deadline)",
);

export type PermitInput = {
  token: { name: string; version?: string; address: string };
  chainId: bigint | number;
  owner: string;
  spender: string;
  value: bigint;
  nonce: bigint;
  deadline: bigint;
};

export function permitDigest(p: PermitInput): string {
  const struct = toHex(keccak256(PERMIT_TYPEHASH + addrWord(p.owner) + addrWord(p.spender) + word(p.value) + word(p.nonce) + word(p.deadline)));
  return typedDigest({ name: p.token.name, version: p.token.version ?? "1", chainId: p.chainId, verifyingContract: p.token.address }, struct);
}

/** ERC-2612 permit signed by the one-time stealth key. Checks that the key owns `owner`. */
export function signPermit(stealthPrivateKey: string, p: PermitInput): Signature {
  if (addressOfPrivateKey(stealthPrivateKey) !== checksumAddress(p.owner)) throw new Error("key does not own the permit owner");
  return signDigest(stealthPrivateKey, permitDigest(p));
}

export type PermitSweep = {
  token: string;
  owner: string;
  to: string;
  value: bigint;
  fee: bigint;
  feeRecipient: string; // 0x0 = whoever submits
  deadline: bigint;
};

export function permitSweepDigest(p: PermitSweep, sweeper: string, chainId: bigint | number): string {
  const struct = toHex(
    keccak256(
      PERMIT_SWEEP_TYPEHASH + addrWord(p.token) + addrWord(p.owner) + addrWord(p.to) + word(p.value) + word(p.fee) + addrWord(p.feeRecipient) + word(p.deadline),
    ),
  );
  return typedDigest({ name: "EphemeralPermitSweeper", version: "1", chainId, verifyingContract: sweeper }, struct);
}

export const SEL_SWEEP_WITH_PERMIT = selector(
  "sweepWithPermit((address,address,address,uint256,uint256,address,uint256),uint8,bytes32,bytes32,bytes)",
);
export const SEL_PERMIT = selector("permit(address,address,uint256,uint256,uint8,bytes32,bytes32)");
export const SEL_TRANSFER_FROM = selector("transferFrom(address,address,uint256)");

function bytesTail(hex: string): string {
  const b = strip0x(hex);
  return word(b.length / 2) + b.padEnd(Math.ceil(b.length / 64) * 64, "0");
}

/**
 * Everything a relayer needs for the bound permit sweep: one call to PermitSweeper.
 * The relayer cannot change `to`, the amount or the fee without breaking the intent signature.
 */
export function buildPermitSweep(input: {
  stealthPrivateKey: string;
  sweeper: string;
  chainId: bigint | number;
  token: { name: string; version?: string; address: string };
  permitNonce: bigint;
  to: string;
  value: bigint;
  fee?: bigint;
  feeRecipient?: string;
  deadline: bigint;
}): { tx: { to: string; data: string; value: "0x0" }; sweep: PermitSweep; permitSig: Signature; sweepSig: Signature; limits: string } {
  const owner = addressOfPrivateKey(input.stealthPrivateKey);
  const fee = input.fee ?? 0n;
  if (fee > input.value) throw new Error("fee above value");
  const permitSig = signPermit(input.stealthPrivateKey, {
    token: input.token, chainId: input.chainId, owner, spender: input.sweeper, value: input.value, nonce: input.permitNonce, deadline: input.deadline,
  });
  const sweep: PermitSweep = {
    token: checksumAddress(input.token.address), owner, to: checksumAddress(input.to), value: input.value, fee,
    feeRecipient: checksumAddress(input.feeRecipient ?? "0x" + "0".repeat(40)), deadline: input.deadline,
  };
  const sweepSig = signDigest(input.stealthPrivateKey, permitSweepDigest(sweep, input.sweeper, input.chainId));
  const head =
    addrWord(sweep.token) + addrWord(sweep.owner) + addrWord(sweep.to) + word(sweep.value) + word(sweep.fee) + addrWord(sweep.feeRecipient) + word(sweep.deadline) +
    word(permitSig.v) + strip0x(permitSig.r) + strip0x(permitSig.s) + word(11 * 32);
  const data = SEL_SWEEP_WITH_PERMIT + head + bytesTail(sweepSig.serialized);
  return { tx: { to: checksumAddress(input.sweeper), data, value: "0x0" }, sweep, permitSig, sweepSig, limits: SWEEP_LIMITS };
}

/**
 * Trusted-relayer variant with no helper contract: permit the relayer, who then calls transferFrom.
 * The relayer chooses where the tokens go. Use only with your own relayer.
 */
export function buildTrustedRelayerPermit(input: {
  stealthPrivateKey: string;
  chainId: bigint | number;
  token: { name: string; version?: string; address: string };
  permitNonce: bigint;
  relayer: string;
  to: string;
  value: bigint;
  deadline: bigint;
}): { calls: { to: string; data: string }[]; permitSig: Signature } {
  const owner = addressOfPrivateKey(input.stealthPrivateKey);
  const permitSig = signPermit(input.stealthPrivateKey, {
    token: input.token, chainId: input.chainId, owner, spender: input.relayer, value: input.value, nonce: input.permitNonce, deadline: input.deadline,
  });
  const t = checksumAddress(input.token.address);
  return {
    permitSig,
    calls: [
      { to: t, data: SEL_PERMIT + addrWord(owner) + addrWord(input.relayer) + word(input.value) + word(input.deadline) + word(permitSig.v) + strip0x(permitSig.r) + strip0x(permitSig.s) },
      { to: t, data: SEL_TRANSFER_FROM + addrWord(owner) + addrWord(input.to) + word(input.value) },
    ],
  };
}

// ---------- 2. EIP-7702 sweep ----------

/** Minimal RLP for byte strings and lists. */
export function rlp(item: Uint8Array | Uint8Array[]): Uint8Array {
  const len = (n: number, off: number) => {
    if (n < 56) return Uint8Array.of(off + n);
    const b = parseHex((n.toString(16).length % 2 ? "0" : "") + n.toString(16));
    return concat(Uint8Array.of(off + 55 + b.length), b);
  };
  if (Array.isArray(item)) {
    const body = concat(...item.map((x) => rlp(x)));
    return concat(len(body.length, 0xc0), body);
  }
  if (item.length === 1 && item[0]! < 0x80) return item;
  return concat(len(item.length, 0x80), item);
}

/** Big-endian minimal bytes of an unsigned integer, as RLP wants (0 -> empty). */
export function intBytes(v: bigint | number): Uint8Array {
  const x = BigInt(v);
  if (x === 0n) return new Uint8Array();
  const hx = x.toString(16);
  return parseHex(hx.length % 2 ? "0" + hx : hx);
}

/** EIP-7702: keccak256(0x05 || rlp([chain_id, address, nonce])). chainId 0 = valid on any chain (avoid). */
export function authorizationDigest(a: { chainId: bigint | number; address: string; nonce: bigint | number }): string {
  const payload = rlp([intBytes(a.chainId), parseHex(checksumAddress(a.address)), intBytes(a.nonce)]);
  return toHex(keccak256(concat(Uint8Array.of(0x05), payload)));
}

export type SignedAuthorization = { chainId: string; address: string; nonce: string; yParity: string; r: string; s: string };

/**
 * The one-time key delegates its EOA to `delegate`. `nonce` is the stealth EOA's current account
 * nonce (0 for an address that never sent a tx). The sponsor, not the stealth EOA, sends the tx.
 */
export function signAuthorization(stealthPrivateKey: string, a: { chainId: bigint | number; delegate: string; nonce: bigint | number }): SignedAuthorization {
  if (BigInt(a.chainId) === 0n) throw new Error("refusing a chain-agnostic (chainId 0) authorization");
  const sig = signDigest(stealthPrivateKey, authorizationDigest({ chainId: a.chainId, address: a.delegate, nonce: a.nonce }));
  const q = (x: bigint | number) => "0x" + BigInt(x).toString(16);
  return { chainId: q(a.chainId), address: checksumAddress(a.delegate), nonce: q(a.nonce), yParity: q(sig.yParity), r: q(BigInt(sig.r)), s: q(BigInt(sig.s)) };
}

/** Recover the authority (signer) of a signed authorization. */
export function authorizationSigner(a: SignedAuthorization): string {
  const d = parseHex(authorizationDigest({ chainId: BigInt(a.chainId), address: a.address, nonce: BigInt(a.nonce) }));
  const sig = new secp256k1.Signature(BigInt(a.r), BigInt(a.s)).addRecoveryBit(Number(BigInt(a.yParity)));
  return publicKeyToAddress(sig.recoverPublicKey(d));
}

export type Sweep7702 = {
  to: string;
  tokens: string[];
  sweepEth: boolean;
  feeToken: string; // 0x0 = ETH
  fee: bigint;
  feeRecipient: string; // 0x0 = whoever submits
  nonce: bigint; // StealthSweep7702.sweepNonce() at the stealth address, 0 the first time
  deadline: bigint;
};

export const SWEEP7702_TYPEHASH = h(
  "Sweep(address to,address[] tokens,bool sweepEth,address feeToken,uint256 fee,address feeRecipient,uint256 nonce,uint256 deadline)",
);
export const SEL_SWEEP7702 = selector("sweep((address,address[],bool,address,uint256,address,uint256,uint256),bytes)");

/** The EIP-712 domain's verifyingContract is the stealth EOA itself (code runs in its context). */
export function sweep7702Digest(s: Sweep7702, stealthAddress: string, chainId: bigint | number): string {
  const tokensHash = toHex(keccak256("0x" + s.tokens.map(addrWord).join("")));
  const struct = toHex(
    keccak256(
      SWEEP7702_TYPEHASH + addrWord(s.to) + strip0x(tokensHash) + boolWord(s.sweepEth) + addrWord(s.feeToken) + word(s.fee) + addrWord(s.feeRecipient) + word(s.nonce) + word(s.deadline),
    ),
  );
  return typedDigest({ name: "EphemeralStealthSweep", version: "1", chainId, verifyingContract: stealthAddress }, struct);
}

export function encodeSweep7702Call(s: Sweep7702, sig: string): string {
  const tuple =
    addrWord(s.to) + word(8 * 32) + boolWord(s.sweepEth) + addrWord(s.feeToken) + word(s.fee) + addrWord(s.feeRecipient) + word(s.nonce) + word(s.deadline) +
    word(s.tokens.length) + s.tokens.map(addrWord).join("");
  const tupleLen = tuple.length / 2;
  return SEL_SWEEP7702 + word(64) + word(64 + tupleLen) + tuple + bytesTail(sig);
}

/**
 * One call builds the sponsor's type-4 transaction request: the stealth EOA is both the
 * authority and the `to`; `data` calls sweep() on it. Hand `{ to, data, authorizationList }` to
 * any sponsor (eth_sendTransaction on a 7702-capable node, or a bundler). The sponsor pays gas.
 */
export function buildSponsoredSweep(input: {
  stealthPrivateKey: string;
  delegate: string; // StealthSweep7702 deployment
  chainId: bigint | number;
  accountNonce: bigint | number; // stealth EOA's tx nonce, usually 0
  sweep: Omit<Sweep7702, "nonce" | "feeToken" | "feeRecipient" | "tokens" | "sweepEth" | "fee"> & Partial<Sweep7702>;
}): { tx: { to: string; data: string; value: "0x0"; authorizationList: SignedAuthorization[] }; sweep: Sweep7702; sweepSig: Signature; stealthAddress: string; limits: string } {
  const stealthAddress = addressOfPrivateKey(input.stealthPrivateKey);
  const zero = "0x" + "0".repeat(40);
  const sweep: Sweep7702 = {
    to: checksumAddress(input.sweep.to),
    tokens: (input.sweep.tokens ?? []).map(checksumAddress),
    sweepEth: input.sweep.sweepEth ?? false,
    feeToken: checksumAddress(input.sweep.feeToken ?? zero),
    fee: input.sweep.fee ?? 0n,
    feeRecipient: checksumAddress(input.sweep.feeRecipient ?? zero),
    nonce: input.sweep.nonce ?? 0n,
    deadline: input.sweep.deadline,
  };
  const authorization = signAuthorization(input.stealthPrivateKey, { chainId: input.chainId, delegate: input.delegate, nonce: input.accountNonce });
  const sweepSig = signDigest(input.stealthPrivateKey, sweep7702Digest(sweep, stealthAddress, input.chainId));
  return {
    tx: { to: stealthAddress, data: encodeSweep7702Call(sweep, sweepSig.serialized), value: "0x0", authorizationList: [authorization] },
    sweep, sweepSig, stealthAddress, limits: SWEEP_LIMITS,
  };
}

/** EIP-7702 delegation indicator: code at a delegated EOA is 0xef0100 || delegate. */
export function delegationOf(code: string): string | null {
  const c = strip0x(code).toLowerCase();
  return c.length === 46 && c.startsWith("ef0100") ? checksumAddress("0x" + c.slice(6)) : null;
}

export { N as SECP256K1_N };
