import { REGISTRY, SCHEME_ID } from "./constants.js";
import { encodeMetaOf } from "./announce.js";
import { isHexBytes, strip0x } from "./hex.js";
import { parseMetaAddress } from "./meta.js";

/** eth_call params for ERC-6538 stealthMetaAddressOf(registrant, schemeId). */
export function metaOfCall(address: string, schemeId = SCHEME_ID): { to: string; data: string } {
  if (!isHexBytes(address, 20)) throw new Error("bad address");
  return { to: REGISTRY, data: encodeMetaOf(address, schemeId) };
}

/**
 * Decode the return data of stealthMetaAddressOf (ABI `bytes`). Returns the 66-byte scheme-1 meta-address
 * (0x + 132 hex), or null when nothing is registered or the bytes are not two valid compressed keys.
 */
export function decodeMetaOf(returnData: string): string | null {
  const d = strip0x(returnData || "");
  if (d.length < 128) return null;
  try {
    const off = Number(BigInt("0x" + d.slice(0, 64)));
    const len = Number(BigInt("0x" + d.slice(off * 2, off * 2 + 64)));
    if (len === 0) return null;
    const body = d.slice(off * 2 + 64, off * 2 + 64 + len * 2);
    if (body.length !== len * 2) return null;
    return parseMetaAddress(body).metaAddress;
  } catch {
    return null;
  }
}

/**
 * Look a recipient up in the ERC-6538 registry with any `eth_call` function (EIP-1193 provider, viem, a fetch wrapper).
 * Accepts an address (registry lookup) or a meta-address / st:eth: URI (returned as is). null = no meta-address.
 */
export async function resolveMetaAddress(
  input: string,
  ethCall: (tx: { to: string; data: string }) => Promise<string>,
  schemeId = SCHEME_ID,
): Promise<string | null> {
  const v = String(input || "").trim();
  if (/^(st:eth:)?(0x)?[0-9a-fA-F]{132}$/i.test(v)) return parseMetaAddress(v).metaAddress;
  if (!isHexBytes(v, 20)) throw new Error("expected an address or a meta-address");
  return decodeMetaOf(await ethCall(metaOfCall(v, schemeId)));
}
