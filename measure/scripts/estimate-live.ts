// Read-only cross-check on the live mainnet RPC: eth_estimateGas for registerKeys(3, meta) and
// announce(3, ...) from a random address with no balance. Nothing is signed or sent.
import { randomBytes } from 'node:crypto';
import { createPublicClient, http, type Hex } from 'viem';
import { ANNOUNCER, REGISTRY, deriveKeys, encodeAnnounce, encodeRegisterKeys, generateStealthAddress, nativeTransferMetadata } from '../vendor/stealth/index.ts';
const pub = createPublicClient({ transport: http(process.env.MAINNET_RPC ?? 'https://ethereum-rpc.publicnode.com') });
const from = ('0x' + randomBytes(20).toString('hex')) as Hex;
const k = deriveKeys(new Uint8Array(randomBytes(32)));
const g = generateStealthAddress(k.metaAddress);
const reg = await pub.estimateGas({ account: from, to: REGISTRY as Hex, data: encodeRegisterKeys(k.metaAddress, 3) });
const ann = await pub.estimateGas({ account: from, to: ANNOUNCER as Hex, data: encodeAnnounce({ schemeId: 3, stealthAddress: g.stealthAddress, ephemeralPubKey: g.ephemeralPubKey, metadata: nativeTransferMetadata(g.viewTag, 10n ** 15n) }) });
// A funded mainnet account is used only as the `from` of a read-only estimate, so the call has a balance. Nothing is sent.
const fresh = await pub.estimateGas({ account: '0xF977814e90dA44bFA03b6295A0616a897441aceC', to: ('0x' + randomBytes(20).toString('hex')) as Hex, value: 10n ** 15n });
const b = await pub.getBlock();
console.log(JSON.stringify({ block: Number(b.number), timestamp: Number(b.timestamp), baseFeeGwei: Number(b.baseFeePerGas) / 1e9, estimate: { registerKeys_scheme3: Number(reg), announce_scheme3_native_metadata: Number(ann), transfer_to_fresh_address: Number(fresh) }, note: 'eth_estimateGas includes a small search margin; gasUsed is what the fork measures' }, null, 2));
