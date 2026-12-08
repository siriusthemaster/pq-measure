// Gas measurement of the ERC-8441 scheme 3 flow and alternatives, against a LOCAL anvil only
// (mainnet fork or a chain with Sepolia rules). Refuses any non-local RPC. Uses throwaway keys
// funded with anvil_setBalance. No key is printed. Output: JSON on stdout.
import { readFileSync } from 'node:fs';
import { randomBytes } from 'node:crypto';
import { createPublicClient, createWalletClient, http, parseEther, bytesToHex, keccak256, encodeFunctionData, type Hex } from 'viem';
import { privateKeyToAccount, generatePrivateKey } from 'viem/accounts';
import { secp256k1 } from '@noble/curves/secp256k1.js';
import {
  ANNOUNCER, REGISTRY, ANNOUNCEMENT_TOPIC, bindScanner, decodeAnnouncementLog, decodeMetaAddress, deriveKeys,
  encodeAnnounce, encodeRegisterKeys, generateStealthAddress, nativeTransferMetadata, scanAnnouncement, spendKey,
} from '../vendor/stealth/index.ts';

const RPC = process.env.RPC_URL ?? '';
if (!/^http:\/\/(127\.0\.0\.1|localhost):\d+$/.test(RPC)) throw new Error('measure.ts only runs against a local anvil');
const pub = createPublicClient({ transport: http(RPC) });
const chainId = await pub.getChainId();
const chain = { id: chainId, name: 'local', nativeCurrency: { name: 'Ether', symbol: 'ETH', decimals: 18 }, rpcUrls: { default: { http: [RPC] } } } as const;
const REG_ABI = [{ type: 'function', name: 'registerKeys', stateMutability: 'nonpayable', inputs: [{ name: 'schemeId', type: 'uint256' }, { name: 'stealthMetaAddress', type: 'bytes' }], outputs: [] }] as const;
const art = JSON.parse(readFileSync(new URL('../contracts/artifacts/ERC6538Commitments.sol/ERC6538Commitments.json', import.meta.url), 'utf8'));

async function fresh() {
  const pk = generatePrivateKey();
  const a = privateKeyToAccount(pk);
  await pub.request({ method: 'anvil_setBalance' as any, params: [a.address, '0x8AC7230489E80000'] as any });
  return { pk, a, w: createWalletClient({ account: a, chain, transport: http(RPC) }) };
}
const zeros = (h: Hex) => { const b = Buffer.from(h.slice(2), 'hex'); let z = 0; for (const x of b) if (x === 0) z++; return { bytes: b.length, zero: z, nonzero: b.length - z }; };
async function tx(w: any, p: any) {
  const hash = await w.sendTransaction(p);
  const r = await pub.waitForTransactionReceipt({ hash });
  if (r.status !== 'success') throw new Error('reverted');
  return { gas: Number(r.gasUsed), r, cd: p.data ? zeros(p.data) : { bytes: 0, zero: 0, nonzero: 0 } };
}
const pk33 = () => secp256k1.getPublicKey(secp256k1.utils.randomSecretKey(), true);
const noZero = (n: number) => { const b = new Uint8Array(randomBytes(n)); for (let i = 0; i < n; i++) if (b[i] === 0) b[i] = 1; return b; };
function meta1NoZero() { for (;;) { const m = new Uint8Array([...pk33(), ...pk33()]); if (!m.includes(0)) return m; } }

const out: any = { chainId, block: Number(await pub.getBlockNumber()) };
const blk: any = await pub.request({ method: 'eth_getBlockByNumber', params: ['latest', false] });
out.blockHasAccessList = !!blk.blockAccessListHash;
for (const [n, a] of [['announcer', ANNOUNCER], ['registry', REGISTRY]] as const) out[n + 'CodeBytes'] = ((await pub.getCode({ address: a as Hex })) ?? '0x').length / 2 - 1;

// Registration
const R: any = {};
{ const u = await fresh(); const k = deriveKeys(new Uint8Array(randomBytes(32))); const t = await tx(u.w, { to: REGISTRY, data: encodeRegisterKeys(k.metaAddress, 3) }); R.scheme3_1250B = { gas: t.gas, calldata: t.cd };
  out._recv = { k, owner: u }; }
{ const u = await fresh(); const t = await tx(u.w, { to: REGISTRY, data: encodeRegisterKeys(meta1NoZero(), 1) }); R.scheme1_66B = { gas: t.gas, calldata: t.cd }; }
{ const u = await fresh(); const t = await tx(u.w, { to: REGISTRY, data: encodeFunctionData({ abi: REG_ABI, functionName: 'registerKeys', args: [3n, bytesToHex(noZero(32))] }) }); R.bytes32_via_registerKeys = { gas: t.gas, calldata: t.cd }; }
// Proposal: commitment contract
const dep = await fresh();
const d = await tx(dep.w, { data: art.bytecode.object as Hex });
const C = d.r.contractAddress as Hex;
R.commitments_deploy_once = { gas: d.gas, runtimeBytes: (art.deployedBytecode.object.length - 2) / 2 };
const k3 = out._recv.k;
{ const u = await fresh(); const data = encodeFunctionData({ abi: art.abi, functionName: 'commitKeys', args: [3n, bytesToHex(k3.metaAddress)] }); const t = await tx(u.w, { to: C, data }); R.commitKeys_scheme3_bytes_in_log = { gas: t.gas, calldata: t.cd };
  const got = await pub.readContract({ address: C, abi: art.abi, functionName: 'commitmentOf', args: [u.a.address, 3n] });
  const logs: any[] = await pub.request({ method: 'eth_getLogs', params: [{ address: C, fromBlock: '0x' + (out.block + 1).toString(16), toBlock: 'latest', topics: [null, '0x' + u.a.address.slice(2).toLowerCase().padStart(64, '0')] }] } as any);
  // Recover bytes from the log and check against the on-chain commitment
  const dataHex = logs[0].data as Hex; const raw = Buffer.from(dataHex.slice(2), 'hex'); const len = Number(BigInt('0x' + raw.subarray(32, 64).toString('hex'))); const meta = raw.subarray(64, 64 + len);
  R.commitKeys_roundtrip_ok = keccak256(bytesToHex(meta)) === got && Buffer.compare(meta, Buffer.from(k3.metaAddress)) === 0 && !!decodeMetaAddress(new Uint8Array(meta)); }
{ const u = await fresh(); const data = encodeFunctionData({ abi: art.abi, functionName: 'commitHash', args: [3n, keccak256(bytesToHex(k3.metaAddress))] }); const t = await tx(u.w, { to: C, data }); R.commitHash_only = { gas: t.gas, calldata: t.cd }; }
// Alternative: meta-address as contract code (SSTORE2 style), STOP byte prefix
{ const u = await fresh(); const body = Buffer.concat([Buffer.from([0x00]), Buffer.from(k3.metaAddress)]); const L = body.length;
  const init = Buffer.concat([Buffer.from([0x61, L >> 8, L & 255, 0x80, 0x60, 0x0c, 0x60, 0x00, 0x39, 0x60, 0x00, 0xf3]), body]);
  const t = await tx(u.w, { data: bytesToHex(init) }); const code = await pub.getCode({ address: t.r.contractAddress! }); R.meta_as_code_1251B = { gas: t.gas, calldata: t.cd, codeOk: code?.toLowerCase() === bytesToHex(body).toLowerCase() }; }
out.register = R;

// Announcements: real scheme 3 payload, scheme 1 with a no-zero constructed payload
const A: any = {};
const snd = await fresh();
const gen = generateStealthAddress(k3.metaAddress);
const amount = parseEther('0.001');
for (const [lbl, md] of [['scheme3_tag_only', Uint8Array.of(gen.viewTag)], ['scheme3_native_metadata', nativeTransferMetadata(gen.viewTag, amount)]] as const) {
  const t = await tx(snd.w, { to: ANNOUNCER, data: encodeAnnounce({ schemeId: 3, stealthAddress: gen.stealthAddress, ephemeralPubKey: gen.ephemeralPubKey, metadata: md }) }); A[lbl] = { gas: t.gas, calldata: t.cd, payload: gen.ephemeralPubKey.length + md.length }; }
const epk1 = (() => { for (;;) { const p = pk33(); if (!p.includes(0)) return p; } })();
const dst = ('0x' + Buffer.from(noZero(20)).toString('hex')) as Hex;
for (const [lbl, md] of [['scheme1_tag_only', Uint8Array.of(0xab)], ['scheme1_native_metadata', nativeTransferMetadata(0xab, amount)]] as const) {
  const t = await tx(snd.w, { to: ANNOUNCER, data: encodeAnnounce({ schemeId: 1, stealthAddress: dst, ephemeralPubKey: epk1, metadata: md }) }); A[lbl] = { gas: t.gas, calldata: t.cd, payload: 33 + md.length }; }
out.announce = A;

// Payment, scan, recover, sweep
const P: any = {};
P.pay_fresh_stealth_eoa = (await tx(snd.w, { to: gen.stealthAddress, value: amount })).gas;
P.pay_same_address_again = (await tx(snd.w, { to: gen.stealthAddress, value: 1n })).gas;
const all: any[] = await pub.request({ method: 'eth_getLogs', params: [{ address: ANNOUNCER, fromBlock: '0x' + (out.block + 1).toString(16), toBlock: 'latest', topics: [ANNOUNCEMENT_TOPIC] }] } as any);
const scanner = bindScanner(k3.trackingKey, decodeMetaAddress(k3.metaAddress)!);
let found: any = null; for (const l of all) { const a = decodeAnnouncementLog(l); if (!a) continue; const m = scanAnnouncement(scanner, { schemeId: Number(a.schemeId), stealthAddress: a.stealthAddress, ephemeralPubKey: a.ephemeralPubKey, metadata: a.metadata }); if (m) found = m; }
if (!found) throw new Error('scan failed');
const one = privateKeyToAccount(bytesToHex(spendKey(k3.masterKey, found)));
P.recovered_key_controls_address = one.address === gen.stealthAddress;
const w1 = createWalletClient({ account: one, chain, transport: http(RPC) });
const gp = await pub.getGasPrice(); const bal = await pub.getBalance({ address: one.address });
P.sweep_to_existing = (await tx(w1, { to: snd.a.address, value: bal - 21000n * gp * 2n, gas: 21000n, gasPrice: gp * 2n })).gas;
P.plain_transfer_existing_to_existing = (await tx(snd.w, { to: dep.a.address, value: 1n })).gas;
out.payment = P;
out.announcementsScanned = all.length;
delete out._recv;
console.log(JSON.stringify(out, null, 2));
