// Independent ERC-5564 scheme 1 derivation with @noble/curves and @noble/hashes,
// same public seeds as sweepdemo/main.go. Prints one JSON line per variant.
// Usage: NOBLE_NODE_MODULES=/path/to/node_modules node derive_noble.mjs [index]
const nm = process.env.NOBLE_NODE_MODULES;
if (!nm) throw new Error("set NOBLE_NODE_MODULES");
const { secp256k1 } = await import(`${nm}/@noble/curves/secp256k1.js`);
const { keccak_256 } = await import(`${nm}/@noble/hashes/sha3.js`);
const { sha256 } = await import(`${nm}/@noble/hashes/sha2.js`);
const { bytesToHex, utf8ToBytes } = await import(`${nm}/@noble/hashes/utils.js`);
const N = secp256k1.CURVE.n;
const prefix = "pq-measure C-126 stealth-sendall-demo ";
const scalar = (name) => BigInt("0x" + bytesToHex(sha256(utf8ToBytes(prefix + name)))) % N;
const b32 = (x) => x.toString(16).padStart(64, "0");
const addr = (pubUncompressed) => "0x" + bytesToHex(keccak_256(pubUncompressed.slice(1)).slice(12));
const index = Number(process.argv[2] ?? 0);
const spend = scalar("spend"), view = scalar("view");
const Pspend = secp256k1.ProjectivePoint.BASE.multiply(spend);
const Pview = secp256k1.ProjectivePoint.BASE.multiply(view);
for (const v of ["v1", "v2", "v3"]) {
  const eph = scalar(`ephemeral ${v} ${index}`);
  const shared = secp256k1.getSharedSecret(b32(eph), Pview.toRawBytes(true), true);
  const sh = keccak_256(shared);
  const Pst = Pspend.add(secp256k1.ProjectivePoint.BASE.multiply(BigInt("0x" + bytesToHex(sh)) % N));
  const pst = (spend + BigInt("0x" + bytesToHex(sh))) % N;
  const a1 = addr(Pst.toRawBytes(false));
  const a2 = addr(secp256k1.getPublicKey(b32(pst), false));
  console.log(JSON.stringify({ variant: v, index, P_ephemeral: "0x" + bytesToHex(secp256k1.getPublicKey(b32(eph), true)),
    shared_hash: "0x" + bytesToHex(sh), view_tag: "0x" + bytesToHex(sh.slice(0, 1)), stealth_address: a1, key_matches: a1 === a2 }));
}
