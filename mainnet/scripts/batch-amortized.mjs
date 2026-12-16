// Batch-amortized (N=128, shared batch) row for the stealth spend notes.
// Reads the recorded mainnet receipt, tx summary and call trace of the submitBatch tx
// 0x7cd00245...0a32 (block 26,640,928) and recomputes the per-signature figure.
// Offline: it only reads files in ../data. Nothing is signed or sent.
import { readFileSync } from "node:fs";

const dir = new URL("../data/", import.meta.url);
const receipt = JSON.parse(readFileSync(new URL("batch-n128-0x7cd00245-receipt.json", dir)));
const tx = JSON.parse(readFileSync(new URL("batch-n128-0x7cd00245-tx.json", dir)));
const trace = JSON.parse(readFileSync(new URL("batch-n128-0x7cd00245-calltrace.json", dir)));

export const N = 128;
export const ML_KEM_CIPHERTEXT_BYTES = 1088;
export const CALLDATA_FLOOR_PER_BYTE = 64; // EIP-7976

export function compute() {
  const gasUsed = Number(BigInt(receipt.gasUsed));
  const verifyProof = trace.calls[0];
  const verifyProofGas = Number(BigInt(verifyProof.gasUsed));
  const exact = gasUsed / N;
  return {
    txHash: receipt.transactionHash,
    block: Number(BigInt(receipt.blockNumber)),
    status: Number(BigInt(receipt.status)),
    opCount: tx.headerOpCount,
    gasUsed,
    verifyProofGas,
    signedRlpBytes: tx.signedRlpBytes,
    perSigExact: exact,
    perSigRounded: Math.round(exact),
    perSigCeil: Math.ceil(exact),
    mlKemCiphertextFloorGas: ML_KEM_CIPHERTEXT_BYTES * CALLDATA_FLOOR_PER_BYTE,
    verifyProofSelector: verifyProof.selector,
    accountCallsInTrace: countNonStatic(trace),
  };
}

function countNonStatic(c) {
  let n = 0;
  for (const x of c.calls ?? []) n += (x.type === "STATICCALL" ? 0 : 1) + countNonStatic(x);
  return n;
}

if (import.meta.url === "file://" + process.argv[1]) {
  console.log(JSON.stringify(compute(), null, 2));
}
