// Pure arithmetic for the ML-DSA-65 (0x71) and SLH-DSA-SHA2-128s (0x72) precompile vs EVM fallback benchmark.
// No I/O, no randomness. Every constant names its source. Used by pq-precompile-bench.ts and test/pq-bench-model.test.ts.
// Author: Sirius (@siriusthemaster). Research code, no independent review.

// FIPS 204 Table 2 (ML-DSA-65) and FIPS 205 Table 2 (SLH-DSA-SHA2-128s) sizes in bytes.
export const SIZES = {
  'ML-DSA-65': { pk: 1952, sig: 3309 },
  'SLH-DSA-SHA2-128s': { pk: 32, sig: 7856 },
} as const;
export type Scheme = keyof typeof SIZES;
export const MSG_BYTES = 32;

// Gas rules. Sources: eip8141/calldata/calldata.py (EIP-7623, EIP-7976), measure/README.md (EIP-8037 CPSB),
// eip8141/README.md hegota-devnet-0 section (EIP-8038 cold entry 3,000).
export const RULES = {
  stdZero: 4,
  stdNonzero: 16,
  floorPerByte7976: 64,
  cpsb: 1530,
  newAccountStateGas: 120 * 1530,
  coldContractEntry: 3000,
} as const;

// Devnet measured constants read from reports/claude-c/C-001.md (hegota-devnet-0, 16 Dec 2026, account runtime 226 bytes).
export const C001 = {
  accountRuntimeBytes: 226,
  deployFrameExec: 15310,
  userOpExec: 12295,
} as const;

export interface ByteCount { bytes: number; zero: number; nonzero: number }

export function countBytes(b: Uint8Array): ByteCount {
  let zero = 0;
  for (const x of b) if (x === 0) zero++;
  return { bytes: b.length, zero, nonzero: b.length - zero };
}

export function addCounts(...cs: ByteCount[]): ByteCount {
  return cs.reduce((a, c) => ({ bytes: a.bytes + c.bytes, zero: a.zero + c.zero, nonzero: a.nonzero + c.nonzero }), { bytes: 0, zero: 0, nonzero: 0 });
}

/** Calldata gas under the standard rate (4 per zero byte, 16 per nonzero byte) and the EIP-7976 floor (64 per byte). */
export function calldataGas(c: ByteCount) {
  return { std: RULES.stdZero * c.zero + RULES.stdNonzero * c.nonzero, floor7976: RULES.floorPerByte7976 * c.bytes };
}

/** State gas for storing `bytes` of code (EIP-8037, CPSB per byte, as in the C-001 devnet runs). */
export const codeStateGas = (bytes: number) => bytes * RULES.cpsb;

export interface PathInputs {
  scheme: Scheme;
  /** Verification execution gas in the verifier, excluding calldata. null means not measured yet. */
  verifyExec: number | null;
  /** Gas of the call into the verifier from the account: call cost plus argument setup, measured on the local fixture. */
  callPath: number | null;
}

/**
 * Gasless sweep: one verify frame plus the user_op frame. pkInCalldata false means the account holds the key in
 * its code and the frame data carries msg and signature only.
 */
export function sweepCost(inp: PathInputs, cd: { msg: ByteCount; sig: ByteCount; pk: ByteCount }, pkInCalldata: boolean) {
  const data = pkInCalldata ? addCounts(cd.pk, cd.msg, cd.sig) : addCounts(cd.msg, cd.sig);
  const g = calldataGas(data);
  const dep = inp.verifyExec === null || inp.callPath === null ? null : inp.verifyExec + inp.callPath;
  return {
    pkInCalldata,
    calldataBytes: data.bytes,
    calldataGasStd: g.std,
    calldataGasFloor7976: g.floor7976,
    verifyAndCall: dep,
    pathDependentTotal: dep === null ? null : dep + g.floor7976,
    pathIndependentExec: C001.userOpExec,
  };
}

/**
 * Account bootstrap (first spend, output already holds ETH): deploy frame, with the PQ public key stored in the
 * account code, then one verify frame for the first signature.
 */
export function bootstrapCost(inp: PathInputs, cd: { msg: ByteCount; sig: ByteCount; pk: ByteCount }) {
  const pkBytes = SIZES[inp.scheme].pk;
  const deployData = addCounts(cd.pk); // initcode payload that carries the key; the 226-byte account code itself is path independent
  const verifyData = addCounts(cd.msg, cd.sig);
  const gDeploy = calldataGas(deployData);
  const gVerify = calldataGas(verifyData);
  const state = codeStateGas(pkBytes);
  const dep = inp.verifyExec === null || inp.callPath === null ? null : inp.verifyExec + inp.callPath;
  return {
    pkStateGas: state,
    deployCalldataBytes: deployData.bytes,
    verifyCalldataBytes: verifyData.bytes,
    calldataGasStd: gDeploy.std + gVerify.std,
    calldataGasFloor7976: gDeploy.floor7976 + gVerify.floor7976,
    verifyAndCall: dep,
    pathDependentTotal: dep === null ? null : dep + gDeploy.floor7976 + gVerify.floor7976 + state,
    pathIndependentExec: C001.deployFrameExec,
    pathIndependentState: codeStateGas(C001.accountRuntimeBytes),
  };
}

/**
 * Largest precompile verification gas at which the precompile path is not more expensive than the EVM fallback.
 * Calldata and state gas are identical on both paths, so only the verify exec and the call path differ.
 * null when the EVM fallback is not measured.
 */
export function breakEvenPrecompileGas(evm: PathInputs, precompileCallPath: number): number | null {
  if (evm.verifyExec === null || evm.callPath === null) return null;
  return evm.verifyExec + evm.callPath - precompileCallPath;
}

export const median = (xs: number[]) => {
  const s = [...xs].sort((a, b) => a - b);
  const m = s.length >> 1;
  return s.length % 2 ? s[m] : (s[m - 1] + s[m]) / 2;
};
export const summarize = (xs: number[]) => ({ n: xs.length, min: Math.min(...xs), median: median(xs), max: Math.max(...xs) });
