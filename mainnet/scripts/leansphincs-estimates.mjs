/**
 * LeanSPHINCS spend gas estimates for the ERC-8441 / pq-measure notes.
 *
 * Estimates only. This file never talks to a keystore, an RPC, or a network.
 * Measured receipts stay in the published tables and in MEASURED_* below.
 *
 * Source (7 December 2026): qu0b on ethereum/pm issue 2328,
 * https://github.com/ethereum/pm/issues/2328#issuecomment-7478586327
 *
 * Quote: unaggregated, 7,740 B vs 4,660 B leanSPHINCS is ~520k vs ~322k
 * calldata floor gas. The comment does not state a 5.7 kB signature and does
 * not state a 144-bit security level.
 */

export const LEANSPHINCS_GAS_SOURCE =
  'https://github.com/ethereum/pm/issues/2328#issuecomment-7478586327';

export const LEANSPHINCS_F_SIGNATURE_BYTES = 4660;
export const LEANSPHINCS_F_CALLDATA_FLOOR_GAS = 322_000;
export const LEANSPHINCS_LAYERED_SIGNATURE_BYTES = 7740;
export const LEANSPHINCS_LAYERED_CALLDATA_FLOOR_GAS = 520_000;

export const EIP7976_GAS_PER_CALLDATA_BYTE = 64;
export const TX_INTRINSIC_GAS = 21_000;

export function eip7976SignatureFloorGas(signatureBytes) {
  return TX_INTRINSIC_GAS + EIP7976_GAS_PER_CALLDATA_BYTE * signatureBytes;
}

/** Measured Glamsterdam gasUsed (or the announce floor formula). Not estimates. */
export const MEASURED_GLAMSTERDAM = {
  announceScheme3WithMetadata: 105_368,
  announceScheme3ViewTagOnly: 103_320,
  firstFundFresh: 204_600,
  ecdsaSweepExisting: 21_000,
  perPaymentEcdsa: 330_968,
  registerScheme3: 4_563_569,
};

export const MEASURED_PRAGUE = {
  announceScheme3ViewTagOnly: 69_330,
  fundOrSweep: 21_000,
  perPayment: 111_330,
};

export function paymentTotal(announce, fund, spend) {
  return announce + fund + spend;
}

export function cycleTotal(register, announce, fund, spend) {
  return register + announce + fund + spend;
}
