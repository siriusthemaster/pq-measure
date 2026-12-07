import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  cycleTotal,
  eip7976SignatureFloorGas,
  LEANSPHINCS_F_CALLDATA_FLOOR_GAS,
  LEANSPHINCS_F_SIGNATURE_BYTES,
  LEANSPHINCS_GAS_SOURCE,
  LEANSPHINCS_LAYERED_CALLDATA_FLOOR_GAS,
  LEANSPHINCS_LAYERED_SIGNATURE_BYTES,
  MEASURED_GLAMSTERDAM as m,
  MEASURED_PRAGUE,
  paymentTotal,
} from './leansphincs-estimates.mjs';

describe('leanSPHINCS spend gas estimates (qu0b, ethereum/pm#2328)', () => {
  it('pins the source comment and the two sizes and floors it states', () => {
    assert.equal(
      LEANSPHINCS_GAS_SOURCE,
      'https://github.com/ethereum/pm/issues/2328#issuecomment-7478586327',
    );
    assert.equal(LEANSPHINCS_F_SIGNATURE_BYTES, 4660);
    assert.equal(LEANSPHINCS_LAYERED_SIGNATURE_BYTES, 7740);
    assert.equal(LEANSPHINCS_F_CALLDATA_FLOOR_GAS, 322_000);
    assert.equal(LEANSPHINCS_LAYERED_CALLDATA_FLOOR_GAS, 520_000);
  });

  it('the EIP-7976 intrinsic-plus-rate check sits next to the rounded citations', () => {
    assert.equal(eip7976SignatureFloorGas(4660), 319_240);
    assert.equal(eip7976SignatureFloorGas(7740), 516_360);
    assert.equal(LEANSPHINCS_F_CALLDATA_FLOOR_GAS - 319_240, 2_760);
    assert.equal(LEANSPHINCS_LAYERED_CALLDATA_FLOOR_GAS - 516_360, 3_640);
  });

  it('does not treat 5.7 kB as the source signature size', () => {
    assert.notEqual(LEANSPHINCS_F_SIGNATURE_BYTES, 5684);
    assert.notEqual(LEANSPHINCS_LAYERED_SIGNATURE_BYTES, 5684);
  });

  it('keeps measured receipts unchanged', () => {
    assert.equal(paymentTotal(m.announceScheme3WithMetadata, m.firstFundFresh, m.ecdsaSweepExisting), m.perPaymentEcdsa);
    assert.equal(m.perPaymentEcdsa, 330_968);
    assert.equal(
      paymentTotal(MEASURED_PRAGUE.announceScheme3ViewTagOnly, MEASURED_PRAGUE.fundOrSweep, MEASURED_PRAGUE.fundOrSweep),
      MEASURED_PRAGUE.perPayment,
    );
  });

  it('recomputes Glamsterdam payment and four-step totals with the cited floors', () => {
    assert.equal(paymentTotal(m.announceScheme3WithMetadata, m.firstFundFresh, LEANSPHINCS_F_CALLDATA_FLOOR_GAS), 631_968);
    assert.equal(paymentTotal(m.announceScheme3WithMetadata, m.firstFundFresh, LEANSPHINCS_LAYERED_CALLDATA_FLOOR_GAS), 829_968);
    assert.equal(paymentTotal(m.announceScheme3ViewTagOnly, m.firstFundFresh, LEANSPHINCS_F_CALLDATA_FLOOR_GAS), 629_920);
    assert.equal(cycleTotal(m.registerScheme3, m.announceScheme3WithMetadata, m.firstFundFresh, m.ecdsaSweepExisting), 4_894_537);
    assert.equal(cycleTotal(m.registerScheme3, m.announceScheme3WithMetadata, m.firstFundFresh, LEANSPHINCS_F_CALLDATA_FLOOR_GAS), 5_195_537);
    assert.equal(cycleTotal(m.registerScheme3, m.announceScheme3WithMetadata, m.firstFundFresh, LEANSPHINCS_LAYERED_CALLDATA_FLOOR_GAS), 5_393_537);
  });

  it('the cited spend floor already exceeds the measured 204,600 new-account cost', () => {
    assert.ok(LEANSPHINCS_F_CALLDATA_FLOOR_GAS > m.firstFundFresh);
    assert.ok(LEANSPHINCS_LAYERED_CALLDATA_FLOOR_GAS > m.firstFundFresh);
  });
});
