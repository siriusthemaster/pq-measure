/**
 * Stealth spend gas at a 3x block gas limit. Reads the recorded samples (samples/*.json, 4 Dec 2026) and
 * prints, for each step of a stealth payment and spend, the gas, the share of one block at the current
 * limit and at 3x, and how many fit in one block. No RPC, no keys.
 *
 * Assumptions (stated in README and in the output):
 * - Per-transaction gas does not change with the block gas limit. EIP-8037 fixes CPSB = 1530 (tuned for a
 *   150M reference limit) and EIP-7825 caps execution gas per transaction at 2^24 independently of the limit.
 * - Under EIP-8037 execution gas and state gas are metered in two dimensions, each capped by the block gas
 *   limit, so "per block" is the lower of the two counts.
 * - The current limit is passed in (default 59,941,408, mainnet block 26,642,117 on 16 Dec 2026).
 */
import { readFileSync } from 'node:fs';

const CPSB = 1530;
const NEW_ACCOUNT_STATE = 120 * CPSB; // 183,600

const limit = Number(process.argv[2] ?? 59_941_408);
const L3 = limit * 3;
const here = (p: string) => new URL('../samples/' + p, import.meta.url);
const mainnet = JSON.parse(readFileSync(here('sample-fork-mainnet.json'), 'utf8'));
const glam = JSON.parse(readFileSync(here('sample-local-sepolia-rules.json'), 'utf8'));
const deleg = readFileSync(here('sample-delegation.jsonl'), 'utf8').trim().split('\n').map((l) => JSON.parse(l));

type Row = { step: string; rules: string; gas: number; state: number };
const rows: Row[] = [
  { step: 'pay a fresh stealth EOA', rules: 'mainnet today', gas: mainnet.payment.pay_fresh_stealth_eoa, state: 0 },
  { step: 'pay a fresh stealth EOA', rules: 'Glamsterdam (EIP-8037)', gas: glam.payment.pay_fresh_stealth_eoa, state: NEW_ACCOUNT_STATE },
  { step: 'announce, scheme 1', rules: 'mainnet today', gas: mainnet.announce.scheme1_tag_only.gas, state: 0 },
  { step: 'announce, scheme 1', rules: 'Glamsterdam (EIP-8037)', gas: glam.announce.scheme1_tag_only.gas, state: 0 },
  { step: 'announce, scheme 3 (ERC-8441)', rules: 'mainnet today', gas: mainnet.announce.scheme3_tag_only.gas, state: 0 },
  { step: 'announce, scheme 3 (ERC-8441)', rules: 'Glamsterdam (EIP-8037)', gas: glam.announce.scheme3_tag_only.gas, state: 0 },
  { step: 'self-sponsored 7702 delegation', rules: 'mainnet today', gas: deleg[0].self_sponsored_7702_delegation, state: 0 },
  { step: 'self-sponsored 7702 delegation', rules: 'Glamsterdam (EIP-8037)', gas: deleg[1].self_sponsored_7702_delegation, state: 0 },
  { step: 'sweep to an existing account', rules: 'mainnet today', gas: mainnet.payment.sweep_to_existing, state: 0 },
  { step: 'sweep to an existing account', rules: 'Glamsterdam (EIP-8037)', gas: glam.payment.sweep_to_existing, state: 0 },
];

const perBlock = (r: Row, lim: number) => {
  const exec = r.gas - r.state;
  return Math.min(exec > 0 ? Math.floor(lim / exec) : Infinity, r.state > 0 ? Math.floor(lim / r.state) : Infinity);
};
const pct = (g: number, lim: number) => Math.round((g / lim) * 1e5) / 1e3;

const out = {
  version: 'gas-limit-3x/v1',
  currentLimit: limit,
  threeX: L3,
  assumptions: [
    'per-transaction gas is unchanged by the block gas limit (EIP-8037 CPSB = 1530 is a constant; EIP-7825 caps execution gas per tx at 2^24)',
    'EIP-8037 meters execution gas and state gas separately, each capped by the block gas limit; per block = lower of the two counts',
    'state part of a fresh stealth EOA payment = 120 x CPSB = 183,600 (rest is execution gas)',
    'samples recorded 4 Dec 2026 (mainnet fork block 26,557,484 and a Sepolia-rules chain)',
  ],
  rows: rows.map((r) => ({
    ...r,
    shareOfBlockPct: pct(r.gas, limit),
    shareOfBlockPct3x: pct(r.gas, L3),
    perBlock: perBlock(r, limit),
    perBlock3x: perBlock(r, L3),
  })),
  bundles: (() => {
    const g = (s: string, rules: string) => rows.find((r) => r.step === s && r.rules === rules)!;
    const mk = (name: string, parts: Row[]) => {
      const gas = parts.reduce((a, p) => a + p.gas, 0);
      return { name, gas, shareOfBlockPct: pct(gas, limit), shareOfBlockPct3x: pct(gas, L3) };
    };
    const G = 'Glamsterdam (EIP-8037)';
    return [
      mk('scheme 3 payment, Glamsterdam: pay fresh + announce', [g('pay a fresh stealth EOA', G), g('announce, scheme 3 (ERC-8441)', G)]),
      mk('scheme 3 full cycle, Glamsterdam: pay fresh + announce + 7702 delegation + sweep', [g('pay a fresh stealth EOA', G), g('announce, scheme 3 (ERC-8441)', G), g('self-sponsored 7702 delegation', G), g('sweep to an existing account', G)]),
      mk('scheme 1 payment, Glamsterdam: pay fresh + announce', [g('pay a fresh stealth EOA', G), g('announce, scheme 1', G)]),
    ];
  })(),
};
console.log(JSON.stringify(out, null, 2));
