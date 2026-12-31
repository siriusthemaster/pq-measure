// Benchmark: ML-DSA-65 (0x71) and SLH-DSA-SHA2-128s (0x72) precompile path vs EVM fallback, gas and calldata,
// for an ERC-8441 stealth account bootstrap and a gasless sweep. LOCAL anvil only, started by this script on
// 127.0.0.1 with chain id 705632405. Nothing is signed with a real key and nothing leaves the machine.
//
// What is measured (local anvil, label "local"):
//   - SLH-DSA-SHA2-128s EVM fallback: the pinned glaux verifier runtime (eip8141/geth-hegota), called through a
//     gas-metering wrapper, over N valid signatures from noble-pq, plus tampered signatures that must be rejected.
//   - Call-path gas into 0x71 and 0x72: a zero-cost stub placeholder sits at each address, so the number is the
//     call cost and argument setup only. The real precompile verification gas is NOT in this repo: it is the
//     --g-mldsa / --g-slh parameter and stays null ("not measured yet") unless you pass one.
//   - ML-DSA-65 EVM fallback: no verifier is vendored here, so verify gas stays null ("not measured yet").
// Calldata and state gas are arithmetic on the real byte counts of the generated keys and signatures (PAPER rules,
// sources in pq-bench-model.ts). Frame constants come from the devnet report C-001.
//
// Usage: node --import tsx measure/scripts/pq-precompile-bench.ts [--n 4] [--g-mldsa G] [--g-slh G] [--out file.json]
// Author: Sirius (@siriusthemaster). Research code, no independent review.
import { spawn, execFileSync } from 'node:child_process';
import { readFileSync, writeFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { ml_dsa65 } from 'noble-pq/ml-dsa.js';
import { slh_dsa_sha2_128s } from 'noble-pq/slh-dsa.js';
import {
  SIZES, MSG_BYTES, RULES, C001, countBytes, calldataGas, sweepCost, bootstrapCost, breakEvenPrecompileGas, summarize,
  type Scheme, type PathInputs,
} from './pq-bench-model.ts';

const args = process.argv.slice(2);
const opt = (k: string) => { const i = args.indexOf(k); return i >= 0 ? args[i + 1] : undefined; };
const N = Number(opt('--n') ?? 4);
const gParam: Record<Scheme, number | null> = {
  'ML-DSA-65': opt('--g-mldsa') === undefined ? null : Number(opt('--g-mldsa')),
  'SLH-DSA-SHA2-128s': opt('--g-slh') === undefined ? null : Number(opt('--g-slh')),
};
const outFile = opt('--out');
const PORT = Number(process.env.PQ_BENCH_PORT ?? 8618);
const RPC = `http://127.0.0.1:${PORT}`;
const CHAIN_ID = 705632405; // hegota-devnet-0 id, used as a label only; the chain is a fresh local anvil
const root = new URL('../../', import.meta.url);

const hex = (b: Uint8Array) => '0x' + Buffer.from(b).toString('hex');
const unhex = (h: string) => new Uint8Array(Buffer.from(h.replace(/^0x/, ''), 'hex'));
const sha512 = (s: string) => new Uint8Array(createHash('sha512').update(s).digest());
const sha256 = (s: string) => new Uint8Array(createHash('sha256').update(s).digest());
const cat = (...xs: Uint8Array[]) => { const o = new Uint8Array(xs.reduce((a, x) => a + x.length, 0)); let p = 0; for (const x of xs) { o.set(x, p); p += x.length; } return o; };

async function rpc(method: string, params: unknown[]) {
  const r = await fetch(RPC, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }) });
  const j: any = await r.json();
  if (j.error) throw new Error(`${method}: ${j.error.message}`);
  return j.result;
}

// Hand assembled runtime. Copies calldata, calls TARGET with it (STATICCALL), returns two words:
// word0 = gas consumed from just before the argument setup to just after the call returns, word1 = success flag.
function meterWrapper(target: string): string {
  const t = target.replace(/^0x/, '').toLowerCase().padStart(40, '0');
  // CALLDATASIZE PUSH0 PUSH0 CALLDATACOPY | GAS | PUSH0 PUSH0 CALLDATASIZE PUSH0 PUSH20 t GAS STATICCALL | GAS
  // SWAP1 PUSH1 0x20 MSTORE | SWAP1 SUB PUSH0 MSTORE | PUSH1 0x40 PUSH0 RETURN
  return '0x' + '365f5f37' + '5a' + '5f5f365f73' + t + '5a' + 'fa' + '5a' + '90' + '602052' + '90' + '03' + '5f52' + '60405ff3';
}
// Stub placeholder for a precompile: returns 32 bytes with value 1 and charges nothing beyond its own opcodes.
const STUB = '0x' + '6001' + '5f52' + '6020' + '5ff3';

const ADDR = {
  verifier: '0x0000000000000000000000000000000000005151',
  p71: '0x0000000000000000000000000000000000000071',
  p72: '0x0000000000000000000000000000000000000072',
  wEvm: '0x000000000000000000000000000000000000ab01',
  w71: '0x000000000000000000000000000000000000ab71',
  w72: '0x000000000000000000000000000000000000ab72',
};

async function meter(wrapper: string, data: Uint8Array, warm?: string) {
  const call: any = { to: wrapper, data: hex(data), gas: '0xF42400' };
  if (warm) call.accessList = [{ address: warm, storageKeys: [] }];
  const out: string = await rpc('eth_call', [call, 'latest']);
  const b = unhex(out);
  const w = (i: number) => BigInt('0x' + Buffer.from(b.slice(32 * i, 32 * i + 32)).toString('hex'));
  return { gas: Number(w(0)), ok: w(1) === 1n };
}

// ---- deterministic corpus ----
const slhKeys = slh_dsa_sha2_128s.keygen(sha512('ephemeral pq-measure C-218 slh key0').slice(0, 48));
const mlKeys = ml_dsa65.keygen(sha512('ephemeral pq-measure C-218 mldsa key0').slice(0, 32));
const msgs = Array.from({ length: N }, (_, i) => sha256(`ephemeral pq-measure C-218 message${i}`));
const noRand = { extraEntropy: false as const };
const slhSigs = msgs.map((m) => slh_dsa_sha2_128s.sign(m, slhKeys.secretKey, noRand));
const mlSigs = msgs.map((m) => ml_dsa65.sign(m, mlKeys.secretKey, noRand));
msgs.forEach((m, i) => {
  if (!slh_dsa_sha2_128s.verify(slhSigs[i], m, slhKeys.publicKey)) throw new Error('noble SLH self-check failed');
  if (!ml_dsa65.verify(mlSigs[i], m, mlKeys.publicKey)) throw new Error('noble ML-DSA self-check failed');
});
if (slhKeys.publicKey.length !== SIZES['SLH-DSA-SHA2-128s'].pk || slhSigs[0].length !== SIZES['SLH-DSA-SHA2-128s'].sig) throw new Error('SLH size mismatch');
if (mlKeys.publicKey.length !== SIZES['ML-DSA-65'].pk || mlSigs[0].length !== SIZES['ML-DSA-65'].sig) throw new Error('ML-DSA size mismatch');

// ---- fixture ----
const runtimeHex = readFileSync(new URL('eip8141/geth-hegota/SlhProofVerifier8141.runtime.hex', root), 'utf8').trim();
const runtimeSha = createHash('sha256').update(readFileSync(new URL('eip8141/geth-hegota/SlhProofVerifier8141.runtime.hex', root))).digest('hex');
if (runtimeSha !== '4b73387f339cbef02706e73ebeafc22f2d2c3c664d19f82e5bf18f6414dbfa7c') throw new Error('verifier runtime hash differs from the pin in eip8141/README.md');

const anvil = spawn('anvil', ['--port', String(PORT), '--host', '127.0.0.1', '--chain-id', String(CHAIN_ID), '--silent'], { stdio: 'ignore' });
const stop = () => { try { anvil.kill(); } catch { /* already gone */ } };
process.on('exit', stop);
try {
  for (let i = 0; i < 100; i++) { try { await rpc('eth_chainId', []); break; } catch { await new Promise((r) => setTimeout(r, 200)); } }
  if (Number(await rpc('eth_chainId', [])) !== CHAIN_ID) throw new Error('unexpected chain id');
  const set = (a: string, c: string) => rpc('anvil_setCode', [a, c]);
  await set(ADDR.verifier, runtimeHex);
  await set(ADDR.p71, STUB);
  await set(ADDR.p72, STUB);
  await set(ADDR.wEvm, meterWrapper(ADDR.verifier));
  await set(ADDR.w71, meterWrapper(ADDR.p71));
  await set(ADDR.w72, meterWrapper(ADDR.p72));

  // Input format for all paths: key || msg || signature (the EIP-8141 proof frame shape used in eip8141/README.md).
  // The Hooke precompile ABI is not in this repo; this shape is an assumption and is labeled as such in the output.
  const slhIn = (i: number, sig = slhSigs[i]) => cat(slhKeys.publicKey, msgs[i], sig);
  const mlIn = (i: number) => cat(mlKeys.publicKey, msgs[i], mlSigs[i]);

  // EVM fallback, SLH-DSA-SHA2-128s: cold (as a contract verifier is charged at frame entry) and warm.
  const evmCold: number[] = [], evmWarm: number[] = [];
  for (let i = 0; i < N; i++) {
    const c = await meter(ADDR.wEvm, slhIn(i));
    const w = await meter(ADDR.wEvm, slhIn(i), ADDR.verifier);
    if (!c.ok || !w.ok) throw new Error(`EVM verifier rejected valid signature ${i}`);
    evmCold.push(c.gas); evmWarm.push(w.gas);
  }
  const tampered: { case: string; rejected: boolean; gas: number }[] = [];
  for (const [name, mut] of [['sig bit flip first byte', (s: Uint8Array) => { const t = s.slice(); t[0] ^= 1; return t; }], ['sig bit flip last byte', (s: Uint8Array) => { const t = s.slice(); t[t.length - 1] ^= 1; return t; }]] as const) {
    const r = await meter(ADDR.wEvm, slhIn(0, mut(slhSigs[0])));
    tampered.push({ case: name, rejected: !r.ok, gas: r.gas });
  }
  const shortSig = await meter(ADDR.wEvm, cat(slhKeys.publicKey, msgs[0], slhSigs[0].slice(1)));
  tampered.push({ case: 'signature one byte short', rejected: !shortSig.ok, gas: shortSig.gas });
  if (tampered.some((t) => !t.rejected)) throw new Error('EVM verifier accepted a tampered input');

  // Precompile call path with zero-cost stubs, warm as every precompile address is under EIP-2929.
  const callMl = await meter(ADDR.w71, mlIn(0), ADDR.p71);
  const callSlh = await meter(ADDR.w72, slhIn(0), ADDR.p72);
  const callMlAgain = await meter(ADDR.w71, mlIn(1), ADDR.p71);
  if (!callMl.ok || !callSlh.ok) throw new Error('stub call failed');

  const cd = {
    'ML-DSA-65': { pk: countBytes(mlKeys.publicKey), msg: countBytes(msgs[0]), sig: countBytes(mlSigs[0]) },
    'SLH-DSA-SHA2-128s': { pk: countBytes(slhKeys.publicKey), msg: countBytes(msgs[0]), sig: countBytes(slhSigs[0]) },
  };
  const evmSlhExecCold = summarize(evmCold);
  const evmSlhExecWarm = summarize(evmWarm);

  // The wrapper delta for the EVM path is call cost plus verifier execution. Split it with the stub call-path overhead
  // of the same argument size: the verifier part is delta minus the stub delta for that scheme, plus nothing else.
  const slhCallWarm = callSlh.gas; // stub, warm, includes the 100 gas warm access charge and argument setup
  const evmVerifyExec = evmWarm.map((g) => g - slhCallWarm);

  const schemes: Scheme[] = ['ML-DSA-65', 'SLH-DSA-SHA2-128s'];
  const precompile = (s: Scheme): PathInputs => ({ scheme: s, verifyExec: gParam[s], callPath: s === 'ML-DSA-65' ? callMl.gas : callSlh.gas });
  const evm = (s: Scheme): PathInputs => s === 'SLH-DSA-SHA2-128s'
    ? { scheme: s, verifyExec: Math.round(summarize(evmVerifyExec).median), callPath: callSlh.gas + (evmCold[0] - evmWarm[0]) }
    : { scheme: s, verifyExec: null, callPath: null };

  const paths: any[] = [];
  for (const s of schemes) {
    for (const [name, inp] of [['precompile', precompile(s)], ['evm_fallback', evm(s)]] as const) {
      paths.push({
        scheme: s, path: name,
        verifyExecGas: inp.verifyExec, callPathGas: inp.callPath,
        bootstrap: bootstrapCost(inp, cd[s]),
        sweepPkInCode: sweepCost(inp, cd[s], false),
        sweepPkInCalldata: sweepCost(inp, cd[s], true),
      });
    }
  }
  const breakEven: any = {};
  for (const s of schemes) breakEven[s] = breakEvenPrecompileGas(evm(s), s === 'ML-DSA-65' ? callMl.gas : callSlh.gas);

  const sh = (cmd: string[]) => execFileSync(cmd[0], cmd.slice(1), { encoding: 'utf8' }).trim();
  const result = {
    task: 'C-218',
    author: 'Sirius (@siriusthemaster)',
    labels: {
      measured_local: 'gas read from eth_call through a metering wrapper on a local anvil, label LOCAL',
      paper: 'calldata, state gas and frame constants are arithmetic on named rules, label PAPER',
      devnet_sourced: 'deploy and user_op execution read from reports/claude-c/C-001.md, label devnet',
      null_value: 'null means not measured yet',
    },
    fixture: {
      anvil: sh(['anvil', '--version']).split('\n')[0],
      node: process.version,
      noblePostQuantum: JSON.parse(readFileSync(new URL('node_modules/noble-pq/package.json', root), 'utf8')).version,
      chainIdLabel: CHAIN_ID,
      hegotaRules: 'not available in anvil; EIP-7976 calldata floor, EIP-8037 state gas and EIP-8038 cold entry are applied as arithmetic, not executed',
      evmVerifier: { source: 'eip8141/geth-hegota/SlhProofVerifier8141.runtime.hex', sha256: runtimeSha },
      precompileStubs: 'zero-cost placeholders at 0x71 and 0x72; they measure call path only, not verification',
      inputFormat: 'key || msg || signature (assumed; the Hooke precompile ABI is not in this repo)',
    },
    corpus: {
      seeds: 'sha512("ephemeral pq-measure C-218 {slh|mldsa} key0"), messages sha256("ephemeral pq-measure C-218 message{i}")',
      signing: 'deterministic (extraEntropy false), every signature checked with noble-pq verify first',
      n: N,
      sizes: SIZES,
      byteCounts: cd,
    },
    rules: { ...RULES, C001 },
    calldataGas: Object.fromEntries(schemes.map((s) => {
      const all = countBytes(cat(...(s === 'ML-DSA-65' ? [mlKeys.publicKey, msgs[0], mlSigs[0]] : [slhKeys.publicKey, msgs[0], slhSigs[0]])));
      return [s, { keyMsgSigBytes: all.bytes, ...calldataGas(all) }];
    })),
    measured: {
      evmFallbackSlhDsa128s: {
        wrapperGasCold: evmSlhExecCold, wrapperGasWarm: evmSlhExecWarm,
        verifyExecDerived: summarize(evmVerifyExec),
        derivation: 'wrapper gas (warm) minus the warm stub call path of the same input; the metered window excludes calldata and the transaction base',
        perSignatureWarm: evmWarm,
        rejected: tampered,
      },
      precompileCallPathStub: { 'ML-DSA-65 (0x71)': callMl.gas, 'SLH-DSA-SHA2-128s (0x72)': callSlh.gas, mlDsaSecondMessage: callMlAgain.gas },
      evmFallbackMlDsa65: null,
    },
    precompileVerifyGasParameter: gParam,
    paths,
    breakEvenPrecompileVerifyGas: breakEven,
    notes: [
      'pathDependentTotal = verify exec + call path + EIP-7976 calldata floor (+ pk state gas at bootstrap). It excludes the path independent frame work listed next to it and the transaction base.',
      'Calldata gas is identical on both paths because both take the same key || msg || signature input. Only verify exec and call path differ.',
      'A precompile total is null until a verification gas value is passed with --g-mldsa or --g-slh. The break-even field gives the largest value at which the precompile is not worse than the EVM fallback.',
    ],
  };
  const text = JSON.stringify(result, null, 2) + '\n';
  if (outFile) writeFileSync(outFile, text); else process.stdout.write(text);
} finally {
  stop();
}
