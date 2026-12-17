// Least-squares fit gas = a + b * hashCalls over the GasFit.t.sol output.
// run: npx tsx measure/worst-case/glaux-gas/fit.ts cases.json forge-output.txt > gas-fit.json
import { readFileSync } from 'node:fs';

const cases: { name: string; kind: string; calls: number; ok: boolean }[] = JSON.parse(readFileSync(process.argv[2]!, 'utf8')).cases;
const gas = new Map<string, { ok: boolean; gas: number }>();
for (const l of readFileSync(process.argv[3]!, 'utf8').split('\n')) {
  const m = l.match(/GAS (\S+) ([01]) (\d+)/);
  if (m) gas.set(m[1]!, { ok: m[2] === '1', gas: +m[3]! });
}
const rows = cases.map((c) => {
  const g = gas.get(c.name);
  if (!g) throw new Error(`no gas for ${c.name}`);
  if (g.ok !== c.ok) throw new Error(`verdict differs for ${c.name}`);
  return { name: c.name, kind: c.kind, calls: c.calls, verdict: c.ok ? 'accept' : 'reject', gas: g.gas };
});
const fit = (rs: typeof rows) => {
  const n = rs.length, mx = rs.reduce((s, r) => s + r.calls, 0) / n, my = rs.reduce((s, r) => s + r.gas, 0) / n;
  let sxy = 0, sxx = 0, syy = 0;
  for (const r of rs) { sxy += (r.calls - mx) * (r.gas - my); sxx += (r.calls - mx) ** 2; syy += (r.gas - my) ** 2; }
  const b = sxy / sxx, a = my - b * mx;
  const res = rs.map((r) => r.gas - (a + b * r.calls));
  return { n, perCall: +b.toFixed(3), intercept: +a.toFixed(1), r2: +((sxy * sxy) / (sxx * syy)).toFixed(6), maxAbsResidual: +Math.max(...res.map(Math.abs)).toFixed(1) };
};
const byKind = Object.fromEntries([...new Set(rows.map((r) => r.kind))].map((k) => [k, fit(rows.filter((r) => r.kind === k))]));
console.log(JSON.stringify({ all: fit(rows), accepted: fit(rows.filter((r) => r.verdict === 'accept')), rejected: fit(rows.filter((r) => r.verdict === 'reject')), byKind, rows }, null, 1));
