import * as slh from '@noble/post-quantum/slh-dsa.js';
import { readFileSync } from 'node:fs';

// The same checks as verify.mjs across the full twelve parameter set FIPS 205 matrix, against the
// complete NIST ACVP corpus fetched by fetch_nist.sh. The pure and internal interfaces are the
// paths a transaction verifier uses; the external pre hash interface is left to the README note.
const hex = h => h && h.length ? Uint8Array.from(h.match(/../g).map(b => parseInt(b, 16))) : new Uint8Array(0);
const up = u => Buffer.from(u).toString('hex').toUpperCase();
const A = ps => slh[ps.toLowerCase().replace('slh-dsa-', 'slh_dsa_').replace(/-/g, '_')];
const load = n => JSON.parse(readFileSync(new URL(`./nist/${n}.json`, import.meta.url)));
let kg = 0, kgF = 0, sv = 0, svF = 0, sg = 0, sgF = 0;

for (const g of load('keyGen').testGroups) for (const t of g.tests) {
  const kp = A(g.parameterSet).keygen(new Uint8Array([...hex(t.skSeed), ...hex(t.skPrf), ...hex(t.pkSeed)]));
  (up(kp.publicKey) === t.pk.toUpperCase() && up(kp.secretKey) === t.sk.toUpperCase()) ? kg++ : kgF++;
}
for (const g of load('sigVer').testGroups) {
  if (g.signatureInterface === 'external' && g.preHash !== 'pure') continue;
  for (const t of g.tests) {
    let r;
    try {
      r = g.signatureInterface === 'internal'
        ? A(g.parameterSet).internal.verify(hex(t.signature), hex(t.message), hex(t.pk))
        : A(g.parameterSet).verify(hex(t.signature), hex(t.message), hex(t.pk), { context: hex(t.context) });
    } catch (e) { r = false; }
    r === t.testPassed ? sv++ : svF++;
  }
}
for (const g of load('sigGen').testGroups) {
  if (g.deterministic !== true) continue;
  if (!(g.signatureInterface === 'internal' || (g.signatureInterface === 'external' && g.preHash === 'pure'))) continue;
  for (const t of g.tests) {
    const sig = g.signatureInterface === 'internal'
      ? A(g.parameterSet).internal.sign(hex(t.message), hex(t.sk), { extraEntropy: false })
      : A(g.parameterSet).sign(hex(t.message), hex(t.sk), { context: hex(t.context), extraEntropy: false });
    up(sig) === t.signature.toUpperCase() ? sg++ : sgF++;
  }
}
console.log(`keyGen pk and sk byte match     ${kg} passed ${kgF} failed`);
console.log(`sigVer accept and reject        ${sv} passed ${svF} failed`);
console.log(`sigGen deterministic byte match ${sg} passed ${sgF} failed`);
process.exit(kgF + svF + sgF ? 1 : 0);
