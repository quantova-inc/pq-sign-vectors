import { slh_dsa_sha2_128s as A } from '@noble/post-quantum/slh-dsa.js';
import { readFileSync } from 'node:fs';

// SLH-DSA-SHA2-128s against the NIST ACVP FIPS 205 vectors, checked with an independent
// implementation. keyGen matches both the public and the private key, sigVer covers the valid
// case and the six reject classes over the pure and internal interfaces, and sigGen signs with
// the deterministic optional randomizer so the signature is byte exact. Run npm install first.
const hex = h => h && h.length ? Uint8Array.from(h.match(/../g).map(b => parseInt(b, 16))) : new Uint8Array(0);
const up = u => Buffer.from(u).toString('hex').toUpperCase();
const V = JSON.parse(readFileSync(new URL('./vectors.json', import.meta.url)));
let pass = 0, fail = 0;
const F = (m) => { fail++; console.log('FAIL', m); };

for (const t of V.keyGen) {
  const kp = A.keygen(new Uint8Array([...hex(t.skSeed), ...hex(t.skPrf), ...hex(t.pkSeed)]));
  (up(kp.publicKey) === t.pk.toUpperCase() && up(kp.secretKey) === t.sk.toUpperCase()) ? pass++ : F('keyGen tc' + t.tcId);
}
for (const t of V.sigVer) {
  let r;
  try {
    r = t.signatureInterface === 'internal'
      ? A.internal.verify(hex(t.signature), hex(t.message), hex(t.pk))
      : A.verify(hex(t.signature), hex(t.message), hex(t.pk), { context: hex(t.context) });
  } catch (e) { r = false; }
  r === t.testPassed ? pass++ : F('sigVer tc' + t.tcId + ' ' + t.reason);
}
for (const t of V.sigGen) {
  const sig = t.signatureInterface === 'internal'
    ? A.internal.sign(hex(t.message), hex(t.sk), { extraEntropy: false })
    : A.sign(hex(t.message), hex(t.sk), { context: hex(t.context), extraEntropy: false });
  up(sig) === t.signature.toUpperCase() ? pass++ : F('sigGen tc' + t.tcId);
}
console.log(`SLH-DSA-SHA2-128s  keyGen ${V.keyGen.length}  sigVer ${V.sigVer.length}  sigGen ${V.sigGen.length}`);
console.log(`checks passed ${pass}  failed ${fail}`);
process.exit(fail ? 1 : 0);
