import { readFileSync } from 'node:fs';
import assert from 'node:assert/strict';
import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';

// Check the NIST ACVP ML-KEM-768 known answers against an independent FIPS 203
// implementation. keyGen takes d concatenated with z, encapsulation takes the message,
// and decapsulation recovers the shared secret including the implicit rejection case.
// Run npm install first.
const hx = (s) => Uint8Array.from(Buffer.from(s, 'hex'));
const hex = (b) => Buffer.from(b).toString('hex');
const v = JSON.parse(readFileSync(new URL('./vectors.json', import.meta.url), 'utf8'));

let checks = 0;
const eq = (a, b, msg) => { assert.equal(a, b.toLowerCase(), msg); checks += 1; };

for (const t of v.keyGen) {
  const kp = ml_kem768.keygen(hx(t.d + t.z));
  eq(hex(kp.publicKey), t.ek, `keyGen ${t.tcId} ek`);
  eq(hex(kp.secretKey), t.dk, `keyGen ${t.tcId} dk`);
}
for (const t of v.encaps) {
  const r = ml_kem768.encapsulate(hx(t.ek), hx(t.m));
  eq(hex(r.cipherText), t.c, `encaps ${t.tcId} c`);
  eq(hex(r.sharedSecret), t.k, `encaps ${t.tcId} k`);
}
for (const t of v.decaps) {
  eq(hex(ml_kem768.decapsulate(hx(t.c), hx(t.dk))), t.k, `decaps ${t.tcId} k`);
}

console.log(`ML-KEM-768 ACVP conformance: ${checks} checks passed`);
