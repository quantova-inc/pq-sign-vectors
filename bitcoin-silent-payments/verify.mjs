import { readFileSync } from 'node:fs';
import assert from 'node:assert/strict';
import {
  KEM, generateRecipient, createPayment, scanPayment, deriveShared,
} from '@quantovainc/bitcoin-silent-payments-pq';

// Recompute every case from its seeds and coins and check it against the corpus. An
// independent implementation passes this file when its own bytes match the same JSON.
// Run npm install first to pull the reference library.
const fromHex = (s) => Uint8Array.from(Buffer.from(s, 'hex'));
const hex = (b) => Buffer.from(b).toString('hex');

const path = process.argv[2] || new URL('./silent-payments.json', import.meta.url).pathname;
const corpus = JSON.parse(readFileSync(path, 'utf8'));

let checks = 0;
const eq = (a, b, msg) => { assert.equal(a, b, msg); checks += 1; };

for (const c of corpus.cases) {
  const r = generateRecipient({ scanSeed: fromHex(c.scanSeed), spendSeed: fromHex(c.spendSeed) }, c.network);
  eq(hex(r.scanPublicKey), c.scanPublicKey, `${c.label} scan key`);
  eq(hex(r.spendPublicKey), c.spendPublicKey, `${c.label} spend key`);
  eq(r.address, c.address, `${c.label} address`);

  const { cipherText, sharedSecret } = KEM.impl.encapsulate(r.scanPublicKey, fromHex(c.coins));
  eq(hex(cipherText), c.ciphertext, `${c.label} ciphertext`);
  eq(hex(sharedSecret), c.kemSharedSecret, `${c.label} kem shared secret`);
  eq(hex(deriveShared(sharedSecret, cipherText)), c.shared, `${c.label} shared`);

  const sent = createPayment(r.address, c.outputs.length, fromHex(c.coins));
  const seen = scanPayment(r.scanSecretKey, r.spendPublicKey, cipherText, c.outputs.length, c.network);
  for (let i = 0; i < c.outputs.length; i += 1) {
    const o = c.outputs[i];
    eq(hex(sent.outputs[i].tweak), o.tweak, `${c.label} out ${i} tweak`);
    eq(hex(sent.outputs[i].commitment), o.commitment, `${c.label} out ${i} commitment`);
    eq(hex(sent.outputs[i].root), o.root, `${c.label} out ${i} root`);
    eq(hex(sent.outputs[i].scriptPubKey), o.scriptPubKey, `${c.label} out ${i} scriptPubKey`);
    eq(sent.outputs[i].address, o.address, `${c.label} out ${i} address`);
    eq(hex(seen[i].root), o.root, `${c.label} out ${i} scan root`);
  }
}

console.log(`silent payments conformance: ${checks} checks passed across ${corpus.cases.length} cases`);
