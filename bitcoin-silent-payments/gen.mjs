import { writeFileSync } from 'node:fs';
import {
  KEM, SPEND_ALGO, SPEND_PUBLIC_KEY, VERSION, HRP,
  generateRecipient, createPayment, deriveShared,
} from '@quantovainc/bitcoin-silent-payments-pq';

// Regenerate the corpus from the reference library. Run npm install first. The spend
// signature is not included because ML-DSA signing is randomised.
const hex = (b) => Buffer.from(b).toString('hex');

function caseFor(label, network, scanSeed, spendSeed, coins, outputCount) {
  const r = generateRecipient({ scanSeed, spendSeed }, network);
  const { cipherText, sharedSecret } = KEM.impl.encapsulate(r.scanPublicKey, coins);
  const payment = createPayment(r.address, outputCount, coins);
  return {
    label,
    network,
    scanSeed: hex(scanSeed),
    spendSeed: hex(spendSeed),
    coins: hex(coins),
    scanPublicKey: hex(r.scanPublicKey),
    spendPublicKey: hex(r.spendPublicKey),
    address: r.address,
    ciphertext: hex(cipherText),
    kemSharedSecret: hex(sharedSecret),
    shared: hex(deriveShared(sharedSecret, cipherText)),
    outputs: payment.outputs.map((o) => ({
      index: o.index,
      tweak: hex(o.tweak),
      commitment: hex(o.commitment),
      root: hex(o.root),
      scriptPubKey: hex(o.scriptPubKey),
      address: o.address,
    })),
  };
}

const vectors = {
  scheme: {
    scan: KEM.name,
    spend: 'ML-DSA-44',
    spendAlgoId: SPEND_ALGO,
    version: VERSION,
    hrp: HRP,
    sizes: {
      scanPublicKey: KEM.encapsulationKey,
      scanSecretKey: KEM.decapsulationKey,
      ciphertext: KEM.ciphertext,
      spendPublicKey: SPEND_PUBLIC_KEY,
    },
    tags: {
      shared: 'BIP0352PQ/SharedSecret',
      tweak: 'BIP0352PQ/Tweak',
      stealthKey: 'BIP0352PQ/StealthKey',
    },
  },
  cases: [
    caseFor('mainnet three outputs', 'bc', new Uint8Array(64).fill(0x11), new Uint8Array(32).fill(0x22), new Uint8Array(32).fill(0x33), 3),
    caseFor('testnet one output', 'tb', new Uint8Array(64).fill(0xaa), new Uint8Array(32).fill(0xbb), new Uint8Array(32).fill(0xcc), 1),
  ],
};

const out = process.argv[2] || new URL('./silent-payments.json', import.meta.url).pathname;
writeFileSync(out, `${JSON.stringify(vectors, null, 2)}\n`);
console.log(`wrote ${vectors.cases.length} cases to ${out}`);
