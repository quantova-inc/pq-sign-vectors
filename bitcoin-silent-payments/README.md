# bitcoin-silent-payments

Conformance vectors for post quantum silent payments on Bitcoin. Classical silent payments under BIP-352 build the link between a static address and its outputs from an elliptic curve Diffie Hellman secret, which a quantum computer recovers from the public chain. These vectors pin the encoding of a scheme that moves the link to ML-KEM-768 under FIPS 203 and the spend to ML-DSA-44 under FIPS 204, so independent implementations agree byte for byte.

## Contents

- `silent-payments.json` the corpus. For each case it fixes the scan and spend seeds, the encapsulation coins, and then the scan public key, spend public key, address, ciphertext, KEM shared secret, derived shared value, and the tweak, commitment, Merkle root, scriptPubKey and output address for every output.
- `verify.mjs` recomputes each case from its seeds and checks it against the corpus.
- `gen.mjs` rewrites the corpus from the reference library.

## Construction

A recipient publishes an address holding an ML-KEM-768 scan key and an ML-DSA-44 spend key. A sender encapsulates once to the scan key, publishes the ciphertext as the notification, and derives a tweak per output from the shared secret. Each output is a BIP-360 Pay to Merkle Root output committing to the spend key and the tweak, so the chain reveals neither until the output is spent. The recipient decapsulates with the scan key to rederive the outputs, and spends by opening the commitment and signing with ML-DSA-44.

The shared secret is bound to the ciphertext with a tagged hash, each tweak is bound to its output index, and the commitment is a tagged hash over the spend algorithm id, the spend public key and the tweak. The tag strings are in the corpus.

## Run

```
npm install
npm run verify
```

The reference library is `@quantovainc/bitcoin-silent-payments-pq`, which builds on `@quantovainc/bitcoin-pq` for the Pay to Merkle Root output and the ML-DSA-44 spend.
