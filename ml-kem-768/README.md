# ml-kem-768

Conformance vectors for ML-KEM-768 under FIPS 203, the key encapsulation mechanism on the confidentiality side of the post quantum work. The signature corpus in this repository covers ML-DSA and SLH-DSA, this directory covers the KEM, so an implementation can check the key agreement it builds on the same way it checks its signatures.

## Contents

- `vectors.json` the known answers. For key generation it fixes d and z and the resulting encapsulation key and decapsulation key. For encapsulation it fixes the encapsulation key and the message and the resulting ciphertext and shared secret. For decapsulation it fixes the decapsulation key and the ciphertext and the resulting shared secret, including an implicit rejection case.
- `verify.mjs` checks every case against an independent FIPS 203 implementation.

Vectors are taken from usnistgov ACVP-Server commit 975de31, files ML-KEM-keyGen-FIPS203 and ML-KEM-encapDecap-FIPS203, the same source the ML-DSA and SLH-DSA corpora cite.

## Run

```
npm install
npm run verify
```

The vendored PQClean ML-KEM-768 in btxchain/btx reproduces this corpus exactly, and it backs the ML-KEM-768 key agreement in bitcoin-silent-payments-pq.
