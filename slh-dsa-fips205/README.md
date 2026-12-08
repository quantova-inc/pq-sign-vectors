# slh-dsa-fips205

SLH-DSA conformance and reject vectors to NIST FIPS 205, verified against the authoritative NIST ACVP vectors with two independent FIPS 205 implementations, and benchmarked across all twelve parameter sets.

This is the standardized FIPS 205 SLH-DSA, not the pre standardization SPHINCS+ reference. The difference is load bearing. FIPS 205 fixes the message domain separation and the FORS encoding, and this suite exercises exactly those.

## Source

Every vector derives from the NIST ACVP-Server at commit `c719d09ba78c58c8a2083f0967c23fafb2e088bc`, the files `SLH-DSA-keyGen-FIPS205`, `SLH-DSA-sigGen-FIPS205` and `SLH-DSA-sigVer-FIPS205`, internal projection. The twelve parameter sets are the full FIPS 205 matrix, SHA2 and SHAKE at the 128, 192 and 256 security categories, each in the small `s` and fast `f` tradeoff.

## What is proven

The independent implementation under test is `@noble/post-quantum` 0.8.0. Every case below either byte matches the NIST output or matches the NIST expected verdict.

| check | cases | result |
|---|---|---|
| keyGen, public and secret key byte matched | 120 | pass |
| sigVer, accept and reject, external pure and internal | 336 | pass |
| sigGen, deterministic signature byte matched, external pure and internal | 168 | pass |

keyGen matches both the public key and the full private key, not the public key alone. The sigVer reject set covers all six NIST tamper classes, a modified message, a modified randomizer R, a modified FORS signature, a modified hypertree signature, an oversize signature and an undersize signature.

## Domain separation

The external pure interface signs over the FIPS 205 message encoding `0x00 || len(ctx) || ctx || M`. The internal interface signs the raw message. A chain verifier uses the pure interface with an empty context or the internal interface, and both are covered here across all twelve parameter sets.

The external pre hash interface, HashSLH-DSA, is a separate large message mode. noble enforces a stricter minimum pre hash strength and the exact XOF output length the OID denotes than FIPS 205 requires at verification, so sixteen cross family pre hash combinations that NIST marks valid are refused by noble. That is a noble policy, not a conformance gap, and it never touches the pure or internal interfaces a transaction verifier depends on.

## Second implementation and benchmark

OpenSSL 4.1.0 is the second FIPS 205 reference and the source of the benchmark. The figures below are single core on Apple arm64, built with clang at O3.

### Sizes in bytes

| parameter set | public key | secret key | signature |
|---|---|---|---|
| SLH-DSA-SHA2-128s | 32 | 64 | 7856 |
| SLH-DSA-SHA2-128f | 32 | 64 | 17088 |
| SLH-DSA-SHA2-192s | 48 | 96 | 16224 |
| SLH-DSA-SHA2-192f | 48 | 96 | 35664 |
| SLH-DSA-SHA2-256s | 64 | 128 | 29792 |
| SLH-DSA-SHA2-256f | 64 | 128 | 49856 |
| SLH-DSA-SHAKE-128s | 32 | 64 | 7856 |
| SLH-DSA-SHAKE-128f | 32 | 64 | 17088 |
| SLH-DSA-SHAKE-192s | 48 | 96 | 16224 |
| SLH-DSA-SHAKE-192f | 48 | 96 | 35664 |
| SLH-DSA-SHAKE-256s | 64 | 128 | 29792 |
| SLH-DSA-SHAKE-256f | 64 | 128 | 49856 |

### Performance

| parameter set | keygen | sign | verify | keygen per s | sign per s | verify per s |
|---|---|---|---|---|---|---|
| SLH-DSA-SHA2-128s | 0.008097s | 0.062812s | 0.000061s | 123.5 | 15.9 | 16271.5 |
| SLH-DSA-SHA2-128f | 0.000131s | 0.003040s | 0.000181s | 7634.5 | 329.0 | 5511.6 |
| SLH-DSA-SHA2-192s | 0.012658s | 0.147143s | 0.000132s | 79.0 | 6.8 | 7577.5 |
| SLH-DSA-SHA2-192f | 0.000201s | 0.006079s | 0.000321s | 4979.5 | 164.5 | 3116.8 |
| SLH-DSA-SHA2-256s | 0.008541s | 0.141333s | 0.000187s | 117.1 | 7.1 | 5361.8 |
| SLH-DSA-SHA2-256f | 0.000534s | 0.013359s | 0.000341s | 1873.0 | 74.9 | 2929.1 |
| SLH-DSA-SHAKE-128s | 0.041667s | 0.320000s | 0.000299s | 24.0 | 3.1 | 3349.2 |
| SLH-DSA-SHAKE-128f | 0.000651s | 0.015344s | 0.000902s | 1536.2 | 65.2 | 1109.0 |
| SLH-DSA-SHAKE-192s | 0.063125s | 0.575000s | 0.000479s | 15.8 | 1.7 | 2086.9 |
| SLH-DSA-SHAKE-192f | 0.000996s | 0.025570s | 0.001357s | 1003.5 | 39.1 | 736.7 |
| SLH-DSA-SHAKE-256s | 0.041224s | 0.498000s | 0.000696s | 24.3 | 2.0 | 1437.5 |
| SLH-DSA-SHAKE-256f | 0.002585s | 0.052895s | 0.001387s | 386.9 | 18.9 | 721.1 |

Regenerate the table on any machine with `npm run bench`.

## Files

- `vectors.json` the self contained SLH-DSA-SHA2-128s set, the BIP-360 parameter set, holding keyGen, sigVer accept and reject, and sigGen deterministic cases
- `verify.mjs` checks `vectors.json` with noble and exits nonzero on any mismatch
- `fetch_nist.sh` pulls the full NIST corpus at the pinned commit
- `verify_full.mjs` reproduces the full all twelve parameter set result above against that corpus
- `bench.sh` runs the OpenSSL benchmark

## Run it

```
npm install
npm run verify
```

For the exhaustive cross check across all twelve parameter sets, and the benchmark

```
./fetch_nist.sh && npm run verify-full
npm run bench
```

## Author

Authored and maintained by Paul O'Neil, founder of Quantova, at github.com/paul-o-neil.
