# Post quantum descriptors, derivation and PSBT (PQDESC)

Wallet layer reference and conformance vectors for the draft BIP **PQDESC**, "Post
Quantum Key Derivation, Descriptors and PSBT Fields". The draft is authored by Paul
O'Neil and sits beside the signing proposals (BIP 360 Pay to Merkle Root, and the
post quantum signature opcode work) rather than competing with them. It supplies the
part no proposal defines: how a wallet derives, describes and collaboratively signs
ML-DSA and SLH-DSA keys so two wallets can interoperate.

## What is here

- `bip-pqdesc.mediawiki` the draft specification.
- `pqdesc_ref.py` a reference implementation that drives the real
  [libbitcoinpqc](https://github.com/cryptoquick/libbitcoinpqc) through its public
  API and fails closed on any mismatch.
- `vectors.json` the deterministic claims (derived public keys, descriptor strings
  with their BIP 380 checksums, and the HASH256 leaf commitments) for ML-DSA-44 and
  SLH-DSA-SHA2-128s.

## Scope of the vectors

Everything pinned in `vectors.json` is deterministic and reproducible. Key
generation entropy is HKDF-SHA256 over the wallet seed and a hardened only path,
so re-deriving a path reproduces the key exactly. Signatures are not pinned because
the libbitcoinpqc signer is derandomized internally; the reference run instead
proves that signing through the PSBT fields and verifying round trips, and that a
tampered signature is rejected.

## Running

```
cmake -S path/to/libbitcoinpqc -B build -DBUILD_TESTS=ON   # build the reference library once
LBPQC_DYLIB=build/lib/libbitcoinpqc.dylib python3 pqdesc_ref.py
```

A zero exit code means every derivation, descriptor, PSBT and finalization case
passed for both algorithms.

## Proposed PSBT input field types

| Name | Type | Key data | Value |
| --- | --- | --- | --- |
| PSBT_IN_PQ_PUBKEY | 0x21 | 1 byte algorithm id | the post quantum public key |
| PSBT_IN_PQ_SIG | 0x22 | 1 byte algorithm id | the post quantum signature |
| PSBT_IN_PQ_LEAF_COMMIT | 0x23 | none | HASH256 of the committed public key |

These are the next unassigned per input types after the current registry frontier
at `0x20`, so they do not collide with any registered field.
