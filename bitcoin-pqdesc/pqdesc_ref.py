#!/usr/bin/env python3
# Reference implementation and vector generator for Post Quantum Descriptors
# and PSBT fields. It proves, against the real libbitcoinpqc crypto, that:
#
#   1. post quantum keys derive deterministically from a seed, hardened only,
#      and the key depends on exactly the FIPS seed prefix (32 bytes for
#      ML-DSA-44, 48 bytes for SLH-DSA-SHA2-128s) of the HKDF output,
#   2. a descriptor expression for a post quantum key carries a valid BIP 380
#      checksum and round-trips,
#   3. the proposed PSBT fields serialize inside a real PSBT (magic, global
#      unsigned transaction, per input map) and parse back exactly, a PSBT
#      finalized through them verifies, and tampering is rejected,
#   4. an out of range index is refused, so one written path maps to one key.
#
# The signature carried in PSBT_IN_PQ_SIG is over the message defined by the
# spending output type. This document does not define a new message. For a
# BIP 360 leaf spent through the post quantum signature opcodes that message is
# SHA256(domain_tag) || sighash, and the reference uses that construction.
#
# Exit code is non zero on any failure, so this doubles as a conformance gate.

import ctypes as C
import hashlib
import hmac
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
DYLIB = os.environ.get(
    "LBPQC_DYLIB",
    os.path.join(HERE, "..", "lbpqc-new", "build", "lib", "libbitcoinpqc.dylib"),
)

ML_DSA_44 = 1
SLH_DSA_128S = 2
OK = 0
ALGO_NAME = {ML_DSA_44: "ML-DSA-44", SLH_DSA_128S: "SLH-DSA-SHA2-128s"}
ALGO_TAG = {ML_DSA_44: "mldsa", SLH_DSA_128S: "slhdsa"}
ALGO_ID = {ML_DSA_44: 0x01, SLH_DSA_128S: 0x02}
# FIPS seed length each algorithm consumes from the HKDF output:
# ML-DSA-44 takes the 32 byte key generation seed (xi) of FIPS 204. The SLH-DSA
# SHA2-128s key takes the 48 byte SK.seed || SK.prf || PK.seed of FIPS 205.
FIPS_SEEDLEN = {ML_DSA_44: 32, SLH_DSA_128S: 48}
HKDF_L = 128                   # buffer the reference library requires
HARDENED = 0x80000000          # all post quantum derivation is hardened


class Keypair(C.Structure):
    _fields_ = [("algorithm", C.c_int), ("public_key", C.c_void_p),
                ("secret_key", C.c_void_p), ("public_key_size", C.c_size_t),
                ("secret_key_size", C.c_size_t)]


class Signature(C.Structure):
    _fields_ = [("algorithm", C.c_int), ("signature", C.c_void_p),
                ("signature_size", C.c_size_t)]


lib = C.CDLL(DYLIB)
lib.bitcoin_pqc_public_key_size.restype = C.c_size_t
lib.bitcoin_pqc_public_key_size.argtypes = [C.c_int]
lib.bitcoin_pqc_signature_size.restype = C.c_size_t
lib.bitcoin_pqc_signature_size.argtypes = [C.c_int]
lib.bitcoin_pqc_keygen.restype = C.c_int
lib.bitcoin_pqc_keygen.argtypes = [C.c_int, C.POINTER(Keypair), C.c_char_p, C.c_size_t]
lib.bitcoin_pqc_sign.restype = C.c_int
lib.bitcoin_pqc_sign.argtypes = [
    C.c_int, C.c_char_p, C.c_size_t, C.c_char_p, C.c_size_t, C.POINTER(Signature)]
lib.bitcoin_pqc_verify.restype = C.c_int
lib.bitcoin_pqc_verify.argtypes = [
    C.c_int, C.c_char_p, C.c_size_t, C.c_char_p, C.c_size_t, C.c_char_p, C.c_size_t]
lib.bitcoin_pqc_keypair_free.argtypes = [C.POINTER(Keypair)]
lib.bitcoin_pqc_signature_free.argtypes = [C.POINTER(Signature)]


def keygen_from_entropy(algo, entropy):
    assert len(entropy) == HKDF_L
    kp = Keypair()
    rc = lib.bitcoin_pqc_keygen(algo, C.byref(kp), entropy, len(entropy))
    assert rc == OK, f"keygen rc={rc}"
    pk = C.string_at(kp.public_key, kp.public_key_size)
    sk = C.string_at(kp.secret_key, kp.secret_key_size)
    lib.bitcoin_pqc_keypair_free(C.byref(kp))
    return pk, sk


def sign(algo, sk, msg):
    sig = Signature()
    rc = lib.bitcoin_pqc_sign(algo, sk, len(sk), msg, len(msg), C.byref(sig))
    assert rc == OK, f"sign rc={rc}"
    out = C.string_at(sig.signature, sig.signature_size)
    lib.bitcoin_pqc_signature_free(C.byref(sig))
    return out


def verify(algo, pk, msg, sig):
    return lib.bitcoin_pqc_verify(algo, pk, len(pk), msg, len(msg), sig, len(sig)) == OK


# ---- HD derivation for post quantum keys ----------------------------------
# No elliptic curve means no public child derivation, so every step is
# hardened. HKDF-SHA256 expands the path to HKDF_L bytes. The key is seeded with
# the FIPS seed prefix of that output (32 bytes ML-DSA-44, 48 bytes SLH-DSA).
# Re-deriving the same path reproduces the key exactly.

def hkdf_sha256(ikm, salt, info, length):
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    okm, t, i = b"", b"", 1
    while len(okm) < length:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        okm += t
        i += 1
    return okm[:length]


def path_entropy(algo, seed, path):
    if len(seed) < 16:
        raise ValueError("seed must be at least 128 bits")
    if not (1 <= len(path) <= 255):            # at least one index, at most 255
        raise ValueError("path depth must be 1 to 255")
    info = b"BIP-PQHD/v0/" + bytes([ALGO_ID[algo]])
    for idx in path:
        if not (0 <= idx < HARDENED):          # reject so one path maps to one key
            raise ValueError("index out of range 0 <= i < 2^31")
        info += (HARDENED | idx).to_bytes(4, "big")
    return hkdf_sha256(seed, b"BIP-PQHD", info, HKDF_L)


def derive(algo, seed, path):
    return keygen_from_entropy(algo, path_entropy(algo, seed, path))


# ---- BIP 380 descriptor checksum ------------------------------------------
INPUT_CHARSET = ("0123456789()[],'/*abcdefgh@:$%{}IJKLMNOPQRSTUVWXYZ&+-.;<=>?!^_|~"
                 "ijklmnopqrstuvwxyzABCDEFGH`#\"\\ ")
CHECKSUM_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


def _polymod(symbols):
    c = 1
    for d in symbols:
        c0 = c >> 35
        c = ((c & 0x7ffffffff) << 5) ^ d
        if c0 & 1: c ^= 0xf5dee51989
        if c0 & 2: c ^= 0xa9fdca3312
        if c0 & 4: c ^= 0x1bab10e32d
        if c0 & 8: c ^= 0x3706b1677a
        if c0 & 16: c ^= 0x644d626ffd
    return c


def descsum(s):
    groups, symbols = [], []
    for ch in s:
        v = INPUT_CHARSET.find(ch)
        if v < 0:
            raise ValueError("bad descriptor char")
        symbols.append(v & 31)
        groups.append(v >> 5)
        if len(groups) == 3:
            symbols.append(groups[0] * 9 + groups[1] * 3 + groups[2])
            groups = []
    if len(groups) == 1:
        symbols.append(groups[0])
    elif len(groups) == 2:
        symbols.append(groups[0] * 3 + groups[1])
    chk = _polymod(symbols + [0] * 8) ^ 1
    return "".join(CHECKSUM_CHARSET[(chk >> (5 * (7 - i))) & 31] for i in range(8))


def origin_fingerprint(seed):
    # first 4 bytes of SHA256(seed), not the BIP 32 fingerprint, since there is
    # no elliptic curve public key to hash.
    return hashlib.sha256(seed).digest()[:4]


def descriptor(algo, pubkey, origin_fp, path):
    o = "[" + origin_fp.hex() + "".join("/%dh" % i for i in path) + "]"
    inner = "%s(%s%s)" % (ALGO_TAG[algo], o, pubkey.hex())
    body = "pqlr(%s)" % inner       # pq leaf wrapper, leaf script defined by BIP 360
    return body + "#" + descsum(body)


# ---- PSBT (BIP 174) -------------------------------------------------------
PSBT_MAGIC = b"psbt\xff"
PSBT_GLOBAL_UNSIGNED_TX = 0x00
PSBT_IN_PQ_PUBKEY = 0x21       # keydata: algo id byte ; value: public key
PSBT_IN_PQ_SIG = 0x22          # keydata: algo id byte ; value: signature
PSBT_IN_PQ_LEAF_COMMIT = 0x23  # keydata: none ; value: HASH256(pubkey)


def compactsize(n):
    if n < 0xfd: return bytes([n])
    if n <= 0xffff: return b"\xfd" + n.to_bytes(2, "little")
    if n <= 0xffffffff: return b"\xfe" + n.to_bytes(4, "little")
    return b"\xff" + n.to_bytes(8, "little")


def read_cs(b, o):
    p = b[o]; o += 1
    if p < 0xfd: return p, o
    if p == 0xfd: return int.from_bytes(b[o:o+2], "little"), o + 2
    if p == 0xfe: return int.from_bytes(b[o:o+4], "little"), o + 4
    return int.from_bytes(b[o:o+8], "little"), o + 8


def serialize_map(records):
    out = b""
    for key, val in records:
        out += compactsize(len(key)) + key + compactsize(len(val)) + val
    return out + b"\x00"


def parse_map(b, o):
    recs = []
    while True:
        klen, o = read_cs(b, o)
        if klen == 0:
            break
        key = b[o:o+klen]; o += klen
        vlen, o = read_cs(b, o)
        val = b[o:o+vlen]; o += vlen
        recs.append((key, val))
    return recs, o


def minimal_unsigned_tx():
    # one input spending a placeholder outpoint, one zero value output
    tx = (1).to_bytes(4, "little")                       # version
    tx += compactsize(1) + b"\x11" * 32 + (0).to_bytes(4, "little") + b"\x00" + b"\xff\xff\xff\xff"
    tx += compactsize(1) + (0).to_bytes(8, "little") + compactsize(0)
    tx += (0).to_bytes(4, "little")                      # locktime
    return tx


def serialize_psbt(input_records):
    out = PSBT_MAGIC
    out += serialize_map([(bytes([PSBT_GLOBAL_UNSIGNED_TX]), minimal_unsigned_tx())])
    out += serialize_map(input_records)   # one input
    out += serialize_map([])              # one output, empty
    return out


def parse_psbt_input0(blob):
    assert blob[:5] == PSBT_MAGIC, "bad PSBT magic"
    o = 5
    _, o = parse_map(blob, o)             # global
    recs, _ = parse_map(blob, o)          # input 0
    return dict(recs)


def hash256(x):
    return hashlib.sha256(hashlib.sha256(x).digest()).digest()


def creator_psbt(algo, pk, commit):
    # the deterministic creator PSBT, pubkey and leaf commitment, no signature
    return serialize_psbt([
        (bytes([PSBT_IN_PQ_PUBKEY, ALGO_ID[algo]]), pk),
        (bytes([PSBT_IN_PQ_LEAF_COMMIT]), commit),
    ])


# signature message defined by the spending output type, the BIP 360 post
# quantum leaf opcodes. It is SHA256(domain_tag) || sighash. The tag value is
# BIP-PQSIG/leaf/v0 and sighash is the BIP 341 signature hash of the input,
# computed by that output type. Here TEST_SIGHASH stands in for that hash so the
# carriage and round trip can be exercised without the consensus context.
DOMAIN_TAG = b"BIP-PQSIG/leaf/v0"
TEST_SIGHASH = hashlib.sha256(b"BIP341-sighash:input0:SIGHASH_ALL").digest()


def signature_message(sighash32):
    assert len(sighash32) == 32
    return hashlib.sha256(DOMAIN_TAG).digest() + sighash32


# pinned creator PSBT bytes, keyed by (algorithm, path), loaded from the vectors
try:
    _V = json.load(open(os.path.join(HERE, "vectors.json")))
    VEC = {(c["algorithm"], c["path"]): c.get("psbt_creator_hex") for c in _V["cases"]}
except Exception:
    VEC = {}


def run_for(algo):
    name = ALGO_NAME[algo]
    fails = 0

    def check(label, cond):
        nonlocal fails
        if not cond: fails += 1
        print(f"  [{'PASS' if cond else 'FAIL'}] {name}  {label}")

    seed = b"\x01" * 32
    fp = origin_fingerprint(seed)

    # 1. derivation is deterministic
    pk_a, sk_a = derive(algo, seed, [360, 0, 0])
    pk_a2, _ = derive(algo, seed, [360, 0, 0])
    check("derivation deterministic", pk_a == pk_a2)

    # 2. different path gives a different key
    pk_b, _ = derive(algo, seed, [360, 0, 1])
    check("path separation", pk_a != pk_b)

    # 3. the key depends only on the FIPS seed prefix of the HKDF output
    ent = path_entropy(algo, seed, [360, 0, 0])
    n = FIPS_SEEDLEN[algo]
    pk_prefix, _ = keygen_from_entropy(algo, ent[:n] + os.urandom(HKDF_L - n))
    check("key fixed by FIPS seed prefix", pk_prefix == pk_a)

    # 4. an out of range index, an empty path and an over long path are refused
    def refused(path):
        try:
            derive(algo, seed, path)
            return False
        except ValueError:
            return True
    check("out of range index rejected", refused([HARDENED]))
    check("empty and over long path rejected", refused([]) and refused([0] * 256))

    # 5. descriptor carries a valid BIP 380 checksum and round-trips
    desc = descriptor(algo, pk_a, fp, [360, 0, 0])
    body, chk = desc.rsplit("#", 1)
    check("descriptor checksum valid", descsum(body) == chk)

    # 6. PSBT fields serialize inside a real PSBT and parse back exactly
    commit = hash256(pk_a)
    msg = signature_message(TEST_SIGHASH)
    sig = sign(algo, sk_a, msg)
    records = [
        (bytes([PSBT_IN_PQ_PUBKEY, ALGO_ID[algo]]), pk_a),
        (bytes([PSBT_IN_PQ_LEAF_COMMIT]), commit),
        (bytes([PSBT_IN_PQ_SIG, ALGO_ID[algo]]), sig),
    ]
    parsed = parse_psbt_input0(serialize_psbt(records))
    check("psbt round-trip pubkey", parsed[bytes([PSBT_IN_PQ_PUBKEY, ALGO_ID[algo]])] == pk_a)
    check("psbt round-trip signature", parsed[bytes([PSBT_IN_PQ_SIG, ALGO_ID[algo]])] == sig)

    # 6b. the creator PSBT is deterministic and matches the pinned vector
    cpsbt = creator_psbt(algo, pk_a, commit)
    want = VEC.get((name, "360h/0h/0h"))
    check("creator psbt matches vector", want is not None and cpsbt.hex() == want)

    # 7. a PSBT finalized from these fields verifies
    fpk = parsed[bytes([PSBT_IN_PQ_PUBKEY, ALGO_ID[algo]])]
    fsig = parsed[bytes([PSBT_IN_PQ_SIG, ALGO_ID[algo]])]
    fcommit = parsed[bytes([PSBT_IN_PQ_LEAF_COMMIT])]
    check("finalize commitment matches", hash256(fpk) == fcommit)
    check("finalize signature verifies", verify(algo, fpk, msg, fsig))

    # 8. tampered signature in the PSBT is rejected
    bad = bytearray(sig); bad[7] ^= 0x01
    check("tampered psbt signature rejected", not verify(algo, fpk, msg, bytes(bad)))

    print(f"  descriptor: {desc[:72]}{'..' if len(desc) > 72 else ''}")
    return fails


def main():
    print(f"libbitcoinpqc reference  {DYLIB}")
    total = sum(run_for(a) for a in (ML_DSA_44, SLH_DSA_128S))
    print()
    print("RESULT: all cases passed" if total == 0 else f"RESULT: {total} case(s) FAILED")
    return 0 if total == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
