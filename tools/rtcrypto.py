#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""rtcrypto.py -- Python mirror of tools/rtc.c (SHA-256, ChaCha20, Poly1305,
ChaCha20-Poly1305, RFC 8439) plus the stage-3 container helpers.

Everything here is pure standard library. The packer runs on CI, the verifier
runs on a workstation, and neither may depend on a crypto wheel: the only thing
that has to agree with the C side is this file, and `--selftest` proves it
against the RFC vectors and, when node is available, against node:crypto.

Layer order (outermost first):

    payload file  = AES-256-GCM(K2, aad_o)  [ ChaCha20-Poly1305(K1, aad_i)
                    [ ChaCha20-XOR(K0) [ zstd(core) ] ] ]

K0/K1/K2 = SHA-256("lrt3|w|" / "lrt3|i|" / "lrt3|o|" || salt || master)
"""

from __future__ import annotations

import hashlib
import json
import os
import struct
import subprocess
import sys

MASK32 = 0xFFFFFFFF

# ---------------------------------------------------------------------------
# SHA-256 (thin wrapper; hashlib is the reference implementation)
# ---------------------------------------------------------------------------


def sha256(*parts: bytes) -> bytes:
    h = hashlib.sha256()
    for p in parts:
        h.update(p)
    return h.digest()


# ---------------------------------------------------------------------------
# ChaCha20 (RFC 8439)
# ---------------------------------------------------------------------------

_CONST = (0x61707865, 0x3320646E, 0x79622D32, 0x6B206574)


def _rotl(v: int, n: int) -> int:
    return ((v << n) | (v >> (32 - n))) & MASK32


def _quarter(x: list, a: int, b: int, c: int, d: int) -> None:
    x[a] = (x[a] + x[b]) & MASK32
    x[d] = _rotl(x[d] ^ x[a], 16)
    x[c] = (x[c] + x[d]) & MASK32
    x[b] = _rotl(x[b] ^ x[c], 12)
    x[a] = (x[a] + x[b]) & MASK32
    x[d] = _rotl(x[d] ^ x[a], 8)
    x[c] = (x[c] + x[d]) & MASK32
    x[b] = _rotl(x[b] ^ x[c], 7)


def chacha20_block(key: bytes, nonce: bytes, counter: int) -> bytes:
    state = list(_CONST) + list(struct.unpack("<8I", key)) + [
        counter & MASK32,
        int.from_bytes(nonce[0:4], "little"),
        int.from_bytes(nonce[4:8], "little"),
        int.from_bytes(nonce[8:12], "little"),
    ]
    x = list(state)
    for _ in range(10):
        _quarter(x, 0, 4, 8, 12)
        _quarter(x, 1, 5, 9, 13)
        _quarter(x, 2, 6, 10, 14)
        _quarter(x, 3, 7, 11, 15)
        _quarter(x, 0, 5, 10, 15)
        _quarter(x, 1, 6, 11, 12)
        _quarter(x, 2, 7, 8, 13)
        _quarter(x, 3, 4, 9, 14)
    out = struct.pack(
        "<16I", *[((x[i] + state[i]) & MASK32) for i in range(16)]
    )
    return out


def chacha20_keystream(key: bytes, nonce: bytes, counter: int, length: int) -> bytes:
    buf = bytearray()
    while len(buf) < length:
        buf += chacha20_block(key, nonce, counter)
        counter = (counter + 1) & MASK32
    return bytes(buf[:length])


def chacha20_xor(key: bytes, nonce: bytes, counter: int, data: bytes) -> bytes:
    ks = chacha20_keystream(key, nonce, counter, len(data))
    return bytes(b ^ k for b, k in zip(data, ks))


# ---------------------------------------------------------------------------
# Poly1305 + AEAD
# ---------------------------------------------------------------------------

_P1305 = (1 << 130) - 5


def poly1305(key: bytes, msg: bytes) -> bytes:
    r = int.from_bytes(key[0:16], "little")
    r &= 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    s = int.from_bytes(key[16:32], "little")
    acc = 0
    for i in range(0, len(msg), 16):
        chunk = msg[i:i + 16]
        n = int.from_bytes(chunk + b"\x01", "little")
        acc = ((acc + n) * r) % _P1305
    return ((acc + s) & ((1 << 128) - 1)).to_bytes(16, "little")


def aead_tag(key: bytes, nonce: bytes, aad: bytes, ct: bytes) -> bytes:
    polykey = chacha20_block(key, nonce, 0)[0:32]
    mac = bytearray()
    mac += aad
    mac += b"\x00" * ((16 - len(aad) % 16) % 16)
    mac += ct
    mac += b"\x00" * ((16 - len(ct) % 16) % 16)
    mac += struct.pack("<Q", len(aad))
    mac += struct.pack("<Q", len(ct))
    return poly1305(polykey, bytes(mac))


def aead_seal(key: bytes, nonce: bytes, aad: bytes, pt: bytes) -> bytes:
    ct = chacha20_xor(key, nonce, 1, pt)
    return ct + aead_tag(key, nonce, aad, ct)


def aead_open(key: bytes, nonce: bytes, aad: bytes, blob: bytes) -> bytes:
    if len(blob) < 16:
        raise ValueError("short aead blob")
    ct, tag = blob[:-16], blob[-16:]
    import hmac as _hmac

    if not _hmac.compare_digest(aead_tag(key, nonce, aad, ct), tag):
        raise ValueError("aead authentication failed")
    return chacha20_xor(key, nonce, 1, ct)


# ---------------------------------------------------------------------------
# Stage-3 container
# ---------------------------------------------------------------------------

MAGIC_LABEL = b"lrt3"
MAT_REAL_LEN = 112
SEG_COUNT = 4

# [start, length] map of the real (unmasked) material block.
MAT_LAYOUT = {
    "tag4": (0, 4),
    "ver": (4, 1),
    "flags": (5, 1),
    "rsv": (6, 2),
    "nonce_o": (8, 12),
    "nonce_i": (20, 12),
    "salt": (32, 16),
    "blob_len": (48, 4),
    "inner_len": (52, 4),
    "xor_len": (56, 4),
    "nseg": (60, 2),
    "pad0": (62, 2),
    "seg_len": (64, 16),
    "seg_order": (80, 4),
    "junk_len": (84, 4),
    "junk_xor": (88, 4),
    "nonce_w": (96, 12),
    "chk": (108, 4),
}


def mask_table(seed_bytes: bytes) -> bytes:
    """Expand a seed into the 256-byte material mask."""
    out = bytearray()
    ctr = 0
    while len(out) < 256:
        out += chacha20_keystream(
            sha256(b"lrt3|m|", seed_bytes), sha256(b"lrt3|mn|", seed_bytes)[0:12],
            ctr, 64
        )
        ctr += 1
    return bytes(out[:256])


def mask_apply(real: bytes, table: bytes) -> bytes:
    if len(real) != MAT_REAL_LEN:
        raise ValueError("material must be %d bytes" % MAT_REAL_LEN)
    return bytes(b ^ table[(i * 17 + 5) & 0xFF] for i, b in enumerate(real))


def mask_strip(masked: bytes, table: bytes) -> bytes:
    return bytes(b ^ table[(i * 17 + 5) & 0xFF] for i, b in enumerate(masked))


def table_store(table: bytes) -> bytes:
    """On-disk form of the mask table: a second, fixed affine mask."""
    return bytes(b ^ ((i * 0x5B + 0x9E) & 0xFF) for i, b in enumerate(table))


def table_load(stored: bytes) -> bytes:
    return bytes(b ^ ((i * 0x5B + 0x9E) & 0xFF) for i, b in enumerate(stored))


def derive_keys(salt: bytes, master: bytes):
    k2 = sha256(MAGIC_LABEL + b"|o|", salt, master)
    k1 = sha256(MAGIC_LABEL + b"|i|", salt, master)
    k0 = sha256(MAGIC_LABEL + b"|w|", salt, master)
    return k0, k1, k2


def build_material(
    tag4: bytes,
    nonce_o: bytes,
    nonce_i: bytes,
    nonce_w: bytes,
    salt: bytes,
    blob_len: int,
    inner_len: int,
    xor_len: int,
    seg_len,
    seg_order,
    junk_len,
    junk_xor: bytes,
    rsv: int = 0,
) -> bytes:
    real = bytearray(MAT_REAL_LEN)
    real[0:4] = tag4
    real[4] = 3
    real[5] = 0
    struct.pack_into("<H", real, 6, rsv & 0xFFFF)
    real[8:20] = nonce_o
    real[20:32] = nonce_i
    real[32:48] = salt
    struct.pack_into("<I", real, 48, blob_len)
    struct.pack_into("<I", real, 52, inner_len)
    struct.pack_into("<I", real, 56, xor_len)
    struct.pack_into("<H", real, 60, SEG_COUNT)
    struct.pack_into("<H", real, 62, 0)
    for i in range(SEG_COUNT):
        struct.pack_into("<I", real, 64 + 4 * i, seg_len[i])
    for i in range(SEG_COUNT):
        real[80 + i] = seg_order[i] & 0xFF
        real[84 + i] = junk_len[i] & 0xFF
    real[88:92] = junk_xor
    real[96:108] = nonce_w
    real[108:112] = sha256(bytes(real[0:108]))[0:4]
    return bytes(real)


def parse_material(real: bytes) -> dict:
    if len(real) != MAT_REAL_LEN:
        raise ValueError("bad material length")
    if sha256(real[0:108])[0:4] != real[108:112]:
        raise ValueError("material checksum mismatch")
    if real[4] != 3 or struct.unpack_from("<H", real, 60)[0] != SEG_COUNT:
        raise ValueError("unsupported container version")
    out = {
        "tag4": real[0:4],
        "ver": real[4],
        "flags": real[5],
        "rsv": struct.unpack_from("<H", real, 6)[0],
        "nonce_o": real[8:20],
        "nonce_i": real[20:32],
        "salt": real[32:48],
        "blob_len": struct.unpack_from("<I", real, 48)[0],
        "inner_len": struct.unpack_from("<I", real, 52)[0],
        "xor_len": struct.unpack_from("<I", real, 56)[0],
        "seg_len": [struct.unpack_from("<I", real, 64 + 4 * i)[0] for i in range(SEG_COUNT)],
        "seg_order": [real[80 + i] for i in range(SEG_COUNT)],
        "junk_len": [real[84 + i] for i in range(SEG_COUNT)],
        "junk_xor": real[88:92],
        "nonce_w": real[96:108],
    }
    return out


def aad_out(tag4: bytes, salt: bytes) -> bytes:
    return tag4 + salt + b"o3"


def aad_in(tag4: bytes, salt: bytes) -> bytes:
    return tag4 + salt + b"i3"


def split_segments(blob: bytes, cuts) -> list:
    segs = []
    prev = 0
    for c in cuts:
        segs.append(blob[prev:c])
        prev = c
    segs.append(blob[prev:])
    return segs


def emit_c_array(name: str, data: bytes, per_line: int = 16) -> str:
    lines = []
    for i in range(0, len(data), per_line):
        chunk = data[i:i + per_line]
        lines.append("\t" + ", ".join("0x%02x" % b for b in chunk) + ",")
    body = "\n".join(lines) if lines else "\t0x00,"
    return (
        "static const unsigned char %s[%d] = {\n%s\n};\n" % (name, len(data), body)
    )


# ---------------------------------------------------------------------------
# Self-test
# ---------------------------------------------------------------------------

def _h(s: str) -> bytes:
    return bytes.fromhex(s)


def selftest() -> int:
    fails = 0

    def eq(name, got, want):
        nonlocal fails
        if got != want:
            fails += 1
            g = got.hex() if isinstance(got, bytes) else str(got)
            w = want.hex() if isinstance(want, bytes) else str(want)
            print("FAIL %s\n  got=%s...\n want=%s..." % (name, g[:96], w[:96]))
        else:
            print("ok %s" % name)

    eq("sha256", sha256(b"abc"),
       _h("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"))

    key = bytes(range(32))
    nonce = _h("000000090000004a00000000")
    eq("chacha20", chacha20_keystream(key, nonce, 1, 64),
       _h("10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4e"
          "d2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e"))

    pk = _h("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b")
    eq("poly1305", poly1305(pk, b"Cryptographic Forum Research Group"),
       _h("a8061dc1305136c6c22b8baf0c0127a9"))

    ak = _h("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
    an = _h("070000004041424344454647")
    aa = _h("50515253c0c1c2c3c4c5c6c7")
    pt = (b"Ladies and Gentlemen of the class of '99: If I could offer you "
          b"only one tip for the future, sunscreen would be it.")
    blob = aead_seal(ak, an, aa, pt)
    eq("aead-ct", blob[:-16],
       _h("d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6"
          "3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36"
          "92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc"
          "3ff4def08e4b7a9de576d26586cec64b6116"))
    eq("aead-tag", blob[-16:], _h("1ae10b594f09e26a7e902ecbd0600691"))
    eq("aead-open", aead_open(ak, an, aa, blob), pt)

    # Container round trip, including masking and sharding.
    master = os.urandom(32)
    salt = os.urandom(16)
    tag4 = os.urandom(4)
    k0, k1, k2 = derive_keys(salt, master)
    raw = os.urandom(5000)
    w = chacha20_xor(k0, sha256(b"lrt3|n|", salt)[0:12], 1, raw)
    inner = aead_seal(k1, os.urandom(12), aad_in(tag4, salt), w)
    outer_plain = inner
    # AES-GCM is done by the C tool; emulate with AEAD so the layout is tested.
    outer = aead_seal(k2, os.urandom(12), aad_out(tag4, salt), outer_plain)
    table = mask_table(salt)
    cuts = [10, 20, 30]
    seg_len = [cuts[0], cuts[1] - cuts[0], cuts[2] - cuts[1], len(outer) - cuts[2]]
    seg_order = [3, 0, 2, 1]
    real = build_material(
        tag4, os.urandom(12), os.urandom(12), os.urandom(12), salt,
        len(outer), len(inner), len(w),
        seg_len, seg_order, [0, 1, 2, 3],
        os.urandom(4),
    )
    masked = mask_apply(real, table)
    eq("material-roundtrip", mask_strip(masked, table), real)
    eq("table-roundtrip", table_load(table_store(table)), table)
    info = parse_material(mask_strip(masked, table))
    eq("material-blob_len", info["blob_len"], len(outer))

    # Reassembly: stored[k] holds the segment whose payload position is
    # seg_order[k]; the loader walks payload positions 0..3 and picks the
    # matching stored array, truncated to seg_len[p].
    segs = split_segments(outer, cuts)
    stored = [segs[o] for o in seg_order]
    rebuilt = b"".join(
        stored[seg_order.index(p)][:seg_len[p]] for p in range(SEG_COUNT)
    )
    eq("segment-reassembly", rebuilt, outer)

    if _node_available():
        _node_crosscheck(key, nonce)
    else:
        print("skip node cross-check (node not found)")

    print("RESULT=%s" % ("FAIL" if fails else "OK"))
    return 1 if fails else 0


def _node_available() -> bool:
    try:
        subprocess.run(["node", "-e", "0"], check=True, capture_output=True)
        return True
    except Exception:
        return False


def _node_crosscheck(key: bytes, nonce: bytes) -> None:
    """Compare against node:crypto, an independent RFC 8439 implementation."""
    aad = b"cross"
    pt = bytes(range(200))
    blob = aead_seal(key, nonce, aad, pt)
    script = """
const c = require('crypto');
const {key, nonce, aad, pt, ct, tag} = JSON.parse(process.argv[1]);
const d = c.createDecipheriv('chacha20-poly1305', Buffer.from(key,'hex'),
  Buffer.from(nonce,'hex'), {authTagLength:16});
d.setAAD(Buffer.from(aad,'hex'));
d.setAuthTag(Buffer.from(tag,'hex'));
const out = Buffer.concat([d.update(Buffer.from(ct,'hex')), d.final()]);
const e = c.createCipheriv('chacha20-poly1305', Buffer.from(key,'hex'),
  Buffer.from(nonce,'hex'), {authTagLength:16});
e.setAAD(Buffer.from(aad,'hex'));
const enc = Buffer.concat([e.update(Buffer.from(pt,'hex')), e.final()]);
process.stdout.write(JSON.stringify({pt: out.toString('hex'), ct: enc.toString('hex')}));
"""
    payload = json.dumps({
        "key": key.hex(), "nonce": nonce.hex(), "aad": aad.hex(),
        "pt": pt.hex(), "ct": blob[:-16].hex(), "tag": blob[-16:].hex(),
    })
    res = subprocess.run(["node", "-e", script, payload],
                         capture_output=True, text=True)
    if res.returncode != 0:
        print("FAIL node-crosscheck (node error: %s)" % res.stderr.strip()[:200])
        raise SystemExit(1)
    data = json.loads(res.stdout)
    ok_open = data["pt"] == pt.hex()
    ok_seal = data["ct"] == blob[:-16].hex()
    print("%s node-crosscheck-open" % ("ok" if ok_open else "FAIL"))
    print("%s node-crosscheck-seal" % ("ok" if ok_seal else "FAIL"))
    if not (ok_open and ok_seal):
        raise SystemExit(1)


if __name__ == "__main__":
    if "--selftest" in sys.argv:
        raise SystemExit(selftest())
    print(__doc__)
