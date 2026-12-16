#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""verify_pack.py -- independent decode of a stage-3 payload.

    python3 tools/verify_pack.py --dir build/payload --core librt-core-x86.so \
        --gcm3 build/gcm3

This is the mirror of tools/loader.c: it reassembles the four stored arrays,
peels AES-256-GCM -> ChaCha20-Poly1305 -> ChaCha20-XOR, decompresses and hashes
the result.  It is what makes a bad pack fail in CI instead of on a customer's
VPS, where the only symptom would be "start" failing with no detail.

Exit status 0 means: the artifacts on disk decode back to the exact core.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import rtcrypto as rt  # noqa: E402


def reassemble(path: str, secrets: dict) -> bytes:
    seg_len = secrets["seg_len"]
    order = secrets["seg_order"]
    stored = []
    for k in range(4):
        with open(os.path.join(path, "s%d.bin" % k), "rb") as f:
            stored.append(f.read())
    out = bytearray()
    for pos in range(4):
        k = order.index(pos)
        if len(stored[k]) < seg_len[pos]:
            raise SystemExit("segment %d shorter than declared" % k)
        out += stored[k][:seg_len[pos]]
    return bytes(out)


def decompress(data: bytes, flags: int, zstd_bin) -> bytes:
    if flags & 0x01:
        return data
    if zstd_bin:
        proc = subprocess.run([zstd_bin, "-q", "-d", "-c"], input=data,
                              capture_output=True)
        if proc.returncode != 0:
            raise SystemExit("zstd -d failed: %s" %
                             proc.stderr.decode("utf-8", "replace"))
        return proc.stdout
    try:
        import zstandard as zstd  # type: ignore
    except Exception:
        raise SystemExit("no decompressor: pass --zstd <path>")
    return zstd.ZstdDecompressor().decompress(data, max_output_size=256 << 20)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", required=True)
    ap.add_argument("--core", required=True)
    ap.add_argument("--gcm3", required=True)
    ap.add_argument("--zstd", default="")
    args = ap.parse_args()

    with open(os.path.join(args.dir, "verify.json"), "r", encoding="utf-8") as f:
        sec = json.load(f)
    with open(os.path.join(args.dir, "meta.json"), "r", encoding="utf-8") as f:
        meta = json.load(f)

    blob = reassemble(args.dir, sec)
    with open(os.path.join(args.dir, "payload.bin"), "rb") as f:
        packed = f.read()
    if blob != packed:
        print("FAIL reassembly does not match payload.bin")
        return 1

    tag4 = bytes.fromhex(sec["tag4"])
    salt = bytes.fromhex(sec["salt"])
    master = bytes.fromhex(sec["master"])
    k0, k1, k2 = rt.derive_keys(salt, master)

    tmp = os.path.join(args.dir, ".verify")
    os.makedirs(tmp, exist_ok=True)
    p_in = os.path.join(tmp, "outer.bin")
    p_out = os.path.join(tmp, "inner.bin")
    p_key = os.path.join(tmp, "k2.bin")
    p_nonce = os.path.join(tmp, "nonce_o.bin")
    p_aad = os.path.join(tmp, "aad_o.bin")
    with open(p_in, "wb") as f:
        f.write(blob)
    with open(p_key, "wb") as f:
        f.write(k2)
    with open(p_nonce, "wb") as f:
        f.write(bytes.fromhex(sec["nonce_o"]))
    with open(p_aad, "wb") as f:
        f.write(rt.aad_out(tag4, salt))

    proc = subprocess.run([args.gcm3, "dec", p_in, p_out, p_key, p_nonce, p_aad],
                          capture_output=True)
    if proc.returncode != 0:
        print("FAIL aes-gcm: %s" % proc.stderr.decode("utf-8", "replace").strip())
        return 1
    inner = open(p_out, "rb").read()

    try:
        w = rt.aead_open(k1, bytes.fromhex(sec["nonce_i"]),
                         rt.aad_in(tag4, salt), inner)
    except Exception as exc:
        print("FAIL chacha20-poly1305: %s" % exc)
        return 1

    z = rt.chacha20_xor(k0, bytes.fromhex(sec["nonce_w"]), 1, w)
    core = decompress(z, sec.get("flags", 0), args.zstd)

    digest = hashlib.sha256(core).hexdigest()
    if digest != meta["core_sha256"]:
        print("FAIL decoded core sha256 %s != %s" % (digest[:16],
                                                    meta["core_sha256"][:16]))
        return 1

    with open(args.core, "rb") as f:
        want = hashlib.sha256(f.read()).hexdigest()
    if digest != want:
        print("FAIL decoded core differs from %s" % args.core)
        return 1

    for p in (p_in, p_out, p_key, p_nonce, p_aad):
        os.remove(p)
    os.rmdir(tmp)

    print("verify: %d bytes decoded, sha256=%s" % (len(core), digest[:16]))
    print("RESULT=OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
