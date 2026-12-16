#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""audit.py -- static-review gate for shipped artifacts.

    python3 tools/audit.py librt-x86.so app.py index.js --strict

What it enforces (--strict turns the soft checks into failures):

  * no product or protocol markers the payload is supposed to hide
  * no plaintext paths/ABI names that the guard table already obfuscates
  * no GCC/.comment/.note.gnu.build-id leftovers in the .so
  * only the intended dynamic exports
  * the packed region is indistinguishable from random (entropy + chi-square)
  * launchers carry no readable strings that name the runtime

The point is not to prove the artifact is clean, it is to make a regression
(one fprintf, one leftover symbol) fail the build instead of shipping.
"""

from __future__ import annotations

import argparse
import math
import os
import re
import struct
import sys

BANNED = [
    "sing-box", "sagernet", "vless", "vmess", "reality", "hysteria",
    "cloudflared", "xtls", "zhkarc", "argotunnel", "tunnel token",
    "LRTP", "lrtp", "payload.bin", "memfd:payload",
    "service_start", "service_stop", "service_diag",
    "/proc/self/", "TracerPid", "ptrace", "LD_PRELOAD", "LD_AUDIT",
    "frida", "gum-js-loop",
    "mbedtls_gcm", "pack_gcm", "pack3", "rtcrypto", "guard_strings",
    "g_key_shards", "LOADER_RAW_SIZE",
]

ALLOWED_EXPORTS = {
    "jpeg_CreateDecompress", "jpeg_destroy_decompress", "jpeg_mem_src",
    "jpeg_std_error", "jpeg_read_header",
    "driftline_engine_boot", "driftline_engine_shutdown",
    "driftline_engine_diag", "driftline_engine_status",
    "driftline_engine_register_path",
    "driftline_engine_abi_version", "driftline_engine_slot_health",
}

# Undefined symbols that describe intent ("this library hides memory") are a
# fingerprint of their own. They must be reached through syscall() instead.
HYGIENE_IMPORTS = {
    "mlock", "mlock2", "munlock", "munlockall", "madvise", "prctl",
    "setrlimit", "explicit_bzero", "ptrace", "memfd_create", "mmap",
}

ASCII_RUN = re.compile(rb"[ -~]{6,}")


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = len(data)
    h = 0.0
    for c in counts:
        if c:
            p = c / n
            h -= p * math.log2(p)
    return h


def elfsections(data: bytes):
    """Returns [(name, offset, size)] or None if the file is not an ELF."""
    if len(data) < 64 or data[0:4] != b"\x7fELF":
        return None
    is64 = data[4] == 2
    if not is64:
        return None
    (e_shoff,) = struct.unpack_from("<Q", data, 0x28)
    (e_shentsize,) = struct.unpack_from("<H", data, 0x3A)
    (e_shnum,) = struct.unpack_from("<H", data, 0x3C)
    (e_shstrndx,) = struct.unpack_from("<H", data, 0x3E)
    if e_shoff == 0 or e_shnum == 0 or e_shstrndx >= e_shnum:
        return []
    shstr_off = struct.unpack_from("<Q", data, e_shoff + e_shstrndx * e_shentsize + 0x18)[0]
    shstr_size = struct.unpack_from("<Q", data, e_shoff + e_shstrndx * e_shentsize + 0x20)[0]
    names = data[shstr_off:shstr_off + shstr_size]
    out = []
    for i in range(e_shnum):
        base = e_shoff + i * e_shentsize
        (name_off,) = struct.unpack_from("<I", data, base)
        (offset,) = struct.unpack_from("<Q", data, base + 0x18)
        (size,) = struct.unpack_from("<Q", data, base + 0x20)
        end = names.find(b"\0", name_off)
        name = names[name_off:end].decode("latin-1") if name_off < len(names) else ""
        out.append((name, offset, size))
    return out


def dynsyms(data: bytes):
    """Best-effort list of exported dynamic symbols (SysV hash walk is overkill;
    we scan .dynstr for names referenced by .dynsym entries) ."""
    secs = elfsections(data)
    if not secs:
        return None
    byname = {n: (o, s) for n, o, s in secs}
    if ".dynsym" not in byname or ".dynstr" not in byname:
        return []
    sym_off, sym_size = byname[".dynsym"]
    str_off, str_size = byname[".dynstr"]
    dynstr = data[str_off:str_off + str_size]
    out = []
    count = sym_size // 24
    for i in range(count):
        base = sym_off + i * 24
        (st_name,) = struct.unpack_from("<I", data, base)
        (st_info,) = struct.unpack_from("<B", data, base + 4)
        (st_shndx,) = struct.unpack_from("<H", data, base + 6)
        bind = st_info >> 4
        if st_name == 0 or st_shndx == 0:
            continue
        if bind not in (1, 2, 10):  # GLOBAL, WEAK, GNU_UNIQUE
            continue
        end = dynstr.find(b"\0", st_name)
        out.append(dynstr[st_name:end].decode("latin-1"))
    return out


def dynundef(data: bytes):
    """Undefined dynamic symbols (imports) of an ELF64 .so."""
    secs = elfsections(data)
    if not secs:
        return []
    byname = {n: (o, s) for n, o, s in secs}
    if ".dynsym" not in byname or ".dynstr" not in byname:
        return []
    sym_off, sym_size = byname[".dynsym"]
    str_off, str_size = byname[".dynstr"]
    dynstr = data[str_off:str_off + str_size]
    out = []
    for i in range(sym_size // 24):
        base = sym_off + i * 24
        (st_name,) = struct.unpack_from("<I", data, base)
        (st_shndx,) = struct.unpack_from("<H", data, base + 6)
        if st_name == 0 or st_shndx != 0:
            continue
        end = dynstr.find(b"\0", st_name)
        out.append(dynstr[st_name:end].decode("latin-1"))
    return out


def check_imports(name: str, data: bytes, strict: bool, fails: list, notes: list) -> None:
    imports = set(dynundef(data))
    bad = sorted(imports & HYGIENE_IMPORTS)
    if bad:
        (fails if strict else notes).append(
            "%s: hygiene imports in .dynsym: %s" % (name, ", ".join(bad)))


def cipher_regions(data: bytes) -> list:
    """Byte ranges that hold the encrypted payload.

    The payload is compiled in with `ld -r -b binary` and lands as one long run
    of high-entropy bytes. Searching it for readable tokens is meaningless: the
    ciphertext is indistinguishable from random, so a four-letter sequence will
    appear by chance -- `xtls` did, in the arm build only, while the x86 build of
    the same source did not.

    A run is treated as ciphertext when it stays above 7.2 bits per byte over a
    window of 4 KiB. That is well above what compiled code and symbol names
    reach (typically 5.5-6.5) and well below what real ciphertext reaches (~8.0).
    """
    regions = []
    window = 4096
    step = 1024
    start = None
    i = 0
    while i + window <= len(data):
        if entropy(data[i:i + window]) > 7.2:
            if start is None:
                start = i
        else:
            if start is not None:
                # Extend to the end of this high-entropy run rather than
                # cutting at the last measured window.
                if i - start >= window:
                    regions.append((start, i))
                start = None
        i += step
    if start is not None and len(data) - start >= window:
        regions.append((start, len(data)))
    return regions


def outside(regions: list, idx: int) -> bool:
    return not any(lo <= idx < hi for lo, hi in regions)


def check_banned(name: str, data: bytes, fails: list) -> None:
    # Ciphertext is not a string table. A token found there says nothing about
    # what the binary reveals, and it changes from build to build, so it would
    # make this check fail at random rather than when something is wrong.
    regions = cipher_regions(data)
    for token in BANNED:
        idx = data.find(token.encode())
        while idx >= 0:
            if outside(regions, idx):
                context = data[max(0, idx - 24):idx + len(token) + 24]
                fails.append("%s: banned string %r at 0x%x (…%s…)"
                             % (name, token, idx,
                                context.decode("latin-1", "replace")))
                break
            idx = data.find(token.encode(), idx + 1)


def check_elf(name: str, data: bytes, strict: bool, fails: list, notes: list) -> None:
    secs = elfsections(data)
    if secs is None:
        return
    names = [n for n, _, _ in secs]
    for bad in (".comment", ".note.gnu.build-id", ".note.go.buildid"):
        if bad in names:
            fails.append("%s: section %s still present" % (name, bad))
    for bad in (".symtab", ".strtab", ".debug_info"):
        if bad in names:
            (notes if not strict else fails).append(
                "%s: section %s present (symbols or debug info)" % (name, bad))

    exports = dynsyms(data) or []
    extra = sorted(set(exports) - ALLOWED_EXPORTS)
    if extra:
        (fails if strict else notes).append(
            "%s: unexpected exports: %s" % (name, ", ".join(extra[:12])))

    # Packed region entropy: everything after the ELF headers should look random.
    payload = data[4096:]
    h = entropy(payload)
    if h < 7.80:
        (fails if strict else notes).append(
            "%s: payload entropy %.3f bits/byte (expected >= 7.80)" % (name, h))


def check_strings(name: str, data: bytes, strict: bool, fails: list, notes: list) -> None:
    # Same reason as check_banned: a six-character run of printable ASCII can
    # occur inside ciphertext by chance, and what it happens to spell is noise.
    regions = cipher_regions(data)
    runs = [m for m in ASCII_RUN.finditer(data)]
    suspicious = []
    for m in runs:
        if not outside(regions, m.start()):
            continue
        s = m.group(0).decode("latin-1")
        low = s.lower()
        if any(k in low for k in ("kestrel", "runtime", "loader", "payload", "secret",
                                  "token", "proxy", "worker", "tunnel")):
            suspicious.append(s)
    if suspicious:
        (fails if strict else notes).append(
            "%s: readable strings naming the runtime: %s"
            % (name, "; ".join(sorted(set(suspicious))[:8])))


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("files", nargs="+")
    ap.add_argument("--strict", action="store_true")
    args = ap.parse_args()

    fails: list = []
    notes: list = []

    for path in args.files:
        if not os.path.isfile(path):
            fails.append("%s: missing" % path)
            continue
        data = open(path, "rb").read()
        check_banned(path, data, fails)
        check_elf(path, data, args.strict, fails, notes)
        check_imports(path, data, args.strict, fails, notes)
        check_strings(path, data, args.strict, fails, notes)
        notes.append("%s: %d bytes, entropy %.3f"
                     % (path, len(data), entropy(data)))

    for n in notes:
        print("note: %s" % n)
    for f in fails:
        print("FAIL: %s" % f)
    if fails:
        print("RESULT=FAIL (%d)" % len(fails))
        return 1
    print("RESULT=OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
