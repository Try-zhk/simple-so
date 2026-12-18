#!/usr/bin/env python3
"""Equal-length vendor-marker scrub for the inner .so (v2, safe).

v1 replaced every occurrence, including functional strings:
api.cloudflare.com, trycloudflare.com, ~/.cloudflared,
cloudflared/<version> User-Agent. That breaks the tunnel.
v2 only replaces STANDALONE prose occurrences: neither neighbour
byte may be [A-Za-z0-9_./~-], so domains, paths, module paths,
file names and packed registry keys are preserved verbatim.
Protocol type names (vless/hysteria/...) are registry keys and
are never listed.

Replacements are random per build (same length, same case shape,
hyphens kept) so the replacement word itself is not a signature
and counts do not map 1:1 to a known marker across builds.
"""
import os
import random
import string
import sys

MARKERS = [
    b"sing-box",
    b"Sing-Box",
    b"SING-BOX",
    b"cloudflared",
    b"Cloudflared",
    b"sagernet",
    b"SagerNet",
    b"cloudflare",
    b"Cloudflare",
    b"CLOUDFLARE",
    b"v2ray",
]

BAD = set(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_./~-")


def replacement(marker, rng):
    out = bytearray()
    for ch in marker:
        c = chr(ch)
        if c == "-":
            out.append(ch)
        elif c.isupper():
            out.append(ord(rng.choice(string.ascii_uppercase)))
        elif c.isdigit():
            out.append(ord(rng.choice(string.digits)))
        else:
            out.append(ord(rng.choice(string.ascii_lowercase)))
    return bytes(out)


def scrub(data, rng):
    total = 0
    for marker in MARKERS:
        repl = replacement(marker, rng)
        assert len(repl) == len(marker)
        hits = []
        i = 0
        while True:
            i = data.find(marker, i)
            if i < 0:
                break
            prev = data[i - 1] if i > 0 else 0x20
            nxt = data[i + len(marker)] if i + len(marker) < len(data) else 0x20
            if prev not in BAD and nxt not in BAD:
                hits.append(i)
            i += len(marker)
        for i in hits:
            data[i:i + len(marker)] = repl
        if hits:
            print(f"scrub {marker.decode()}: {len(hits)} standalone")
            total += len(hits)
    return total


def main(path):
    data = bytearray(open(path, "rb").read())
    rng = random.Random(os.urandom(32))
    total = scrub(data, rng)
    open(path, "wb").write(data)
    print(f"scrub total: {total}")


if __name__ == "__main__":
    main(sys.argv[1])
