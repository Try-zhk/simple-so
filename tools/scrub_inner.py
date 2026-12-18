#!/usr/bin/env python3
"""Equal-length vendor-marker scrub for the inner .so.

Replaces vendor/product marker strings with neutral same-length
bytes so string-table scans do not self-report the upstream
stack. Only markers that are not functional identifiers are
listed: protocol type names (vless/hysteria/...) are registry
keys and must NOT be touched. Equal length keeps every offset
and length prefix valid.
"""
import sys

REPLACEMENTS = [
    (b"sing-box", b"media-kt"),
    (b"Sing-Box", b"Media-Kt"),
    (b"SING-BOX", b"MEDIA-KT"),
    (b"cloudflared", b"previewlibx"),
    (b"Cloudflared", b"Previewlibx"),
    (b"sagernet", b"mediakit"),
    (b"SagerNet", b"MediaKit"),
    (b"cloudflare", b"previewcdn"),
    (b"Cloudflare", b"Previewcdn"),
    (b"CLOUDFLARE", b"PREVIEWCDN"),
]

def main(path):
    data = bytearray(open(path, "rb").read())
    total = 0
    for old, new in REPLACEMENTS:
        assert len(old) == len(new), (old, new)
        n = data.count(old)
        if n:
            data = bytearray(bytes(data).replace(old, new))
            total += n
            print(f"scrub {old.decode()}: {n}")
    open(path, "wb").write(data)
    print(f"scrub total: {total}")

if __name__ == "__main__":
    main(sys.argv[1])
