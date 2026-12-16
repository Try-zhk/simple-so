"""Judge the served favicon with a real decoder.

Legacy filename: this used to validate a generated WOFF2 font. Driftline
ships no font -- its one binary asset is the favicon -- so the file now
validates the ICO bytes tools/check_woff2_boot.py fetched from a booted
core. The name stays because the workflow step and the path-trigger
lists reference it; renaming is a workflow change, not a tool change.

Run: python3 tools/check_woff2.py build/favicon.ico
"""
import io
import struct
import sys

from PIL import Image


def main():
    path = sys.argv[1]
    blob = open(path, "rb").read()
    print("file      : %s (%d bytes)" % (path, len(blob)))

    ok = True
    if len(blob) != 6 + 16 + 40 + 32 * 32 * 4:
        print("FAIL: favicon is %d bytes, want 4158" % len(blob))
        ok = False
    reserved, kind, count = struct.unpack("<HHH", blob[0:6])
    if (reserved, kind, count) != (0, 1, 1):
        print("FAIL: ICONDIR is %r, want (0, 1, 1)" % ((reserved, kind, count),))
        ok = False
    w, h = blob[6], blob[7]
    if (w, h) != (32, 32):
        print("FAIL: icon is %dx%d, want 32x32" % (w, h))
        ok = False
    # Decode the DIB through Pillow as a BMP (same trick as check_assets.py).
    try:
        pixels = blob[62:]
        dib = bytearray(blob[22:62])
        struct.pack_into("<i", dib, 8, 32)
        struct.pack_into("<I", dib, 20, len(pixels))
        bmp = (b"BM" + struct.pack("<IHHI", 54 + len(pixels), 0, 0, 54)
               + bytes(dib) + pixels)
        img = Image.open(io.BytesIO(bmp))
        img.load()
        print("decoded   : %s %s" % (img.format, img.size))
        if img.size != (32, 32):
            ok = False
    except Exception as exc:  # noqa: BLE001
        print("FAIL: decoder rejected it: %s" % exc)
        ok = False

    print("\n%s" % ("PASS: the favicon loads" if ok else "FAILED"))
    return 0 if ok else 1


sys.exit(main())
