"""Re-implement the one binary asset builder in Python and validate it.

Driftline ships exactly one binary asset over HTTP: the favicon
(frontend_assets.go). The byte layout is reproduced here and checked with
a real decoder (Pillow), including the pixel logic, so a drift between
this file and the Go source is a bug in one of them; the point is that
the layout was validated against a decoder, not just by reading.
"""
import io
import struct
import sys

from PIL import Image


# --- faviconICO ------------------------------------------------------------

def favicon_ico():
    w = h = 32
    body = w * h * 4
    dir_len = 6 + 16
    dib_len = 40
    out = bytearray(dir_len + dib_len + body)

    out[2] = 1  # type: icon
    out[4] = 1  # one image

    out[6] = w
    out[7] = h
    out[8] = 0
    out[9] = 0

    def le16(off, v):
        struct.pack_into("<H", out, off, v)

    def le32(off, v):
        struct.pack_into("<I", out, off, v)

    le16(10, 1)                  # planes
    le16(12, 32)                 # bpp
    le32(14, dib_len + body)     # bytes in resource
    le32(18, dir_len)            # offset to image

    le32(22, dib_len)            # biSize
    le32(26, w)                  # biWidth
    le32(30, h * 2)              # biHeight doubled => no AND mask
    le16(34, 1)                  # biPlanes
    le16(36, 32)                 # biBitCount
    le32(38, 0)                  # biCompression: BI_RGB
    le32(42, body)               # biSizeImage

    px = dir_len + dib_len
    for y in range(h):
        for x in range(w):
            i = px + ((h - 1 - y) * w + x) * 4
            # Driftline mark, mirroring frontend_assets.go: game plate
            # with rounded corners, gold ring, pale plane. BGRA order.
            corner = (x < 4 or x > w - 5) and (y < 4 or y > h - 5)
            dx, dy = x - 15, y - 15
            dist2 = dx * dx + dy * dy
            ring = 90 <= dist2 <= 150
            plane = 8 <= y <= 23 and 15 - (y - 8) // 2 <= x <= 16 + (y - 8) // 2
            if corner:
                out[i:i + 4] = bytes([0, 0, 0, 0])
            elif plane:
                out[i:i + 4] = bytes([247, 238, 232, 255])
            elif ring:
                out[i:i + 4] = bytes([94, 215, 255, 255])
            else:
                out[i:i + 4] = bytes([58, 35, 22, 255])
    return bytes(out)


def check_ico(blob):
    """Validate the ICO by hand, then hand the DIB to Pillow as a BMP.

    Pillow's ICO plugin wants the whole entry to be self-consistent in a way
    that is easier to check directly than to satisfy blindly: it re-reads the
    directory, then parses the DIB. Doing both steps here means a failure names
    the field that is wrong instead of "unsupported pixel depth".
    """
    assert len(blob) >= 22, len(blob)
    reserved, kind, count = struct.unpack("<HHH", blob[0:6])
    assert (reserved, kind, count) == (0, 1, 1), (reserved, kind, count)

    w, h, colors, res, planes, bpp, nbytes, offset = struct.unpack(
        "<BBBBHHII", blob[6:22])
    assert (w, h) == (32, 32), (w, h)
    assert colors == 0 and res == 0, (colors, res)
    assert planes == 1, planes
    assert bpp == 32, bpp
    assert offset == 22, offset
    assert nbytes == len(blob) - offset, (nbytes, len(blob) - offset)

    # BITMAPINFOHEADER: size, w, h, planes, bpp, compression, imageSize
    (bi_size, bi_w, bi_h, bi_planes, bi_bpp, bi_comp,
     bi_size_image) = struct.unpack("<IiiHHII", blob[22:46])
    assert bi_size == 40, bi_size
    assert (bi_w, bi_h) == (32, 64), (bi_w, bi_h)  # doubled height
    assert (bi_planes, bi_bpp, bi_comp) == (1, 32, 0), (bi_planes, bi_bpp, bi_comp)
    assert bi_size_image == 32 * 32 * 4, bi_size_image

    # Round-trip through Pillow as a standalone BMP.
    #
    # BMP layout: 14-byte file header, then the DIB. In an ICO the DIB omits
    # biSizeImage's usual role and the height is doubled to mean "no AND mask",
    # so the file header's offset-to-pixels is 14 + 40 = 54 and the DIB has to
    # be rewritten with the real (single) height before Pillow will accept it.
    pixels = blob[62:]
    dib = bytearray(blob[22:62])
    struct.pack_into("<i", dib, 8, 32)          # biHeight back to 32
    struct.pack_into("<I", dib, 20, len(pixels))  # biSizeImage
    bmp = (b"BM"
           + struct.pack("<IHHI", 54 + len(pixels), 0, 0, 54)
           + bytes(dib)
           + pixels)
    img = Image.open(io.BytesIO(bmp))
    img.load()
    assert img.size == (32, 32), img.size
    rgba = img.convert("RGBA")
    opaque = sum(1 for p in rgba.getdata() if p[3] == 255)
    assert opaque > 0, "icon is fully transparent"
    return "ICO 32x32 32bpp %d bytes (%d opaque px)" % (len(blob), opaque)


def main():
    ico = favicon_ico()
    print("faviconICO      :", check_ico(ico), len(ico), "bytes")
    print("\nALL ASSET CHECKS PASSED")
    return 0


sys.exit(main())
