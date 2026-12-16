#!/usr/bin/env python3
"""Post-build scrub for the c-shared runtime library.

Two things survive `garble -tiny` that must not be shipped:

  1. `.go.buildinfo` -- `go version -m` reads it and prints the whole module
     graph, including `github.com/sagernet/sing-box` and every dependency.
  2. A handful of vendor markers (module paths, product names) that end up in
     string literals and metadata.
  3. cloudflared's hello-world origin key pair (tlsconfig/hello_ca.go):
     a real EC private key + certificate compiled into the tunnel module
     for the `--hello-world` demo origin. It is upstream-public, not our
     credential, and tunnelwrap never configures a hello-world ingress --
     but shipped as-is it is private-key material in the artifact and
     check_binary_hygiene rightly refuses it. Zeroed by exact SHA-256
     fingerprint only (below), so the credential gate keeps no allowlist
     and any other PEM block still fails it. Side effect, accepted:
     GetHelloCertificate can no longer parse, so a hello-world ingress
     would error instead of serving the demo page.

The scrub zeroes the buildinfo section and replaces the markers in place. It
does not move anything: every replacement keeps the byte length, so ELF offsets,
symbol tables and the C ABI are untouched.

    python3 tools/scrub.py librt-x86.so
"""

import hashlib
import re
import struct
import sys

# Longest first so a shorter marker never leaves half of a longer one behind.
#
# NOTE: "cloudflared" and "argotunnel" are NOT in this list, deliberately.
# Both appear in strings the module uses live at runtime, and zeroing them
# breaks the tunnel outright:
#   - "cloudflared/%s" is the User-Agent format string (cliutil/build_info.go).
#     Zeroed it becomes "\0\0...\0/embedded", and Go's http client rejects it
#     before any packet is sent: net/http: invalid header field value for
#     "User-Agent". Every quick tunnel then fails with no network involved.
#   - "management.argotunnel.com", "region1.v2.argotunnel.com" and
#     "cfd-features.argotunnel.com" are the API/edge hostnames the named
#     tunnel dials. Zeroed, DNS/HTTP to them can never work.
# The stealth cost of leaving them is nil in practice: the binary still
# contains ~7,000 "cloudflare" strings (trycloudflare.com, api.trycloudflare.com,
# region/v2 hostnames, log text), so no reader is fooled by removing two.
MARKERS = (
    b"github.com/sagernet",
    b"SagerNet",
    b"sagernet",
    b"sing-box",
)

# SHA-256 of the exact PEM blocks in cloudflared tlsconfig/hello_ca.go
# (EC PARAMETERS + EC PRIVATE KEY + CERTIFICATE, in that order). If
# upstream rotates the hello pair these stop matching, the credential
# gate fails the fetch build again, and the fingerprints get re-derived
# from the new source -- fail-closed, never silently shipped.
KNOWN_PUBLIC_PEM_SHA256 = frozenset((
    "a93e14bb521688061b28adbc04994aee1699c961f06744317176f45bc4b66037",
    "17ac4c2ca3deb87202cd2c101d4da9d4f4c0ec3d51a0381729329102b28e61a4",
    "527c464c54a0750a6f81efd6a70a8cf49315689eed61f327af993b29f954cad9",
))
_PEM_BLOCK = re.compile(
    rb"-----BEGIN [A-Z ]+-----.{0,8192}?-----END [A-Z ]+-----", re.S)


def zero_known_public_pem(data, known=KNOWN_PUBLIC_PEM_SHA256):
    """Zero fingerprint-listed PEM blocks in bytearray data; return count.

    Exact-hash only: an unlisted PEM block -- a real leaked key -- is
    left byte-for-byte intact so check_binary_hygiene still fails it.
    """
    count = 0
    for match in _PEM_BLOCK.finditer(bytes(data)):
        if hashlib.sha256(match.group(0)).hexdigest() in known:
            data[match.start():match.end()] = \
                b"\x00" * (match.end() - match.start())
            count += 1
    return count


BUILDINFO_SECTIONS = (b".go.buildinfo",)
BUILDINFO_MAGIC = b"\xff Go buildinf:"


def _unpack(fmt, data, offset):
    return struct.unpack_from(fmt, data, offset)


def elf_sections(data):
    """Return [(name_bytes, file_offset, size)] for an ELF image."""
    if data[:4] != b"\x7fELF":
        raise ValueError("not an ELF file")
    elf_class = data[4]  # 1 = 32-bit, 2 = 64-bit
    elf_data = data[5]   # 1 = little endian, 2 = big endian
    if elf_class not in (1, 2) or elf_data not in (1, 2):
        raise ValueError("unsupported ELF class/encoding")
    endian = "<" if elf_data == 1 else ">"

    if elf_class == 2:
        (e_shoff,) = _unpack(endian + "Q", data, 0x28)
        e_shentsize, e_shnum, e_shstrndx = _unpack(endian + "HHH", data, 0x3A)
    else:
        (e_shoff,) = _unpack(endian + "I", data, 0x20)
        e_shentsize, e_shnum, e_shstrndx = _unpack(endian + "HHH", data, 0x2E)

    if e_shoff == 0 or e_shentsize == 0:
        return []

    def section(index):
        off = e_shoff + index * e_shentsize
        if elf_class == 2:
            name, _type = _unpack(endian + "II", data, off)
            _flags, _addr, offset, size = _unpack(endian + "QQQQ", data, off + 8)
            link = _unpack(endian + "I", data, off + 40)[0]
        else:
            name, _type = _unpack(endian + "II", data, off)
            _flags, _addr, offset, size = _unpack(endian + "IIII", data, off + 8)
            link = _unpack(endian + "I", data, off + 24)[0]
        return name, offset, size, link

    # ELF uses section 0 to hold the real count/index when the small fields
    # overflow.
    if e_shnum == 0:
        _, _, e_shnum, _ = section(0)
    if e_shstrndx == 0xFFFF:
        e_shstrndx = section(0)[3]

    if e_shstrndx >= e_shnum:
        return []

    _, str_off, str_size, _ = section(e_shstrndx)
    strtab = data[str_off:str_off + str_size]

    result = []
    for index in range(e_shnum):
        name_off, offset, size, _ = section(index)
        end = strtab.find(b"\x00", name_off)
        if end < 0:
            continue
        result.append((strtab[name_off:end], offset, size))
    return result


def scrub(path):
    with open(path, "rb") as fh:
        data = bytearray(fh.read())

    sections = elf_sections(data)
    zeroed = []

    for name, offset, size in sections:
        if name in BUILDINFO_SECTIONS:
            data[offset:offset + size] = b"\x00" * size
            zeroed.append((name.decode("ascii", "replace"), size))

    # Fallback for a stripped or unexpectedly named section: zero whichever
    # section actually contains the buildinfo magic.
    if not zeroed:
        pos = data.find(BUILDINFO_MAGIC)
        if pos >= 0:
            for name, offset, size in sections:
                if offset <= pos < offset + size:
                    data[offset:offset + size] = b"\x00" * size
                    zeroed.append((name.decode("ascii", "replace"), size))
                    break
        if not zeroed:
            print("scrub: warning: .go.buildinfo not found", file=sys.stderr)

    counts = {}
    for marker in MARKERS:
        count = data.count(marker)
        counts[marker] = count
        if count:
            data = bytearray(bytes(data).replace(marker, b"\x00" * len(marker)))

    pem_zeroed = zero_known_public_pem(data)

    with open(path, "wb") as fh:
        fh.write(data)

    for name, size in zeroed:
        print("scrub: zeroed %s (%d bytes)" % (name, size))
    print("scrub: known-public PEM blocks zeroed: %d" % pem_zeroed)
    for marker, count in counts.items():
        print("scrub: %-20s %d -> 0" % (marker.decode("ascii"), count))

    leftover = [marker.decode("ascii") for marker in MARKERS
                if marker in bytes(data)]
    if leftover:
        raise SystemExit("scrub: markers still present: %s" % ", ".join(leftover))


def main(argv):
    if len(argv) != 2:
        print("usage: scrub.py <path-to-.so>", file=sys.stderr)
        return 2
    scrub(argv[1])
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
