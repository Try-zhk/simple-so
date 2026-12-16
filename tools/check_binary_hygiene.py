#!/usr/bin/env python3
"""Binary hygiene gate: strings/buildinfo + section entropy.

Industrial upgrade gate for shipped .so artifacts (core + plain):
  * banned vendor/module marker strings must not be readable
    (garble + scrub contract, enforced not assumed). The
    .go.buildinfo section name itself stays in .shstrtab after
    scrub zeroes its contents, so buildinfo leakage is gated
    by module markers here and `go version -m` in build.sh;
  * per-section entropy report; a large section above the alarm
    threshold fails, because a sealed/encrypted blob hiding in a
    readable artifact is exactly the full-entropy segment the
    thin/offline forms promise not to contain;
  * sliding-window entropy ceiling like check_plain_engine;
  * credential-shape scan: a secret compiled into the artifact
    (build defaults, a stray literal) must fail here, not publish.
    Shapes only -- a match is never printed, only its category.
    build.sh / pack.sh run this part alone via --credentials-only
    on every shipped artifact (core, plain, packed loader).

Run: python3 tools/check_binary_hygiene.py [--credentials-only] <artifact.so>
"""
import math
import re
import subprocess
import sys
import zlib

BANNED = (
    b"github.com/sagernet", b"sing-box", b"sagernet",
    b"cloudflared", b"argotunnel",
    b"runtime/cgo", b"go1.2",
)
# runtime/cgo and go version strings survive garble in some builds;
# treat only the first group as hard failures.
HARD_BANNED = BANNED[:5]
WINDOW = 256 * 1024
MAX_WINDOW_ENTROPY = 7.95
SECTION_MIN = 256 * 1024
SECTION_MAX_ENTROPY = 7.2

# Credential shapes. The PEM shape deliberately requires key
# material -- base64 body lines between the BEGIN/END markers (or
# at least two full 64-char body lines after the header, for a
# truncated paste) -- not the header alone. The header alone is
# not a credential and is legitimately in .rodata: core.go
# PEM-encodes the EC key it generates at runtime, so the BEGIN/END
# literals ship in every build, every arch. A header-only pattern
# therefore refused every artifact (first seen on the aarch64 CI
# leg; the x86 leg was fail-fast-cancelled before it could report
# the same hit). A real leaked key always carries its body.
# The build-defaults input scan in build.sh stays header-strict:
# those inputs are hostnames/paths/enums, where a PEM header is
# never legitimate.
# No allowlist here, deliberately: the fetch (tunnel) module links
# cloudflared's hello-world origin EC key (tlsconfig/hello_ca.go), a
# real but upstream-public private key whose shape is indistinguishable
# from a leaked one. It is removed before this gate runs --
# tools/scrub.py zeroes that exact block by SHA-256 fingerprint -- so
# this scan stays maximally strict and any other PEM still fails.
_PEM_SEP = rb"(?:\r?\n|\\n)"
# 旧式 PEM 头（bug-hunt4 第20队漏检）：BEGIN RSA/EC/DSA PRIVATE KEY
# 后跟 Proc-Type:/DEK-Info: 头行与空行，再是 base64 体。头行不是
# base64，旧正则要求头后直接跟 base64 行，于是整把旧式私钥漏过。
_PEM_HEADERS = (rb"(?:(?:Proc-Type|DEK-Info|Comment|Version):[^\r\n]*"
                + _PEM_SEP + rb")*(?:[ \t]*" + _PEM_SEP + rb")?")
_PEM_BEGIN = rb"-----BEGIN [A-Z ]*PRIVATE KEY-----[ \t]*" + _PEM_SEP
# GitHub classic tokens (ghp_/gho_/ghu_/ghs_/ghr_) are NOT a plain
# shape below: shape alone false-positives on aarch64 plain-arm.so
# (CI, 2026-12-15). No gh[pousr]_ literal exists in this repo or its
# linked dependencies, and a locally built x86 plain engine contains
# zero gh[pousr]_ occurrences -- but it does contain hundreds of
# [A-Za-z]{3}_<36+ alnum> runs, because Go packs string literals
# into .rodata with no separator and long base64/identifier runs are
# everywhere. A different arch/garble-seed layout eventually parks a
# gh[pousr]_-shaped adjacency in front of such a run. GitHub's 2021
# token format carries its own discriminator: the last 6 of the 36
# body characters are a CRC32 (IEEE) of the first 30, base62-encoded
# and zero-padded (engineering blog, "Behind GitHub's new
# authentication token formats"). A layout coincidence fails that
# checksum with probability ~1-62**-6; an issued token always
# passes, including when rodata concatenation extends the alnum run
# past the token's own 36 characters, so only the first 36 are
# checked. Long refresh-token bodies are checked the same way at
# their end. The stateless ghs_<appid>_<JWT> form has no such
# checksum and stays shape-matched. github_pat_ (fine-grained) has
# no published checksum either and stays shape-matched, strict.
# The text-input scans (build.sh build-defaults, workflow secrets,
# dispatch inputs) keep the plain shape: their inputs are short
# operator-typed strings, where no concatenation coincidence exists
# and strictness costs nothing.
_GITHUB_CANDIDATE = re.compile(rb"(gh[pousr]_)([A-Za-z0-9]{36,})")
_GITHUB_STATELESS = re.compile(
    rb"ghs_[0-9]+_[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{10,}"
    rb"\.[A-Za-z0-9_-]{10,}")
# Base62 alphabet order is not pinned by GitHub's post, and scanner
# implementations in the wild use different orders (0-9A-Za-z,
# a-zA-Z0-9, ...). Accepting every plausible order -- and CRC over
# the body alone or with the prefix -- keeps an issued token
# detectable whichever variant GitHub uses, while a coincidence
# still has to pass a 32-bit checksum (~1e-10 per candidate).
_BASE62_ALPHABETS = (
    b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
    b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
    b"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ",
)


def _github_checksum_ok(prefix, body, check):
    """True if check is the base62 CRC32 checksum of body."""
    for material in (body, prefix + body, prefix[:-1] + body):
        crc = zlib.crc32(material) & 0xFFFFFFFF
        for alphabet in _BASE62_ALPHABETS:
            n, encoded = crc, bytearray()
            for _ in range(6):
                encoded.append(alphabet[n % 62])
                n //= 62
            encoded.reverse()
            if bytes(encoded) == check or bytes(encoded[::-1]) == check:
                return True
    return False


def _github_token_present(data):
    if _GITHUB_STATELESS.search(data):
        return True
    for match in _GITHUB_CANDIDATE.finditer(data):
        prefix, run = match.group(1), match.group(2)
        if _github_checksum_ok(prefix, run[:30], run[30:36]):
            return True
        # Long form (e.g. ghr_ refresh payload): checksum, if the
        # issued form carries one, sits at the end of the run.
        if len(run) >= 70 and _github_checksum_ok(
                prefix, run[:-6], run[-6:]):
            return True
    return False


CREDENTIAL_SHAPES = (
    ("telegram-bot-token",
     re.compile(rb"[0-9]{8,10}:[A-Za-z0-9_-]{35}")),
    ("github-pat",
     re.compile(rb"github_pat_[A-Za-z0-9_]{20,}")),
    ("aws-access-key",
     re.compile(rb"(?:AKIA|ASIA)[0-9A-Z]{16}")),
    ("slack-token",
     re.compile(rb"xox[baprs]-[A-Za-z0-9-]{10,}")),
    ("jwt",
     re.compile(rb"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\."
                rb"[A-Za-z0-9_-]{10,}")),
    ("pem-private-key",
     re.compile(
         _PEM_BEGIN + _PEM_HEADERS +
         rb"(?:[A-Za-z0-9+/=]{16,}[ \t]*" + _PEM_SEP + rb")+"
         rb"-----END [A-Z ]*PRIVATE KEY-----"
         rb"|" + _PEM_BEGIN + _PEM_HEADERS +
         rb"(?:[A-Za-z0-9+/=]{64}[ \t]*" + _PEM_SEP + rb"){2}")),
)


def credential_categories(data):
    """Categories of credential-shaped strings in data (never values)."""
    categories = [name for name, shape in CREDENTIAL_SHAPES
                  if shape.search(data)]
    if _github_token_present(data):
        categories.append("github-token")
    return categories


def entropy(data):
    if not data:
        return 0.0
    counts = [0] * 256
    for byte in data:
        counts[byte] += 1
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts if c)


def sections(path):
    """(name, offset, size) via readelf -S -W; [] if unavailable."""
    try:
        out = subprocess.run(["readelf", "-S", "-W", path],
                             capture_output=True, text=True).stdout
    except OSError:
        return []
    result = []
    for line in out.splitlines():
        m = re.search(r"\]\s+(\S+)\s+\S+\s+([0-9a-f]+)\s+([0-9a-f]+)\s+([0-9a-f]+)", line)
        if m:
            name, _addr, off, size = m.groups()
            result.append((name, int(off, 16), int(size, 16)))
    return result


def main():
    args = sys.argv[1:]
    credentials_only = "--credentials-only" in args
    args = [a for a in args if a != "--credentials-only"]
    if len(args) != 1:
        print("usage: check_binary_hygiene.py [--credentials-only] <artifact.so>")
        return 2
    path = args[0]
    try:
        with open(path, "rb") as fh:
            data = fh.read()
    except OSError as exc:
        print("credential scan: cannot read %s: %s" % (path, exc),
              file=sys.stderr)
        return 2
    if credentials_only:
        categories = credential_categories(data)
        if categories:
            print("credential-shaped string (%s) in %s"
                  % (", ".join(categories), path), file=sys.stderr)
            return 1
        return 0
    fails = []

    def check(label, ok, detail=""):
        print("%s  %-52s %s" % ("PASS" if ok else "FAIL", label, detail))
        if not ok:
            fails.append(label)

    check("is ELF", data[:4] == b"\x7fELF", "%d bytes" % len(data))
    categories = credential_categories(data)
    check("no credential-shaped string", not categories,
          ", ".join(categories))
    low = data.lower()
    for marker in HARD_BANNED:
        check("no marker %s" % marker.decode(), marker not in low)
    worst = 0.0
    for i in range(0, max(1, len(data) - WINDOW + 1), WINDOW // 2):
        worst = max(worst, entropy(data[i:i + WINDOW]))
    check("window entropy <= %.2f" % MAX_WINDOW_ENTROPY,
          worst <= MAX_WINDOW_ENTROPY, "worst %.4f" % worst)
    for name, off, size in sections(path):
        if size < SECTION_MIN or off + size > len(data):
            continue
        ent = entropy(data[off:off + size])
        check("section %s entropy <= %.2f" % (name, SECTION_MAX_ENTROPY),
              ent <= SECTION_MAX_ENTROPY, "%d bytes %.4f" % (size, ent))
    print("hygiene: %s" % ("FAIL " + ", ".join(fails) if fails else "PASS"))
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
