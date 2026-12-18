#!/bin/sh
# Build the shipped libjpeg.so in three stages:
#   1. inner Go .so: garble -tiny (no -literals: that ballooned the
#      binary) with a random seed, sing-box three inbounds +
#      official cloudflared core tunnel layer.
#   2. xz -9 dict=16MiB compress the inner .so, then xor-obfuscate.
#   3. C loader (loader/loader.c) embeds the payload, decodes+decompresses
#      to a sealed memfd at first use and dlopens it in-process.
# Result: single libjpeg.so, ~6-7MB, true single process.
#
# Tool overrides: GO, GARBLE, CC. garble: go install mvdan.cc/garble@v0.18.0
# CC may be multi-word (cross builds: CC="zig cc -target
# aarch64-linux-gnu.2.36" GOARCH=arm64 EXPECT_ARCH=aarch64).
# EXPECT_ARCH defaults to the build host; cross builds must set it
# (and GOARCH/CC as a pair) explicitly.
set -eu
cd "$(dirname "$0")"

GO=${GO:-go}
GARBLE=${GARBLE:-garble}
CC=${CC:-cc}
# First word of CC is the executable; the rest are its arguments.
CC_BIN=$(printf '%s' "$CC" | awk '{print $1}')
for tool in "$GO" "$GARBLE" "$CC_BIN" xz python3; do
  command -v "$tool" >/dev/null 2>&1 || {
    echo "build.sh: missing tool: $tool" >&2
    echo "  garble: go install mvdan.cc/garble@v0.18.0" >&2
    exit 1
  }
done

norm_arch() {
  case "$1" in
    amd64) echo x86_64 ;;
    arm64) echo aarch64 ;;
    *) echo "$1" ;;
  esac
}
HOST_ARCH=$(norm_arch "$(uname -m)")
EXPECT_ARCH=$(norm_arch "${EXPECT_ARCH:-$HOST_ARCH}")
case "$EXPECT_ARCH" in
  x86_64) WANT_GOARCH=amd64 ;;
  aarch64) WANT_GOARCH=arm64 ;;
  *) WANT_GOARCH="" ;;
esac
if [ "$EXPECT_ARCH" != "$HOST_ARCH" ] && [ "${GOARCH:-}" != "$WANT_GOARCH" ]; then
  echo "build.sh: cross build for $EXPECT_ARCH needs GOARCH=$WANT_GOARCH and a matching CC target (got GOARCH=${GOARCH:-unset}, CC=$CC)" >&2
  exit 1
fi

# Release build number: single source version.txt (YYYYMMDDNN,
# must rise every release; the launcher refuses not-newer shelf
# builds). BUILD_VERSION overrides for a one-off stamp.
BUILD_VERSION=${BUILD_VERSION:-$(tr -d ' \n' < version.txt)}
case "$BUILD_VERSION" in
  ''|*[!0-9]*) echo "build.sh: BUILD_VERSION must be digits, got '$BUILD_VERSION'" >&2; exit 1 ;;
esac
echo "== build version $BUILD_VERSION"
BUILD=${BUILD:-.build}
OUT=${OUT:-libjpeg.so}
mkdir -p "$BUILD"
# /tmp is small on some hosts; keep Go build scratch in the tree.
export GOTMPDIR=${GOTMPDIR:-"$PWD/$BUILD/gotmp"}
# The linker also spills to TMPDIR; /tmp may be a small tmpfs.
export TMPDIR=${TMPDIR:-"$PWD/$BUILD/tmp"}
mkdir -p "$GOTMPDIR" "$TMPDIR"
export CGO_ENABLED=1

# Instruction-set floor (SIGILL/exit-132 defence): gcc once
# auto-vectorised a memset in Go runtime C code (x_cgo_sigaction)
# into AVX vpxor, welded into the artifact, SIGILLing at dlopen on
# AVX-less machines before any CPUID guard could run. Pin the C
# side to the x86-64 baseline (keep AES-NI: universal since 2008,
# QUIC handshake needs it), safety flags LAST so inherited
# CGO_CFLAGS cannot raise the floor. GOAMD64/GOARM64 likewise
# forced to baseline against environment inheritance.
LOADER_CFLAGS=""
case "$EXPECT_ARCH" in
  x86_64)
    export GOAMD64=v1
    CGO_CFLAGS="${CGO_CFLAGS:-} -march=x86-64 -maes -mno-avx -mno-avx2"
    export CGO_CFLAGS
    LOADER_CFLAGS="-march=x86-64 -maes -mno-avx -mno-avx2"
    ;;
  aarch64)
    export GOARM64=v8.0
    ;;
esac
echo "== isa floor: arch=$EXPECT_ARCH GOAMD64=${GOAMD64:-} GOARM64=${GOARM64:-} CGO_CFLAGS=${CGO_CFLAGS:-}"

# SIGILL gate, verify-before-strip: garble output has no symtab, so
# gate a parallel plain build (same tree, same CGO_CFLAGS; garble
# rewrites Go source only, never the C signal path). Plain build is
# gate-only, never shipped. x86_64 only (VEX is an x86 encoding).
if [ "$EXPECT_ARCH" = "x86_64" ]; then
  echo "== SIGILL gate (parallel plain build)"
  "$GO" build -buildmode=c-shared -trimpath \
    -tags "with_utls with_quic" \
    -o "$BUILD/inner-gate.so" .
  sh tools/gate_cgo_avx.sh "$BUILD/inner-gate.so"
  rm -f "$BUILD/inner-gate.so" "$BUILD/inner-gate.h"
fi

echo "== inner .so (garble -tiny -seed=random)"
# Strip double insurance: link-time -s plus an explicit strip
# tool. A strip failure is loud, never swallowed: a cross build
# whose host strip cannot read the target arch must say so
# instead of shipping symtab/DWARF inside the payload.
STRIP=${STRIP:-strip}
# STRIP may be multi-word (cross builds: STRIP="python3 tools/strip_any.py")
"$GARBLE" -tiny -seed=random build -buildmode=c-shared -trimpath \
  -tags "with_utls with_quic" \
  -ldflags "-s -w -buildid= -X main.buildVersion=$BUILD_VERSION -extldflags '-s -Wl,-soname,libjpeg.so.8 -Wl,--version-script=$PWD/loader/inner.ver -Wl,--build-id=none'" \
  -o "$BUILD/inner.so" .
$STRIP --strip-all -R .comment "$BUILD/inner.so"
python3 tools/scrub_inner.py "$BUILD/inner.so"

echo "== xz payload + xor obfuscation"
# dict=16MiB: -9e default dict is 64MiB, which the loader's
# liblzma decoder allocates at startup -- half a 128MB box.
# Measured on inner.so: dict16 payload is 1.4KB SMALLER than
# -9e/dict64 and decompresses no slower, for 48MiB less RAM.
xz -9 --lzma2=dict=16MiB -c "$BUILD/inner.so" > "$BUILD/payload.xz"
python3 - "$BUILD/payload.xz" "$BUILD/payload.bin" <<'EOF'
import sys
data = bytearray(open(sys.argv[1], 'rb').read())
state = 0x9E3779B97F4A7C15
MASK = (1 << 64) - 1
for i in range(len(data)):
    state ^= state >> 12
    state = (state ^ ((state << 25) & MASK)) & MASK
    state ^= state >> 27
    data[i] ^= ((state * 2685821657736338717) & MASK) >> 56
open(sys.argv[2], 'wb').write(data)
EOF

echo "== C loader -> libjpeg.so"
# shellcheck disable=SC2086 # $CC word-splitting is intended (multi-word CC)
# Fresh zig cache per build when zig is the compiler: .incbin
# payloads are not part of zig's cache key, a warm cache can
# embed the previous payload (stale-incbin).
case "$CC" in
  *zig*) export ZIG_GLOBAL_CACHE_DIR=${ZIG_GLOBAL_CACHE_DIR:-"$PWD/$BUILD/zig-cache-$$"} ;;
esac
# shellcheck disable=SC2086 # LOADER_CFLAGS word-splitting intended
$CC -Os $LOADER_CFLAGS -fPIC -fvisibility=hidden -Wall -Wextra -shared \
  -Wl,-soname,libjpeg.so.8 -Wl,--version-script=loader/outer.ver -Wl,--build-id=none \
  -I"$BUILD" -o "$OUT" loader/loader.c -ldl -lpthread
$STRIP --strip-all -R .comment "$OUT"
# A shared library needs no execute bit; ship it 0644 like any
# other library file (dlopen maps it executable regardless).
chmod 0644 "$OUT"
# Embed check: the payload bytes must be present verbatim in the
# outer library; anything else means a stale cache shipped.
python3 - "$BUILD/payload.bin" "$OUT" <<'EOF'
import sys
payload = open(sys.argv[1], 'rb').read()
outer = open(sys.argv[2], 'rb').read()
if payload not in outer:
    sys.exit("build.sh: embedded payload mismatch (stale cache?)")
print("embed check ok (%d payload bytes)" % len(payload))
EOF

echo "== sizes (bytes)"
wc -c "$BUILD/inner.so" "$BUILD/payload.bin" "$OUT"

# Both layers must be the expected architecture: the launcher
# checks the outer loader, but a mismatched inner payload would
# only fail at memfd dlopen time, after every surface check passed.
echo "== arch check (expect $EXPECT_ARCH)"
python3 - "$BUILD/inner.so" "$OUT" "$EXPECT_ARCH" <<'EOF'
import struct, sys
names = {62: "x86_64", 183: "aarch64", 3: "x86", 40: "arm", 243: "riscv64"}
def machine(path):
    head = open(path, "rb").read(64)
    if len(head) < 20 or head[:4] != b"\x7fELF":
        return "not-elf"
    e = int.from_bytes(head[18:20], "little" if head[5] == 1 else "big")
    return names.get(e, "unknown(%d)" % e)
inner, outer, want = machine(sys.argv[1]), machine(sys.argv[2]), sys.argv[3]
print("inner.so=%s libjpeg.so=%s expect=%s" % (inner, outer, want))
if inner != want or outer != want:
    sys.exit("build.sh: arch mismatch (inner/loader must both be %s)" % want)
EOF
