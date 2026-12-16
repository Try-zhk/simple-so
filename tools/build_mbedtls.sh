#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."

OUT="${1:-mbedtls-lrt.a}"
CC="${CC:-cc}"
AR="${AR:-ar}"
ROOT="$PWD/third_party/mbedtls"
CFLAGS="${CFLAGS:--O2 -fPIC -fvisibility=hidden}"
CFLAGS="$CFLAGS -I$ROOT/include -I$ROOT/library"

case "$(uname -m)" in
x86_64 | amd64)
	CFLAGS="$CFLAGS -maes -mpclmul -msse2"
	;;
aarch64 | arm64)
	CFLAGS="$CFLAGS -march=armv8-a+crypto"
	;;
esac

echo "target: $($CC -dumpmachine) arch=$(uname -m)"
AESNI_CODE="$( { printf '#include "aesni.h"\n' |
	$CC $CFLAGS -dM -E -x c - 2>/dev/null |
	awk '$2 == "MBEDTLS_AESNI_HAVE_CODE" { print $3; exit }'; } || true)"
echo "aesni: MBEDTLS_AESNI_HAVE_CODE=${AESNI_CODE:-0}"
AESCE_CODE="$( { printf '#include "aesce.h"\n' |
	$CC $CFLAGS -dM -E -x c - 2>/dev/null |
	awk '$2 == "MBEDTLS_AESCE_HAVE_CODE" { print 1; exit }'; } || true)"
echo "aesce: MBEDTLS_AESCE_HAVE_CODE=${AESCE_CODE:-0}"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

objs=()
for name in aes aesni aesce gcm constant_time platform_util block_cipher; do
	obj="$TMP/$name.o"
	$CC $CFLAGS -c "$ROOT/library/$name.c" -o "$obj"
	objs+=("$obj")
done

rm -f "$OUT"
$AR rcs "$OUT" "${objs[@]}"
