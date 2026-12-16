#!/usr/bin/env bash
#
# Build the runtime library with the hardening pipeline applied.
#
#   ./build.sh                        # -> librt-core-x86.so (or arm, by host arch)
#   OUT=librt-core-arm.so ./build.sh
#   GARBLE=0 ./build.sh               # plain build, no obfuscation
#   PLAIN_ENGINE=1 ./build.sh         # offline plain engine .so
#
# Run pack.sh after this to produce the small final librt-*.so loader.
#
# Pipeline:
#   1. garble build  - obfuscates package paths and identifiers, which is what
#                      removes the bulk of the vendor strings and the module
#                      list from the binary.
#   2. tools/gate_cgo_avx.sh - SIGILL gate: no VEX-encoded instruction in the
#                      cgo signal path (x86 only). Runs on the unstripped
#                      output -- stripping first would blind it. A garbled
#                      build has no symbol table at all (garble links with
#                      -s unconditionally), so the gate runs on a parallel
#                      plain build of the same tree instead; see the gate
#                      block below for why the codegen is identical.
#   3. tools/scrub.py - zeroes the .go.buildinfo section (so `go version -m`
#                      prints nothing) and rewrites the last vendor markers.
#   4. strip - removes the symbol table now that the gate has had its look;
#              same result as the old -s at link time.
#   5. verification  - asserts the markers are gone and the C ABI still works.
#
# `with_acme` is intentionally absent: this runtime only ever writes self-signed
# certificates, and the ACME provider registry is empty, so the tag would pull
# in certmagic/libdns for nothing.
#
set -euo pipefail

cd "$(dirname "$0")"

# 兼容性下限。
#
# GOAMD64 管的是 Go 编译器生成的代码；C 侧的指令要靠 CGO_CFLAGS 单独约束。
# 两个都要设：x_cgo_sigaction 里的 memset 会被 gcc 向量化成 vpxor，那是编译期
# 就焊进产物的 AVX 指令，Go 那一侧的任何开关都管不到它。加载时 Go 运行时第一件
# 事就是装信号处理器，第一条 vpxor 就 SIGILL，隧道代码一行都跑不到。
#
# -march=x86-64 把目标降到基线（SSE2），-mno-avx/-mno-avx2 显式排除向量路径。
# -maes 保留：AES-NI 是 2008 年后的 CPU 都有的特性，QUIC 握手依赖它。
# GOAMD64 / GOARM64 是兼容性下限，不是可选项：继承来的 GOAMD64=v3 会静默
# 抬高指令集基线（与 L26 的 CGO_CFLAGS 同型问题），与 SIGILL 修复的目的
# 直接冲突。处理与 CGO_CFLAGS 同款思路——先去掉已有的不安全值，再写安全
# 的默认值：只有下限本身被保留，其余一律压回下限。
[ "${GOAMD64:-v1}" = "v1" ] || GOAMD64=v1
export GOAMD64="${GOAMD64:-v1}"
[ "${GOARM64:-v8.0}" = "v8.0" ] || GOARM64=v8.0
export GOARM64="${GOARM64:-v8.0}"
# 只在 x86 上设 CGO_CFLAGS：aarch64 的 gcc 不认识 -maes / -mno-avx，
# 直接报 unrecognized command-line option。
#
# 调用方传进来的旗标保留在前，安全旗标追加在后：gcc 里后出现的 -march /
# -mavx / -mno-avx 会赢，所以调用方可以加东西，但撤不掉这组下限。
# （-mavx512* 是个例外：-mno-avx 管不到 AVX-512，要关它得另外加
# -mno-avx512f；调用方真要传向量旗标请走构建说明，不要悄悄塞环境变量。）
if [ "$(go env GOARCH)" = "amd64" ]; then
	export CGO_CFLAGS="${CGO_CFLAGS:+$CGO_CFLAGS }-O2 -march=x86-64 -maes -mno-avx -mno-avx2"
fi

TAGS="${TAGS:-with_quic with_utls}"
ARCH="$(go env GOARCH)"
case "$ARCH" in
amd64) ARCH=x86 ;;
arm64) ARCH=arm ;;
esac
PLAIN_ENGINE="${PLAIN_ENGINE:-0}"
if [ "$PLAIN_ENGINE" = "1" ]; then
	OUT="${OUT:-plain-${ARCH}.so}"
else
	OUT="${OUT:-librt-core-${ARCH}.so}"
fi
GARBLE="${GARBLE:-1}"
# Garble literals stay opt-in even for the plain engine: measured
# 2026-12-13, forcing them on inflated the .so 23MB -> 65MB, pushed
# a 256KiB entropy window to 7.96 (the offline form promises no
# full-entropy segment), and still left the protocol type names
# readable in the runtime type strings. Size and entropy lose,
# nothing is hidden that was not already traded away.
GARBLE_LITERALS="${GARBLE_LITERALS:-0}"
SEED="${SEED:-}"
# GATE_ARTIFACT names the file the SIGILL gate inspects, explicitly.
#
# The gate cannot run on the shipped artifact when it is garbled (garble
# links with -s, so there is no symbol table for objdump to find
# x_cgo_sigaction in) -- it runs on a parallel plain build of the same tree
# instead. That parallel build's path used to be an unnamed temp file inside
# the gate block; naming it here makes the gate target visible in the log
# and keepable: set GATE_ARTIFACT to keep the plain build for inspection
# instead of deleting it after the gate. Unset (the default) keeps the old
# behaviour -- temp dir, deleted after the gate. A plain (GARBLE=0) build
# gates $OUT itself, so GATE_ARTIFACT is only meaningful with GARBLE=1;
# setting it for a plain build is an error, not a silent override, because
# gating a file this script did not just build would prove nothing about
# the artifact it ships.
GATE_ARTIFACT="${GATE_ARTIFACT:-}"
LDFLAGS="${LDFLAGS:--w -buildid=}"
# 注意这里没有 -s：门禁要靠符号表认出 x_cgo_sigaction，链接期 strip 会让
# 门禁变瞎（见下）。strip 改在门禁之后显式做一次，结果一样（产物不带符号
# 表），只是顺序换成了“先验后剥”。
# Only rt0/rt1/rt2/rt3 stay global in the core: a recovered payload should
# carry no _cgoexp_* wrappers and no service_* names in .dynsym.
# cgo runs the external linker from a temp dir, so the script path has to be
# absolute or ld cannot find it.
if [ "$PLAIN_ENGINE" = "1" ]; then
	EXPORT_MAP_NAME="plain_exports.map"
else
	EXPORT_MAP_NAME="core_exports.map"
fi
EXPORT_MAP="${EXPORT_MAP:-$PWD/tools/$EXPORT_MAP_NAME}"
LDFLAGS="$LDFLAGS -extldflags=-Wl,--version-script=$EXPORT_MAP"

# with_reality_server was merged into with_utls in sing-box 1.14; keeping it
# makes the build fail on purpose.
case " $TAGS " in
*" with_reality_server "*)
	echo "FATAL: with_reality_server is a removed tag (merged into with_utls)." >&2
	exit 1
	;;
esac

mkdir -p "$(dirname "$OUT")"

DEFAULTS_FILE="build_defaults_generated.go"
if [ -n "${BUILD_DEFAULTS_B64:-}" ]; then
	python3 - "$BUILD_DEFAULTS_B64" >"$DEFAULTS_FILE" <<'PY'
import base64
import json
import re
import sys

try:
    raw = base64.b64decode(sys.argv[1], validate=True)
    values = json.loads(raw.decode("utf-8"))
except Exception as exc:
    raise SystemExit("FATAL: invalid BUILD_DEFAULTS_B64: %s" % exc)
if not isinstance(values, dict):
    raise SystemExit("FATAL: BUILD_DEFAULTS_B64 must encode a JSON object")
for key, value in values.items():
    if not isinstance(key, str) or not isinstance(value, str):
        raise SystemExit("FATAL: BUILD_DEFAULTS_B64 keys and values must be strings")

# Build defaults are compiled into a publicly published artifact, so
# this is an allowlist with a shape per key, not a denylist of secret
# names (a renamed secret input walked straight past the name check).
# Only the non-secret dispatch inputs main.yml produces may compile
# in; anything else -- a token, a tunnel credential, free text pasted
# into the domain/path fields -- fails the build here, before it can
# ship. Secrets belong in panel environment variables / the console.
HOSTNAME = re.compile(
    r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
API_PATH = re.compile(r"^/?[A-Za-z0-9_-]{1,32}(/[A-Za-z0-9_-]{1,32})?$")
SECRET_SHAPES = (
    re.compile(r"\d{8,10}:[A-Za-z0-9_-]{30,}"),       # telegram bot token
    re.compile(r"gh[pousr]_[A-Za-z0-9]{36,}"),        # github token
    re.compile(r"github_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
)
SHAPES = {
    "OFFLINE_MODE": lambda v: v.lower() in ("true", "false", "1", "0"),
    "TUNNEL_ENABLE": lambda v: v.lower() in ("true", "false", "1", "0"),
    "CDN_PROTOCOL": lambda v: v.lower() in ("http2", "quic", "auto"),
    "PUBLIC_HOST": lambda v: bool(HOSTNAME.match(v.lower())),
    "API_PATH": lambda v: len(v) <= 65 and bool(API_PATH.match(v)),
}
for key, value in values.items():
    value = value.strip()
    if key not in SHAPES:
        raise SystemExit(
            "FATAL: BUILD_DEFAULTS_B64 key %r is not a build-default "
            "key; secrets and free-form settings must not compile "
            "into the published artifact" % key)
    if not value or len(value) > 253 or any(ord(c) < 0x21 for c in value):
        raise SystemExit("FATAL: BUILD_DEFAULTS_B64 %s has an invalid value" % key)
    if any(p.search(value) for p in SECRET_SHAPES):
        raise SystemExit(
            "FATAL: BUILD_DEFAULTS_B64 %s looks like a credential; "
            "refusing to compile it into the artifact" % key)
    if not SHAPES[key](value):
        raise SystemExit(
            "FATAL: BUILD_DEFAULTS_B64 %s value does not match its "
            "expected shape (hostname / path / enum)" % key)
print("package main")
print()
print("func init() {")
print("\tloadBuildDefaults(%s)" % json.dumps(sys.argv[1]))
print("}")
PY
else
	printf 'package main\n\nfunc init() {}\n' >"$DEFAULTS_FILE"
fi

# sing-box listener overlay: the REALITY inbound is fed in-process
# and must not bind a loopback port. go build -overlay cannot
# replace files beneath GOMODCACHE, so tools/make_overlay.py
# prepares a temporary tree (project copy + pinned sing-box copy
# with the port-0 inject-only listener patch + replace directive)
# and the build runs there. It fails the build if upstream drifted
# from the expected shape -- that failure is the reconciliation
# gate, not an inconvenience.
OVERLAY_DIR="$(mktemp -d)"
trap 'rm -rf "$OVERLAY_DIR"; rm -f "$DEFAULTS_FILE"' EXIT
BUILD_TREE="$(python3 tools/make_overlay.py --tree-out "$OVERLAY_DIR/tree")"
case "$OUT" in
/*) ;;
*) OUT="$PWD/$OUT" ;;
esac
# The version script must resolve inside the build tree; keep any
# caller LDFLAGS and only repoint the extldflags tail.
LDFLAGS="${LDFLAGS%% -extldflags=*} -extldflags=-Wl,--version-script=$BUILD_TREE/tools/$EXPORT_MAP_NAME"
if [ "$PLAIN_ENGINE" = "1" ]; then
	LDFLAGS="$LDFLAGS,-soname,libdriftline-engine.so.1"
fi

build_plain() {
	echo "building (plain) with tags: $TAGS"
	(cd "$BUILD_TREE" && CGO_ENABLED=1 go build -buildmode=c-shared -trimpath -buildvcs=false \
		-tags "$TAGS" -ldflags="$LDFLAGS" -o "$OUT" .)
}

build_garbled() {
	local garble_bin
	garble_bin="$(command -v garble || true)"
	if [ -z "$garble_bin" ]; then
		echo "FATAL: garble not found. Install with:" >&2
		echo "       go install mvdan.cc/garble@v0.18.0" >&2
		echo "       (it needs Go >= 1.27; set GARBLE=0 to skip obfuscation)" >&2
		exit 1
	fi

	local seed_args=()
	if [ -z "$SEED" ]; then
		# Random per build (cluster resistance), but recorded by hash
		# so a shipped artifact can be traced to its build seed
		# without publishing the seed itself.
		SEED="$(head -c 8 /dev/urandom | base64 | tr -d '\n')"
	fi
	seed_args=(-seed="$SEED")
	printf '%s' "$SEED" | sha256sum | awk '{print $1}' > "$OUT.seed.sha256"
	echo "garble seed sha256: $(cat "$OUT.seed.sha256")"

	local obf_args=(-tiny)
	if [ "$GARBLE_LITERALS" = "1" ]; then
		obf_args+=(-literals)
	fi

	echo "building (garble) with tags: $TAGS"
	(cd "$BUILD_TREE" && CGO_ENABLED=1 garble "${obf_args[@]}" "${seed_args[@]}" build -buildmode=c-shared -trimpath -buildvcs=false \
		-tags "$TAGS" -ldflags="$LDFLAGS" -o "$OUT" .)
}

if [ "$GARBLE" = "1" ]; then
	build_garbled
else
	build_plain
fi

# SIGILL 门禁：cgo 信号处理路径里不许有 VEX 编码指令（见
# tools/gate_cgo_avx.sh 的头注释）。必须在 strip 之前跑——剥掉符号表之后
# objdump 认不出函数名，门禁会变瞎（脚本里有防瞎保护，会直接报错）。
# 只查 x86：ARM 没有 VEX 编码可查。
#
# 混淆构建不能直接过门禁：garble 在链接时无条件追加 -w -s（它
# transformer.go 里写死的），所以混淆产物没有符号表，objdump 认不出
# x_cgo_sigaction——不是 -tiny 的问题，不加 -tiny 也一样（实测：不加
# -tiny 的 garble 构建 nm 同样是 0 个符号）。于是对混淆构建改过一道
# 平行 plain 构建：信号路径是 C 代码，gcc 用同一组 CGO_CFLAGS 编译，
# garble 只改写 Go 源码、从不动 C 代码，所以平行构建里
# x_cgo_sigaction 的机器码与出货产物里的一致；门禁查的正是这段 C 代码
# 有没有被向量化，与混淆无关。平行构建只用于过门禁，不出货。
if [ "$ARCH" = "x86" ]; then
	if [ "$GARBLE" = "1" ]; then
		if [ -n "$GATE_ARTIFACT" ]; then
			gate_out="$GATE_ARTIFACT"
			gate_dir=""
		else
			gate_dir="$(mktemp -d)"
			gate_out="$gate_dir/librt-core-${ARCH}-gate.so"
		fi
		mkdir -p "$(dirname "$gate_out")"
		OUT="$gate_out" build_plain
		echo "gate artifact: $gate_out"
		bash tools/gate_cgo_avx.sh "$gate_out"
		if [ -n "$gate_dir" ]; then
			rm -rf "$gate_dir"
		fi
		# cgo writes the header next to the gate artifact; its name follows
		# the artifact's basename, not the default gate name.
		rm -f "$(dirname "$gate_out")/$(basename "${gate_out%.so}").h"
	else
		if [ -n "$GATE_ARTIFACT" ]; then
			echo "FATAL: GATE_ARTIFACT is only meaningful with GARBLE=1 (a plain build gates \$OUT itself: $OUT)" >&2
			exit 2
		fi
		gate_out="$OUT"
		echo "gate artifact: $gate_out"
		bash tools/gate_cgo_avx.sh "$gate_out"
	fi
fi

# Post-processing: drop the dependency list and the residual vendor markers.
python3 tools/scrub.py "$OUT"

# `.go.buildinfo` must be gone, otherwise `go version -m` prints the whole
# module graph again.
if go version -m "$OUT" 2>/dev/null | grep -q 'github.com/sagernet'; then
	echo "FATAL: buildinfo still leaks the module list in $OUT" >&2
	exit 1
fi

# Strip now that the gate has had its look. Same result as the old -s at link
# time (no symbol table in the shipped file); strip only removes .symtab /
# debug info, .dynsym (rt0-rt3) and the sections scrub just cleaned are kept,
# so the ABI check below still sees what it needs.
command -v strip >/dev/null 2>&1 || {
	echo "FATAL: strip not found (binutils)" >&2
	exit 1
}
strip "$OUT"

# Prove the strip actually happened: the SIGILL gate above is blind on a
# stripped file by design (it needs the symbol table), so a green gate run
# says nothing about the shipped file's state. --expect-stripped checks
# the opposite property -- .symtab gone, rt0 still exported -- and fails
# the build if the strip step silently did nothing.
if [ "$PLAIN_ENGINE" = "1" ]; then
	bash tools/gate_cgo_avx.sh --expect-stripped "$OUT" driftline_engine_boot
else
	bash tools/gate_cgo_avx.sh --expect-stripped "$OUT"
fi

# Credential-shape scan of the shipped artifact: a secret that got
# compiled in (build defaults, a stray literal) must fail the build,
# not publish. Shapes only -- the scan never prints a match.
# The PEM shape requires key material (base64 body), not the header
# alone: core.go PEM-encodes its runtime-generated EC key, so the
# BEGIN/END literals are in every artifact's .rodata and a
# header-only pattern refused every build. See
# tools/check_binary_hygiene.py CREDENTIAL_SHAPES.
if ! python3 tools/check_binary_hygiene.py --credentials-only "$OUT"; then
	echo "FATAL: credential-shaped string found in $OUT; refusing to ship" >&2
	exit 1
fi

# The C ABI is what the launchers bind to; make sure obfuscation kept it.
if [ "$PLAIN_ENGINE" = "1" ]; then
	ABI_SYMS="driftline_engine_boot driftline_engine_shutdown driftline_engine_diag driftline_engine_status driftline_engine_register_path driftline_engine_abi_version driftline_engine_slot_health"
else
	ABI_SYMS="rt0 rt1 rt2 rt3 rt4"
fi
for sym in $ABI_SYMS; do
	if ! nm -D --defined-only "$OUT" 2>/dev/null | grep -qw "$sym"; then
		echo "FATAL: $sym missing from $OUT (obfuscation broke the C ABI)" >&2
		exit 1
	fi
done
if [ "$PLAIN_ENGINE" = "1" ]; then
	for sym in rt0 rt1 rt2 rt3 rt4; do
		if nm -D --defined-only "$OUT" 2>/dev/null | grep -qw "$sym"; then
			echo "FATAL: $sym must stay local in the plain engine $OUT" >&2
			exit 1
		fi
	done
	if ! readelf -d "$OUT" 2>/dev/null | grep -q 'Library soname: \[libdriftline-engine.so.1\]'; then
		echo "FATAL: plain engine SONAME is not libdriftline-engine.so.1 in $OUT" >&2
		exit 1
	fi
fi
if nm -D --defined-only "$OUT" 2>/dev/null | grep -qw service_start; then
	echo "FATAL: old service_* ABI still exported from $OUT" >&2
	exit 1
fi

# cgo writes the C header next to the output file, named after the
# output file (<basename>.h); it is a build artifact, not something the
# launchers need.
rm -f "$(dirname "$OUT")/$(basename "${OUT%.so}").h"

echo "OK: $OUT ($(du -h "$OUT" | cut -f1))"