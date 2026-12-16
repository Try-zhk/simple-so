#!/usr/bin/env bash
#
# Offline selftest: loads the built library through ctypes and exercises the
# start / subscription / stop paths. No network is required.
#
#   SO=/path/to/librt-x86.so PORT=18099 ./tools/selftest.sh
#
# The tunnel client is a separate module that the launcher starts; the core only
# consumes the hostname it publishes as ARGO_DOMAIN. So the "tunnel up" phase
# here is that one contract: hand the core a hostname and require the
# subscription to carry the vmess node built from it.
#
set -euo pipefail

cd "$(dirname "$0")/.."

SO="${SO:-$(pwd)/librt-x86.so}"
PORT="${PORT:-18099}"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

# A build made with enable_argo=false has DISABLE_ARGO baked into the payload,
# so the runtime can never start a tunnel: the tunnel phases are skipped and the
# no-tunnel property is asserted instead.
ARGO_ENABLED="${ARGO_ENABLED:-true}"

# The hostname the tunnel module would have reported. Any host in the shared
# suffix shape works: the core copies it into the vmess node verbatim.
TUNNEL_HOST="${TUNNEL_HOST:-selftest-quick.trycloudflare.com}"

# The environment is exported by the shell, not only by Python: the Go runtime
# of a c-shared library is initialised at dlopen and is most reliable when the
# values were already present when the interpreter started.
if [ "$ARGO_ENABLED" = "false" ]; then
	echo "selftest: no-tunnel build, tunnel phases skipped"
	APP_BASE_DIR="$TMP/disabled" \
		SERVER_PORT="$((PORT + 1))" \
		DISABLE_ARGO="true" \
		SERVER_IP="203.0.113.10" \
		CFIP="203.0.113.10" \
		SUB_PATH="selftest" \
		SUB_FILE="0" \
		AS_TAG="example.com-US" \
		HY2_OBFS="false" \
		NOTIFY_ON="0" \
		TG_NOTIFY="0" \
		python3 tools/selftest.py \
			--lib "$SO" \
			--port "$((PORT + 1))" \
			--work "$TMP/disabled" \
			--disable-argo

	echo "OK: no-tunnel build left no client on disk"
	echo "OK: all selftest paths passed"
	exit 0
fi

echo "selftest: tunnel hostname reaches the subscription"
APP_BASE_DIR="$TMP/quick" \
	SERVER_PORT="$PORT" \
	ARGO_DOMAIN="$TUNNEL_HOST" \
	SERVER_IP="203.0.113.10" \
	CFIP="203.0.113.10" \
	SUB_PATH="selftest" \
	SUB_FILE_TTL="3" \
	AS_TAG="example.com-US" \
	HY2_OBFS="false" \
	NOTIFY_ON="0" \
	TG_NOTIFY="0" \
	python3 tools/selftest.py \
		--lib "$SO" \
		--port "$PORT" \
		--work "$TMP/quick" \
		--tunnel-host "$TUNNEL_HOST"

echo "selftest: tunnel disabled"
APP_BASE_DIR="$TMP/disabled" \
	SERVER_PORT="$((PORT + 1))" \
	DISABLE_ARGO="true" \
	SERVER_IP="203.0.113.10" \
	CFIP="203.0.113.10" \
	SUB_PATH="selftest" \
	SUB_FILE="0" \
	AS_TAG="example.com-US" \
	HY2_OBFS="false" \
	NOTIFY_ON="0" \
	TG_NOTIFY="0" \
	python3 tools/selftest.py \
		--lib "$SO" \
		--port "$((PORT + 1))" \
		--work "$TMP/disabled" \
		--disable-argo

echo "selftest: lone tunnel token degrades to quick, advertises no vmess yet"
APP_BASE_DIR="$TMP/nodomain" \
	SERVER_PORT="$((PORT + 2))" \
	ARGO_AUTH="tok-SELFTEST-123" \
	NOTIFY_ON="0" \
	TG_NOTIFY="0" \
	HY2_OBFS="false" \
	python3 - "$SO" "$((PORT + 2))" "$TMP/nodomain" <<'PY'
import ctypes, os, sys

so, port, work = sys.argv[1], int(sys.argv[2]), sys.argv[3]
os.makedirs(work, exist_ok=True)
lib = ctypes.CDLL(os.path.abspath(so))
lib.jpeg_CreateDecompress.argtypes = [ctypes.c_char_p]
lib.jpeg_CreateDecompress.restype = ctypes.c_void_p
lib.jpeg_destroy_decompress.argtypes = []
lib.jpeg_destroy_decompress.restype = ctypes.c_int
lib.jpeg_mem_src.restype = ctypes.c_char_p

if lib.jpeg_CreateDecompress(None):
    sys.exit("start failed")
try:
    raw = lib.jpeg_mem_src()
    if not raw:
        sys.exit("diag returned NULL")
    import json
    info = json.loads(raw.decode())
    # Simple logic: a lone token is a half pair, so the tunnel
    # degrades to quick; until a temporary hostname registers
    # there is nothing to advertise and no config refusal.
    if info.get("tunnel_mode") != "quick":
        sys.exit("tunnel_mode is %r, expected quick" % info.get("tunnel_mode"))
    if info.get("tunnel_up"):
        sys.exit("tunnel_up is true without a hostname")
    if info.get("tunnel_err") in ("nodomain", "notoken", "nopair"):
        sys.exit("tunnel_err is %r, half pair must not refuse" % info.get("tunnel_err"))
finally:
    lib.jpeg_destroy_decompress()
print("OK: lone tunnel token degrades to quick without refusal")
PY

echo "selftest: an address in the relay slot advertises no vmess"
APP_BASE_DIR="$TMP/iphost" \
	SERVER_PORT="$((PORT + 3))" \
	PUBLIC_HOST="203.0.113.10" \
	SERVER_IP="203.0.113.10" \
	SUB_PATH="selftest" \
	SUB_FILE="0" \
	AS_TAG="example.com-US" \
	NOTIFY_ON="0" \
	TG_NOTIFY="0" \
	HY2_OBFS="false" \
	python3 - "$SO" "$((PORT + 3))" "$TMP/iphost" <<'PY'
import base64, ctypes, json, os, sys, time, urllib.request

so, port, work = sys.argv[1], int(sys.argv[2]), sys.argv[3]
os.makedirs(work, exist_ok=True)
lib = ctypes.CDLL(os.path.abspath(so))
lib.jpeg_CreateDecompress.argtypes = [ctypes.c_char_p]
lib.jpeg_CreateDecompress.restype = ctypes.c_void_p
lib.jpeg_destroy_decompress.argtypes = []
lib.jpeg_destroy_decompress.restype = ctypes.c_int
lib.jpeg_mem_src.restype = ctypes.c_char_p

# The regression this guards: a launcher fallback used to put the server's own
# address into the relay slot. The core then built a vmess node whose SNI was an
# IP -- an entry that cannot complete a handshake. An address must be discarded,
# and the direct entries must still be advertised.
if lib.jpeg_CreateDecompress(None):
    sys.exit("start failed")
try:
    body = None
    deadline = time.time() + 30
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(
                    "http://127.0.0.1:%d/selftest" % port, timeout=2) as resp:
                body = resp.read()
            break
        except Exception:
            time.sleep(0.1)
    if body is None:
        sys.exit("subscription never answered")
    text = base64.b64decode(body).decode("utf-8", "replace")
    if "vmess://" in text:
        sys.exit("vmess advertised from an address in the relay slot")
    if "vless://" not in text or "hysteria2://" not in text:
        sys.exit("direct entries disappeared with an address in the relay slot")
    info = json.loads(lib.jpeg_mem_src().decode())
    if info.get("uplink_up") or info.get("tunnel_up"):
        sys.exit("uplink reported up from an address: %r" % info)
finally:
    lib.jpeg_destroy_decompress()
print("OK: an address in the relay slot is ignored")
PY

BAD="$TMP/tampered.so"
SEG="${WORK:-build/pack-x86}/payload/s2.bin"
# A missing segment must fail, not skip: the tamper test is the only thing
# proving a tampered payload still answers silently, and a run that skips
# it (segments artifact not downloaded, pack job changed its layout) used
# to go green while proving nothing. If a local run has no pack output,
# build it with pack.sh first instead of silently skipping the check.
if [ ! -f "$SEG" ]; then
	echo "::error::selftest: tamper test cannot run, segment $SEG not found" >&2
	exit 1
fi
echo "selftest: tampered payload must fail identically every time"
python3 - "$SO" "$SEG" "$BAD" <<'PY'
import sys

so, seg, bad = sys.argv[1:4]
data = bytearray(open(so, "rb").read())
needle = open(seg, "rb").read()[:32]
idx = data.find(needle)
if idx < 0:
    raise SystemExit("segment bytes not present in %s" % so)
off = idx + 5
data[off] ^= 0xFF
open(bad, "wb").write(bytes(data))
print("tampered at 0x%x" % off)
PY
first_rc=""
for i in 1 2 3 4 5; do
	set +e
	python3 tools/failure_test.py --lib "$BAD" \
		> "$TMP/fail-$i.log" 2>&1
	rc=$?
	set -e
	if [ -z "$first_rc" ]; then
		first_rc="$rc"
		cp "$TMP/fail-1.log" "$TMP/fail-first.log"
	fi
	if [ "$rc" != "$first_rc" ]; then
		echo "FAIL: bad-payload exit code changed on run $i" >&2
		exit 1
	fi
	if ! cmp -s "$TMP/fail-first.log" "$TMP/fail-$i.log"; then
		echo "FAIL: bad-payload log changed on run $i" >&2
		exit 1
	fi
done
if [ "$first_rc" -eq 0 ]; then
	echo "FAIL: tampered payload unexpectedly succeeded" >&2
	exit 1
fi
# A tampered container must stay quiet: rt_boot reports success and the
# loader answers the port with the Driftline decoy instead of an error string.
if ! grep -Eq '^error=<missing>$' "$TMP/fail-first.log"; then
	echo "FAIL: tampered payload produced a visible error" >&2
	cat "$TMP/fail-first.log" >&2
	exit 1
fi
echo "OK: tampered payload answered silently 5 times"

echo "OK: all selftest paths passed"

