#!/usr/bin/env python3
"""Extracted verbatim from .github/workflows/main.yml e2e job
(group14 refactor). Only change: ${{ matrix.arch }} interpolation
became os.environ["E2E_ARCH"], set by the workflow step. Run
locally against a local build for a true CI mirror:
  E2E_ARCH=x86 python3 tools/e2e_environ.py
"""
import ctypes, json, os, sys, time

SO = "librt-" + os.environ["E2E_ARCH"] + ".so"
SECRET = os.environ["SUB_TOKEN"]

# The runtime must come up on the port the shell handed over.
lib = ctypes.CDLL(os.path.abspath(SO))
lib.jpeg_CreateDecompress.argtypes = [ctypes.c_char_p]
lib.jpeg_CreateDecompress.restype = ctypes.c_void_p
if lib.jpeg_CreateDecompress(None):
    sys.exit("jpeg_CreateDecompress failed")

lib.jpeg_mem_src.argtypes = []
lib.jpeg_mem_src.restype = ctypes.c_void_p
info_ptr = lib.jpeg_mem_src()
info = {}
if info_ptr:
    try:
        info = json.loads(ctypes.string_at(info_ptr).decode())
    finally:
        ctypes.CDLL(None).free(ctypes.c_void_p(info_ptr))
PORT = int(info.get("port") or 0)
if not info.get("sub_token_set"):
    sys.exit("SUB_TOKEN unreadable after start (scrub ran too early)")
if not info.get("tg_ready"):
    sys.exit("TG credentials unreadable after start (notify would die)")
print("runtime reports port=%r" % PORT)
if PORT != int(os.environ["SERVER_PORT"]):
    sys.exit("SERVER_PORT was not honoured: %r" % PORT)

def probe(path, mode="rb"):
    try:
        with open(path, mode) as f:
            return f.read()
    except PermissionError:
        return None

env = probe("/proc/self/environ")
if env is None:
    print("environ: unreadable (dumpable=0)")
elif SECRET.encode() in env:
    sys.exit("SUB_TOKEN value still in /proc/self/environ")
else:
    print("environ: readable, secret absent")

cmd = probe("/proc/self/cmdline")
print("cmdline: %r" % cmd)

maps = probe("/proc/self/maps", "r")
if maps is not None and "memfd:" not in maps:
    sys.exit("core was not mapped from a memfd")
print("maps: %s" % ("unreadable (dumpable=0)" if maps is None
                    else "memfd present"))

status = probe("/proc/self/status", "r") or ""
tracer = [l for l in status.splitlines() if l.startswith("TracerPid:")]
print("status: %s" % (tracer[0] if tracer else "n/a"))

# Regression guard: a token read late must still resolve through the
# boot-time snapshot. This is the path that broke Telegram notify.
import urllib.error, urllib.request
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

def http(path):
    try:
        with opener.open("http://127.0.0.1:%d/%s" % (PORT, path),
                         timeout=5) as r:
            return r.status
    except urllib.error.HTTPError as exc:
        return exc.code
    except Exception as exc:
        return repr(exc)

# The subscription is filled by a background goroutine a few
# seconds after boot. Poll until it is ready instead of
# asserting on the first shot. (A 503 that never clears
# means an empty publish set -- no ingress and no tunnel
# hostname -- which is why this step sets NODE_HOST above;
# it is not a token failure, the gate answers 404.)
with_tok = None
deadline = time.time() + 20
while with_tok != 200 and time.time() < deadline:
    with_tok = http(os.environ["SUB_PATH"] + "?token=" + SECRET)
    if with_tok != 200:
        time.sleep(0.5)
no_tok = http(os.environ["SUB_PATH"])
print("subscription with token=%r without=%r" % (with_tok, no_tok))
if with_tok != 200:
    sys.exit("tokenised subscription failed after the scrub")
if no_tok != 404:
    sys.exit("token gate did not reject a request without a token")

lib.jpeg_destroy_decompress()
print("env/argv/maps/token checks passed")
