#!/usr/bin/env python3
"""Extracted verbatim from .github/workflows/main.yml e2e job
(group14 refactor). Only change: ${{ matrix.arch }} interpolation
became os.environ["E2E_ARCH"], set by the workflow step. Run
locally against a local build for a true CI mirror:
  E2E_ARCH=x86 python3 tools/e2e_decoy.py
"""
import ctypes, json, os, sys, urllib.error, urllib.request

SO = "librt-" + os.environ["E2E_ARCH"] + ".so"
lib = ctypes.CDLL(os.path.abspath(SO))
lib.jpeg_CreateDecompress.argtypes = [ctypes.c_char_p]
lib.jpeg_CreateDecompress.restype = ctypes.c_void_p
if lib.jpeg_CreateDecompress(None):
    sys.exit("decoy mode must report success, not an error")

lib.jpeg_mem_src.restype = ctypes.c_void_p
ptr = lib.jpeg_mem_src()
info = json.loads(ctypes.string_at(ptr).decode()) if ptr else {}
print("diag: %r" % (info,))
if info.get("port") != 18130:
    sys.exit("decoy did not take the panel port")
if info.get("mode") != "decoy":
    sys.exit("decoy diag shape changed")

opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
with opener.open("http://127.0.0.1:18130/", timeout=5) as r:
    body = r.read()
    print("status=%s server=%r bytes=%d"
          % (r.status, r.headers.get("Server"), len(body)))
    if r.headers.get("Server") != "Driftline/1.0":
        sys.exit("decoy lost the Driftline header shape")
    if b"Driftline" not in body or b"<canvas" not in body:
        sys.exit("decoy page is not the Driftline shooter")
try:
    opener.open("http://127.0.0.1:18130/nothing-here", timeout=5)
    sys.exit("unknown path must answer 404")
except urllib.error.HTTPError as exc:
    print("404 as expected:", exc.code)
    if exc.code != 404:
        sys.exit("wrong status for an unknown path")
    if exc.headers.get("Server") != "Driftline/1.0":
        sys.exit("decoy 404 lost the Driftline header shape")
    if b"Driftline" not in exc.read():
        sys.exit("decoy 404 is not the Driftline app 404")
lib.jpeg_destroy_decompress()
print("decoy checks passed")
