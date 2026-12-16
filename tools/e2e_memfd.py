#!/usr/bin/env python3
"""Extracted verbatim from .github/workflows/main.yml e2e job
(group14 refactor). Only change: ${{ matrix.arch }} interpolation
became os.environ["E2E_ARCH"], set by the workflow step. Run
locally against a local build for a true CI mirror:
  E2E_ARCH=x86 python3 tools/e2e_memfd.py
"""
import ctypes, json, os, sys, time
import urllib.error, urllib.request

sys.path.insert(0, "launcher/python/classic")
import app

SO = os.path.abspath("librt-" + os.environ["E2E_ARCH"] + ".so")
with open(SO, "rb") as fh:
    plain = fh.read()
assert plain[:4] == b"\x7fELF", "loader is not an ELF"

# Stage the loader bytes into a memfd, mirroring stage_module()
# (same flags, same name helper, same seal) -- but the mapping
# itself goes through the launcher's map_module(), which is the
# function under test: it must keep the fd open after CDLL.
fd = -1
for flags in (os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING | app._MFD_EXEC,
              os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING):
    try:
        fd = os.memfd_create(app._memfd_name("cache"), flags)
        break
    except (OSError, TypeError):
        fd = -1
if fd < 0:
    sys.exit("memfd_create failed on this runner")
try:
    os.write(fd, plain)
except OSError:
    os.close(fd)
    raise
app._seal(fd)
lib = app.map_module({"fd": fd, "plain": plain})
print("mapped via memfd fd=%d" % fd)

for sym in ("jpeg_CreateDecompress", "jpeg_destroy_decompress",
            "jpeg_mem_src", "jpeg_read_header", "jpeg_std_error"):
    assert hasattr(lib, sym), "missing symbol %s" % sym
lib.jpeg_CreateDecompress.argtypes = [ctypes.c_char_p]
lib.jpeg_CreateDecompress.restype = ctypes.c_void_p
err = lib.jpeg_CreateDecompress(None)
assert not err, "core boot via memfd failed: %r" % err

lib.jpeg_mem_src.argtypes = []
lib.jpeg_mem_src.restype = ctypes.c_void_p
info_ptr = lib.jpeg_mem_src()
info = {}
if info_ptr:
    try:
        info = json.loads(ctypes.string_at(info_ptr).decode())
    finally:
        ctypes.CDLL(None).free(ctypes.c_void_p(info_ptr))
print("diag: running=%r tunnel_up=%r tunnel_mode=%r tunnel_err=%r" % (
    info.get("running"), info.get("tunnel_up"),
    info.get("tunnel_mode"), info.get("tunnel_err")))
if info.get("running") is not True:
    sys.exit("core is not running after memfd boot")
if info.get("tunnel_up") is not True:
    sys.exit("tunnel_up is not true after memfd boot (decoy?)")
PORT = int(info.get("port") or 0)
if PORT != int(os.environ["SERVER_PORT"]):
    sys.exit("SERVER_PORT was not honoured: %r" % PORT)

# The subscription fills a few seconds after boot; a decoy answers
# 404, a live core 200. Poll like the envcheck step does.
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
deadline = time.time() + 20
with_tok = None
while with_tok != 200 and time.time() < deadline:
    with_tok = http("memfd?token=" + os.environ["SUB_TOKEN"])
    if with_tok != 200:
        time.sleep(0.5)
no_tok = http("memfd")
print("subscription with token=%r without=%r" % (with_tok, no_tok))
if with_tok != 200:
    sys.exit("tokenised subscription never became 200 after memfd boot")
if no_tok != 404:
    sys.exit("token gate did not reject a request without a token")

maps = open("/proc/self/maps").read()
if "memfd:" not in maps:
    sys.exit("core was not mapped from a memfd")
print("maps: memfd present")
lib.jpeg_destroy_decompress()
print("memfd boot + diag + subscription checks passed")
