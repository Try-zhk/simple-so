"""Boot the just-built core and fetch the favicon a browser actually gets.

The served bytes are what tools/check_woff2.py then decodes with Pillow,
so this script boots the core, downloads /favicon.ico over loopback and
writes it to a file. (Legacy filename: Driftline ships no font; the
favicon is its one binary asset.) It used to live inline in
.github/workflows/main.yml; extracting it means the step is one line and
the boot logic can be run and linted on its own.

The boot environment comes from the caller, not from this script: rt0 reads
APP_BASE_DIR with a raw os.Getenv, which misses variables set after exec
even before dlopen (see tools/check_disk_secrets.py header for the proof),
so the workflow step sets SERVER_PORT / APP_BASE_DIR / NOTIFY_ON /
EXPORT_FILE / KSRT_STEALTH in `env:`.

Run: SERVER_PORT=38491 APP_BASE_DIR=/tmp/woff2check NOTIFY_ON=0 \\
         EXPORT_FILE=0 KSRT_STEALTH=0 \\
         python3 tools/check_woff2_boot.py librt-core-x86.so build/favicon.ico
"""
import ctypes
import os
import socket
import sys
import time
import urllib.request


def main():
    so = sys.argv[1] if len(sys.argv) > 1 else "librt-core-x86.so"
    out_path = sys.argv[2] if len(sys.argv) > 2 else "build/favicon.ico"
    port = int(os.environ.get("SERVER_PORT", "38491"))

    lib = None
    try:
        lib = ctypes.CDLL(os.path.abspath(so))
        lib.rt0.argtypes = [ctypes.c_char_p]
        lib.rt0.restype = ctypes.c_void_p
        lib.rt1.argtypes = []
        lib.rt1.restype = ctypes.c_int
        if lib.rt0(None):
            sys.exit("rt0 failed")
        for _ in range(80):
            try:
                socket.create_connection(("127.0.0.1", port), timeout=1).close()
                break
            except OSError:
                time.sleep(0.25)
        else:
            sys.exit("port %d never opened" % port)
        with urllib.request.urlopen(
                "http://127.0.0.1:%d/favicon.ico" % port,
                timeout=10) as resp:
            data = resp.read()
            status = resp.status
        os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
        with open(out_path, "wb") as fh:
            fh.write(data)
        print("served favicon: %d bytes, status %s" % (len(data), status))
    finally:
        if lib is not None:
            lib.rt1()


if __name__ == "__main__":
    main()
