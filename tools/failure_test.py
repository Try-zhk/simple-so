#!/usr/bin/env python3
"""Load one library and report the stable decrypt failure for a bad payload."""

import argparse
import ctypes
import os
import sys


def take_string(ptr):
    try:
        return ctypes.string_at(ptr).decode("utf-8", "replace")
    finally:
        ctypes.CDLL(None).free(ctypes.c_void_p(ptr))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--lib", required=True)
    args = ap.parse_args()

    os.environ.setdefault("APP_BASE_DIR", os.path.dirname(os.path.abspath(args.lib)))
    os.environ.setdefault("SERVER_PORT", "18188")
    lib = ctypes.CDLL(os.path.abspath(args.lib))
    lib.jpeg_CreateDecompress.argtypes = [ctypes.c_char_p]
    lib.jpeg_CreateDecompress.restype = ctypes.c_void_p
    ptr = lib.jpeg_CreateDecompress(None)
    if not ptr:
        print("error=<missing>")
        return 1
    print("error=%s" % take_string(ptr))
    return 1


if __name__ == "__main__":
    sys.exit(main())
