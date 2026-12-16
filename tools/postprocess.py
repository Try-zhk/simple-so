#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""postprocess.py -- final pass over the linked loader.

    python3 tools/postprocess.py librt-x86.so [--pad-max 4096] [--require-tools]

Steps:

  1. strip -s, and drop .comment / .note.gnu.build-id when binutils is present
  2. zero any remaining .comment payload in the file (fallback when it is not)
  3. append a random tail of 0..pad-max bytes, so two builds of the same source
     do not hash to the same file and a published hash cannot be used to prove
     what a deployed file is
  4. print the final size and section list summary for the CI log

--require-tools makes a missing strip/objcopy a hard failure (CI uses it so a
silently unstripped build cannot be published).
"""

from __future__ import annotations

import argparse
import os
import random
import shutil
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from audit import elfsections  # noqa: E402


def run(cmd) -> int:
    proc = subprocess.run(cmd, capture_output=True)
    if proc.returncode != 0:
        sys.stderr.write(proc.stderr.decode("utf-8", "replace"))
    return proc.returncode


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("file")
    ap.add_argument("--pad-max", type=int, default=4096)
    ap.add_argument("--require-tools", action="store_true")
    args = ap.parse_args()

    if not os.path.isfile(args.file):
        print("postprocess: missing %s" % args.file)
        return 1

    strip = shutil.which("strip")
    objcopy = shutil.which("objcopy")
    if args.require_tools and (strip is None or objcopy is None):
        print("postprocess: binutils (strip/objcopy) not found")
        return 1

    if strip:
        run([strip, "-s", args.file])
    if objcopy:
        for sec in (".comment", ".note.gnu.build-id", ".note.go.buildid"):
            run([objcopy, "-R", sec, args.file])
        # ld -r -b binary exports _binary_sN_bin_{start,end,size} as GLOBAL.
        # They are internal detail: turn them local so the dynamic symbol table
        # shows nothing about how the payload is stored.
        for k in range(4):
            for suffix in ("start", "end", "size"):
                run([objcopy, "--localize-symbol=_binary_s%d_bin_%s" % (k, suffix),
                     args.file])

    # Fallback: blank any leftover .comment payload in place.
    data = bytearray(open(args.file, "rb").read())
    for name, off, size in elfsections(bytes(data)) or []:
        if name == ".comment" and size > 0:
            data[off:off + size] = b"\0" * size

    pad = random.SystemRandom().randrange(0, max(0, args.pad_max) + 1)
    if pad:
        data += random.SystemRandom().randbytes(pad)

    with open(args.file, "wb") as f:
        f.write(bytes(data))
    os.chmod(args.file, 0o755)

    secs = elfsections(bytes(data)) or []
    print("postprocess: %s -> %d bytes, %d sections, pad=%d"
          % (args.file, len(data), len(secs), pad))
    print("postprocess: sections=%s" % ",".join(n for n, _, _ in secs if n))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
