#!/usr/bin/env python3
"""Runtime self-disarm + next-start re-fetch test.

Runs after the x86_64 build in CI: copies the built libjpeg.so to a
temporary directory, triggers init through jpeg_status(), and checks
that the on-disk file was atomically swapped for a plain system
libjpeg (no jpeg_status export). Then exercises the launcher's
decision helpers from app.py (lifted out by AST, like
test_update_guard.py) to prove a plain placeholder counts as
"no usable local codec" and therefore triggers a re-fetch on the
next start.
"""
import ast
import ctypes
import json
import os
import shutil
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
WANT = {"_parse_version", "_should_replace", "_is_our_codec",
        "_usable_codec", "_swapped_decoy"}


def load_helpers():
    src = open(os.path.join(ROOT, "app.py"), encoding="utf-8").read()
    tree = ast.parse(src)
    body = [n for n in tree.body
            if isinstance(n, ast.FunctionDef) and n.name in WANT]
    version = None
    for n in tree.body:
        if (isinstance(n, ast.Assign)
                and getattr(n.targets[0], "id", "") == "_BUILD_VERSION"):
            version = ast.literal_eval(n.value)
    assert len(body) == len(WANT), "launcher helpers not found"
    ns = {"os": os, "_arch_matches": lambda p: True,
          "_BUILD_VERSION": version}
    exec(compile(ast.Module(body=body, type_ignores=[]), "app.py", "exec"), ns)
    return ns


def main():
    args = sys.argv[1:]
    keep_check = False
    if args and args[0] == "--keep-check":
        keep_check = True
        args = args[1:]
    if len(args) != 1:
        print("usage: test_swap.py [--keep-check] <built libjpeg.so>")
        return 2
    built = os.path.abspath(args[0])
    ns = load_helpers()
    assert ns["_is_our_codec"](built) is True, "built codec lacks jpeg_status"
    assert ns["_usable_codec"](built) is True

    tmp = tempfile.mkdtemp(prefix="swap-test-")
    try:
        target = os.path.join(tmp, "libjpeg.so")
        shutil.copy2(built, target)
        orig = os.path.getsize(target)
        if keep_check:
            # Resource updates disabled: the launcher sets this so the
            # codec keeps its real file on disk for a network-free restart.
            os.environ["IMGKIT_KEEP_CODEC"] = "1"
        lib = ctypes.CDLL(target)
        lib.jpeg_status.restype = ctypes.c_char_p
        st = json.loads(lib.jpeg_status().decode())
        assert st.get("running") is False, st

        data = open(target, "rb").read()
        if keep_check:
            assert b"jpeg_status" in data[:1 << 20], "keep flag ignored: file was swapped"
            assert len(data) == orig, "keep flag ignored: size changed"
            print("keep-check ok: %d bytes kept, no swap" % orig)
            return 0
        if b"jpeg_status" in data[:1 << 20]:
            if os.environ.get("EXPECT_SWAP") == "1":
                print("FAIL: no system libjpeg found; swap did not happen")
                return 1
            print("SKIP: no system libjpeg on this host; swap not exercised")
            return 0

        assert data[:4] == b"\x7fELF", "swapped file is not ELF"
        assert len(data) < 2 * 1024 * 1024, "swapped file still huge: %d" % len(data)
        # The loader keeps answering after the swap.
        st2 = json.loads(lib.jpeg_status().decode())
        assert st2.get("running") is False, st2
        # The placeholder is loadable as a plain library.
        ctypes.CDLL(target)

        # Next start: the placeholder is not the service codec, so the
        # launcher treats it as unusable and re-fetches the real build.
        assert ns["_is_our_codec"](target) is False
        assert ns["_usable_codec"](target) is False
        assert ns["_swapped_decoy"](target) is True
        assert ns["_should_replace"](ns["_BUILD_VERSION"], False) is True
        assert ns["_should_replace"](ns["_BUILD_VERSION"], True) is False

        # Same call again: no second swap, no crash.
        assert lib.jpeg_status() is not None
        print("swap ok: %d -> %d bytes; next start re-fetches" % (orig, len(data)))
        return 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
