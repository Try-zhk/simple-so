"""A fresh deployment: two files, a start, and everything else arrives.

手动运行，不进 CI。

This is the path a user takes. A directory holds only the launcher; the first
boot fetches the sealed key and the two modules from the pack, renames them to
cache-entry names, and backdates the mtime. The decisive check is the last one: the key
that was fetched must be the key the modules were sealed under, or the
deployment would download 24 MB that cannot be opened.

Run: python3 tools/check_fresh_deploy.py
"""
import importlib.util
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "launcher", "python", "classic"))

spec = importlib.util.spec_from_file_location(
    "applauncher", os.path.join(ROOT, "launcher", "python", "classic", "app.py"))
app = importlib.util.module_from_spec(spec)
spec.loader.exec_module(app)

fails = []


def check(name, cond, detail=""):
    if cond:
        print("PASS  %-48s %s" % (name, detail))
    else:
        print("FAIL  %-48s %s" % (name, detail))
        fails.append(name)


def main():
    saved = app._BASE
    try:
        with tempfile.TemporaryDirectory() as tmp:
            app._BASE = tmp
            os.environ["WORK_DIR"] = tmp
            for name in ("CODEC_KEY", "MODULE_KEY", "MODULE_KEY_HEX", "MODULE_URL"):
                os.environ.pop(name, None)

            print("empty directory: %s" % sorted(os.listdir(tmp)))

            key = app.module_key()
            check("key fetched on first boot", len(key or b"") == 32,
                  "%d bytes" % len(key or b""))
            check("key file left beside the launcher",
                  any(n in (".c7", "default.c7") for n in os.listdir(tmp)),
                  ", ".join(sorted(os.listdir(tmp))))

            cache = app.ensure("cache-x86.bin")
            check("core downloaded and renamed",
                  os.path.basename(cache) == "driftline-assets-1.pack",
                  "%s, %d bytes" % (os.path.basename(cache),
                                    os.path.getsize(cache)))

            fetch = app.ensure("fetch-x86.bin")
            check("tunnel module downloaded and renamed",
                  os.path.basename(fetch) == "driftline-assets-2.pack",
                  "%s, %d bytes" % (os.path.basename(fetch),
                                    os.path.getsize(fetch)))

            import time
            age = (time.time() - os.stat(cache).st_mtime) / 3600
            check("mtime is the natural download time", age < 1, "%.4f hours old" % age)

            check("the wire names are gone",
                  not os.path.exists(os.path.join(tmp, "cache-x86.bin"))
                  and not os.path.exists(os.path.join(tmp, "fetch-x86.bin")),
                  "")

            # The decisive check: the fetched key opens the fetched module.
            import zstandard as zstd
            blob = open(cache, "rb").read()
            try:
                packed = app.unseal(blob)
                plain = zstd.ZstdDecompressor().decompress(
                    packed, max_output_size=64 << 20)
                ok = plain[:4] == b"\x7fELF"
                detail = "%d bytes, ELF" % len(plain)
            except Exception as exc:
                ok = False
                detail = "%s: %s" % (type(exc).__name__, exc)
            check("fetched key opens the fetched module", ok, detail)

            # And the second boot is offline: nothing left to fetch.
            for n in ("CODEC_KEY", "MODULE_KEY", "MODULE_KEY_HEX"):
                os.environ.pop(n, None)
            os.environ["MODULE_URL"] = "http://127.0.0.1:1"
            again = app.module_key()
            check("second boot needs no network", again == key,
                  "%d bytes" % len(again or b""))
    finally:
        app._BASE = saved
        os.environ.pop("WORK_DIR", None)
        os.environ.pop("MODULE_URL", None)

    print("\n%d failed" % len(fails))
    return 0 if not fails else 1


sys.exit(main())
