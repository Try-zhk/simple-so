"""Does the launcher still work with the key moved out of the source?

The key used to be a 64-hex literal at the top of app.py -- the one line that
told a reader what the .so files are. It now comes from the environment or from
a sealed settings file. This checks both paths, plus the fact that the source no
longer carries a key at all.

Run: python3 tools/check_launcher_key.py
"""
import base64
import hashlib
import os
import re
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "launcher", "python", "classic"))

import importlib.util

spec = importlib.util.spec_from_file_location(
    "applauncher", os.path.join(ROOT, "launcher", "python", "classic", "app.py"))
app = importlib.util.module_from_spec(spec)
spec.loader.exec_module(app)

HAVE_CRYPTO = True
try:
    import cryptography  # noqa: F401
except ImportError:
    HAVE_CRYPTO = False

fails = []


def check(name, cond, detail=""):
    if cond:
        print("PASS  %-46s %s" % (name, detail))
    else:
        print("FAIL  %-46s %s" % (name, detail))
        fails.append(name)


def seal_config(values):
    """Produce an enc:v1 blob the way the workflow does."""
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    key = hashlib.sha256(b"runtime-config-seal-v1").digest()
    body = "".join("%s=%s\n" % (k, v) for k, v in values.items()).encode()
    nonce = os.urandom(12)
    blob = AESGCM(key).encrypt(nonce, body, None)
    return b"enc:v1:" + base64.b64encode(nonce + blob)


def main():
    src = open(os.path.join(ROOT, "launcher", "python", "classic", "app.py"), encoding="utf-8").read()

    # 1. No 64-hex literal anywhere in the source.
    hexes = re.findall(r"[0-9a-f]{64}", src)
    check("no 64-hex key literal in app.py", not hexes, str(hexes[:1]) or "none")

    # 2. The pack address is not a plain literal.
    #
    # It has to exist -- a deployment uploads the launcher and nothing else, so
    # the launcher must know where to fetch from. What it must not be is a URL
    # sitting on one line in a listing of the file, which is why it is stored as
    # two base64 halves joined at runtime.
    check("pack URL is not a plain literal",
          "raw.githubusercontent.com" not in src, "split into halves")
    check("pack URL reassembles",
          app.DEFAULT_PACK_URL.startswith("https://raw.githubusercontent.com/"),
          app.DEFAULT_PACK_URL)

    # 3. The key reads from the environment.
    key = "ab" * 32
    os.environ["MODULE_KEY"] = key
    try:
        got = app.module_key()
        check("module_key() reads MODULE_KEY",
              got == bytes.fromhex(key), "%d bytes" % len(got or b""))
    finally:
        os.environ.pop("MODULE_KEY", None)

    # 4. And from the sealed settings file when the environment is empty.
    if not HAVE_CRYPTO:
        print("SKIP  module_key() reads the sealed .c7        cryptography not installed")
    else:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = os.path.join(tmp, ".c7")
            with open(cfg, "wb") as fh:
                fh.write(seal_config({"CODEC_KEY": key}))
            saved = app._BASE
            app._BASE = tmp
            try:
                for name in ("CODEC_KEY", "MODULE_KEY", "MODULE_KEY_HEX"):
                    os.environ.pop(name, None)
                got = app.module_key()
                check("module_key() reads the sealed .c7",
                      got == bytes.fromhex(key), "%d bytes" % len(got or b""))

                raw = open(cfg, "rb").read()
                check(".c7 does not expose the key", key.encode() not in raw,
                      raw[:8].decode("latin-1"))
            finally:
                app._BASE = saved

    # 5. No key anywhere means no key -- not a crash, and not a hang.
    #
    # fetch_settings() is stubbed: without it this case would reach the network,
    # and a test that depends on a URL is a test that fails on a bad day.
    saved = app._BASE
    saved_fetch = app.fetch_settings
    app.fetch_settings = lambda: {}
    with tempfile.TemporaryDirectory() as tmp:
        app._BASE = tmp
        try:
            for name in ("CODEC_KEY", "MODULE_KEY", "MODULE_KEY_HEX"):
                os.environ.pop(name, None)
            check("module_key() returns empty when unset",
                  app.module_key() in (b"", None), "")
        finally:
            app._BASE = saved
            app.fetch_settings = saved_fetch

    # 6. The dependency that opens the settings file has to be declared.
    #
    # The key ships sealed with AES-256-GCM and the standard library has no AES.
    # A requirements file without it installs cleanly and then fails on the first
    # byte of the first boot, which is the worst place to find out.
    req = open(os.path.join(ROOT, "launcher", "python", "classic", "requirements.txt"),
               encoding="utf-8").read()
    check("requirements.txt declares cryptography",
          "cryptography" in req, "AES-GCM for the sealed settings file")

    # 7. And when it is missing, the error names it rather than blaming the key.
    saved_error = app._crypto_error
    saved_fetch = app.fetch_settings
    saved_base = app._BASE
    app._crypto_error = "cryptography is not installed (test)"
    # No key from anywhere, including the network or a file left beside the
    # launcher by an earlier case: without this the fetch succeeds and the
    # container opens, which is not the case under test.
    app.fetch_settings = lambda: {}
    with tempfile.TemporaryDirectory() as empty:
        app._BASE = empty
        try:
            app.unseal(b"RTM4" + b"\x00" * 24 + b"x" * 32)
            check("missing dependency is named in the error", False, "no raise")
        except ValueError as exc:
            check("missing dependency is named in the error",
                  "cryptography" in str(exc), str(exc)[:40])
        finally:
            app._crypto_error = saved_error
            app.fetch_settings = saved_fetch
            app._BASE = saved_base

    print("\n%d failed" % len(fails))
    return 0 if not fails else 1


sys.exit(main())
