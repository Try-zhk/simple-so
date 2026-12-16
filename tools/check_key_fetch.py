"""The launcher fetches the sealed key when it has nothing local.

A deployment uploads app.py and requirements.txt and starts. The key the modules
are sealed under arrives from the pack beside them. This serves a settings file
from a local HTTP server and checks that module_key() finds it, writes it beside
the launcher, and that the written copy is the sealed blob rather than the key.

Run: python3 tools/check_key_fetch.py
"""
import base64
import hashlib
import importlib.util
import os
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "launcher", "python", "classic"))

spec = importlib.util.spec_from_file_location(
    "applauncher", os.path.join(ROOT, "launcher", "python", "classic", "app.py"))
app = importlib.util.module_from_spec(spec)
spec.loader.exec_module(app)

HAVE_CRYPTO = True
try:
    import cryptography  # noqa: F401
except ImportError:
    HAVE_CRYPTO = False

KEY = "9f" * 32
BLOB = b""
fails = []


def check(name, cond, detail=""):
    if cond:
        print("PASS  %-46s %s" % (name, detail))
    else:
        print("FAIL  %-46s %s" % (name, detail))
        fails.append(name)


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path.endswith("/" + app.SETTINGS_ASSET):
            self.send_response(200)
            self.send_header("Content-Length", str(len(BLOB)))
            self.end_headers()
            self.wfile.write(BLOB)
            return
        self.send_response(404)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *_a):
        pass


def main():
    global BLOB
    if not HAVE_CRYPTO:
        print("SKIP  cryptography not installed")
        return 0

    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    seal_key = hashlib.sha256(b"runtime-config-seal-v1").digest()
    body = ("CODEC_KEY=%s\n" % KEY).encode()
    nonce = os.urandom(12)
    # nonce || ciphertext || tag, which is what the runtime writes and what
    # _unseal expects: the first 12 bytes are the nonce, the rest is the AEAD
    # output.
    BLOB = b"enc:v1:" + base64.b64encode(
        nonce + AESGCM(seal_key).encrypt(nonce, body, None))

    srv = HTTPServer(("127.0.0.1", 0), Handler)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()

    saved_base = app._BASE
    saved_fetch = app.fetch_settings
    try:
        with tempfile.TemporaryDirectory() as tmp:
            app._BASE = tmp
            for name in ("CODEC_KEY", "MODULE_KEY", "MODULE_KEY_HEX", "WORK_DIR"):
                os.environ.pop(name, None)
            os.environ["MODULE_URL"] = "http://127.0.0.1:%d" % port

            got = app.module_key()
            check("module_key() fetched the key", got == bytes.fromhex(KEY),
                  "%d bytes" % len(got or b""))

            written = [n for n in ("driftline-settings.dat", ".c7", "default.c7")
                       if os.path.isfile(os.path.join(tmp, n))]
            check("the fetched file was written beside the launcher",
                  len(written) == 1, written[0] if written else "none")

            if written:
                raw = open(os.path.join(tmp, written[0]), "rb").read()
                check("the written copy is sealed, not the key",
                      KEY.encode() not in raw and len(raw) > 28,
                      raw[:8].decode("latin-1"))

            # Second call must not go to the network again: the local copy is
            # enough. Point MODULE_URL at a dead port to prove it.
            os.environ["MODULE_URL"] = "http://127.0.0.1:1"
            again = app.module_key()
            check("second call uses the local copy", again == bytes.fromhex(KEY),
                  "%d bytes" % len(again or b""))
    finally:
        app._BASE = saved_base
        app.fetch_settings = saved_fetch
        os.environ.pop("MODULE_URL", None)
        srv.shutdown()

    print("\n%d failed" % len(fails))
    return 0 if not fails else 1


sys.exit(main())
