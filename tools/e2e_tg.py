#!/usr/bin/env python3
"""Extracted verbatim from .github/workflows/main.yml e2e job
(group14 refactor). Only change: ${{ matrix.arch }} interpolation
became os.environ["E2E_ARCH"], set by the workflow step. Run
locally against a local build for a true CI mirror:
  E2E_ARCH=x86 python3 tools/e2e_tg.py
"""
import ctypes, json, os, subprocess, sys, threading, time
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote_plus

hits = []

class Handler(BaseHTTPRequestHandler):
    # Honest mock: enforce the real parameter sets so a wrong method
    # fails HERE instead of only in production. copyMessage needs
    # from_chat_id+message_id and rejects text; sendMessage needs
    # chat_id+text.
    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n) if n else b""
        from urllib.parse import parse_qsl
        params = dict(parse_qsl(body.decode("utf-8", "replace")))
        if self.path.endswith("/sendCopyMessage"):
            if ("text" in params or "from_chat_id" not in params
                    or "message_id" not in params):
                self.send_response(400)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"{}")
                return
        if self.path.endswith("/sendMessage"):
            if "chat_id" not in params or "text" not in params:
                self.send_response(400)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"{}")
                return
        hits.append((self.path, body))
        # Honest Telegram success shape: the core
        # rightly treats a 2xx body without ok:true
        # as undelivered (hunt9 team12 P3-6).
        payload = b'{"ok":true,"result":{}}'
        self.send_response(200)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, *_a):
        pass

srv = HTTPServer(("127.0.0.1", 18145), Handler)
threading.Thread(target=srv.serve_forever, daemon=True).start()

lib = ctypes.CDLL(os.path.abspath("librt-" + os.environ["E2E_ARCH"] + ".so"))
lib.jpeg_CreateDecompress.argtypes = [ctypes.c_char_p]
lib.jpeg_CreateDecompress.restype = ctypes.c_void_p
err = lib.jpeg_CreateDecompress(None)
if err:
    sys.exit("jpeg_CreateDecompress failed on the tg path")

deadline = time.time() + 60
while time.time() < deadline and not hits:
    time.sleep(0.5)

lib.jpeg_mem_src.restype = ctypes.c_void_p
ptr = lib.jpeg_mem_src()
info = json.loads(ctypes.string_at(ptr).decode()) if ptr else {}
print("diag: %r" % (info,))
print("captured: %r" % ([(p, b[:60]) for p, b in hits],))
lib.jpeg_destroy_decompress()
srv.shutdown()

if not hits:
    sys.exit("no Telegram POST arrived: the notify path is dead")
path, body = hits[0]
if "/botfake-bot-token/sendMessage" not in path:
    sys.exit("POST path has the wrong bot token: %s" % path)
if b"chat_id=424242" not in body or b"parse_mode=HTML" not in body:
    sys.exit("notify lost its chat id or parse mode")
# The body is application/x-www-form-urlencoded: <code> and the
# CJK labels arrive percent-encoded, so unquote before asserting.
text = unquote_plus(body.decode("utf-8", "replace"))
if "<pre>" not in text or text.count("<pre>") < 2:
    sys.exit("notify lost the <pre> blocks with the copy button")
if "订阅" not in text and "节点" not in text:
    sys.exit("notify lost the block labels")
if "tg_sent" in info and info["tg_sent"] is not True:
    sys.exit("diag says tg_sent=%r" % info.get("tg_sent"))
print("telegram notify path verified")
