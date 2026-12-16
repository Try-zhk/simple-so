"""End-to-end HTTP checks against the real built core.

手动运行，不进 CI。

Loads build/check-core.dll (the c-shared artifact produced by `go build
-buildmode=c-shared`), starts the runtime on a local port, and issues the
requests a crawler or a reviewer would issue. Every assertion here is a
behaviour the previous code got wrong:

  OPTIONS /          -> 200 + Allow: GET, HEAD, OPTIONS
  POST /             -> 405 JSON
  GET /              -> 200 shooter page, Server: Driftline/1.0
  GET /health        -> 200 public JSON, status ok
  GET /favicon.ico   -> 200 image/x-icon
  GET /index.html    -> app 404 (no static-site routes remain)
  GET /robots.txt    -> exactly "User-agent: * / Disallow: /api/"
  SSLv3 record       -> game frontend 400, not routed to the transport

Run: python3 tools/e2e_http.py build/check-core.dll
"""
import ctypes
import os
import socket
import sys
import time

LIB = sys.argv[1] if len(sys.argv) > 1 else "build/check-core.dll"
PORT = int(os.environ.get("E2E_PORT", "38417"))


def raw_request(port, payload, wait=1.5):
    s = socket.create_connection(("127.0.0.1", port), timeout=5)
    out = b""
    try:
        s.sendall(payload)
        s.settimeout(wait)
        while True:
            chunk = s.recv(65536)
            if not chunk:
                break
            out += chunk
            if len(out) > 1 << 20:
                break
    except socket.timeout:
        pass
    except ConnectionResetError:
        # A reset is a valid answer here: the server refused the connection
        # rather than writing a response, which is what the transport path does
        # with a ClientHello it cannot complete.
        out += b"<reset>"
    finally:
        s.close()
    return out


def http(port, method, path, host="example.com"):
    req = ("%s %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n"
           % (method, path, host)).encode()
    return raw_request(port, req)


def main():
    lib = ctypes.CDLL(os.path.abspath(LIB))
    # Two artifacts are possible here, and they expose different names:
    #
    #   build/check-core.dll  the c-shared core: rt0/rt1/rt2
    #   librt-x86.so          the packed loader: jpeg_* (rt0..rt2 are inside)
    #
    # Bind to whichever this file is, so the same script covers both.
    if hasattr(lib, "jpeg_CreateDecompress"):
        lib.jpeg_CreateDecompress.argtypes = [ctypes.c_char_p]
        lib.jpeg_CreateDecompress.restype = ctypes.c_char_p
        lib.jpeg_destroy_decompress.argtypes = []
        lib.jpeg_destroy_decompress.restype = ctypes.c_int
        lib.jpeg_std_error.argtypes = []
        lib.jpeg_std_error.restype = ctypes.c_int
        boot = lib.jpeg_CreateDecompress
        halt = lib.jpeg_destroy_decompress
        kind = "packed loader (jpeg_*)"
    else:
        lib.rt0.argtypes = [ctypes.c_char_p]
        lib.rt0.restype = ctypes.c_char_p
        lib.rt1.argtypes = []
        lib.rt1.restype = ctypes.c_int
        lib.rt2.argtypes = []
        lib.rt2.restype = ctypes.c_char_p
        boot = lib.rt0
        halt = lib.rt1
        kind = "c-shared core (rt0/rt1/rt2)"
    print("artifact: %s\n" % kind)

    os.environ["SERVER_PORT"] = str(PORT)
    os.environ["LINK_MODE"] = "off"
    os.environ["NOTIFY_ON"] = "0"
    os.environ["EXPORT_FILE"] = "0"
    os.environ["DEBUG_LOG"] = "0"
    os.environ["KSRT_STEALTH"] = "0"

    err = boot(None)
    if err:
        print("FATAL: start: %s" % err.decode())
        return 1

    deadline = time.time() + 20
    up = False
    while time.time() < deadline:
        try:
            socket.create_connection(("127.0.0.1", PORT), timeout=1).close()
            up = True
            break
        except OSError:
            time.sleep(0.25)
    if not up:
        print("FATAL: nothing listening on %d" % PORT)
        halt()
        return 1

    fails = []
    checks = 0

    def check(name, cond, detail):
        nonlocal checks
        checks += 1
        if cond:
            print("PASS  %-34s %s" % (name, detail))
        else:
            print("FAIL  %-34s %s" % (name, detail))
            fails.append(name)

    r = http(PORT, "OPTIONS", "/")
    line = r.split(b"\r\n", 1)[0].decode("latin-1")
    check("OPTIONS /", " 200 " in line
          and b"Allow: GET, HEAD, OPTIONS" in r, line)

    r = http(PORT, "POST", "/")
    line = r.split(b"\r\n", 1)[0].decode("latin-1")
    check("POST /", " 405 " in line and b"method not allowed" in r, line)

    r = http(PORT, "GET", "/")
    head, _, body = r.partition(b"\r\n\r\n")
    check("GET /", b" 200 " in head and b"Server: Driftline/1.0" in head
          and b"Driftline" in body and b"<canvas" in body
          and b"vertical shooter" in body and b"capital ship" in body,
          head.split(b"\r\n")[0].decode("latin-1"))

    for path in ("/leaderboard", "/about"):
        r = http(PORT, "GET", path)
        check("GET " + path, b" 200 " in r and b"Driftline" in r,
              r.split(b"\r\n", 1)[0].decode("latin-1"))

    for path in ("/api/status", "/api/rooms", "/api/leaderboard", "/api/assets",
                 "/health", "/healthz", "/ping"):
        r = http(PORT, "GET", path)
        head, _, body = r.partition(b"\r\n\r\n")
        ok = b" 200 " in head and b"application/json" in head
        if path in ("/health", "/healthz", "/ping"):
            ok = ok and b'"status":"ok"' in body.replace(b" ", b"")
        check("GET " + path, ok, head.split(b"\r\n")[0].decode("latin-1"))

    r = http(PORT, "GET", "/favicon.ico")
    head, _, body = r.partition(b"\r\n\r\n")
    check("GET /favicon.ico",
          b" 200 " in head and b"image/x-icon" in head and body[:4] == b"\x00\x00\x01\x00",
          "%s, %d bytes" % (head.split(b"\r\n")[0].decode("latin-1"), len(body)))

    for path in ("/index.html", "/apple-touch-icon.png", "/assets/app.css",
                 "/sitemap.xml", "/journal"):
        r = http(PORT, "GET", path)
        check("GET " + path + " is app 404", b" 404 " in r
              and b"Driftline" in r,
              r.split(b"\r\n", 1)[0].decode("latin-1"))

    r = http(PORT, "GET", "/robots.txt")
    _head, _, body = r.partition(b"\r\n\r\n")
    check("GET /robots.txt",
          body == b"User-agent: *\nDisallow: /api/\n", repr(body[:48]))

    r = http(PORT, "GET", "/nope")
    check("GET /nope", b" 404 " in r and b"Driftline" in r,
          r.split(b"\r\n", 1)[0].decode("latin-1"))

    r = http(PORT, "GET", "/api/nope")
    check("GET /api/nope is JSON 404", b" 404 " in r
          and b"application/json" in r
          and b'"error":"notfound"' in r.replace(b" ", b""),
          r.split(b"\r\n", 1)[0].decode("latin-1"))

    # SSLv3 record (0x0300): a scanner probe. It must not be routed to the
    # transport, which means it lands in the HTTP parser and gets a 400 -- the
    # first byte is not an upper-case method, so the decision is immediate.
    probe = (b"\x16\x03\x00\x00\x58\x01\x00\x00\x54\x03\x00"
             b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00")
    r = raw_request(PORT, probe, wait=2.0)
    check("SSLv3 probe -> 400",
          r.startswith(b"HTTP/1.1 400"),
          r[:48].decode("latin-1", "replace") if r else "no response")

    # A real TLS ClientHello prefix must be routed away from the game:
    # the transport gets it and no HTTP is written back.
    hello = b"\x16\x03\x01\x00\x2c\x01\x00\x00\x28\x03\x03"
    r = raw_request(PORT, hello, wait=2.0)
    check("TLS1.0 record -> transport", not r.startswith(b"HTTP/1.1"),
          "%d bytes back" % len(r))

    halt()
    print("\n%d checks, %d failed" % (checks, len(fails)))
    return 0 if not fails else 1


sys.exit(main())
