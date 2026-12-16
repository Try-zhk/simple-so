"""A rate-limited TLS client must not receive an HTTP response.

The multiplexer cannot tell a TLS client from an HTTP one until it reads the
first bytes. The limiter used to run in admitConn(), before that read, and
answered a shed TLS connection with `HTTP/1.1 503` -- which corrupts the
handshake instead of shedding load. A proxy client opening connections in a
burst would see its handshake replaced by an HTTP error page.

This sends a burst of TLS-shaped connections past the limit and asserts that
none of them come back with HTTP.

Run: python3 tools/check_tls_not_rate_limited.py build/check-core.dll
"""
import ctypes
import os
import socket
import sys
import time

LIB = sys.argv[1] if len(sys.argv) > 1 else "build/check-core.dll"
PORT = int(os.environ.get("TLSPORT", "38471"))

fails = []


def check(name, cond, detail=""):
    if cond:
        print("PASS  %-46s %s" % (name, detail))
    else:
        print("FAIL  %-46s %s" % (name, detail))
        fails.append(name)


def raw(payload, wait=1.0):
    try:
        s = socket.create_connection(("127.0.0.1", PORT), timeout=5)
    except OSError:
        return b""
    try:
        s.sendall(payload)
        s.settimeout(wait)
        out = b""
        while True:
            c = s.recv(65536)
            if not c:
                break
            out += c
            if len(out) > 65536:
                break
    except (socket.timeout, ConnectionResetError, ConnectionAbortedError):
        pass
    finally:
        s.close()
    return out


def main():
    # Environment before dlopen: the core reads its settings when rt0 runs,
    # and a variable set after the library is mapped is read too late.
    # (SERVER_PORT etc. would mostly still work in-process through core.go's
    # libc-getenv fallback, but nothing here should depend on which view the
    # core happens to use.)
    os.environ["SERVER_PORT"] = str(PORT)
    os.environ["NOTIFY_ON"] = "0"
    os.environ["EXPORT_FILE"] = "0"
    os.environ["KSRT_STEALTH"] = "0"

    lib = ctypes.CDLL(os.path.abspath(LIB))
    lib.rt0.argtypes = [ctypes.c_char_p]
    lib.rt0.restype = ctypes.c_char_p
    lib.rt1.argtypes = []
    lib.rt1.restype = ctypes.c_int

    if lib.rt0(None):
        print("FATAL: rt0 failed")
        return 1
    for _ in range(80):
        try:
            socket.create_connection(("127.0.0.1", PORT), timeout=1).close()
            break
        except OSError:
            time.sleep(0.25)

    # First drain the HTTP budget so the limiter is empty. Plain HTTP requests
    # are what it is supposed to shed.
    shed_seen = False
    for _ in range(700):
        r = raw(b"GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n", 0.4)
        if r.startswith(b"HTTP/1.1 503"):
            shed_seen = True
            break
        if not r:
            shed_seen = True  # closed without a response also counts as shed
            break
    check("limiter sheds HTTP under a flood", shed_seen,
          "503 or closed" if shed_seen else "never shed")

    # Now the same address sends TLS-shaped connections. None of them may come
    # back as HTTP: a ClientHello that is answered with an error page is a
    # broken handshake, and that is what a proxy client would experience.
    hello = b"\x16\x03\x01\x00\x2c\x01\x00\x00\x28\x03\x03"
    http_replies = 0
    for _ in range(60):
        r = raw(hello, 0.4)
        if r.startswith(b"HTTP/"):
            http_replies += 1

    check("TLS connections are never answered with HTTP", http_replies == 0,
          "%d HTTP replies out of 60" % http_replies)

    lib.rt1()
    print("\n%d failed" % len(fails))
    return 0 if not fails else 1


sys.exit(main())
