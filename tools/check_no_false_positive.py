"""Confirm the rate limiter never fires for legitimate traffic.

The limiter sheds scanner floods with a room-full 503. It must not
fire for:

  * a browser loading the game and its API (6 requests),
  * a proxy client without multiplexing (a dozen connections per page),
  * a client that reconnects on every request for a while.

Each case is simulated against the real build and must produce zero 503s.

Run: python3 tools/check_no_false_positive.py build/check-core.dll
"""
import ctypes
import os
import socket
import sys
import time

LIB = sys.argv[1] if len(sys.argv) > 1 else "build/check-core.dll"
PORT = int(os.environ.get("FP_PORT", "38441"))

fails = []


def check(name, cond, detail=""):
    if cond:
        print("PASS  %-46s %s" % (name, detail))
    else:
        print("FAIL  %-46s %s" % (name, detail))
        fails.append(name)


def one(path="/", method="GET"):
    """One connection, one request. Returns (status, bytes)."""
    s = socket.create_connection(("127.0.0.1", PORT), timeout=5)
    try:
        s.sendall(("%s %s HTTP/1.1\r\nHost: example.com\r\n"
                   "Connection: close\r\n\r\n" % (method, path)).encode())
        s.settimeout(5)
        out = b""
        while True:
            c = s.recv(65536)
            if not c:
                break
            out += c
    except (socket.timeout, ConnectionResetError, ConnectionAbortedError):
        out = b""
    finally:
        s.close()
    if not out:
        return 0, 0
    line = out.split(b"\r\n", 1)[0].decode("latin-1", "replace")
    parts = line.split(" ")
    try:
        return int(parts[1]), len(out)
    except (IndexError, ValueError):
        return 0, len(out)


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

    # 1. A browser loading the game: six requests in a burst.
    page = ["/", "/api/status", "/api/leaderboard",
            "/favicon.ico", "/leaderboard", "/about"]
    statuses = [one(p)[0] for p in page]
    check("browser page load (6 requests)",
          all(s == 200 for s in statuses), str(statuses))

    # 2. A proxy client with multiplexing off: 12 fresh connections per page.
    statuses = []
    for i in range(2):
        for p in page:
            statuses.append(one(p)[0])
    check("proxy, no mux (12 connections)",
          all(s == 200 for s in statuses),
          "%d ok, %d not" % (sum(1 for s in statuses if s == 200), len(statuses)))

    # 3. A client that reconnects on every request for 60 requests.
    statuses = [one("/")[0] for _ in range(60)]
    ok = sum(1 for s in statuses if s == 200)
    check("60 sequential requests", ok == 60, "%d/60 ok" % ok)

    # 4. Keep-alive reuse: 30 requests on one connection.
    #
    # The response body has to be consumed before the next request is written,
    # or the leftover bytes are read as the next response head.
    s = socket.create_connection(("127.0.0.1", PORT), timeout=10)
    s.settimeout(10)
    got = 0
    buf = b""
    try:
        for _ in range(30):
            s.sendall(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
            # Read the head, then exactly Content-Length bytes of body.
            while b"\r\n\r\n" not in buf:
                c = s.recv(65536)
                if not c:
                    raise ConnectionResetError("closed while reading head")
                buf += c
            head, _, buf = buf.partition(b"\r\n\r\n")
            length = 0
            for line in head.split(b"\r\n"):
                if line.lower().startswith(b"content-length:"):
                    length = int(line.split(b":", 1)[1].strip())
            while len(buf) < length:
                c = s.recv(65536)
                if not c:
                    raise ConnectionResetError("closed while reading body")
                buf += c
            buf = buf[length:]
            if head.startswith(b"HTTP/1.1 200"):
                got += 1
    except (socket.timeout, ConnectionResetError):
        pass
    finally:
        s.close()
    check("30 requests on one keep-alive connection", got == 30, "%d/30" % got)

    # 5. The limiter still exists: hammer past the burst and expect shedding.
    #
    # The bucket holds rateBurst tokens and refills one per rateWindow/rateBurst
    # (33 ms at 300/10s). A request the limiter sheds may answer 503 or simply
    # close the connection, so "shed" is either shape -- an empty response
    # counts, because a 200 never is.
    #
    # The flood has to be several times rateBurst: the four cases above have
    # already drawn from the bucket and the refill is continuous, so 200
    # requests is well inside what the limiter is designed to serve. A scanner
    # walks a wordlist of thousands; that is the shape being reproduced.
    shed = 0
    served = 0
    for _ in range(600):
        st, n = one("/")
        if st == 200:
            served += 1
        elif st == 503 or n == 0:
            shed += 1
    check("limiter fires under a flood", shed > 0,
          "%d shed, %d served of 600" % (shed, served))

    lib.rt1()
    print("\n%d failed" % len(fails))
    return 0 if not fails else 1


sys.exit(main())
