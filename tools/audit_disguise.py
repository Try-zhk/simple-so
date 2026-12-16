"""Disguise consistency audit against the real built core.

手动运行，不进 CI。

This is the script a reviewer would write if they suspected the site was not a
site. It does not test features -- it tests whether the answers are consistent
with each other, because inconsistency is what gives a fake away.

  * the game, leaderboard and about pages agree with the JSON API
  * robots.txt is exactly the two lines the game serves
  * every response has the Driftline header set, in the game's order,
    and none of the validator/range headers a static file server sends
  * a HEAD and a GET agree on Content-Length
  * Range and conditional headers are ignored, not answered with 206/304
  * scanner paths and ordinary missing paths are indistinguishable
  * health is public JSON; methods and errors follow the app contract

Run: python3 tools/audit_disguise.py build/check-core.dll
"""
import ctypes
import os
import re
import socket
import sys
import time

LIB = sys.argv[1] if len(sys.argv) > 1 else "build/check-core.dll"
PORT = int(os.environ.get("AUDIT_PORT", "38431"))

fails = []
checks = 0


def check(name, cond, detail=""):
    global checks
    checks += 1
    if cond:
        print("PASS  %-42s %s" % (name, detail))
    else:
        print("FAIL  %-42s %s" % (name, detail))
        fails.append(name)


def http(port, method, path, host="example.com", extra=None, retries=6):
    """One request, with a retry when the rate limiter sheds it.

    The game sheds a burst of rapid requests from one address with a
    room-full 503 for a moment. This audit sends far more than a browser
    would, so it has to pace itself the way a real client would rather than
    treat the limiter as a defect.

    A reset connection also counts as "try again": under load the limiter closes
    without writing, and that is the same condition.
    """
    lines = ["%s %s HTTP/1.1" % (method, path), "Host: " + host,
             "Connection: close"]
    if extra:
        lines.extend(extra)
    req = ("\r\n".join(lines) + "\r\n\r\n").encode()

    last = b""
    for attempt in range(retries):
        s = socket.create_connection(("127.0.0.1", port), timeout=5)
        out = b""
        try:
            s.sendall(req)
            s.settimeout(5)
            while True:
                c = s.recv(65536)
                if not c:
                    break
                out += c
        except (socket.timeout, ConnectionResetError, ConnectionAbortedError):
            pass
        finally:
            s.close()
        last = out
        first = out.split(b"\r\n", 1)[0]
        shed = (not out) or (b" 503 " in first)
        if not shed:
            return out
        time.sleep(0.8 + 0.7 * attempt)
    return last


def split(resp):
    """Split a response into (head, body).

    A response with no body -- HEAD, or a status that carries none -- has
    no "\\r\\n\\r\\n" separator at all when the server writes the head and stops,
    so the separator search has to tolerate its absence.
    """
    head, sep, body = resp.partition(b"\r\n\r\n")
    if not sep:
        return resp.decode("latin-1", "replace"), b""
    return head.decode("latin-1", "replace"), body


def header_order(head):
    """Return the header names in the order they appear."""
    out = []
    for line in head.split("\r\n")[1:]:
        if not line:
            continue
        name = line.split(":", 1)[0]
        out.append(name)
    return out


def status_of(head):
    first = head.split("\r\n")[0]
    parts = first.split(" ")
    if len(parts) < 2:
        return 0
    try:
        return int(parts[1])
    except ValueError:
        return 0


def content_length(head):
    m = re.search(r"Content-Length: (\d+)", head)
    return int(m.group(1)) if m else -1



def main():
    lib = ctypes.CDLL(os.path.abspath(LIB))
    lib.rt0.argtypes = [ctypes.c_char_p]
    lib.rt0.restype = ctypes.c_char_p
    lib.rt1.argtypes = []
    lib.rt1.restype = ctypes.c_int

    os.environ["SERVER_PORT"] = str(PORT)
    # Presence lives at /api/presence (the relay owns /ws);
    # the handshake checks below audit its app-shaped errors.
    os.environ["TUNNEL_ENABLE"] = "1"
    os.environ["LINK_MODE"] = "off"
    os.environ["NOTIFY_ON"] = "0"
    os.environ["EXPORT_FILE"] = "0"
    os.environ["KSRT_STEALTH"] = "0"

    if lib.rt0(None):
        print("FATAL: rt0 failed")
        return 1

    for _ in range(80):
        try:
            socket.create_connection(("127.0.0.1", PORT), timeout=1).close()
            break
        except OSError:
            time.sleep(0.25)

    # --- 1. header set and order -----------------------------------------
    head, body = split(http(PORT, "GET", "/"))
    order = header_order(head)
    expected_prefix = ["Server", "Date", "Content-Type", "Content-Length",
                       "Cache-Control", "X-Content-Type-Options"]
    check("GET / header order",
          order[:6] == expected_prefix,
          " > ".join(order[:6]))
    check("GET / Server value",
          "Server: Driftline/1.0" in head,
          "Driftline/1.0" if "Server: Driftline/1.0" in head else "missing")
    forbidden = [h for h in ("ETag", "Last-Modified", "Accept-Ranges",
                             "Content-Range", "Alt-Svc") if h in order]
    check("GET / has no validator/range headers", not forbidden,
          ", ".join(forbidden) or "none")
    check("GET / is the shooter",
          b"Driftline" in body and b"<canvas" in body and b"/api/presence" in body
          and b"vertical shooter" in body and b"pimenta" in body
          and b"innerHTML" not in body and b"http://" not in body
          and b"https://" not in body,
          "%d bytes" % len(body))

    # --- 2. pages and API agree ------------------------------------------
    import json
    bad = []
    for path in ("/leaderboard", "/about"):
        h, b = split(http(PORT, "GET", path))
        if status_of(h) != 200 or b"Driftline" not in b:
            bad.append("%s -> %d" % (path, status_of(h)))
    check("leaderboard and about serve", not bad,
          "; ".join(bad) or "both 200")
    _h, about = split(http(PORT, "GET", "/about"))
    disclosed = [w for w in (b".c1", b".c7", b"/tmp/.cache", b"loopback",
                             b"SYNC_HOST", b"embedded store", b"shard")
                 if w in about]
    check("about is a player brief, no internals",
          not disclosed and b"leaderboard" in about
          and b"/api/assets" in about,
          ", ".join(w.decode() for w in disclosed) or "trimmed")
    # A malformed upgrade handshake answers in the game's shape --
    # Driftline headers, HTML app error -- never the bare library
    # plain-text handshake error.
    for name, extra, want in (
            ("ws bad key 400 app shape",
             ["Upgrade: websocket", "Connection: Upgrade",
              "Sec-WebSocket-Key: !!!notbase64!!!",
              "Sec-WebSocket-Version: 13"], 400),
            ("ws bad version 426 app shape",
             ["Upgrade: websocket", "Connection: Upgrade",
              "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==",
              "Sec-WebSocket-Version: 12"], 426)):
        # Raw, not http(): that helper adds its own Connection: close,
        # and a duplicated Connection header is itself a handshake
        # error, which would mask the one under test.
        req = ("GET /api/presence HTTP/1.1\r\nHost: example.com\r\n"
               + "\r\n".join(extra) + "\r\n\r\n").encode()
        sock = socket.create_connection(("127.0.0.1", PORT), timeout=5)
        try:
            sock.sendall(req)
            sock.settimeout(5)
            out = b""
            while True:
                chunk = sock.recv(65536)
                if not chunk:
                    break
                out += chunk
        except (socket.timeout, ConnectionResetError):
            pass
        finally:
            sock.close()
        h, b = split(out)
        check(name,
              status_of(h) == want
              and "Server: Driftline/1.0" in h
              and "X-Content-Type-Options: nosniff" in h
              and b"handshake error" not in b
              and (want != 426 or "Sec-WebSocket-Version: 13" in h),
              str(status_of(h)))
    docs = {}
    for path in ("/api/status", "/api/rooms", "/api/leaderboard", "/api/assets",
                 "/health", "/healthz", "/ping"):
        h, b = split(http(PORT, "GET", path))
        try:
            docs[path] = json.loads(b.decode("utf-8"))
        except ValueError:
            docs[path] = None
        if status_of(h) != 200 or docs[path] is None:
            bad.append("%s -> %d" % (path, status_of(h)))
    check("status/rooms/leaderboard/health JSON", not bad,
          "; ".join(bad) or "all JSON 200")
    st = docs.get("/api/status") or {}
    check("status names the game",
          st.get("game") == "driftline" and st.get("capacity") == 32
          and isinstance(st.get("rooms"), list),
          repr({k: st.get(k) for k in ("game", "capacity")}))
    check("health reports ok",
          all((docs.get(p) or {}).get("status") == "ok"
              for p in ("/health", "/healthz", "/ping")), "")

    # --- 3. robots --------------------------------------------------------
    head, body = split(http(PORT, "GET", "/robots.txt"))
    check("robots.txt exact",
          body == b"User-agent: *\nDisallow: /api/\n", repr(body[:48]))
    h, _b = split(http(PORT, "GET", "/sitemap.xml"))
    check("no sitemap route", status_of(h) == 404, str(status_of(h)))

    # --- 4. HEAD and GET agree -------------------------------------------
    h_get, b_get = split(http(PORT, "GET", "/"))
    h_head, b_head = split(http(PORT, "HEAD", "/"))
    check("HEAD / Content-Length matches GET",
          content_length(h_get) == content_length(h_head) == len(b_get),
          "%d / %d / %d" % (content_length(h_get), content_length(h_head), len(b_get)))
    check("HEAD / sends no body", b_head == b"", "%d bytes" % len(b_head))

    # --- 5. Range / conditional headers are ignored -----------------------
    h, b = split(http(PORT, "GET", "/",
                      extra=["Range: bytes=0-9",
                             'If-None-Match: "anything"',
                             "If-Modified-Since: Wed, 01 Jan 2025 00:00:00 GMT"]))
    check("Range/conditional ignored (full 200)",
          status_of(h) == 200 and len(b) == len(b_get),
          "%d, %d bytes" % (status_of(h), len(b)))

    # --- 6. missing paths are indistinguishable --------------------------
    plain = http(PORT, "GET", "/definitely-missing-" + str(int(time.time())))
    shapes = []
    for probe in ["/wp-login.php", "/.env", "/xmlrpc.php", "/admin.php",
                  "/.git/config", "/phpmyadmin/"]:
        r = http(PORT, "GET", probe)
        h, b = split(r)
        shapes.append((probe, status_of(h), content_length(h), len(b)))
    ph, pb = split(plain)
    base = (status_of(ph), content_length(ph), len(pb))
    same = [s for s in shapes if (s[1], s[2], s[3]) == base]
    check("scanner paths match a plain 404",
          len(same) == len(shapes),
          "%d/%d identical to %s" % (len(same), len(shapes), base))

    # --- 7. method handling ---------------------------------------------
    h, _b = split(http(PORT, "OPTIONS", "/"))
    check("OPTIONS returns 200 + Allow",
          status_of(h) == 200
          and "Allow: GET, HEAD, OPTIONS" in h, str(status_of(h)))
    wrong = []
    for method in ["POST", "PUT", "DELETE", "TRACE", "PATCH"]:
        h, _b = split(http(PORT, method, "/"))
        if status_of(h) != 405 or "Allow: GET, HEAD, OPTIONS" not in h:
            wrong.append("%s -> %d" % (method, status_of(h)))
    check("unsupported methods return 405", not wrong,
          "; ".join(wrong[:3]) or "5 methods checked")

    # --- 8. old static-site routes are gone -------------------------------
    gone = []
    for path in ("/index.html", "/journal", "/assets/app.css",
                 "/apple-touch-icon.png"):
        h, _b = split(http(PORT, "GET", path))
        if status_of(h) != 404:
            gone.append("%s -> %d" % (path, status_of(h)))
    check("old static routes 404", not gone,
          "; ".join(gone) or "4 routes checked")

    # --- 9. the one binary asset ------------------------------------------
    h, b = split(http(PORT, "GET", "/favicon.ico"))
    check("favicon serves as ICO",
          status_of(h) == 200 and "image/x-icon" in h
          and b[:4] == b"\x00\x00\x01\x00",
          "%d, %d bytes" % (status_of(h), len(b)))

    lib.rt1()
    print("\n%d checks, %d failed" % (checks, len(fails)))
    return 0 if not fails else 1


sys.exit(main())
