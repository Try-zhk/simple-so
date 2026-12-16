#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""preflight.py -- does THIS server have a usable path to the tunnel?

Run it before blaming the runtime:

    python3 tools/preflight.py
    python3 tools/preflight.py --json

It answers the question the code cannot: whether the host can reach Cloudflare's
tunnel endpoints at all. Typical split between "it works here, not there":

  * region1/region2.argotunnel.com does not resolve     -> broken/blocked DNS
  * TCP 7844 unreachable while 443 works                -> UDP/QUIC-only or filtered
  * api.trycloudflare.com unreachable                   -> quick tunnels impossible
  * only UDP fails                                      -> use ARGO_PROTOCOL=http2

Standard library only, no third-party imports, and it never prints secrets.
"""

import argparse
import json
import socket
import ssl
import sys
import time

TIMEOUT = 6.0

TCP_TARGETS = [
    ("region1.argotunnel.com", 7844),
    ("region2.argotunnel.com", 7844),
    ("api.trycloudflare.com", 443),
    ("api.telegram.org", 443),
]


def resolve(host):
    t0 = time.time()
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except OSError as exc:
        return False, "resolve failed: %s" % exc, time.time() - t0
    addrs = sorted({i[4][0] for i in infos})
    return True, ", ".join(addrs[:4]), time.time() - t0


def tcp(host, port):
    t0 = time.time()
    try:
        with socket.create_connection((host, port), timeout=TIMEOUT):
            return True, "connected", time.time() - t0
    except OSError as exc:
        return False, str(exc), time.time() - t0


def https_head(host, path="/"):
    t0 = time.time()
    ctx = ssl.create_default_context()
    try:
        raw = socket.create_connection((host, 443), timeout=TIMEOUT)
    except OSError as exc:
        return False, "tcp: %s" % exc, time.time() - t0
    try:
        with ctx.wrap_socket(raw, server_hostname=host) as s:
            s.settimeout(TIMEOUT)
            s.sendall(("HEAD " + path + " HTTP/1.1\r\nHost: " + host +
                       "\r\nUser-Agent: preflight\r\nConnection: close\r\n\r\n"
                       ).encode())
            data = s.recv(64)
        if data.startswith(b"HTTP/"):
            line = data.split(b"\r\n", 1)[0].decode("latin-1")
            return True, line, time.time() - t0
        return False, "no HTTP response", time.time() - t0
    except (OSError, ssl.SSLError) as exc:
        return False, str(exc), time.time() - t0
    finally:
        raw.close()


def udp_probe(host):
    """Send one datagram and see whether the stack refuses the route."""
    t0 = time.time()
    try:
        infos = socket.getaddrinfo(host, 7844, proto=socket.IPPROTO_UDP)
        fam, _t, _p, _c, addr = infos[0]
        s = socket.socket(fam, socket.SOCK_DGRAM)
        s.settimeout(1.0)
        try:
            s.sendto(b"\x00" * 32, addr)
        finally:
            s.close()
        return True, "datagram accepted by the kernel", time.time() - t0
    except OSError as exc:
        return False, str(exc), time.time() - t0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()

    rows = []

    for host in ("region1.argotunnel.com", "region2.argotunnel.com",
                 "api.trycloudflare.com", "api.telegram.org"):
        ok, detail, dt = resolve(host)
        rows.append({"check": "dns " + host, "ok": ok, "detail": detail,
                     "ms": int(dt * 1000)})

    for host, port in TCP_TARGETS:
        ok, detail, dt = tcp(host, port)
        rows.append({"check": "tcp %s:%d" % (host, port), "ok": ok,
                     "detail": detail, "ms": int(dt * 1000)})

    ok, detail, dt = udp_probe("region1.argotunnel.com")
    rows.append({"check": "udp region1:7844", "ok": ok, "detail": detail,
                 "ms": int(dt * 1000)})

    for host in ("api.trycloudflare.com", "api.telegram.org"):
        ok, detail, dt = https_head(host)
        rows.append({"check": "tls " + host, "ok": ok, "detail": detail,
                     "ms": int(dt * 1000)})

    if args.json:
        print(json.dumps(rows, indent=1))
    else:
        print("%-34s %-5s %6s  %s" % ("check", "ok", "ms", "detail"))
        for r in rows:
            print("%-34s %-5s %6d  %s" % (r["check"], "yes" if r["ok"] else "no",
                                          r["ms"], r["detail"]))

    by = {r["check"]: r["ok"] for r in rows}
    tcp7844 = by.get("tcp region1.argotunnel.com:7844") or \
        by.get("tcp region2.argotunnel.com:7844")
    tcp443 = by.get("tcp region1.argotunnel.com:443")
    quick = by.get("tls api.trycloudflare.com") and \
        by.get("tcp api.trycloudflare.com:443")

    print()
    dns_ok = by.get("dns region1.argotunnel.com") or \
        by.get("dns region2.argotunnel.com")
    tg_ok = by.get("tls api.telegram.org") or by.get("tcp api.telegram.org:443")

    if not dns_ok:
        print("verdict: DNS for the tunnel endpoints fails on this host")
    elif not tcp7844:
        print("verdict: 7844 is unreachable -> a fixed tunnel cannot register here")
        print("         (quick tunnels need it too; check the provider firewall)")
    elif not quick:
        print("verdict: the quick-tunnel API is unreachable -> "
              "use a fixed tunnel (ARGO_AUTH + ARGO_DOMAIN) on this host")
    elif not by.get("udp region1:7844"):
        print("verdict: UDP looks filtered -> set ARGO_PROTOCOL=http2")
    else:
        print("verdict: this host can reach the tunnel endpoints; a failure is "
              "then in the runtime or the credentials")

    if not tg_ok:
        print("note   : api.telegram.org is unreachable from this host, so a")
        print("         Telegram notification cannot be delivered here even with a")
        print("         valid token -- route it through TUNNEL_PROXY or another egress")

    # Exit non-zero only when nothing usable is left, so CI can run it loosely.
    return 0 if (tcp7844 or quick) else 2


if __name__ == "__main__":
    sys.exit(main())
