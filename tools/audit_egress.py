"""What does this deployment connect to, from the host's point of view?

手动运行，不进 CI。

A hosting provider does not curl the site to decide whether to act. It watches
the container's outbound connections, because that is what a network policy,
a flow log or a simple `ss` on the node already shows. This script asks the
built core what it intends to dial and reports each destination.

Run: python3 tools/audit_egress.py build/check-core.dll
"""
import ctypes
import json
import os
import socket
import sys
import time

LIB = sys.argv[1] if len(sys.argv) > 1 else "build/check-core.dll"
PORT = int(os.environ.get("EGRESS_PORT", "38451"))

# Destination -> why it would be dialled, and how visible it is.
KNOWN = {
    "argotunnel.com": ("cloudflared tunnel", "HIGH: a named Cloudflare service"),
    "trycloudflare.com": ("quick tunnel hostname", "HIGH: a named Cloudflare service"),
    "cloudflare.com": ("Cloudflare API/edge", "HIGH: a named Cloudflare service"),
    "1.1.1.1": ("DNS over HTTPS fallback", "MEDIUM: a public resolver"),
    "8.8.8.8": ("DNS over HTTPS fallback", "MEDIUM: a public resolver"),
    "ip.sb": ("public IP probe", "LOW: an ordinary HTTP GET"),
    "ipinfo.io": ("public IP probe", "LOW: an ordinary HTTP GET"),
    "ifconfig.me": ("public IP probe", "LOW: an ordinary HTTP GET"),
    "api.ipify.org": ("public IP probe", "LOW: an ordinary HTTP GET"),
}


def main():
    lib = ctypes.CDLL(os.path.abspath(LIB))
    lib.rt0.argtypes = [ctypes.c_char_p]
    lib.rt0.restype = ctypes.c_char_p
    lib.rt1.argtypes = []
    lib.rt1.restype = ctypes.c_int
    lib.rt2.argtypes = []
    lib.rt2.restype = ctypes.c_char_p

    os.environ["SERVER_PORT"] = str(PORT)
    os.environ["NOTIFY_ON"] = "0"
    os.environ["EXPORT_FILE"] = "0"
    os.environ["KSRT_STEALTH"] = "0"
    # LINK_MODE is deliberately left at its default: the question is what a
    # stock deployment does, not what a tuned one does.
    os.environ.pop("LINK_MODE", None)

    if lib.rt0(None):
        print("FATAL: rt0 failed")
        return 1
    for _ in range(80):
        try:
            socket.create_connection(("127.0.0.1", PORT), timeout=1).close()
            break
        except OSError:
            time.sleep(0.25)

    raw = lib.rt2()
    info = {}
    if raw:
        try:
            info = json.loads(raw.decode("utf-8", "replace"))
        except ValueError:
            info = {}

    print("runtime state (rt2):")
    for k in ("uplink_mode", "uplink_up", "uplink_err", "uplink_host"):
        print("  %-14s %s" % (k, info.get(k, "<absent>")))

    mode = info.get("uplink_mode", "")
    err = info.get("uplink_err", "")

    print()
    print("outbound destinations implied by this configuration:")
    if mode == "quick" or (mode == "" and err not in ("off", "absent")):
        for dest, (why, vis) in KNOWN.items():
            if "cloudflare" in dest or "argotunnel" in dest:
                print("  %-22s %s  [%s]" % (dest, why, vis))
    elif mode == "fixed":
        print("  %-22s %s  [%s]" % ("argotunnel.com:7844", "fixed tunnel", "HIGH"))
    else:
        print("  (none: the tunnel is disabled)")

    print()
    print("outbound destinations a direct-only deployment has:")
    print("  %-22s %s  [%s]" % ("<your server>:443", "REALITY", "LOW: looks like HTTPS"))
    print("  %-22s %s  [%s]" % ("<your server>:UDP", "hysteria2", "MEDIUM: QUIC"))
    for dest, (why, vis) in KNOWN.items():
        if "ip" in dest or "ifconfig" in dest:
            print("  %-22s %s  [%s]" % (dest, why, vis))

    lib.rt1()
    return 0


sys.exit(main())
