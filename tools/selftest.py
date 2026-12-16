#!/usr/bin/env python3
"""Offline selftest for one built library.

Loaded through ctypes, exactly like the Python launcher:

  * start the service with a tunnel hostname already in the environment and
    assert diag reports the tunnel up on it;
  * fetch the subscription and assert the vmess node carries that hostname;
  * verify the frontend still answers as the Driftline game
    (Server: Driftline/1.0, shooter page, public health JSON);
  * stop the service and assert no child process was ever spawned.

The tunnel client is a separate module that the launcher starts. The core never
runs it: it only reads the hostname the launcher publishes as ARGO_DOMAIN, which
is why this test hands over a hostname instead of starting anything.

With --disable-argo the same flow runs without a tunnel and the subscription
must not contain a vmess node.

All environment that the Go runtime reads is set before dlopen: a c-shared
library snapshots the process environment when it is loaded.
"""

import argparse
import base64
import ctypes
import json
import os
import re
import socket
import sys
import time
import urllib.error
import urllib.request

# The shape of a quick-tunnel hostname. Used as the default the launcher would
# have supplied; nothing in this file talks to the edge.
DEFAULT_TUNNEL_HOST = "selftest-quick.trycloudflare.com"


def region_from_tag(raw):
    raw = raw.strip().strip("-.")
    if not raw:
        return ""
    part = raw.rsplit("-", 1)[-1].upper()
    if len(part) == 2 and part.isalpha():
        return part
    return ""


def free_string(ptr):
    ctypes.CDLL(None).free(ctypes.c_void_p(ptr))


def take_string(ptr):
    try:
        return ctypes.string_at(ptr).decode("utf-8", "replace")
    finally:
        free_string(ptr)


def diag(lib):
    fn = lib.jpeg_mem_src
    fn.argtypes = []
    fn.restype = ctypes.c_void_p
    ptr = fn()
    if not ptr:
        return {}
    raw = take_string(ptr)
    try:
        return json.loads(raw)
    except ValueError:
        raise SystemExit("jpeg_mem_src returned non-JSON: %r" % raw)


def wait_for(what, fn, timeout):
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        last = fn()
        if last:
            return last
        time.sleep(0.1)
    raise SystemExit("timeout waiting for %s (last=%r)" % (what, last))


def assert_memfd_mapping():
    """The image is mapped from something anonymous, not from a path.

    Either form counts: an unnamed memfd, or a scratch file whose last name was
    removed after mapping (`(deleted)` is the kernel's mark for exactly that).
    Both mean the plaintext is unreachable by path, which is the property worth
    asserting. Pinning the test to one of the two makes it a test of the
    implementation instead.
    """
    try:
        with open("/proc/self/maps", "r", encoding="ascii", errors="replace") as f:
            maps = f.read()
    except OSError as exc:
        raise SystemExit("cannot inspect /proc/self/maps: %s" % exc)

    if "memfd:lrt" in maps:
        raise SystemExit("loader still uses the static memfd name lrt")

    # Two acceptable forms: a tmpfs scratch file that was unlinked right after
    # being mapped, or an anonymous memfd.
    #
    # `(deleted)` is what the kernel appends when a mapped file loses its last
    # name, so it is also proof the file is gone from the filesystem.
    #
    # There is no third check for "the core is not mapped from disk". The loader
    # itself *is* a .so on disk -- that is the file the launcher dlopens -- so
    # any path-based rule here catches the loader and reports it as the core.
    scratch = re.search(r"/(?:dev/shm|tmp)/\.k[0-9a-f]+ \(deleted\)", maps)
    anonymous = re.search(r"memfd:(?!lrt)[^\s]+", maps)
    if not scratch and not anonymous:
        raise SystemExit(
            "loader did not map the core from a temporary image: neither a "
            "deleted scratch file nor a memfd appears in /proc/self/maps")


def wait_port(port, timeout):
    def probe():
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                return True
        except OSError:
            return False

    wait_for("port %d" % port, probe, timeout)


def http_get(port, path, timeout=10):
    req = urllib.request.Request(
        "http://127.0.0.1:%d%s" % (port, path),
        headers={"User-Agent": "selftest"},
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()


def http_get_ready(port, path, timeout=30):
    """GET until the endpoint is ready, then return the 200 response.

    wait_port only proves the socket accepts: the listener is up before
    the background refresh fills the subscription cache, and until it
    does the subscription endpoint answers 503 with Retry-After by
    design (a placeholder node list would be worse). A single-shot GET
    therefore races boot -- the tunnel-disabled phase has no diag poll
    in front of it, so it reaches the endpoint first and loses most
    often. Poll through the not-ready window like the workflow's other
    boot checks do; the caller still asserts the final 200 body in
    full, and a subscription that never fills still fails here, with
    the last answer attached.
    """
    deadline = time.time() + timeout
    last = "no response"
    while True:
        try:
            status, headers, body = http_get(port, path, timeout=5)
            if status == 200:
                return status, headers, body
            last = "HTTP %d: %r" % (status, body[:80])
        except urllib.error.HTTPError as exc:
            if exc.code != 503:
                raise SystemExit("%s returned HTTP %d" % (path, exc.code))
            last = "HTTP 503: %r" % (exc.read()[:80],)
        except (urllib.error.URLError, OSError) as exc:
            last = repr(exc)
        if time.time() >= deadline:
            raise SystemExit(
                "timeout waiting for %s to become ready (last=%s)"
                % (path, last))
        time.sleep(0.25)


def mask_host(host):
    """Mirror of maskHost() in core.go, so the diag assertion is exact."""
    host = (host or "").strip()
    if not host:
        return "-"
    idx = host.find(".")
    return host[:4] + "..." if idx >= 4 else "***"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--lib", required=True)
    ap.add_argument("--port", type=int, required=True)
    ap.add_argument("--work", required=True)
    # The hostname a tunnel would have reported. The client is a separate
    # module now, so this test does not start one: it hands the core the same
    # value the launcher would, which is the whole contract between them.
    ap.add_argument("--tunnel-host", default=DEFAULT_TUNNEL_HOST)
    ap.add_argument("--disable-argo", action="store_true")
    args = ap.parse_args()

    lib_path = os.path.abspath(args.lib)
    if not os.path.isfile(lib_path):
        raise SystemExit("library not found: %s" % lib_path)
    os.makedirs(args.work, exist_ok=True)

    os.environ["APP_BASE_DIR"] = os.path.abspath(args.work)
    os.environ["SERVER_PORT"] = str(args.port)
    # Deterministic identity/address and no external lookups.
    os.environ["SERVER_IP"] = "203.0.113.10"
    os.environ["CFIP"] = "203.0.113.10"
    os.environ["SUB_PATH"] = "selftest"
    os.environ["HY2_OBFS"] = "false"
    # 通知双关：主名+旧别名都关，任一别名残留开启都会让
    # selftest 实例真发通知（bug-hunt6 第12队）。
    os.environ["NOTIFY_ON"] = "0"
    os.environ["TG_NOTIFY"] = "0"
    os.environ.pop("SUB_TOKEN", None)
    # 注意：这里不要 pop ARGO_AUTH / ARGO_DOMAIN。selftest.sh 每阶段已从
    # shell 导出它们；pop 后再设会让值只经 setenv 后加进环境，core 的快照
    # 读不到这种值（CI 第 7 次运行探针已证实：不 pop 的 shell 导出路能过，
    # pop+设的路报 tunnel_err='off'）。对已存在的键直接 setenv 是原地更
    # 新，不走 unsetenv，所以下面重设 ARGO_DOMAIN 那行是安全的。
    if args.tunnel_host:
        # Exactly what the launcher publishes after cf_host(): the core reads
        # this during boot() and treats the tunnel as up.
        os.environ["ARGO_DOMAIN"] = args.tunnel_host
    if args.disable_argo:
        os.environ["DISABLE_ARGO"] = "true"
    else:
        os.environ.pop("DISABLE_ARGO", None)

    if not args.disable_argo and args.tunnel_host:
        # Fail fast with the cause attached, before the library loads.
        # The hostname has to reach the core through the environment, and
        # every later step assumes it did: if it is not visible here, in
        # this same process, the 30s poll below would only report
        # "tunnel_up never became true" and hide where the value was lost.
        # (The value is a fake hostname, not a real tunnel: nothing in this
        # file talks to Cloudflare, so a failure here is never about
        # reaching trycloudflare.com -- it is about the value not arriving.)
        seen = os.environ.get("ARGO_DOMAIN", "")
        if seen != args.tunnel_host:
            raise SystemExit(
                "ARGO_DOMAIN is %r in the test process, expected %r "
                "(the value never reached the process -- the core cannot "
                "have read it)" % (seen, args.tunnel_host))
        try:
            libc = ctypes.CDLL(None)
            libc.getenv.argtypes = [ctypes.c_char_p]
            libc.getenv.restype = ctypes.c_char_p
            raw = libc.getenv(b"ARGO_DOMAIN")
            if raw is None or raw.decode("utf-8", "replace") != args.tunnel_host:
                raise SystemExit(
                    "ARGO_DOMAIN is not visible through libc getenv "
                    "(os.environ says %r); relayHost reads it there first"
                    % seen)
        except SystemExit:
            raise
        except Exception as exc:
            # The probe itself being unavailable is noise, not the failure:
            # the core has its own libc read and reports through diag.
            print("selftest: libc getenv probe unavailable: %s" % exc,
                  file=sys.stderr)

    lib = ctypes.CDLL(lib_path)
    lib.jpeg_CreateDecompress.argtypes = [ctypes.c_char_p]
    lib.jpeg_CreateDecompress.restype = ctypes.c_void_p
    lib.jpeg_destroy_decompress.argtypes = []
    lib.jpeg_destroy_decompress.restype = ctypes.c_int

    err = lib.jpeg_CreateDecompress(None)
    if err:
        raise SystemExit("jpeg_CreateDecompress failed: %s" % take_string(err))

    try:
        wait_port(args.port, 30)
        assert_memfd_mapping()

        if not args.disable_argo:
            # No child process to wait for: tunnel_up is a pure function of
            # ARGO_DOMAIN, which the environment already carried at dlopen.
            #
            # Poll without raising first: when the wait times out, the whole
            # diag is printed instead of one field. "tunnel_up stayed false"
            # has two very different causes -- the core never read the variable,
            # or the core never finished starting -- and the rest of the object
            # is what tells them apart.
            info = {}
            deadline = time.time() + 30
            while time.time() < deadline:
                info = diag(lib)
                if info.get("tunnel_up"):
                    break
                time.sleep(0.1)
            if not info.get("tunnel_up"):
                # Label the discriminator instead of burying it in the
                # dict: tunnel_err is what separates "the core never saw
                # a hostname" (absent) from "the tunnel is disabled"
                # (off) from "the host reported the connector dead"
                # (a LINK_FAIL reason). The env line says whether the
                # value even reached this process -- if it did, the loss
                # is inside the core's read path, not the shell's.
                raise SystemExit(
                    "tunnel_up never became true (phase=quick); "
                    "tunnel_mode=%r tunnel_err=%r running=%r "
                    "ARGO_DOMAIN in test process=%r; diag=%r"
                    % (info.get("tunnel_mode"), info.get("tunnel_err"),
                       info.get("running"),
                       os.environ.get("ARGO_DOMAIN"), info))
            if info.get("tunnel_mode") != "quick":
                raise SystemExit("tunnel_mode is %r, expected quick"
                                 % info.get("tunnel_mode"))
            if info.get("tunnel_host") != mask_host(args.tunnel_host):
                raise SystemExit("tunnel_host is %r, expected %r"
                                 % (info.get("tunnel_host"),
                                    mask_host(args.tunnel_host)))
            print("selftest: tunnel_up mode=%r host=%r"
                  % (info.get("tunnel_mode"), info.get("tunnel_host")))

        def subscription():
            # Ready-wait, not single-shot: see http_get_ready. The quick
            # phase's wait_for below cannot absorb the not-ready 503 on
            # its own -- http_get raises HTTPError for it instead of
            # returning a falsy value -- and the disabled phase calls
            # this directly with no poll in front at all.
            _status, _headers, body = http_get_ready(args.port, "/selftest")
            return base64.b64decode(body).decode("utf-8", "replace")

        decoded = "" if args.disable_argo else wait_for(
            "subscription with vmess",
            lambda: (lambda text: text if "vmess://" in text else None)(subscription()),
            15,
        )
        if args.disable_argo:
            decoded = subscription()
        if "vless://" not in decoded or "hysteria2://" not in decoded:
            raise SystemExit("subscription is missing the public nodes")
        if args.disable_argo:
            if "vmess://" in decoded:
                raise SystemExit("vmess node advertised without a tunnel")
        else:
            vmess_b64 = decoded.split("vmess://", 1)[1].splitlines()[0].strip()
            node = json.loads(base64.b64decode(vmess_b64))
            if node.get("host") != args.tunnel_host:
                raise SystemExit("vmess host is %r, expected %r"
                                 % (node.get("host"), args.tunnel_host))

        as_tag = os.environ.get("AS_TAG", "").strip()
        region = region_from_tag(as_tag)
        if region:
            if not args.disable_argo and node.get("ps") != region + "-VMESS-fallback":
                raise SystemExit("vmess title is %r, expected %r"
                                 % (node.get("ps"), region + "-VMESS-fallback"))
            for proto in ("REALITY", "HY2"):
                if (region + "-" + proto) not in decoded:
                    raise SystemExit("node titles are missing region prefix %r"
                                     % (region + "-" + proto))

        raw_sub_file = os.environ.get("SUB_FILE", "").strip()
        if raw_sub_file.lower() in ("0", "false", "no", "off"):
            sub_file = ""
        elif raw_sub_file.lower() in ("", "1", "true", "yes", "on"):
            sub_file = os.path.join(args.work, ".local", "state", "session.dat")
        else:
            sub_file = (raw_sub_file if os.path.isabs(raw_sub_file)
                        else os.path.join(args.work, raw_sub_file))
        if sub_file:
            status, _, raw_sub = http_get(args.port, "/selftest")
            if status != 200:
                raise SystemExit("subscription returned HTTP %d" % status)
            wait_for("subscription file", lambda: os.path.exists(sub_file), 5)
            with open(sub_file, "rb") as fh:
                file_body = fh.read()
            # The file on disk is sealed (markerless raw blob; legacy builds
            # wrote "enc:v2:" + base64), so it is not the same bytes as the
            # HTTP body -- that is the point of sealing it. What has to hold
            # is the security property: the node list is readable over HTTP
            # and not readable on disk. Sealed form = legacy prefix or
            # non-text bytes, with no node markers either way.
            sealed_form = file_body.startswith(b"enc:v2:") or any(
                b < 9 or 13 < b < 32 for b in file_body)
            if sealed_form:
                for marker in (b"vless://", b"vmess://", b"hysteria2://"):
                    if marker in file_body:
                        raise SystemExit(
                            "sealed subscription file still exposes %s"
                            % marker.decode())
                # The HTTP body is the base64 of the node list, so the markers
                # are inside the decoded text, not the wire bytes.
                try:
                    decoded = base64.b64decode(raw_sub.strip(), validate=False)
                except Exception:
                    decoded = b""
                if b"vless://" not in decoded and b"vmess://" not in decoded:
                    raise SystemExit("HTTP body carries no node")
            elif file_body != raw_sub:
                raise SystemExit("subscription file differs from HTTP body")
            if (os.stat(sub_file).st_mode & 0o777) != 0o600:
                raise SystemExit("subscription file mode is not 0600")
            wait_for("subscription file cleanup",
                     lambda: not os.path.exists(sub_file), 8)
            status, _, _ = http_get(args.port, "/selftest")
            if status != 200:
                raise SystemExit("subscription after cleanup returned HTTP %d" % status)
            time.sleep(1.2)
            if os.path.exists(sub_file):
                raise SystemExit("subscription request recreated the node file")
            print("selftest: subscription file removed after TTL and stays removed")

        status, headers, body = http_get(args.port, "/")
        if status != 200:
            raise SystemExit("frontend returned HTTP %d" % status)
        if headers.get("server") != "Driftline/1.0":
            raise SystemExit("frontend Server header is %r" % headers.get("server"))
        # 首页是壳，游戏脚本在 /assets/arena.js：两处合起来验。
        _, _, script = http_get(args.port, "/assets/arena.js")
        if (b"Driftline" not in body or b"<canvas" not in body
                or b"vertical shooter" not in body + script):
            raise SystemExit("frontend body is not the Driftline shooter")
        status, headers, body = http_get(args.port, "/health")
        if status != 200:
            raise SystemExit("health returned HTTP %d" % status)
        health = json.loads(body.decode("utf-8"))
        if health.get("status") != "ok" or health.get("game") != "driftline":
            raise SystemExit("health JSON is %r" % (health,))

        info = diag(lib)
        if info.get("running") is not True:
            raise SystemExit("diag says running=%r" % info.get("running"))
        if args.disable_argo:
            if info.get("tunnel_mode"):
                raise SystemExit("tunnel_mode is %r with DISABLE_ARGO set"
                                 % info.get("tunnel_mode"))
            if info.get("tunnel_up"):
                raise SystemExit("tunnel_up is true with DISABLE_ARGO set")
        else:
            if info.get("tunnel_mode") != "quick":
                raise SystemExit("tunnel_mode is %r" % info.get("tunnel_mode"))
            if info.get("tunnel_up") is not True:
                raise SystemExit("diag says tunnel_up=%r" % info.get("tunnel_up"))
    finally:
        lib.jpeg_destroy_decompress()

    if diag(lib).get("running") is not False:
        raise SystemExit("service still running after jpeg_destroy_decompress")

    # No child process has ever existed: the client is a module in the
    # launcher's address space, started and stopped there. Assert the core
    # really spawned nothing by checking for an exec'd image in this process's
    # own children -- /proc walk, because ps is not always present in the
    # matrix runners and the answer has to come from the kernel.
    kids = []
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        try:
            with open("/proc/%s/stat" % entry, "r") as fh:
                fields = fh.read().rsplit(")", 1)[1].split()
        except OSError:
            continue
        if len(fields) > 1 and fields[1] == str(os.getpid()):
            kids.append(int(entry))
    if kids:
        raise SystemExit("core left child processes behind: %r" % kids)

    print("OK: %s (port %d, %s)"
          % (os.path.basename(lib_path), args.port,
             "tunnel disabled" if args.disable_argo else "tunnel from ARGO_DOMAIN"))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError) as exc:
        print("selftest: %s" % exc, file=sys.stderr)
        sys.exit(1)
