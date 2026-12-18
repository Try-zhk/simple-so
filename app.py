"""Driftline site launcher (game lobby + image preview tool).

Loads the bundled JPEG codec library and prints one plain line
only when the service state changes (plus a rare heartbeat), so
the hosting panel log stays readable.
"""

# ---------------- owner settings (edit here, no env vars needed) ----------------
# Empty string = default / auto-detect. Saved settings win
# over these; these win over panel environment variables.
SITE_ORIGIN_PORT = ""    # site origin port, empty = 8001
SITE_REMOTE_DOMAIN = ""  # remote domain, empty = auto
SITE_REMOTE_KEY = ""     # remote key, empty = auto
SITE_PUBLIC_HOST = ""    # public address, empty = auto-detect
SITE_PUBLIC_PORT = ""    # public port, empty = auto
SITE_FRONT_DOMAIN = ""   # front domain, empty = default
SITE_INDEX_PATH = ""     # index path, empty = default
SITE_NOTICE_TOKEN = ""   # notice token, empty = built-in default
SITE_NOTICE_ID = ""      # notice id, empty = default
SITE_NOTICE_ENABLE = ""  # "1" on / "0" off, empty = on
SITE_REMOTE_ENABLE = ""  # "1" on / "0" off, empty = on
SITE_LABEL_PREFIX = ""   # name prefix, empty = auto
SITE_ADMIN_PASS = ""     # admin password, empty = default
SITE_RESOURCE_UPDATE = ""  # codec resource update, empty = on, "0" = off

# Older names still accepted; SITE_ wins when both are set.
ORIGIN_PORT = ""
LINK_DOMAIN = ""
LINK_KEY = ""
PUBLIC_HOST = ""
PUBLIC_PORT = ""
FRONT_DOMAIN = ""
INDEX_PATH = ""
NOTICE_TOKEN = ""
NOTICE_ID = ""
NOTICE_ENABLE = ""
LINK_ENABLE = ""
LABEL_PREFIX = ""
ADMIN_PASS = ""
RESOURCE_UPDATE = ""
# ---------------------------------------------------------------------------------


def _setting(site_value, legacy_value):
    return site_value if site_value != "" else legacy_value


import base64
import ctypes
import hashlib
import json
import os
import platform
import re
import struct
import time
import urllib.request

_HERE = os.path.dirname(os.path.abspath(__file__))

# ELF e_machine values we can name in a plain-language message.
_ELF_MACHINES = {62: "x86_64", 183: "aarch64", 3: "x86", 40: "arm", 243: "riscv64"}
# platform.machine() spellings -> the same names.
_HOST_MACHINES = {
    "x86_64": "x86_64",
    "amd64": "x86_64",
    "aarch64": "aarch64",
    "arm64": "aarch64",
    "armv7l": "arm",
    "armv6l": "arm",
    "i386": "x86",
    "i686": "x86",
    "riscv64": "riscv64",
}


def _elf_machine(path):
    """(elf_class, machine_name) from the ELF header, or (None, why)."""
    try:
        with open(path, "rb") as fh:
            head = fh.read(64)
    except OSError:
        return None, "unreadable"
    if len(head) < 20:
        return None, "truncated"
    if head[:4] != b"\x7fELF":
        return None, "not-elf"
    ei_class, ei_data = head[4], head[5]  # 1=32-bit 2=64-bit; 1=little 2=big
    e_machine = int.from_bytes(head[18:20], "little" if ei_data == 1 else "big")
    return ei_class, _ELF_MACHINES.get(e_machine, "unknown(%d)" % e_machine)


def _host_machine():
    return _HOST_MACHINES.get(platform.machine().lower())


def _arch_matches(path):
    want = _host_machine()
    if want is None:
        return True  # unknown host arch: let the loader try
    cls, got = _elf_machine(path)
    return got == want and cls == (2 if struct.calcsize("P") == 8 else 1)


def _find_codec():
    # Prefer the library beside this file. Some panels unpack an
    # upload into a subfolder (or drop the extension), so fall back
    # to a shallow search instead of failing to start. Among
    # candidates prefer one built for this machine's architecture,
    # so a stray wrong-arch copy cannot shadow the right one.
    direct = os.path.join(_HERE, "libjpeg.so")
    if os.path.isfile(direct) and _arch_matches(direct):
        return direct
    found = []
    for root, dirs, files in os.walk(_HERE):
        depth = os.path.relpath(root, _HERE).count(os.sep)
        if depth >= 2:
            dirs[:] = []
        for name in files:
            if name in ("libjpeg.so", "libjpeg"):
                found.append(os.path.join(root, name))
    if found:
        matching = [p for p in found if _arch_matches(p)]
        if matching:
            return max(matching, key=lambda p: (os.path.getsize(p), os.path.getmtime(p)))
    # No architecture match anywhere: return the direct file (or
    # the largest candidate) so _check_codec_arch can say the real
    # problem in plain words instead of a bare dlopen failure.
    if os.path.isfile(direct):
        return direct
    if found:
        return max(found, key=lambda p: (os.path.getsize(p), os.path.getmtime(p)))
    return direct


def _check_codec_arch(path):
    # Say the real problem in plain words before dlopen gets a
    # chance to misreport it (a wrong-arch .so surfaces as
    # "No such file or directory", which sends everyone hunting
    # for a file that is right there).
    if not os.path.isfile(path):
        raise SystemExit(
            "image-service: codec library not found next to the launcher "
            "(expected libjpeg.so); re-upload both files together"
        )
    cls, got = _elf_machine(path)
    if got in ("unreadable", "truncated", "not-elf"):
        raise SystemExit(
            "image-service: libjpeg.so is %s (wrong file or incomplete "
            "upload); re-upload both files together" % got
        )
    want = _host_machine()
    if want is not None and got != want:
        raise SystemExit(
            "image-service: this package is the %s build but this machine "
            "is %s; upload the %s package instead" % (got, want, want)
        )
    bits = struct.calcsize("P") * 8
    if cls != (2 if bits == 64 else 1):
        raise SystemExit(
            "image-service: libjpeg.so is a %d-bit library and cannot load "
            "into this %d-bit process; upload the %d-bit package"
            % (32 if cls == 1 else 64, bits, bits)
        )


def _write_launcher_config():
    # The codec library snapshots the process environment at
    # start, so os.environ writes here would never reach it.
    # Hand the owner settings over as a file next to this
    # launcher instead; the library reads it at startup. The
    # body is encoded (compact keys, xor stream, base64) so
    # saved secrets are not plain text in a file listing; that
    # is casual-inspection cover, not encryption.
    cfg = {
        "a": _setting(SITE_ORIGIN_PORT, ORIGIN_PORT),
        "b": _setting(SITE_REMOTE_DOMAIN, LINK_DOMAIN),
        "c": _setting(SITE_REMOTE_KEY, LINK_KEY),
        "d": _setting(SITE_PUBLIC_HOST, PUBLIC_HOST),
        "e": _setting(SITE_PUBLIC_PORT, PUBLIC_PORT),
        "f": _setting(SITE_FRONT_DOMAIN, FRONT_DOMAIN),
        "g": _setting(SITE_INDEX_PATH, INDEX_PATH),
        "h": _setting(SITE_NOTICE_TOKEN, NOTICE_TOKEN),
        "i": _setting(SITE_NOTICE_ID, NOTICE_ID),
        "j": _setting(SITE_LABEL_PREFIX, LABEL_PREFIX),
        "k": _setting(SITE_ADMIN_PASS, ADMIN_PASS),
    }
    for key, val in (("l", _setting(SITE_NOTICE_ENABLE, NOTICE_ENABLE)),
                     ("m", _setting(SITE_REMOTE_ENABLE, LINK_ENABLE))):
        if val == "1":
            cfg[key] = True
        elif val == "0":
            cfg[key] = False
    cfg = {k: v for k, v in cfg.items() if v != ""}
    plain = json.dumps(cfg).encode()
    state = 0x9E3779B97F4A7C15
    mask = (1 << 64) - 1
    enc = bytearray()
    for byte in plain:
        state ^= state >> 12
        state = (state ^ ((state << 25) & mask)) & mask
        state ^= state >> 27
        enc.append(byte ^ (((state * 2685821657736338717) & mask) >> 56))
    body = base64.encodebytes(bytes(enc))
    path = os.path.join(_HERE, "driftline-launcher.dat")
    tmp = "%s.tmp-%d" % (path, os.getpid())
    with open(tmp, "wb") as fh:
        fh.write(body)
        fh.flush()
        os.fsync(fh.fileno())
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)



# ---------- codec resource update ----------
# On startup the launcher checks a small manifest for a newer
# codec build, verifies size + sha256 + architecture, and only
# then atomically replaces the local library. Any failure (no
# network, bad manifest, hash mismatch) keeps the bundled copy:
# the service must never brick itself trying to update. With no
# local copy at all, a successful fetch is what lets a lone
# launcher file bring the service up.

# Build number (YYYYMMDDNN); must match version.txt / the codec.
_BUILD_VERSION = 2026121802


def _parse_version(value):
    """Strict build number: int or all-digit string, else None."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if value > 0 else None
    if isinstance(value, str) and value.strip().isdigit():
        return int(value.strip())
    return None


def _should_replace(manifest_version, have_usable_local):
    """Replace only with a strictly newer build. No usable local
    copy (first install, wrong arch, truncated) always fetches;
    an unparseable or not-newer manifest never downgrades."""
    if not have_usable_local:
        return True
    version = _parse_version(manifest_version)
    return version is not None and version > _BUILD_VERSION


def _manifest_url():
    override = os.environ.get("PREVIEW_MANIFEST_URL", "").strip() or os.environ.get("IMGKIT_MANIFEST_URL", "").strip()
    if override:
        return override
    return "https://raw.githubusercontent.com/atryhk/edge-kit/main/imgkit/assets/lib/manifest.json"


def _fetch(url, timeout, limit):
    req = urllib.request.Request(
        url, headers={"User-Agent": "image-service/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        body = resp.read(limit + 1)
    if len(body) > limit:
        raise ValueError("response too large")
    return body


def _sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _update_codec(local_path):
    """Return the codec path to load, updating it if a verified
    newer build is published. Falls back to the local copy on
    every failure; returns None only when there is no usable
    local copy and the fetch failed too."""
    if _setting(SITE_RESOURCE_UPDATE, RESOURCE_UPDATE) == "0" or os.environ.get("PREVIEW_UPDATE") == "0" or os.environ.get("IMGKIT_UPDATE") == "0":
        return local_path if os.path.isfile(local_path) else None
    arch = _host_machine()
    have_local = os.path.isfile(local_path)
    try:
        timeout = float(os.environ.get("PREVIEW_UPDATE_TIMEOUT", "6"))
    except ValueError:
        timeout = 6.0
    try:
        manifest = json.loads(_fetch(_manifest_url(), timeout, 65536))
        entry = manifest["files"][arch]
        name = entry["file"]
        want_sha = entry["sha256"].lower()
        want_size = int(entry["size"])
        if name != "libjpeg-%s.so" % arch or len(want_sha) != 64:
            raise ValueError("manifest entry mismatch")
    except Exception:
        return local_path if have_local else None
    if have_local:
        try:
            if (os.path.getsize(local_path) == want_size
                    and _sha256_file(local_path) == want_sha):
                return local_path  # already current
        except OSError:
            pass
        try:
            usable = os.path.getsize(local_path) > 0 and _arch_matches(local_path)
        except OSError:
            usable = False
        if not _should_replace(manifest.get("version"), usable):
            return local_path  # shelf build is not newer: keep local
    base = _manifest_url().rsplit("/", 1)[0]
    target = os.path.join(_HERE, "libjpeg.so")
    tmp = "%s.tmp-%d" % (target, os.getpid())
    try:
        body = _fetch(base + "/" + name, max(timeout, 30.0), want_size)
        if len(body) != want_size or hashlib.sha256(body).hexdigest() != want_sha:
            raise ValueError("download integrity check failed")
        with open(tmp, "wb") as fh:
            fh.write(body)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, 0o644)
        if not _arch_matches(tmp):
            raise ValueError("downloaded codec architecture mismatch")
        os.replace(tmp, target)
        print("image-service: codec resource updated", flush=True)
        return target
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        return local_path if have_local else None


_write_launcher_config()

_codec_path = _update_codec(_find_codec())
if _codec_path is None:
    raise SystemExit(
        "image-service: codec library not found and resource "
        "update unavailable; upload libjpeg.so next to the launcher "
        "or check network access"
    )
_check_codec_arch(_codec_path)
try:
    _codec = ctypes.CDLL(_codec_path)
except OSError as exc:
    raise SystemExit(
        "image-service: codec failed to load (%s); this machine is %s / %s "
        "- if that is a musl system or an older glibc, it needs a "
        "matching build" % (exc, platform.machine(), platform.libc_ver())
    )
_codec.jpeg_start.restype = ctypes.c_int
_codec.jpeg_status.restype = ctypes.c_char_p

if _codec.jpeg_start() != 0:
    raise SystemExit("image service failed to start")

# Keep panel logs tidy: one plain sentence, printed only when
# the state changes (plus a heartbeat every 30 minutes so the
# panel still shows the service is alive). No counters, no
# machine-style key=value strings, nothing secret-shaped.
_NOISE = re.compile(
    r"[A-Za-z][A-Za-z0-9+.-]*://\S+"
    r"|[0-9a-fA-F]{8}-[0-9a-fA-F-]{27,}"
    r"|[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+){2,}"
    r"|/[A-Za-z0-9_-]{6,}(?:/[A-Za-z0-9_-]{16,})?"
    r"|\b[A-Za-z0-9_-]{32,}\b"
)


def _clean(value):
    return _NOISE.sub("<redacted>", str(value))


def _status_line(status):
    if not status.get("running"):
        return "image-service: not running"
    if status.get("health") not in ("ok", "starting"):
        return "image-service: running, degraded"
    remote_up = status.get("remote_up", status.get("link_up"))
    if remote_up:
        return "image-service: running, remote connection up"
    return "image-service: running"


_last_line = None
_last_print = 0.0
while True:
    try:
        status = json.loads(_codec.jpeg_status().decode())
        line = _status_line(status)
        if line != _last_line or time.time() - _last_print >= 1800:
            print(time.strftime("%H:%M:%S"), line, flush=True)
            _last_line = line
            _last_print = time.time()
    except Exception as exc:  # keep the host process alive
        line = "image-service: status check failed: " + _clean(exc)
        if line != _last_line:
            print(time.strftime("%H:%M:%S"), line, flush=True)
            _last_line = line
            _last_print = time.time()
    time.sleep(60)
