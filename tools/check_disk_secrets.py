"""What is actually readable on disk after a real boot?

This is the check that matters for "someone opens the panel file manager". It
boots the built core in a scratch directory, lets it write its state files, and
then reads every one of them looking for the secrets that used to be there in
the clear.

Two things about the setup are load-bearing, and both have bitten before:

  * The environment must be set BEFORE dlopen: the core reads its settings
    when rt0 runs, and a variable set after the library is already mapped is
    read too late. (The old code did it backwards: CDLL first, env after.)
  * APP_BASE_DIR must be an EXEC-TIME variable, not merely set before dlopen.
    rt0 reads it with a raw os.Getenv (core.go:2493), and the Go runtime's
    environ snapshot misses variables set after exec -- even set before
    dlopen. Proved in the sandbox: the same core, booted the same way, wrote
    its .c1-.c5 files to $CWD/.local/state when APP_BASE_DIR was set with
    os.environ before CDLL, and to $APP_BASE_DIR/.local/state when it was
    inherited from the parent process. (A plain C .so sees the in-process
    value fine, so this is Go-side, not a Python quirk; other settings work
    in-process because core.go's readEnv falls back to libc getenv, which
    does see late writes -- APP_BASE_DIR has no such fallback.) This script
    therefore re-execs itself once with the variables in place when the
    caller did not provide APP_BASE_DIR. A caller that already exports
    APP_BASE_DIR (a CI step's `env:` block) needs no re-exec.

Run: python3 tools/check_disk_secrets.py build/check-core.dll
"""
import ctypes
import os
import shutil
import socket
import sys
import tempfile
import time

LIB = sys.argv[1] if len(sys.argv) > 1 else "build/check-core.dll"
PORT = int(os.environ.get("DISK_PORT", "38481"))

fails = []


def is_sealed_form(data):
    """Sealed state, in either storage shape.

    Current form is the raw nonce|ciphertext blob: no marker, no base64,
    just opaque bytes. Legacy form is "enc:v1:"/"enc:v2:" + base64 (the
    config file .c7 still uses it, for cross-version compatibility).
    Plaintext state is always text (PEM, a UUID line, "# state v1" plus
    base64), so non-text bytes of at least nonce+tag length are the
    markerless seal, and text without a legacy prefix is plaintext.
    """
    if data.startswith((b"enc:v1:", b"enc:v2:")):
        return True
    if len(data) < 12 + 16:
        return False
    return any(b < 0x20 and b not in (0x09, 0x0a, 0x0d) or b > 0x7e
               for b in data)


def check(name, cond, detail=""):
    if cond:
        print("PASS  %-44s %s" % (name, detail))
    else:
        print("FAIL  %-44s %s" % (name, detail))
        fails.append(name)


def main():
    # APP_BASE_DIR has to reach rt0 as an exec-time variable (see the module
    # docstring). If the caller did not provide one, create the scratch
    # directory and re-exec once with the whole boot environment in place.
    # _DISKCHECK_REEXEC guards the re-exec; _DISKCHECK_OWNS_WORK says this
    # run created the directory and may delete it afterwards.
    if "APP_BASE_DIR" not in os.environ:
        if os.environ.get("_DISKCHECK_REEXEC") == "1":
            print("FATAL: re-exec lost APP_BASE_DIR", file=sys.stderr)
            return 1
        work = tempfile.mkdtemp(prefix="diskcheck-")
        env = dict(os.environ)
        env["APP_BASE_DIR"] = work
        env["SERVER_PORT"] = str(PORT)
        env["NOTIFY_ON"] = "0"
        env["EXPORT_FILE"] = "1"
        env["EXPORT_TTL"] = "600"
        env["KSRT_STEALTH"] = "0"
        env["_DISKCHECK_REEXEC"] = "1"
        env["_DISKCHECK_OWNS_WORK"] = "1"
        os.execve(sys.executable,
                  [sys.executable, os.path.abspath(__file__)] + sys.argv[1:],
                  env)
        return 1  # unreachable; execve replaces this process

    work = os.environ["APP_BASE_DIR"]
    owns_work = os.environ.get("_DISKCHECK_OWNS_WORK") == "1"
    try:
        # The remaining settings go through core.go's readEnv, which falls
        # back to libc getenv and therefore sees variables set in-process --
        # but they are set here, before dlopen, all the same, so no setting
        # depends on which of the two views the core happens to use.
        os.environ.setdefault("SERVER_PORT", str(PORT))
        os.environ.setdefault("NOTIFY_ON", "0")
        os.environ.setdefault("EXPORT_FILE", "1")
        os.environ.setdefault("EXPORT_TTL", "600")
        os.environ.setdefault("KSRT_STEALTH", "0")

        lib = ctypes.CDLL(os.path.abspath(LIB))
        lib.rt0.argtypes = [ctypes.c_char_p]
        lib.rt0.restype = ctypes.c_char_p
        lib.rt1.argtypes = []
        lib.rt1.restype = ctypes.c_int
        lib.rt2.argtypes = []
        lib.rt2.restype = ctypes.c_char_p

        if lib.rt0(None):
            print("FATAL: rt0 failed")
            return 1
        for _ in range(100):
            try:
                socket.create_connection(("127.0.0.1", PORT), timeout=1).close()
                break
            except OSError:
                time.sleep(0.25)

        # Give the subscription writer a reason to produce a file.
        try:
            s = socket.create_connection(("127.0.0.1", PORT), timeout=3)
            s.sendall(b"GET /zhkarc HTTP/1.1\r\nHost: example.com\r\n"
                      b"Connection: close\r\n\r\n")
            s.recv(65536)
            s.close()
        except OSError:
            pass
        time.sleep(1.0)

        # The diag JSON carries the values that must NOT appear on disk.
        info = {}
        raw = lib.rt2()
        if raw:
            import json
            try:
                info = json.loads(raw.decode("utf-8", "replace"))
            except ValueError:
                pass

        # Walk the work directory.
        found = []
        for root, _dirs, files in os.walk(work):
            for name in files:
                found.append(os.path.join(root, name))

        print("files written under the runtime directory:")
        for f in sorted(found):
            rel = os.path.relpath(f, work)
            print("  %-28s %6d bytes" % (rel, os.path.getsize(f)))
        print()

        # Nothing may contain these in the clear.
        secrets = {
            "PEM private key": b"-----BEGIN EC PRIVATE KEY-----",
            "PEM certificate": b"-----BEGIN CERTIFICATE-----",
            "reality privateKey field": b'"privateKey"',
            "uuid (from rt2)": (info.get("uuid") or "").encode(),
            "short id": (info.get("short_id") or "").encode(),
        }

        for label, needle in secrets.items():
            if not needle:
                # rt2 did not report this value on this build, so there is
                # nothing to search for -- say so instead of silently
                # passing a check that did not run.
                print("SKIP  no %s on disk                 rt2 did not report it"
                      % label)
                continue
            hits = []
            for f in found:
                try:
                    data = open(f, "rb").read()
                except OSError:
                    continue
                if needle in data:
                    hits.append(os.path.relpath(f, work))
            check("no %s on disk" % label, not hits, ", ".join(hits) or "clean")

        # The subscription file, if present, must be sealed.
        subs = [f for f in found if f.endswith(".tmp") or "session" in f]
        for f in subs:
            data = open(f, "rb").read()
            rel = os.path.relpath(f, work)
            check("subscription %s is sealed" % rel,
                  is_sealed_form(data) and b"vless://" not in data,
                  "%d bytes, markerless" % len(data)
                  if not data.startswith(b"enc:")
                  else data[:7].decode("latin-1", "replace"))

        # And every state file must be in sealed form (markerless raw
        # blob for state, legacy prefix only where .c7 still uses it).
        #
        # driftline-cache.db is the launcher's verified-engine cache
        # (the About page's "engine cache"): a plain engine copy the
        # thin launcher keeps for rollback. It cannot be sealed
        # without breaking that rollback, and it holds no credential
        # -- so it is excluded here and noted rather than counted as
        # a failure. The old numbered cache (.c3) retires to
        # driftline-cache-legacy.db and is likewise excluded.
        # Current form: fragments merged into driftline-store.json (JSON
        # container of sealed blobs), settings in driftline-settings.dat.
        # Legacy .c fragments may still exist mid-migration.
        states = [f for f in found
                  if os.path.basename(f).startswith(".c")
                  or os.path.basename(f) in ("driftline-store.json",
                                             "driftline-cache.db",
                                             "driftline-settings.dat")]
        check("state files exist",
              any(os.path.basename(f) == "driftline-store.json" for f in states),
              "%d files" % len(states))
        unsealed = []
        for f in states:
            base = os.path.basename(f)
            if base in (".c3", "driftline-cache.db"):
                continue  # engine cache, see above
            data = open(f, "rb").read()
            if base in ("driftline-store.json", "driftline-store.db"):
                import base64
                import json
                try:
                    entries = json.loads(data.decode("utf-8")).get("entries", {})
                    ok = bool(entries) and all(
                        is_sealed_form(base64.b64decode(v))
                        for v in entries.values())
                except Exception:
                    ok = False
                if not ok:
                    unsealed.append(os.path.relpath(f, work))
            elif not is_sealed_form(data):
                unsealed.append(os.path.relpath(f, work))
        check("every credential file is sealed", not unsealed,
              ", ".join(unsealed) or "all sealed except engine cache")

        lib.rt1()
    finally:
        if owns_work:
            shutil.rmtree(work, ignore_errors=True)

    print("\n%d failed" % len(fails))
    return 0 if not fails else 1


sys.exit(main())
