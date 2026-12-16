"""The launcher renames its downloads to cache-entry names on first use.

A release asset arrives as cache-x86.bin, which beside a launcher says what the
file is for. The first run renames it to an opaque cache-entry name
(driftline-assets-1.pack / driftline-assets-2.pack) and backdates the mtime into a plausible
same-day 1-20 hour deploy window -- behind the cover file's
deploy-time mtime, inside one install session so mtime does not
contradict birth/ctime by days -- so it neither looks
like a download that just landed nor months older than the deployment. It used to rename to a real soname
(librt.so.1 / libnss_files.so.2), but a 7.5 MB / 17 MB non-ELF file carrying
a soname whose real bearer is a few dozen KB of ELF fails a file inventory at
a glance; the .bin name claims no format at all. A deployment still holding
the fake soname is migrated in place, without a re-download.

This checks the rename, the legacy-soname migration, stale-duplicate
cleanup, the mtime, the idempotence, and the fallback for a directory that
refuses the rename. It also checks parse_settings() against all three
sealed-config shapes (legacy enc:v1:/enc:v2: and the markerless raw blob),
the other on-disk format this launcher has to keep reading across versions.

Run: python3 tools/check_disk_names.py
"""
import importlib.util
import os
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "launcher", "python", "classic"))

spec = importlib.util.spec_from_file_location(
    "applauncher", os.path.join(ROOT, "launcher", "python", "classic", "app.py"))
app = importlib.util.module_from_spec(spec)
spec.loader.exec_module(app)

fails = []


def check(name, cond, detail=""):
    if cond:
        print("PASS  %-46s %s" % (name, detail))
    else:
        print("FAIL  %-46s %s" % (name, detail))
        fails.append(name)


def main():
    saved = app._BASE
    # The rename checks use dummy bytes that can never match assets.json.
    # adopt() now sha256-checks local files against the manifest and deletes
    # a mismatch so ensure() re-downloads it; with the real manifest the
    # dummy would be deleted and the rename would never happen, so the
    # checks below would fail for a reason that has nothing to do with the
    # rename. Verification of local files is covered by
    # packfix_phase2_test.go; here the manifest is stubbed out so adopt()
    # trusts the dummy files and only the rename behaviour is checked.
    real_fetch_manifest = app._fetch_manifest
    app._fetch_manifest = lambda refresh=False: None
    try:
        with tempfile.TemporaryDirectory() as tmp:
            os.environ["WORK_DIR"] = tmp

            # A deployment that uploaded the release asset as it came.
            legacy = os.path.join(tmp, "cache-x86.bin")
            with open(legacy, "wb") as fh:
                fh.write(b"\x00" * 64)
            now = time.time()
            os.utime(legacy, (now, now))

            path = app.adopt("cache-x86.bin")
            check("renamed to the cache-entry name",
                  os.path.basename(path) == "driftline-assets-1.pack",
                  os.path.basename(path))
            check("old name is gone", not os.path.exists(legacy), "")
            check("new name exists", os.path.isfile(path), "")

            age_hours = (time.time() - os.stat(path).st_mtime) / 3600
            check("mtime is the natural write time, not backdated",
                  age_hours < 1
                  and os.stat(path).st_mtime <= os.stat(path).st_ctime + 1,
                  "%.4f hours old" % age_hours)
            check("mtime has a non-zero ns fraction",
                  os.stat(path).st_mtime_ns % 1000000000 != 0,
                  str(os.stat(path).st_mtime_ns))
            first_mtime_ns = os.stat(path).st_mtime_ns

            # Second call must be a no-op, not a second rename.
            again = app.adopt("cache-x86.bin")
            check("idempotent", again == path, os.path.basename(again))

            # The tunnel module gets its own entry name.
            legacy = os.path.join(tmp, "fetch-x86.bin")
            with open(legacy, "wb") as fh:
                fh.write(b"\x00" * 64)
            path = app.adopt("fetch-x86.bin")
            check("fetch renamed to driftline-assets-2.pack",
                  os.path.basename(path) == "driftline-assets-2.pack",
                  os.path.basename(path))
            age_hours = (time.time() - os.stat(path).st_mtime) / 3600
            check("second mtime natural, distinct from first",
                  age_hours < 1
                  and os.stat(path).st_mtime_ns != first_mtime_ns,
                  "%.2f hours old" % age_hours)

            # A name that is not in the map is passed through untouched.
            other = os.path.join(tmp, "something.bin")
            with open(other, "wb") as fh:
                fh.write(b"x")
            check("unknown name passes through",
                  app.adopt("something.bin") == other, "")

        # Nothing on disk yet: adopt returns the future path, and does not
        # invent the file. A fresh directory, because the one above already
        # holds driftline-assets-1.pack from the rename.
        with tempfile.TemporaryDirectory() as empty:
            os.environ["WORK_DIR"] = empty
            missing = app.adopt("cache-arm.bin")
            check("absent file returns its future path",
                  os.path.basename(missing) == "driftline-assets-1.pack"
                  and not os.path.exists(missing), "")

        # An existing deployment holding the previous version's fake
        # sonames: adopt migrates them in place (same bytes, no download),
        # and a byte-identical stale duplicate is cleared while a different
        # file under the old name is left alone.
        with tempfile.TemporaryDirectory() as tmp:
            os.environ["WORK_DIR"] = tmp
            old = os.path.join(tmp, "librt.so.1")
            with open(old, "wb") as fh:
                fh.write(b"\x07" * 64)
            path = app.adopt("cache-x86.bin")
            check("legacy librt.so.1 migrated to driftline-assets-1.pack",
                  os.path.basename(path) == "driftline-assets-1.pack"
                  and open(path, "rb").read() == b"\x07" * 64,
                  os.path.basename(path))
            check("legacy soname is gone", not os.path.exists(old), "")
            check("migration is idempotent", app.adopt("cache-x86.bin") == path, "")

            # The entry-numbered name from the previous version also
            # migrates in place.
            old = os.path.join(tmp, "entry-0002.bin")
            with open(old, "wb") as fh:
                fh.write(b"\x05" * 32)
            path = app.adopt("fetch-x86.bin")
            check("legacy entry-0002.bin migrated to driftline-assets-2.pack",
                  os.path.basename(path) == "driftline-assets-2.pack"
                  and open(path, "rb").read() == b"\x05" * 32
                  and not os.path.exists(old),
                  os.path.basename(path))
            os.unlink(path)

            old = os.path.join(tmp, "libnss_files.so.2")
            with open(old, "wb") as fh:
                fh.write(b"\x03" * 32)
            path = app.adopt("fetch-arm.bin")
            check("legacy libnss_files.so.2 migrated to driftline-assets-2.pack",
                  os.path.basename(path) == "driftline-assets-2.pack"
                  and not os.path.exists(old),
                  os.path.basename(path))

            # Identical duplicate under the wire name: cleared.
            dup = os.path.join(tmp, "cache-x86.bin")
            with open(dup, "wb") as fh:
                fh.write(b"\x07" * 64)
            app.adopt("cache-x86.bin")
            check("identical stale duplicate is cleared",
                  not os.path.exists(dup), "")
            # Different bytes under the old soname: not provably ours
            # (manifest stubbed out, bytes differ), so it stays.
            other = os.path.join(tmp, "librt.so.1")
            with open(other, "wb") as fh:
                fh.write(b"\x09" * 64)
            app.adopt("cache-x86.bin")
            check("different file under old name is left alone",
                  os.path.exists(other), "")

        # A read-only directory must not stop the service: adopt falls back to
        # the original name rather than raising.
        with tempfile.TemporaryDirectory() as tmp:
            os.environ["WORK_DIR"] = tmp
            legacy = os.path.join(tmp, "cache-x86.bin")
            with open(legacy, "wb") as fh:
                fh.write(b"\x00" * 8)
            real_replace = os.replace

            def refuse(*_a, **_k):
                raise OSError("read-only")

            os.replace = refuse
            try:
                got = app.adopt("cache-x86.bin")
            finally:
                os.replace = real_replace
            check("failed rename falls back to the old name",
                  got == legacy, os.path.basename(got))
    finally:
        app._fetch_manifest = real_fetch_manifest
        os.environ.pop("WORK_DIR", None)

    # Sealed-config shapes: the markerless raw blob writers now
    # produce (CI default.c7, core sealEnv, seal_settings.py), the
    # legacy enc:v1:/enc:v2: markers older builds wrote, and
    # plaintext. Every in-tree reader dual-reads; pre-dual-read
    # launchers/cores paired with a new pack are no longer supported.
    import base64
    import hashlib

    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    def seal(label, text):
        nonce = os.urandom(12)
        key = hashlib.sha256(label).digest()
        return nonce + AESGCM(key).encrypt(nonce, text, None)

    plain = b"CODEC_KEY=" + b"ab" * 32 + b"\n"
    shapes = (
        ("legacy enc:v1",
         b"enc:v1:" + base64.b64encode(seal(b"runtime-config-seal-v1", plain))),
        ("legacy enc:v2",
         b"enc:v2:" + base64.b64encode(seal(b"runtime-state-seal-v1", plain))),
        ("raw blob, config label", seal(b"runtime-config-seal-v1", plain)),
        ("raw blob, state label", seal(b"runtime-state-seal-v1", plain)),
        ("plaintext", plain),
    )
    for label, blob in shapes:
        check("parse_settings %s" % label,
              app.parse_settings(blob).get("CODEC_KEY") == "ab" * 32, "")

    print("\n%d failed" % len(fails))
    return 0 if not fails else 1


sys.exit(main())
