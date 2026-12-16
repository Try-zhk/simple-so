#!/usr/bin/env python3
"""Plain (offline) engine gate: strings, entropy, symbols, SONAME.

The offline engine .so sits readable on disk beside the launcher, so
it carries a contract the sealed/thin builds do not need:

  * only the five driftline_engine_* entry points are exported
    (rt0-rt3 and every Go/cgo symbol stay local);
  * SONAME is libdriftline-engine.so.1, matching the other engines;
  * the file is stripped (no .symtab);
  * no vendor/loader marker strings are readable. Protocol type
    names inside the runtime type strings are NOT gated: a plain
    engine carries them by construction, that is the declared
    trade of the offline form (no sealed pack, reverse cost only);
  * no full-entropy segment: a sealed payload hiding in the file
    would show up as a long run of near-random bytes, which is
    exactly what the offline form promises not to contain.

Run: python3 tools/check_plain_engine.py plain-x86.so
"""
import math
import re
import subprocess
import sys

EXPECTED_EXPORTS = {
    "driftline_engine_boot",
    "driftline_engine_shutdown",
    "driftline_engine_diag",
    "driftline_engine_status",
    "driftline_engine_register_path",
        "driftline_engine_abi_version",
        "driftline_engine_slot_health",
}
SONAME = "libdriftline-engine.so.1"
BANNED = (
    b"sing-box", b"sagernet", b"cloudflared", b"argotunnel",
    b"service_start", b"jpeg_", b"memfd:", b"payload.bin",
)
# A sealed/encrypted blob is indistinguishable from random: entropy
# ~8.0 bits/byte sustained over a large window. Compiled code and
# garble-encrypted literals stay measurably below that. The window
# is large enough that a real payload cannot hide between samples.
WINDOW = 256 * 1024
MAX_WINDOW_ENTROPY = 7.95
MAX_OVERALL_ENTROPY = 7.90


def entropy(data):
    if not data:
        return 0.0
    counts = [0] * 256
    for byte in data:
        counts[byte] += 1
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts if c)


def run_text(args):
    proc = subprocess.run(args, capture_output=True, text=True)
    return proc.stdout


def main():
    if len(sys.argv) != 2:
        print("usage: check_plain_engine.py <plain-engine.so>")
        return 2
    path = sys.argv[1]
    with open(path, "rb") as handle:
        data = handle.read()
    fails = []

    def check(label, ok, detail=""):
        print("%s  %-52s %s" % ("PASS" if ok else "FAIL", label, detail))
        if not ok:
            fails.append(label)

    check("is ELF", data[:4] == b"\x7fELF", "%d bytes" % len(data))

    dynsym = run_text(["nm", "-D", "--defined-only", path])
    exports = set()
    for line in dynsym.splitlines():
        parts = line.split()
        if len(parts) >= 3:
            exports.add(parts[-1].split("@")[0])
    check("exports exactly the seven engine entry points (v1 five + v2 two)",
          exports == EXPECTED_EXPORTS,
          "extra=%s missing=%s" % (sorted(exports - EXPECTED_EXPORTS),
                                   sorted(EXPECTED_EXPORTS - exports)))

    dynamic = run_text(["readelf", "-d", path])
    check("SONAME is %s" % SONAME,
          ("Library soname: [%s]" % SONAME) in dynamic)

    sections = run_text(["readelf", "-S", path])
    check("stripped (no .symtab)", ".symtab" not in sections)

    lowered = data.lower()
    for marker in BANNED:
        check("no readable marker %s" % marker.decode(),
              marker not in lowered)

    overall = entropy(data)
    check("overall entropy below %.2f" % MAX_OVERALL_ENTROPY,
          overall < MAX_OVERALL_ENTROPY, "%.4f" % overall)
    worst = 0.0
    worst_at = 0
    step = WINDOW // 2
    for start in range(0, max(1, len(data) - WINDOW + 1), step):
        value = entropy(data[start:start + WINDOW])
        if value > worst:
            worst, worst_at = value, start
    if len(data) <= WINDOW:
        worst, worst_at = overall, 0
    check("no full-entropy %dKiB window" % (WINDOW // 1024),
          worst < MAX_WINDOW_ENTROPY,
          "worst %.4f at offset %d" % (worst, worst_at))

    if fails:
        print("\n%d check(s) failed" % len(fails))
        return 1
    print("\nall plain engine checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
