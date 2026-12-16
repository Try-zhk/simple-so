"""No timestamp rewriting anywhere in the shipped code.

Backdating a pack's mtime manufactured the exact stat contradiction
an inspector looks for: mtime hours before birth/ctime, identical
nanosecond tails across files, mtime after ctime. The only
timestamp with no arithmetic trace is the natural write time, so
utime/utimes/Chtimes/utimens are banned in the launchers and the
core's retirement path. Test files may set times on fixtures; this
gate covers shipped code only.

Run: python3 tools/check_no_backdate.py
"""
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FILES = ("launcher/python/classic/app.py", "launcher/python/thin/app.py",
         "launcher/node/classic/index.js", "launcher/node/thin/index.js",
         "abi.go", "admission.go", "engine.go", "envresolve.go",
         "frontend.go", "httphead.go", "identity.go",
         "initconfig.go", "muxcore.go", "notify.go",
         "relayws.go", "state.go", "subscription.go", "tune.go",
         "retire.go",
         "stealth_linux.go", "retired_python.go", "retired_node.go")
PATTERN = re.compile(r"\b(utime|utimes|utimens|Chtimes|backdate)\b")


def main():
    fails = 0
    for rel in FILES:
        path = os.path.join(ROOT, rel)
        with open(path, encoding="utf-8") as handle:
            for lineno, line in enumerate(handle, 1):
                if PATTERN.search(line):
                    print("FAIL  %s:%d: %s" % (rel, lineno, line.strip()))
                    fails += 1
    if fails:
        print("%d timestamp-rewriting site(s) found" % fails)
        return 1
    print("PASS  no timestamp rewriting in shipped code")
    return 0


if __name__ == "__main__":
    sys.exit(main())
