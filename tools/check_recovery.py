"""Kill the Go runtime and watch the port come back.

The scenario: the core dies while the interpreter survives, leaving a
process that looks alive with a dead port. The launcher used to supervise
this (core_alive/respawn), but the Dec-10 rewrite removed the supervisor --
the main loop now ends in signal.pause() -- so no launcher code does the
watching any more. What is left to test, and what this tests, is the
core side of it: that a runtime stopped through its own ABI (rt1, the same
call a shutdown makes) can be started again in the same process (rt0),
and the port comes back. The child below implements the poll-and-reboot
loop inline, because there is no supervisor left to call.

Run: python3 tools/check_recovery.py build/check-core.dll
"""
import os
import socket
import subprocess
import sys
import textwrap
import time

LIB = sys.argv[1] if len(sys.argv) > 1 else "build/check-core.dll"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PORT = int(os.environ.get("REC_PORT", "38461"))

CHILD = textwrap.dedent(r'''
    import ctypes, json, os, sys, time

    LIB = sys.argv[1]
    PORT = int(sys.argv[2])
    MODE = sys.argv[3]

    os.environ["SERVER_PORT"] = str(PORT)
    os.environ["NOTIFY_ON"] = "0"
    os.environ["EXPORT_FILE"] = "0"
    os.environ["KSRT_STEALTH"] = "0"

    lib = ctypes.CDLL(os.path.abspath(LIB))
    lib.rt0.argtypes = [ctypes.c_char_p]
    lib.rt0.restype = ctypes.c_char_p
    lib.rt1.argtypes = []
    lib.rt1.restype = ctypes.c_int
    lib.rt2.argtypes = []
    lib.rt2.restype = ctypes.c_char_p

    def alive():
        # Read the diag JSON and trust its "running" field, not the loader
        # flag word: the flag stays non-zero after rt1(), so it cannot tell
        # "serving" from "not serving".
        raw = lib.rt2()
        if not raw:
            return False
        try:
            info = json.loads(raw.decode("utf-8", "replace"))
        except ValueError:
            return True
        return bool(info.get("running", True))

    if lib.rt0(None):
        print("boot failed", flush=True)
        sys.exit(1)
    print("booted", flush=True)

    if MODE == "stop":
        time.sleep(1.0)
        lib.rt1()
        print("stopped", flush=True)
        # The poll loop (inline here -- no supervisor left in the launcher):
        # notice the stopped runtime and reboot in place.
        deadline = time.time() + 20
        while time.time() < deadline:
            time.sleep(0.2)
            if not alive():
                print("detected", flush=True)
                # Re-boot in place instead of exec, so the test can observe
                # the recovery without a second process image.
                if lib.rt0(None):
                    print("reboot failed", flush=True)
                    sys.exit(1)
                print("rebooted", flush=True)
                break
        time.sleep(30)
    else:
        time.sleep(30)
''')


def expect(child, wanted):
    # The core prints its normal startup log lines to stdout (presence
    # worker, asset-pack check, listening line, ...), interleaved with
    # the child's own markers. Scan past anything that is not a marker
    # instead of assuming the next line is one; a failure marker or EOF
    # is returned as-is so the check reports what actually happened.
    failures = {"boot failed", "reboot failed"}
    while True:
        line = child.stdout.readline().strip()
        if line == wanted or line in failures or not line:
            return line


def wait_port(port, timeout, expect_up):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.5).close()
            if expect_up:
                return True
        except OSError:
            if not expect_up:
                return True
        time.sleep(0.25)
    return False


def main():
    fails = []

    def check(name, cond, detail=""):
        if cond:
            print("PASS  %-40s %s" % (name, detail))
        else:
            print("FAIL  %-40s %s" % (name, detail))
            fails.append(name)

    # Baseline: a normal boot listens.
    child = subprocess.Popen(
        [sys.executable, "-c", CHILD, LIB, str(PORT), "hold"],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    try:
        line = expect(child, "booted")
        check("child boots the core", line == "booted", line)
        check("port is listening after boot", wait_port(PORT, 20, True), str(PORT))
    finally:
        child.kill()
        child.wait()

    check("port is closed after the process exits", wait_port(PORT, 10, False), "")

    # The scenario: the runtime stops itself, the interpreter lives on.
    # rt1() is the same call a shutdown makes, so the port closes while the
    # process stays up -- which is exactly the state that used to leave a
    # container "running" with a dead port.
    child = subprocess.Popen(
        [sys.executable, "-c", CHILD, LIB, str(PORT), "stop"],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    try:
        booted = expect(child, "booted")
        check("child boots for the stop test", booted == "booted", booted)
        check("port is listening before the stop", wait_port(PORT, 20, True), "")
        stopped = expect(child, "stopped")
        check("child stopped the runtime", stopped == "stopped", stopped)

        # The runtime is down. A process that only waits on a signal would sit
        # here forever; the loop polls, notices, and restarts it.
        detected = expect(child, "detected")
        check("loop notices the stopped runtime", detected == "detected",
              detected)

        rebooted = expect(child, "rebooted")
        check("loop restarts the runtime", rebooted == "rebooted", rebooted)

        check("port comes back after the runtime stops",
              wait_port(PORT, 25, True), "recovered")
    finally:
        child.kill()
        child.wait()

    print("\n%d failed" % len(fails))
    return 0 if not fails else 1


sys.exit(main())
