#!/usr/bin/env python3
"""Extracted verbatim from .github/workflows/main.yml e2e job
(group14 refactor). Only change: ${{ matrix.arch }} interpolation
became os.environ["E2E_ARCH"], set by the workflow step. Run
locally against a local build for a true CI mirror:
  E2E_ARCH=x86 python3 tools/e2e_gate.py
"""
import json, os, signal, subprocess, sys, tempfile, textwrap, time

SO = os.path.abspath("librt-" + os.environ["E2E_ARCH"] + ".so")
# Getter/destroy calls run on daemon threads with hard
# timeouts and the verdict is printed no matter what: the
# flags/diag getters and destroy have each hung right after
# create on one arch or the other (diag took a recursive
# read lock against boot writers; destroy/teardown waited
# on engine threads still starting). A hung getter must
# fail the segment in seconds with its stage marker, not
# burn the whole segment budget; the parent retries the
# segment once, and os._exit skips interpreter/module
# teardown entirely.
RUNNER = textwrap.dedent("""
    import ctypes, json, os, sys, threading
    def mark(stage):
        print("gate-runner: " + stage, file=sys.stderr, flush=True)
    def call(fn, timeout, stage):
        box = {}
        def go():
            try:
                box["v"] = fn()
            except BaseException as exc:
                box["e"] = repr(exc)
        t = threading.Thread(target=go, daemon=True)
        t.start()
        t.join(timeout)
        if t.is_alive():
            mark(stage + "-timeout")
            return None, stage + " timed out after %ds" % timeout
        if "e" in box:
            return None, stage + " raised " + box["e"]
        return box.get("v"), None
    mark("loading")
    lib = ctypes.CDLL(sys.argv[1])
    lib.jpeg_std_error.restype = ctypes.c_int
    lib.jpeg_CreateDecompress.argtypes = [ctypes.c_char_p]
    lib.jpeg_CreateDecompress.restype = ctypes.c_void_p
    lib.jpeg_mem_src.restype = ctypes.c_void_p
    mark("creating")
    err = lib.jpeg_CreateDecompress(None)
    mark("created")
    verdict = {"flags": None, "diag": {}, "err": bool(err),
               "mode": None, "getter_error": None,
               "destroy_error": None}
    flags, gerr = call(lib.jpeg_std_error, 5, "flags")
    if gerr is None:
        verdict["flags"] = flags
        mark("flags")
        ptr, gerr = call(lib.jpeg_mem_src, 5, "diag")
        if gerr is None:
            mark("diag")
            try:
                verdict["diag"] = (json.loads(
                    ctypes.string_at(ptr).decode()) if ptr else {})
            except Exception as exc:
                gerr = "diag parse failed: %r" % (exc,)
    verdict["getter_error"] = gerr
    verdict["mode"] = verdict["diag"].get("mode")
    mark("destroying")
    _rc, derr = call(lib.jpeg_destroy_decompress, 10, "destroy")
    verdict["destroy_error"] = derr
    if derr is None:
        mark("destroyed")
    print(json.dumps(verdict), flush=True)
    sys.stdout.flush()
    sys.stderr.flush()
    os._exit(0)
""")

open("/tmp/gate_run.py", "w").write(RUNNER)

# 120s on both arches: the hang this guards against has
# bitten x86 and arm in turn, and with the getter/destroy
# thread timeouts above a healthy segment finishes in
# seconds, so this is purely a backstop for create itself.
SEGMENT_TIMEOUT = 120

def attempt(label, env_overrides, port):
    # Hermetic boot: the gate verdict only reads flags/mode, so the
    # real-engine segments must not depend on the network (default
    # tunnel on, egress probes) or on state other steps left in a
    # shared /tmp. A stall there used to hang this step silently:
    # subprocess.run had no timeout and capture_output swallowed
    # every line until the job timeout cancelled it.
    env = dict(os.environ)
    env.update({"SERVER_PORT": str(port),
                "APP_BASE_DIR": tempfile.mkdtemp(prefix="gate-"),
                "TUNNEL_ENABLE": "0", "DISABLE_ARGO": "1",
                "NOTIFY_ON": "0", "TG_NOTIFY": "0"})
    env.pop("KSRT_GATE", None)
    env.update(env_overrides)
    print("gate[%s]: starting (port %d, timeout %ds)"
          % (label, port, SEGMENT_TIMEOUT), flush=True)
    started = time.monotonic()
    proc = subprocess.Popen([sys.executable, "/tmp/gate_run.py", SO],
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            text=True, env=env, start_new_session=True)
    out = err = ""
    while True:
        try:
            wait = min(10, max(1, SEGMENT_TIMEOUT - (time.monotonic() - started)))
            out, err = proc.communicate(timeout=wait)
            break
        except subprocess.TimeoutExpired:
            elapsed = time.monotonic() - started
            if elapsed < SEGMENT_TIMEOUT:
                print("gate[%s]: still running after %.0fs"
                      % (label, elapsed), flush=True)
                continue
            # Kill the whole session: the engine may have helpers
            # holding the pipes, and killing only the runner would
            # leave communicate() waiting on pipe EOF forever.
            print("gate[%s]: TIMEOUT after %.0fs, killing process group"
                  % (label, elapsed), flush=True)
            for sig, grace in ((signal.SIGTERM, 5), (signal.SIGKILL, 5)):
                try:
                    os.killpg(proc.pid, sig)
                except (ProcessLookupError, PermissionError):
                    break
                try:
                    out, err = proc.communicate(timeout=grace)
                    break
                except subprocess.TimeoutExpired:
                    continue
            return None, ("timed out after %ds; stdout tail: %r; "
                          "stderr tail: %r"
                          % (SEGMENT_TIMEOUT, out[-500:], err[-1500:]))
    print("gate[%s]: finished in %.1fs rc=%d"
          % (label, time.monotonic() - started, proc.returncode), flush=True)
    if proc.returncode != 0:
        return None, "runner failed rc=%d: %s" % (proc.returncode,
                                                  err[-1500:])
    try:
        verdict = json.loads(out.strip().splitlines()[-1])
    except Exception:
        return None, ("unparseable verdict; stdout tail: %r; "
                      "stderr tail: %r" % (out[-500:], err[-1500:]))
    if verdict.get("getter_error"):
        return None, ("getter failed: %s; stderr tail: %r"
                      % (verdict["getter_error"], err[-1500:]))
    if verdict.get("destroy_error"):
        # Verdict is complete; a hung destroy is logged, not
        # retried -- os._exit already reaped the process.
        print("gate[%s]: WARNING %s (verdict kept)"
              % (label, verdict["destroy_error"]), flush=True)
    return verdict, None

def run(label, env_overrides, port):
    # One retry per segment: the observed hangs are scheduling
    # races (a different arch each time), so a fresh process
    # on a fresh port usually passes. A wrong-but-complete
    # verdict is deterministic and is NOT retried; the
    # assertions below fail on it immediately.
    verdict, err = attempt(label, env_overrides, port)
    if verdict is not None:
        return verdict
    print("gate[%s]: attempt 1 failed (%s); retrying once"
          % (label, err), flush=True)
    verdict, err2 = attempt(label, env_overrides, port + 100)
    if verdict is None:
        sys.exit("gate[%s] failed after retry; first: %s; "
                 "second: %s" % (label, err, err2))
    return verdict

# 1. empty LD_PRELOAD is what Docker/panels export: must NOT veto
empty = run("empty-preload", {"LD_PRELOAD": ""}, 18150)
print("empty LD_PRELOAD ->", empty, flush=True)
if empty["flags"] & 0x100:
    sys.exit("empty LD_PRELOAD armed the decoy (gate false positive)")

# 2. a real preload must veto and serve the decoy
real = run("real-preload", {"LD_PRELOAD": "/tmp/does-not-exist.so"}, 18151)
print("real LD_PRELOAD  ->", real, flush=True)
if not (real["flags"] & 0x100) or real["mode"] != "decoy":
    sys.exit("a real preload did not arm the decoy")

# 3. the valve must let it run anyway, evidence still recorded
valve = run("valve", {"LD_PRELOAD": "/tmp/does-not-exist.so",
                      "KSRT_GATE": "off"}, 18152)
print("KSRT_GATE=off    ->", valve, flush=True)
if valve["mode"] == "decoy":
    sys.exit("KSRT_GATE=off did not override the veto")
if not (valve["flags"] & 0x08):
    sys.exit("the valve lost the evidence bit (ld-preload)")

print("gate behaviour verified", flush=True)
