//go:build linux

package main

// fix8 F 组回归钉（hunt9 第6/7/19队，core/lowmem/启动器面）：
// 闩锁非原子三窗口、watcher 双就绪、面板旋钮 exec environ
// 原地改写真 dlopen 实证、预热门本地决定不注入 environ。
// tunnelwrap 面的钉在 tunnelwrap/bugfix8_f_test.go。

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// hunt9 team19 P2-1 window 1: a relay.want writer queued on
// relayWantMu while rt1 latches must meet the gate after the
// latch and refuse, not land its on behind the stopped core.
func TestBugfix8FWriteRelayWantQueuedPastLatch(t *testing.T) {
	s := bugfix3State(t, nil)
	relayWantMu.Lock()
	writeErr := make(chan error, 1)
	go func() { writeErr <- s.writeRelayWant("on") }()
	time.Sleep(50 * time.Millisecond) // writer queued on the lock
	latchDone := make(chan struct{})
	go func() { s.latchReachStopped(7); close(latchDone) }()
	time.Sleep(50 * time.Millisecond) // latch set, draining the lock
	relayWantMu.Unlock()
	if err := <-writeErr; err == nil {
		t.Fatal("queued writeRelayWant(on) landed past the rt1 latch")
	}
	<-latchDone
	if raw, err := os.ReadFile(filepath.Join(s.runtimeDir, relayWantName)); err == nil &&
		strings.HasPrefix(string(raw), "on ") {
		t.Fatalf("relay.want=%q after latch, want no on", raw)
	}
	// off still writes behind the latch.
	if err := s.writeRelayWant("off"); err != nil {
		t.Fatalf("writeRelayWant(off) after latch: %v", err)
	}
	s.clearReachStopped(8)
	if s.reachStopped() {
		t.Fatal("clearReachStopped(8) left the latch set")
	}
	// Stale latch after a newer clear is refused.
	s.latchReachStopped(7)
	if s.reachStopped() {
		t.Fatal("stale latchReachStopped(7) re-latched over clear(8)")
	}
}

// hunt9 team19 P2-1 window 3: connectorLoop entry after rt1
// closed stopCh must not clear the latch or seed watchers.
func TestBugfix8FLoopEntryDoesNotClearLatch(t *testing.T) {
	s := bugfix3State(t, nil)
	s.latchReachStopped(9)
	stopCh := make(chan struct{})
	close(stopCh)
	s.connectorLoop(stopCh) // must return at once, latch intact
	if !s.reachStopped() {
		t.Fatal("connectorLoop entry cleared the rt1 latch")
	}
	s.clearReachStopped(10)
}

// hunt9 team19 P2-2: beginApply/runStart behind the rt1 latch
// (manager shutdown not yet run) must not start the connector.
func TestBugfix8FBeginApplyAfterRt1Latch(t *testing.T) {
	clearTunnelIntentEnv(t)
	t.Setenv("LINK_FAIL", "")
	t.Setenv("PUBLIC_HOST", "")
	s := &runtimeState{port: 18080, envOverrides: map[string]string{}}
	fake := &bugfix5Plugin{}
	m := &netManager{s: s, load: func() (netPlugin, string) { return fake, "" }}
	work := m.beginApply("on")
	if work == nil {
		t.Fatal("beginApply(on) before latch returned no work")
	}
	s.latchReachStopped(11)
	if w := m.beginApply("restart"); w != nil {
		t.Fatal("beginApply(restart) behind rt1 latch returned work")
	}
	work() // begun before the latch, executed after it
	if started, _ := fake.counts(); started != 0 {
		t.Fatalf("connector started behind rt1 latch: started=%d", started)
	}
	s.clearReachStopped(12)
}

// hunt9 team19 P3-1: a TG step behind the latch sends nothing.
func TestBugfix8FTGStepAfterStopSendsNothing(t *testing.T) {
	s := bugfix3State(t, nil)
	s.latchReachStopped(13)
	sends := 0
	s.tgNotifyStep(&tgWatcherState{}, time.Now(),
		func(string) error { sends++; return nil })
	if sends != 0 {
		t.Fatalf("tgNotifyStep behind latch sent %d cards", sends)
	}
	s.clearReachStopped(14)
}

// hunt9 team07 P2-2: with no panel LOW_MEM injected by the
// launcher, a console off decision decides (explicit, publish
// 0 for the tunnel); garbage panel LOW_MEM blocks lower layers
// and falls back to cgroup auto instead of being overridden.
func TestBugfix8FLowMemConsoleOffDecides(t *testing.T) {
	t.Setenv("LOW_MEM", "")
	t.Setenv("RESOURCE_TIER", "")
	on, explicit, publish, source := lowMemDecisionSource(
		map[string]string{"LOW_MEM": "0"}, false)
	if on || !explicit || !publish || source != lowMemSourceConsole {
		t.Fatalf("console off decision=(%v,%v,%v,%s)", on, explicit, publish, source)
	}
	t.Setenv("LOW_MEM", "maybe")
	_, explicit, _, source = lowMemDecisionSource(
		map[string]string{"LOW_MEM": "0"}, false)
	if explicit || source != lowMemSourcePanelGarbage {
		t.Fatalf("garbage panel decision explicit=%v source=%s", explicit, source)
	}
	// +1 / long positive integers are explicit-on in the core
	// parser the launchers now mirror.
	for _, raw := range []string{"+1", "1234567890"} {
		if v, set := parseLowMemRaw(raw); !v || !set {
			t.Fatalf("parseLowMemRaw(%q)=(%v,%v) want explicit on", raw, v, set)
		}
	}
	for _, raw := range []string{"00", "-1", "maybe", ""} {
		if _, set := parseLowMemRaw(raw); set {
			t.Fatalf("parseLowMemRaw(%q) explicit, want garbage/auto", raw)
		}
	}
}

// buildKnobProbe builds a tiny c-shared Go module whose
// dlopen runs the Go runtime init that fatals on a malformed
// exec-time GOMEMLIMIT -- the real path the launcher knob
// segment must make safe (hunt9 team07 P2-1: asserting the
// environ dict alone was the false closure).
func buildKnobProbe(t *testing.T) string {
	t.Helper()
	goBin := filepath.Join(runtime.GOROOT(), "bin", "go")
	if _, err := os.Stat(goBin); err != nil {
		if p, lerr := exec.LookPath("go"); lerr == nil {
			goBin = p
		} else {
			t.Skip("no go toolchain for probe build")
		}
	}
	dir := t.TempDir()
	src := "package main\nimport \"C\"\n" +
		"import (\"runtime\"; \"runtime/debug\"; \"fmt\")\n" +
		"//export Probe\n" +
		"func Probe() *C.char { return C.CString(fmt.Sprintf(" +
		"\"procs=%d memlimit=%d\", runtime.GOMAXPROCS(0), " +
		"debug.SetMemoryLimit(-1))) }\nfunc main() {}\n"
	if err := os.WriteFile(filepath.Join(dir, "probe.go"),
		[]byte(src), 0600); err != nil {
		t.Fatal(err)
	}
	so := filepath.Join(dir, "probe.so")
	cmd := exec.Command(goBin, "build", "-buildmode=c-shared",
		"-o", so, filepath.Join(dir, "probe.go"))
	cmd.Env = append(os.Environ(), "CGO_ENABLED=1")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("probe build: %v\n%s", err, out)
	}
	return so
}

// hunt9 team07 P2-1: every launcher's knob segment, run in a
// process whose exec environ carries panel garbage, then a
// real dlopen of a Go module in that same process: the host
// must survive, the exec strings must be rewritten safe, and
// the live values must carry the normalised intent.
func TestBugfix8FKnobExecRewriteRealDlopen(t *testing.T) {
	probe := buildKnobProbe(t)
	py, pyErr := exec.LookPath("python3")
	node, nodeErr := exec.LookPath("node")
	if pyErr != nil && nodeErr != nil {
		t.Skip("no python3 or node")
	}
	pyHarness := `
import ctypes, importlib.util, os, sys
path, classic = sys.argv[1], sys.argv[2] == "1"
spec = importlib.util.spec_from_file_location("launcher", path)
app = importlib.util.module_from_spec(spec)
spec.loader.exec_module(app)
if classic:
    app._sanitize_panel_knobs()
print("live", os.environ.get("GOMEMLIMIT"),
      os.environ.get("GOMAXPROCS"), os.environ.get("LOW_MEM"))
print("exec", sorted(e for e in
      open("/proc/self/environ", "rb").read().decode().split("\0")
      if e.startswith(("GOMEMLIMIT=", "GOGC=", "GOMAXPROCS="))))
lib = ctypes.CDLL(os.environ["PROBE_SO"])
lib.Probe.restype = ctypes.c_char_p
print("probe", lib.Probe().decode())
print("SURVIVED")
`
	// python -c script argv: sys.argv[0]='-c', then args.
	pyRun := func(rel string, classic bool) {
		if pyErr != nil {
			return
		}
		arg := "0"
		if classic {
			arg = "1"
		}
		cmd := exec.Command(py, "-c", pyHarness, rel, arg)
		// Reuse runKnobHarness env shaping via a wrapper:
		out := runKnobCmd(t, cmd, probe)
		assertKnobOut(t, rel, out)
	}
	pyRun("launcher/python/thin/app.py", false)
	pyRun("launcher/python/offline/app.py", false)
	pyRun("launcher/python/classic/app.py", true)

	nodeHarness := `
const fs = require('fs'), path = require('path');
const src = fs.readFileSync(process.argv[1], 'utf8');
const classic = process.argv[2] === '1';
if (classic) {
  const kv = src.slice(src.indexOf('function knobValue'),
    src.indexOf('const KNOB_PATTERNS'));
  const sp = src.slice(src.indexOf('function rewriteExecEnviron'),
    src.indexOf('function applyDefaults()'));
  eval(kv + sp + '\nsanitizePanelKnobs();');
} else {
  const start = src.indexOf('const tier =');
  const end = src.indexOf('sanitizeGoKnobs();') +
    'sanitizeGoKnobs();'.length;
  eval(src.slice(start, end));
}
console.log('live', process.env.GOMEMLIMIT,
  process.env.GOMAXPROCS, process.env.LOW_MEM);
console.log('exec', fs.readFileSync('/proc/self/environ', 'utf8')
  .split('\0').filter(s =>
    /^(GOMEMLIMIT|GOGC|GOMAXPROCS)=/.test(s)).sort());
try {
  process.dlopen({exports: {}}, process.env.PROBE_SO);
} catch (e) { /* Go init ran; not a node addon */ }
console.log('SURVIVED');
`
	nodeRun := func(rel string, classic bool) {
		if nodeErr != nil {
			return
		}
		arg := "0"
		if classic {
			arg = "1"
		}
		cmd := exec.Command(node, "-e", nodeHarness, rel, arg)
		out := runKnobCmd(t, cmd, probe)
		assertKnobOut(t, rel, out)
	}
	nodeRun("launcher/node/thin/index.js", false)
	nodeRun("launcher/node/offline/index.js", false)
	nodeRun("launcher/node/classic/index.js", true)
}

func runKnobCmd(t *testing.T, cmd *exec.Cmd, probe string) string {
	t.Helper()
	env := []string{}
	for _, kv := range os.Environ() {
		k, _, _ := strings.Cut(kv, "=")
		switch k {
		case "GOMEMLIMIT", "GOGC", "GOMAXPROCS", "LOW_MEM",
			"RESOURCE_TIER", "_DRIFTLINE_KNOB_REEXEC":
			continue
		}
		env = append(env, kv)
	}
	cmd.Env = append(env,
		"GOMEMLIMIT=30MB", "GOGC=abc", "GOMAXPROCS=999999",
		"LOW_MEM=maybe", "APP_BASE_DIR="+t.TempDir(),
		"PROBE_SO="+probe)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("knob harness %v: %v\n%s", cmd.Args, err, out)
	}
	return string(out)
}

func assertKnobOut(t *testing.T, rel, out string) {
	t.Helper()
	for _, want := range []string{
		"SURVIVED",
		"GOMEMLIMIT=off",     // exec string rewritten safe
		"GOMAXPROCS=2",       // exec procs rewritten, not 999999
		"GOGC=40",            // exec gc rewritten
		"live 31457280 1024", // live intent normalised/capped
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("%s knob harness missing %q:\n%s", rel, want, out)
		}
	}
	// Garbage LOW_MEM stays in the live environ for the core's
	// panel-garbage decision; it is never replaced by an
	// injected 1 (hunt9 team07 P2-2/P2-3).
	if !strings.Contains(out, "maybe") {
		t.Fatalf("%s garbage LOW_MEM not retained:\n%s", rel, out)
	}
}

// hunt9 team07 P2-2/P2-3: the prewarm gate is a local
// decision. With the cgroup reader stubbed low, empty and
// garbage LOW_MEM enter the low gate without injecting
// environ LOW_MEM=1; explicit spellings (incl. +1 and long
// integers) decide locally; explicit off stays off. The
// launcher never rewrites environ LOW_MEM in any spelling:
// the core (lowmem.go) is the single writer that normalises
// it, so want_env is always the raw value unchanged.
func TestBugfix8FPrewarmGateLocalDecision(t *testing.T) {
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("no python3")
	}
	script := `
import ctypes, os, re, sys
for rel in ("launcher/python/thin/app.py",
            "launcher/python/offline/app.py"):
    src = open(rel).read()
    seg = src[src.index("_tier = "):
              src.index("_low_mem_local = _mem_cap_low()") +
              len("_low_mem_local = _mem_cap_low()")]
    seg = re.sub(r"def _mem_cap_low\(\):.*?return False\n",
                 "def _mem_cap_low():\n    return True\n",
                 seg, flags=re.S)
    for raw, want_local, want_env in [
            ("", True, ""), ("  ", True, "  "),
            ("maybe", True, "maybe"), ("-1", True, "-1"),
            ("+1", True, "+1"), ("1234567890", True, "1234567890"),
            ("0", False, "0"), ("off", False, "off")]:
        os.environ["LOW_MEM"] = raw
        os.environ.pop("RESOURCE_TIER", None)
        ns = {"os": os, "re": re, "ctypes": ctypes}
        exec(seg, ns)
        got = (ns["_low_mem_local"], os.environ.get("LOW_MEM"))
        assert got == (want_local, want_env), (rel, raw, got)
print("prewarm-gate-ok")
`
	cmd := exec.Command(py, "-c", script)
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "prewarm-gate-ok") {
		t.Fatalf("prewarm gate harness: %v\n%s", err, out)
	}

	node, err := exec.LookPath("node")
	if err != nil {
		return
	}
	js := `
const fs = require('fs');
for (const rel of ['launcher/node/thin/index.js',
                   'launcher/node/offline/index.js']) {
  const src = fs.readFileSync(rel, 'utf8');
  let seg = src.slice(src.indexOf('const tier ='),
    src.indexOf('if (lowMemLocal === null)') +
    'if (lowMemLocal === null) lowMemLocal = memCapLow();'.length);
  // Stub the cgroup reader low (brace-matched replace).
  const fnStart = seg.indexOf('function memCapLow()');
  let depth = 0, fnEnd = -1;
  for (let i = seg.indexOf('{', fnStart); i < seg.length; i++) {
    if (seg[i] === '{') depth++;
    if (seg[i] === '}' && --depth === 0) { fnEnd = i + 1; break; }
  }
  seg = seg.slice(0, fnStart) +
    'function memCapLow() { return true; }' + seg.slice(fnEnd);
  const cases = [['', true, ''], ['maybe', true, 'maybe'],
    ['-1', true, '-1'], ['+1', true, '+1'],
    ['1234567890', true, '1234567890'], ['0', false, '0']];
  for (const [raw, wantLocal, wantEnv] of cases) {
    process.env.LOW_MEM = raw;
    delete process.env.RESOURCE_TIER;
    const got = eval(seg + '\n[lowMemLocal, process.env.LOW_MEM];');
    if (got[0] !== wantLocal || got[1] !== wantEnv)
      throw new Error(rel + ' ' + raw + ' -> ' + got);
  }
}
console.log('prewarm-gate-ok');
`
	cmd = exec.Command(node, "-e", js)
	out, err = cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "prewarm-gate-ok") {
		t.Fatalf("node prewarm gate harness: %v\n%s", err, out)
	}
}
