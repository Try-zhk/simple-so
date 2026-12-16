package main

// Integration pins (fix7): cross-group tails -- rt1 connector
// gates, thin off-in-flight detach, bootSettings recognizable
// empty main, TG ok:false 5xx transient vs verdict permanent,
// classic connector handle cache / self-retry / panel knob
// sanitize / cgroup prewarm gate / settings garbage gate.

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestBugfix7IntReachStoppedGates(t *testing.T) {
	s := bugfix3State(t, nil)
	s.latchReachStopped(7)
	if err := s.writeRelayWant("on"); err == nil {
		t.Fatal("writeRelayWant on after rt1 must refuse")
	}
	if err := s.writeRelayWant("restart"); err == nil {
		t.Fatal("writeRelayWant restart after rt1 must refuse")
	}
	if err := s.writeRelayWant("off"); err != nil {
		t.Fatalf("writeRelayWant off after rt1: %v", err)
	}
	s.applyRelayToggle(true, true)
	raw, err := os.ReadFile(filepath.Join(s.runtimeDir, relayWantName))
	if err != nil || !strings.HasPrefix(string(raw), "off ") {
		t.Fatalf("toggle-on after rt1 wrote %q err=%v, want off", raw, err)
	}
	s.connectorWatchdog() // must not restart behind rt1
	raw, _ = os.ReadFile(filepath.Join(s.runtimeDir, relayWantName))
	if !strings.HasPrefix(string(raw), "off ") {
		t.Fatalf("watchdog after rt1 wrote %q, want off unchanged", raw)
	}
}

func TestBugfix7IntDetachStartingNeedsStop(t *testing.T) {
	fake := &fakeNetPlugin{}
	m := &netManager{plugin: fake, starting: true}
	plugin, need := m.detachPluginLocked()
	if plugin == nil || !need {
		t.Fatal("off during in-flight start must owe cf_stop")
	}
}

func TestBugfix7IntBootSettingsRecognizableEmptyMain(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("APP_BASE_DIR", dir)
	saved := app
	app = nil
	defer func() { app = saved }()
	if err := os.WriteFile(filepath.Join(dir,
		"driftline-settings.dat.bak"),
		[]byte("TUNNEL_MODE=off\n"), 0600); err != nil {
		t.Fatal(err)
	}
	// Dead-key-only main is recognizable: it decides, .bak
	// must not replay old decisions.
	if err := os.WriteFile(filepath.Join(dir,
		"driftline-settings.dat"),
		[]byte("lowercase_dead=1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if got := bootSettings(); got["TUNNEL_MODE"] != "" {
		t.Fatalf("dead-key main fell through to bak: %v", got)
	}
	// Garbage main is not recognizable: .bak wins.
	if err := os.WriteFile(filepath.Join(dir,
		"driftline-settings.dat"),
		[]byte{0x00, 0xff, 0x01, 0xfe, 'x', '=', 0x80, 0x81},
		0600); err != nil {
		t.Fatal(err)
	}
	if got := bootSettings(); got["TUNNEL_MODE"] != "off" {
		t.Fatalf("garbage main blocked bak: %v", got)
	}
}

func TestBugfix7IntTGOKFalse5xxTransient(t *testing.T) {
	for _, tc := range []struct {
		code      int
		permanent bool
	}{{500, false}, {502, false}, {200, true}, {400, true}} {
		srv := httptest.NewServer(http.HandlerFunc(
			func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.code)
				fmt.Fprint(w, `{"ok":false}`)
			}))
		s := bugfix2FTGState(t)
		setReachEnv(s, "NOTIFY_ON", "1")
		setReachEnv(s, "NOTIFY_API", srv.URL)
		err := s.sendTelegramText("x")
		srv.Close()
		if err == nil {
			t.Fatalf("code %d: want error", tc.code)
		}
		var te *tgSendError
		if !errorAsTGError(err, &te) {
			// 5xx exhausts internal retries and returns the
			// last tgSendError; anything else is a failure.
			t.Fatalf("code %d: err %T %v", tc.code, err, err)
		}
		if te.permanent != tc.permanent {
			t.Fatalf("code %d permanent=%v want %v",
				tc.code, te.permanent, tc.permanent)
		}
	}
}

func TestBugfix7IntLauncherTailsPresent(t *testing.T) {
	// Source pins for launcher tails that need a live connector
	// to exercise end-to-end (handle cache reuse is measured
	// in the integration report); behaviour pins below run the
	// python classic/thin code directly.
	checks := map[string][]string{
		"launcher/python/classic/app.py": {
			"connector_lib", "_schedule_retry", "_sanitize_panel_knobs",
			"_parse_settings_full", "state[\"starting\"]",
		},
		"launcher/node/classic/index.js": {
			"connectorLib", "scheduleRetry", "sanitizePanelKnobs",
			"parseSettingsFull", "state.starting",
		},
		"launcher/python/thin/app.py": {
			"_sanitize_go_knobs", "_mem_cap_low",
		},
		"launcher/python/offline/app.py": {
			"_sanitize_go_knobs", "_mem_cap_low",
		},
		"launcher/node/thin/index.js": {
			"sanitizeGoKnobs", "memCapLow",
		},
		"launcher/node/offline/index.js": {
			"sanitizeGoKnobs", "memCapLow",
		},
	}
	for rel, needles := range checks {
		raw, err := os.ReadFile(rel)
		if err != nil {
			t.Fatal(err)
		}
		for _, n := range needles {
			if !strings.Contains(string(raw), n) {
				t.Fatalf("%s missing %s", rel, n)
			}
		}
		// No per-restart fresh mapping without the cache guard:
		// the load call must sit behind the digest check.
		if strings.Contains(rel, "classic") &&
			!strings.Contains(string(raw), "connector_digest") &&
			!strings.Contains(string(raw), "connectorDigest") {
			t.Fatalf("%s missing connector digest cache", rel)
		}
	}
}

func TestBugfix7IntClassicPythonBehaviour(t *testing.T) {
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("no python3")
	}
	script := `
import importlib.util, os, sys, tempfile
spec = importlib.util.spec_from_file_location(
    "classic", "launcher/python/classic/app.py")
app = importlib.util.module_from_spec(spec)
spec.loader.exec_module(app)
# garbage sealed main must not produce a table
table, rec = app._parse_settings_full(bytes(range(256)) * 2)
assert not rec and table == {}, (rec, table)
# dead-key plaintext is recognizable (decides, no bak replay)
table, rec = app._parse_settings_full(b"lowercase_dead=1\n")
assert rec and table == {"lowercase_dead": "1"}, (rec, table)
# panel knob garbage sanitized, valid spellings normalized
os.environ.update(GOMEMLIMIT="30MB", GOGC="abc", GOMAXPROCS="999999")
app._sanitize_panel_knobs()
assert os.environ["GOMEMLIMIT"] == str(30 << 20), os.environ["GOMEMLIMIT"]
assert "GOGC" not in os.environ
assert os.environ["GOMAXPROCS"] == "1024"
os.environ["GOMEMLIMIT"] = "NaN"
app._sanitize_panel_knobs()
assert "GOMEMLIMIT" not in os.environ
# settings(): garbage main falls to bak; dead main decides
with tempfile.TemporaryDirectory() as d:
    app._BASE = d
    os.environ["APP_BASE_DIR"] = d
    open(os.path.join(d, "driftline-settings.dat.bak"), "w").write(
        "TUNNEL_MODE=off\n")
    open(os.path.join(d, "driftline-settings.dat"), "wb").write(
        bytes(range(256)) * 2)
    assert app.settings().get("TUNNEL_MODE") == "off", app.settings()
    open(os.path.join(d, "driftline-settings.dat"), "w").write(
        "lowercase_dead=1\n")
    assert app.settings() == {"lowercase_dead": "1"}, app.settings()
print("classic-behaviour-ok")
`
	cmd := exec.Command(py, "-c", script)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("python harness: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "classic-behaviour-ok") {
		t.Fatalf("python harness output: %s", out)
	}
}
