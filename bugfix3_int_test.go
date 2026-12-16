package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Integration handoffs (bug-hunt4 A-E cross-group): score honesty,
// null payload, gallery cache/clamp, tunnel CF-IP buckets, SIM
// marker expansion, overlay gate settings口径, envSourceLayer
// precedence, reach/adminSave serialisation, classic fetch
// protection, thin/offline APP_BASE_DIR alignment.
func TestBugfix3IntScoreNullAndPersisted(t *testing.T) {
	s := &runtimeState{runtimeDir: tempDirRetry(t)}
	for _, body := range []string{
		`null`, `{"name":null,"score":5}`, `{"name":"x","score":null}`,
		`[1,2]`, `"x"`,
	} {
		resp := driftRespond(t, s, "POST", "/api/score",
			"192.0.2.60:1", nil, body)
		if !strings.Contains(resp, "400") {
			t.Fatalf("score body %s not 400: %.200q", body, resp)
		}
	}
	if n := s.driftState().scoreCount(); n != 0 {
		t.Fatalf("null payload landed on board: %d rows", n)
	}
	ok := driftRespond(t, s, "POST", "/api/score", "192.0.2.60:1",
		nil, `{"name":"ace","score":42}`)
	if !strings.Contains(ok, `"saved":true,"persisted":true`) {
		t.Fatalf("persisted score response dishonest: %.200q", ok)
	}
	// runtimeDir is a regular file: persist must fail and the
	// response must say so instead of saved:true.
	dir := tempDirRetry(t)
	file := filepath.Join(dir, "not-a-dir")
	if err := os.WriteFile(file, []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	s2 := &runtimeState{runtimeDir: file}
	resp := driftRespond(t, s2, "POST", "/api/score",
		"192.0.2.61:1", nil, `{"name":"ace","score":7}`)
	if !strings.Contains(resp, `"saved":true,"persisted":false`) {
		t.Fatalf("unpersisted score state not split: %.200q", resp)
	}
}

func TestBugfix3IntGalleryCacheAndHugePage(t *testing.T) {
	s := &runtimeState{runtimeDir: tempDirRetry(t)}
	img := driftRespond(t, s, "GET", "/gallery/img/arena-dawn.png",
		"192.0.2.62:1", nil, "")
	if !strings.Contains(img, "Cache-Control: public, max-age=86400") {
		t.Fatalf("gallery img missing public cache: %.200q", img)
	}
	huge := driftRespond(t, s, "GET",
		"/gallery/99999999999999999999999999", "192.0.2.62:1", nil, "")
	if !strings.Contains(huge, "200") ||
		!strings.Contains(huge, `<link rel="canonical" href="/gallery/2">`) {
		t.Fatalf("huge gallery page not clamped to last: %.200q", huge)
	}
}

func TestBugfix3IntTunnelBuckets(t *testing.T) {
	s := &runtimeState{runtimeDir: tempDirRetry(t)}
	// Two tunnel visitors, no cookies: distinct CF IPs must be
	// distinct lobby sessions, not one loopback pilot.
	for _, ip := range []string{"203.0.113.1", "203.0.113.2"} {
		resp := driftRespond(t, s, "GET", "/", "127.0.0.1:9",
			map[string]string{"CF-Connecting-IP": ip, "CF-Ray": "x"}, "")
		if !strings.Contains(resp, "200") {
			t.Fatalf("tunnel page %s: %.120q", ip, resp)
		}
	}
	st := s.driftState()
	st.mu.Lock()
	n := len(st.sessions)
	st.mu.Unlock()
	if n != 2 {
		t.Fatalf("tunnel sessions = %d, want 2 (CF-IP bucketed)", n)
	}
	// Admission still counts loopback (exact room-capacity
	// shed for non-tunnel loopback); tunnel visitors are
	// re-bucketed per CF-IP in serveOverCapacity's rescue.
	s2 := &runtimeState{}
	admitted := 0
	for s2.admitIP("127.0.0.1") {
		admitted++
		if admitted > 64 {
			t.Fatal("loopback admit uncapped")
		}
	}
	if admitted == 0 {
		t.Fatal("loopback admit refused first connection")
	}
	// clientRateKey aggregates v6 /64 like direct peers.
	req := &requestHead{remote: "127.0.0.1:9", headers: map[string]string{
		"cf-connecting-ip": "2001:db8:1:2::5", "cf-ray": "x"}}
	if got := s.clientRateKey(req); got != "2001:db8:1:2::" {
		t.Fatalf("clientRateKey v6 = %q, want /64 bucket", got)
	}
}

func TestBugfix3IntSimMarkerAndGatePublish(t *testing.T) {
	dir := tempDirRetry(t)
	s := &runtimeState{baseDir: dir, envOverrides: map[string]string{
		"SIM_PLAYERS": "0", "SIM_LEVEL": "lively",
		"SIM_MAX": "5", "SIM_TZ": "Asia/Shanghai",
		"UDP_MASK": "1", "UDP_GAME": "0",
	}}
	s.syncSimPlayersMarker()
	raw, err := os.ReadFile(filepath.Join(dir, ".local", "state",
		"driftline-game.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`"sim_players": 0`, `"sim_level": "lively"`,
		`"sim_max": 5`, `"sim_tz": "Asia/Shanghai"`,
	} {
		if !strings.Contains(string(raw), want) {
			t.Fatalf("marker %s missing %s", raw, want)
		}
	}
	// The gate decision travels as a plan boolean to the
	// overlay sink, never through the process environment:
	// deciding it must not write environ or make the console
	// field env-managed.
	var pushed []bool
	oldSink := udpDivertSink
	udpDivertSink = func(b bool) { pushed = append(pushed, b) }
	defer func() { udpDivertSink = oldSink }()
	prov := s.buildUDPPlan(true, true)
	if got := s.settleUDPPlan(prov, true); got.owner != udpOwnerHY2Only || got.divert {
		t.Fatalf("mask+game-off owner=%s divert=%v", got.owner, got.divert)
	}
	if len(pushed) == 0 || pushed[len(pushed)-1] {
		t.Fatalf("divert sink pushes = %v, want last false", pushed)
	}
	if s.envManaged("UDP_MASK") {
		t.Fatal("plan decision made UDP_MASK env-managed")
	}
}

func TestBugfix3IntEnvSourceLayer(t *testing.T) {
	// Alias-spelled settings value is the console layer.
	s := &runtimeState{envOverrides: map[string]string{"HY2_OBFS": "1"}}
	if got := s.envSourceLayer("UDP_MASK"); got != "console" {
		t.Fatalf("alias settings layer = %q, want console", got)
	}
	// Console-owned relay value outranks a panel variable.
	t.Setenv("TUNNEL_ENABLE", "1")
	s2 := &runtimeState{envOverrides: map[string]string{
		"RELAY_CONSOLE": "1", "TUNNEL_ENABLE": "0"}}
	if got := s2.envSourceLayer("TUNNEL_ENABLE"); got != "console" {
		t.Fatalf("owned relay layer = %q, want console", got)
	}
	// Empty non-tombstone settings entry is not a layer.
	s3 := &runtimeState{envOverrides: map[string]string{"SIM_LEVEL": ""}}
	if got := s3.envSourceLayer("SIM_LEVEL"); got == "console" {
		t.Fatal("empty settings entry labelled console")
	}
}

func TestBugfix3IntSourceMarkers(t *testing.T) {
	read := func(rel string) string {
		raw, err := os.ReadFile(rel)
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	overlay := read("tools/make_overlay.py")
	// The overlay gate is the plan boolean pushed through the
	// glue; it must not re-read the environment.
	if !strings.Contains(overlay, "UDPGameEnabled") ||
		strings.Contains(overlay, `os.Getenv("UDP_MASK")`) {
		t.Fatal("overlay gate does not read the installed plan boolean")
	}
	reachAdmin := read("reach_admin.go")
	if strings.Count(reachAdmin, "adminSaveMu.Lock()") < 2 {
		t.Fatal("reach node/confirm actions not serialised with adminSave")
	}
	for _, rel := range []string{
		"launcher/python/classic/app.py",
		"launcher/node/classic/index.js",
	} {
		if !strings.Contains(read(rel), "CODEC_KEY") ||
			!strings.Contains(read(rel), "existing") {
			t.Fatalf("%s fetch_settings lacks overwrite guard", rel)
		}
	}
	for _, rel := range []string{
		"launcher/python/thin/app.py", "launcher/node/thin/index.js",
		"launcher/python/offline/app.py", "launcher/node/offline/index.js",
	} {
		body := read(rel)
		if !strings.Contains(body, "STATE_BASE") ||
			!strings.Contains(body, "APP_BASE_DIR") {
			t.Fatalf("%s state path not APP_BASE_DIR aligned", rel)
		}
	}
	// Materialize is serialised (materializeMu) and gallery
	// drawing stays parallel-joined (wg.Wait) by declaration:
	// overlapping writers must not rename half-written files
	// over good ones (see site_assets.go comment).
	assets := read("site_assets.go")
	if !strings.Contains(assets, "materializeMu") ||
		!strings.Contains(assets, "wg.Wait()") {
		t.Fatal("materialize serial/parallel declaration gone")
	}
}
