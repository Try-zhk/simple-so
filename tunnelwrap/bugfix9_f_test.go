package main

// fix9 F 组隧道侧回归钉（G2）+ 简单逻辑（2026-12-16 用户
// 裁定）：令牌别名序与核心对齐（TUNNEL_SECRET > ARGO_AUTH >
// TUNNEL_TOKEN）；开关决定起不起隧道，TUNNEL_MODE 被忽略，
// 成对凭据+域名=固定，否则（含半对）降级临时，永不因
// 模式/半对拒绝启动。

import (
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/urfave/cli/v2"
)

type bugfix9Capture struct {
	args     []string
	tokenEnv string
}

func bugfix9Stub(t *testing.T) (*atomic.Int32, chan bugfix9Capture) {
	t.Helper()
	calls := &atomic.Int32{}
	captured := make(chan bugfix9Capture, 8)
	oldRun := runConnectorApp
	runConnectorApp = func(app *cli.App, args []string, quitCh chan struct{}) {
		calls.Add(1)
		captured <- bugfix9Capture{
			args:     append([]string(nil), args...),
			tokenEnv: getenvAny("TUNNEL_TOKEN"),
		}
		<-quitCh
	}
	t.Cleanup(func() { runConnectorApp = oldRun })
	return calls, captured
}

func bugfix9WaitCapture(t *testing.T, captured chan bugfix9Capture) bugfix9Capture {
	t.Helper()
	select {
	case c := <-captured:
		return c
	case <-time.After(2 * time.Second):
		t.Fatal("connector stub never ran")
		return bugfix9Capture{}
	}
}

func bugfix9ArgsContain(args []string, want string) bool {
	for _, a := range args {
		if a == want {
			return true
		}
	}
	return false
}

func bugfix9LastErr() string {
	errMu.Lock()
	defer errMu.Unlock()
	return lastErr
}

// G2-1: alias order matches the core. A stale TUNNEL_TOKEN
// (published by a previous start) must never shadow the new
// TUNNEL_SECRET a panel save wrote.
func TestBugfix9FTokenAliasOrder(t *testing.T) {
	t.Setenv("TUNNEL_TOKEN", "stale-dummy")
	t.Setenv("ARGO_AUTH", "argo-dummy")
	t.Setenv("TUNNEL_SECRET", "secret-dummy")
	if got := tunnelToken(); got != "secret-dummy" {
		t.Fatalf("tunnelToken with all aliases=%q, want TUNNEL_SECRET value", got)
	}
	t.Setenv("TUNNEL_SECRET", "")
	if got := tunnelToken(); got != "argo-dummy" {
		t.Fatalf("tunnelToken without secret=%q, want ARGO_AUTH value", got)
	}
	t.Setenv("ARGO_AUTH", "  ")
	if got := tunnelToken(); got != "stale-dummy" {
		t.Fatalf("tunnelToken legacy only=%q, want TUNNEL_TOKEN value", got)
	}
}

// G2-2/3: the pure mode resolution table.
func TestBugfix9FResolveTunnelStart(t *testing.T) {
	cases := []struct {
		mode, token, domain string
		wantToken           string
		wantDomain          string
		wantRefuse          string
	}{
		// Complete pair = fixed, whatever the stock mode says.
		{"quick", "tok", "fixed.example.test", "tok", "fixed.example.test", ""},
		{"fixed", "tok", "fixed.example.test", "tok", "fixed.example.test", ""},
		{"off", "tok", "fixed.example.test", "tok", "fixed.example.test", ""},
		{"", "tok", "fixed.example.test", "tok", "fixed.example.test", ""},
		{"on", "tok", "fixed.example.test", "tok", "fixed.example.test", ""},
		{"bogus", "tok", "fixed.example.test", "tok", "fixed.example.test", ""},
		// Half pair / no pair = quick, never a refusal.
		{"fixed", "tok", "", "", "", ""},
		{"fixed", "", "fixed.example.test", "", "", ""},
		{"fixed", "", "", "", "", ""},
		{"quick", "tok", "", "", "", ""},
		{" QUICK ", "", "fixed.example.test", "", "", ""},
		{"none", "", "", "", "", ""},
		{"disabled", "tok", "", "", "", ""},
		{" Off ", "", "", "", "", ""},
		{"", "tok", "", "", "", ""},
		{"", "", "fixed.example.test", "", "", ""},
		{"", "", "", "", "", ""},
		// A temporary hostname is not a fixed pair half.
		{"fixed", "tok", "abc.trycloudflare.com", "", "", ""},
	}
	for _, c := range cases {
		tok, dom, refuse := resolveTunnelStart(c.mode, c.token, c.domain)
		if tok != c.wantToken || dom != c.wantDomain || refuse != c.wantRefuse {
			t.Errorf("resolveTunnelStart(%q,%q,%q)=(%q,%q,%q) want (%q,%q,%q)",
				c.mode, c.token, c.domain, tok, dom, refuse,
				c.wantToken, c.wantDomain, c.wantRefuse)
		}
	}
}

// Domain judgement matches the core's normalizeRelayHost:
// scheme/path/trailing dots/case are stripped before the
// temporary-name check, label syntax is validated, and an
// invalid or temporary name in any spelling degrades to
// quick instead of running fixed on a dead hostname.
func TestBugfix9FResolveTunnelStartDomainNormalization(t *testing.T) {
	cases := []struct {
		domain     string
		wantToken  string
		wantDomain string
	}{
		// Fixed names normalise to the canonical spelling.
		{"fixed.example.test", "tok", "fixed.example.test"},
		{"Fixed.Example.Test", "tok", "fixed.example.test"},
		{"fixed.example.test.", "tok", "fixed.example.test"},
		{"fixed.example.test..", "tok", "fixed.example.test"},
		{"https://fixed.example.test/", "tok", "fixed.example.test"},
		{"https://fixed.example.test/path?x=1", "tok", "fixed.example.test"},
		{"  fixed.example.test  ", "tok", "fixed.example.test"},
		{"xn--fiq228c.example.test", "tok", "xn--fiq228c.example.test"},
		// Temporary names are quick in every spelling.
		{"abc.trycloudflare.com", "", ""},
		{"ABC.TryCloudflare.COM", "", ""},
		{"abc.trycloudflare.com.", "", ""},
		{"abc.trycloudflare.com..", "", ""},
		{"https://abc.trycloudflare.com/", "", ""},
		{"https://abc.trycloudflare.com/path", "", ""},
		// Invalid names are quick, never a fixed pair half.
		{"", "", ""},
		{"a..b.example.test", "", ""},
		{"-bad.example.test", "", ""},
		{"bad-.example.test", "", ""},
		{"_bad.example.test", "", ""},
		{"*.example.test", "", ""},
		{"bad name.example.test", "", ""},
		{"user@fixed.example.test", "", ""},
		{"fixed.example.test:443", "", ""},
		{"203.0.113.9", "", ""},
		{"https://203.0.113.9/", "", ""},
		{"999.999.999.999", "", ""},
		{"123", "", ""},
		{"localhost", "", ""},
		{"LOCALHOST.", "", ""},
	}
	for _, c := range cases {
		tok, dom, refuse := resolveTunnelStart("fixed", "tok", c.domain)
		if tok != c.wantToken || dom != c.wantDomain || refuse != "" {
			t.Errorf("resolveTunnelStart(fixed,tok,%q)=(%q,%q,%q) want (%q,%q,\"\")",
				c.domain, tok, dom, refuse, c.wantToken, c.wantDomain)
		}
	}
}

// Simple logic: stock mode=quick + complete pair runs FIXED
// (pair decides); orphan token / domain-only run quick.
func TestBugfix9FPairMeansFixedModeIgnored(t *testing.T) {
	resetStartStateForTest(t)
	_, captured := bugfix9Stub(t)

	t.Setenv("TUNNEL_MODE", "quick")
	t.Setenv("TUNNEL_SECRET", "pair-dummy")
	t.Setenv("PUBLIC_HOST", "fixed.example.test")
	if rc := start("http://127.0.0.1:3000"); rc != 0 {
		t.Fatalf("quick+pair start rc=%d, want 0", rc)
	}
	c := bugfix9WaitCapture(t, captured)
	if !bugfix9ArgsContain(c.args, "run") || bugfix9ArgsContain(c.args, "--url") {
		t.Fatalf("quick+pair args=%v, want tunnel run (fixed), no --url", c.args)
	}
	if c.tokenEnv != "pair-dummy" {
		t.Fatal("quick+pair did not publish the fixed token into TUNNEL_TOKEN")
	}
	hostMu.Lock()
	preset := hostname
	hostMu.Unlock()
	if preset != "fixed.example.test" {
		t.Fatalf("quick+pair preset hostname=%q, want configured fixed domain", preset)
	}
	if rc := cf_stop(); rc != 0 {
		t.Fatalf("cf_stop rc=%d", rc)
	}

	// Orphan token (half pair): degrades to quick.
	t.Setenv("PUBLIC_HOST", "")
	if rc := start("http://127.0.0.1:3000"); rc != 0 {
		t.Fatalf("quick+orphan-token start rc=%d, want 0", rc)
	}
	c = bugfix9WaitCapture(t, captured)
	if !bugfix9ArgsContain(c.args, "--url") {
		t.Fatalf("quick+orphan args=%v, want --url", c.args)
	}
	if rc := cf_stop(); rc != 0 {
		t.Fatalf("cf_stop rc=%d", rc)
	}

	// Legacy (no mode) domain-only: quick, not refused.
	t.Setenv("TUNNEL_MODE", "")
	t.Setenv("TUNNEL_SECRET", "")
	t.Setenv("TUNNEL_TOKEN", "") // published by the fixed start above
	t.Setenv("PUBLIC_HOST", "fixed.example.test")
	if rc := start("http://127.0.0.1:3000"); rc != 0 {
		t.Fatalf("legacy domain-only start rc=%d, want 0", rc)
	}
	c = bugfix9WaitCapture(t, captured)
	if !bugfix9ArgsContain(c.args, "--url") || bugfix9ArgsContain(c.args, "run") {
		t.Fatalf("legacy domain-only args=%v, want --url quick tunnel", c.args)
	}
	if rc := cf_stop(); rc != 0 {
		t.Fatalf("cf_stop rc=%d", rc)
	}
}

// Simple logic: fixed with a half/no pair degrades to a
// quick tunnel and launches; no refusal word is latched.
func TestBugfix9FHalfPairDegradesToQuick(t *testing.T) {
	resetStartStateForTest(t)
	calls, captured := bugfix9Stub(t)
	t.Setenv("TUNNEL_MODE", "fixed")
	cases := []struct{ token, domain string }{
		{"tok-dummy", ""},
		{"", "fixed.example.test"},
		{"", ""},
	}
	for _, c := range cases {
		t.Setenv("TUNNEL_SECRET", c.token)
		t.Setenv("PUBLIC_HOST", c.domain)
		if rc := start("http://127.0.0.1:3000"); rc != 0 {
			t.Fatalf("fixed half-pair start rc=%d, want quick start", rc)
		}
		got := bugfix9WaitCapture(t, captured)
		if !bugfix9ArgsContain(got.args, "--url") || bugfix9ArgsContain(got.args, "run") {
			t.Fatalf("fixed half-pair args=%v, want --url quick tunnel", got.args)
		}
		for _, word := range []string{"nodomain", "notoken", "nopair", "off"} {
			if state() == word || bugfix9LastErr() == word {
				t.Fatalf("half-pair latched refusal %q", word)
			}
		}
		if rc := cf_stop(); rc != 0 {
			t.Fatalf("cf_stop rc=%d", rc)
		}
	}
	if n := calls.Load(); n != int32(len(cases)) {
		t.Fatalf("connector launches=%d, want %d quick starts", n, len(cases))
	}
}

// Simple logic: stock TUNNEL_MODE=off/none/disabled does not
// override the switch -- a start asked (switch on) runs, pair
// = fixed; dropping the pair restarts as quick.
func TestBugfix9FModeOffIgnoredSwitchDecides(t *testing.T) {
	resetStartStateForTest(t)
	calls, captured := bugfix9Stub(t)
	t.Setenv("TUNNEL_SECRET", "pair-dummy")
	t.Setenv("PUBLIC_HOST", "fixed.example.test")

	for _, mode := range []string{"off", "none", "disabled", "Off"} {
		t.Setenv("TUNNEL_MODE", mode)
		if rc := start("http://127.0.0.1:3000"); rc != 0 {
			t.Fatalf("TUNNEL_MODE=%s start rc=%d, want start (mode ignored)", mode, rc)
		}
		if state() == "off" || bugfix9LastErr() == "off" {
			t.Fatalf("TUNNEL_MODE=%s latched off refusal", mode)
		}
	}
	c := bugfix9WaitCapture(t, captured)
	if !bugfix9ArgsContain(c.args, "run") {
		t.Fatalf("mode=off+pair args=%v, want tunnel run (fixed)", c.args)
	}
	if n := calls.Load(); n != 1 {
		t.Fatalf("connector launches=%d, want 1 (same config adopted)", n)
	}
	// Pair dropped under mode=off: restart in place as quick.
	t.Setenv("TUNNEL_SECRET", "")
	t.Setenv("PUBLIC_HOST", "")
	t.Setenv("TUNNEL_MODE", "off")
	if rc := start("http://127.0.0.1:3000"); rc != 0 {
		t.Fatalf("mode=off no-pair start rc=%d, want quick start", rc)
	}
	c = bugfix9WaitCapture(t, captured)
	if !bugfix9ArgsContain(c.args, "--url") {
		t.Fatalf("mode=off no-pair args=%v, want --url quick tunnel", c.args)
	}
	if rc := cf_stop(); rc != 0 {
		t.Fatalf("cf_stop rc=%d", rc)
	}
}

// G2-1+2 integration: fixed+complete pair runs the named
// tunnel with the NEW secret, not the stale TUNNEL_TOKEN a
// previous start published.
func TestBugfix9FFixedPairUsesNewSecretOverStaleToken(t *testing.T) {
	resetStartStateForTest(t)
	_, captured := bugfix9Stub(t)
	t.Setenv("TUNNEL_MODE", "fixed")
	t.Setenv("TUNNEL_TOKEN", "stale-dummy")
	t.Setenv("TUNNEL_SECRET", "new-dummy")
	t.Setenv("PUBLIC_HOST", "fixed.example.test")
	if rc := start("http://127.0.0.1:3000"); rc != 0 {
		t.Fatalf("fixed+pair start rc=%d, want 0", rc)
	}
	c := bugfix9WaitCapture(t, captured)
	if !bugfix9ArgsContain(c.args, "run") || bugfix9ArgsContain(c.args, "--url") {
		t.Fatalf("fixed+pair args=%v, want tunnel run", c.args)
	}
	if c.tokenEnv != "new-dummy" {
		t.Fatalf("connector TUNNEL_TOKEN=%q, want new TUNNEL_SECRET value", c.tokenEnv)
	}
	hostMu.Lock()
	preset := hostname
	hostMu.Unlock()
	if preset != "fixed.example.test" {
		t.Fatalf("fixed preset hostname=%q, want configured domain", preset)
	}
	if strings.Contains(strings.Join(c.args, " "), "new-dummy") {
		t.Fatal("token leaked into connector argv")
	}
	if rc := cf_stop(); rc != 0 {
		t.Fatalf("cf_stop rc=%d", rc)
	}
}

// Simple logic: a complete pair appearing while a quick
// connector runs is a configuration change -- restart in
// place as fixed, whatever the stock mode says.
func TestBugfix9FPairAppearanceRestartsFixed(t *testing.T) {
	resetStartStateForTest(t)
	calls, captured := bugfix9Stub(t)
	t.Setenv("TUNNEL_MODE", "quick")
	if rc := start("http://127.0.0.1:3000"); rc != 0 {
		t.Fatalf("quick start rc=%d", rc)
	}
	_ = bugfix9WaitCapture(t, captured)
	t.Setenv("TUNNEL_SECRET", "pair-dummy")
	t.Setenv("PUBLIC_HOST", "fixed.example.test")
	if rc := start("http://127.0.0.1:3000"); rc != 0 {
		t.Fatalf("pair-appearance start rc=%d, want 0", rc)
	}
	c := bugfix9WaitCapture(t, captured)
	if !bugfix9ArgsContain(c.args, "run") || bugfix9ArgsContain(c.args, "--url") {
		t.Fatalf("pair-appearance args=%v, want tunnel run (fixed)", c.args)
	}
	if n := calls.Load(); n != 2 {
		t.Fatalf("pair appearance launches=%d, want 2 (restart to fixed)", n)
	}
	if rc := cf_stop(); rc != 0 {
		t.Fatalf("cf_stop rc=%d", rc)
	}
}
