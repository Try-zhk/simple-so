package observability

import (
	"strings"
	"sync"
	"testing"
	"time"
)

var t0 = time.Date(2026, 12, 17, 2, 0, 0, 0, time.UTC)

// 席1: closed vocabulary.
func TestClosedVocabulary(t *testing.T) {
	for _, r := range []Reason{ReasonOff, ReasonDownload, ReasonLoad, ReasonArch,
		ReasonLibc, ReasonCPU, ReasonEdgeUnreachable, ReasonEdgeRejected,
		ReasonIngressMismatch, ReasonQuickAPI, ReasonDNS, ReasonStopped,
		ReasonWarming, ReasonUnknown} {
		if !r.Valid() {
			t.Fatalf("%q must be valid", r)
		}
		// Every word must have panel wording that carries its code or a
		// plain sentence — no word renders as empty.
		st := Status{Want: true, Mode: ModeQuick, Phase: PhaseRetrying, Reason: r, Since: t0}
		if PanelText(st, t0) == "" {
			t.Fatalf("reason %q has no panel text", r)
		}
	}
	if Reason("nodomain").Valid() || Reason("start").Valid() || Reason("network").Valid() {
		t.Fatal("retired/generic words must not be in the closed set")
	}
}

func TestSuppressPublishRule(t *testing.T) {
	if ReasonNone.SuppressPublish() || ReasonWarming.SuppressPublish() {
		t.Fatal("none/warming must not suppress")
	}
	for _, r := range []Reason{ReasonEdgeRejected, ReasonEdgeUnreachable, ReasonUnknown, ReasonStopped} {
		if !r.SuppressPublish() {
			t.Fatalf("%q must suppress (the old list forgot edge-rejected)", r)
		}
	}
}

func TestNormalizeLegacy(t *testing.T) {
	cases := map[string]Reason{
		"nodomain": ReasonNone, "notoken": ReasonNone, "nopair": ReasonNone,
		"manifest": ReasonDownload, "refused": ReasonEdgeRejected,
		"start": ReasonStopped, "noexec": ReasonLoad, "warming": ReasonWarming,
		"totally-new-word": ReasonUnknown, "": ReasonNone,
	}
	for in, want := range cases {
		if got := NormalizeLegacy(in); got != want {
			t.Errorf("NormalizeLegacy(%q)=%q want %q", in, got, want)
		}
	}
}

// 席2: single source — panel/subscription agree by construction.
func TestLiveNowSinglePredicate(t *testing.T) {
	up := Status{Phase: PhaseUp, Mode: ModeQuick, Host: "x.example.com", Since: t0}
	if !up.LiveNow() {
		t.Fatal("up+host must be live")
	}
	dead := Status{Phase: PhaseRetrying, Mode: ModeFixed, Host: "x.example.com",
		Reason: ReasonEdgeRejected, Since: t0}
	if dead.LiveNow() {
		t.Fatal("retrying must not be live even with a configured host")
	}
	// Store clears host outside up phases: dead entry point impossible.
	s := NewStore(dead)
	if s.Snapshot().Host != "" {
		t.Fatal("store must clear host when not up")
	}
	if strings.Contains(PanelText(s.Snapshot(), t0), "example.com") {
		t.Fatal("panel must not show a dead host")
	}
}

func TestStoreRejectsFifthVocabulary(t *testing.T) {
	s := NewStore(Status{Phase: PhaseStarting, Since: t0})
	st := s.Update(t0.Add(time.Second), func(st *Status) {
		st.Phase = PhaseRetrying
		st.Reason = Reason("some-new-bucket")
		st.Detail = "token=supersecretvalue1234567890 failed"
	})
	if st.Reason != ReasonUnknown {
		t.Fatalf("invalid reason must degrade to unknown, got %q", st.Reason)
	}
	if strings.Contains(st.Detail, "supersecret") {
		t.Fatal("detail must be sanitized on write")
	}
	if !st.Since.Equal(t0.Add(time.Second)) {
		t.Fatal("phase change must restamp Since")
	}
}

func TestPanelTexts(t *testing.T) {
	cases := []struct {
		st   Status
		want string
	}{
		{Status{Phase: PhaseOff, Reason: ReasonOff, Since: t0}, "已关闭"},
		{Status{Phase: PhaseStarting, Mode: ModeQuick, Since: t0}, "warming"},
		{Status{Phase: PhaseUp, Mode: ModeQuick, Host: "a.trycloudflare.com", Since: t0}, "临时隧道"},
		{Status{Phase: PhaseDegradedQuick, Host: "a.trycloudflare.com", Reason: ReasonEdgeRejected, Since: t0}, "降级临时"},
		{Status{Phase: PhaseRetrying, Reason: ReasonEdgeUnreachable, Since: t0, NextTry: t0.Add(30 * time.Second)}, "7844"},
		{Status{Phase: PhaseRetrying, Reason: ReasonIngressMismatch, Since: t0}, "ingress"},
		{Status{Phase: PhaseFailed, Reason: ReasonArch, Since: t0}, "arch"},
	}
	for _, c := range cases {
		if got := PanelText(c.st, t0.Add(10*time.Second)); !strings.Contains(got, c.want) {
			t.Errorf("PanelText(%+v)=%q, want contains %q", c.st, got, c.want)
		}
	}
	// Degraded/retrying lines carry the code for paste-back diagnosis.
	st := Status{Phase: PhaseRetrying, Reason: ReasonEdgeUnreachable, Since: t0}
	if !strings.Contains(PanelText(st, t0), "(edge-unreachable)") {
		t.Fatal("panel must carry reason code in parentheses")
	}
}

// 席1/3: warming must escalate, never infinite.
func TestEscalateWarming(t *testing.T) {
	st := Status{Phase: PhaseStarting, Mode: ModeFixed, Reason: ReasonWarming, Since: t0}
	if _, esc := EscalateWarming(st, t0.Add(60*time.Second), ProbeUnreachable, ReasonNone); esc {
		t.Fatal("must not escalate before limit")
	}
	got, esc := EscalateWarming(st, t0.Add(121*time.Second), ProbeUnreachable, ReasonNone)
	if !esc || got.Reason != ReasonEdgeUnreachable || got.Phase != PhaseRetrying {
		t.Fatalf("probe 0 must name edge-unreachable, got %+v", got)
	}
	got, _ = EscalateWarming(st, t0.Add(121*time.Second), ProbeDNS, ReasonNone)
	if got.Reason != ReasonDNS {
		t.Fatalf("probe 2 must name dns, got %q", got.Reason)
	}
	got, _ = EscalateWarming(st, t0.Add(121*time.Second), ProbeReachable, ReasonEdgeRejected)
	if got.Reason != ReasonEdgeRejected {
		t.Fatalf("reachable probe keeps classified reason, got %q", got.Reason)
	}
	got, _ = EscalateWarming(st, t0.Add(121*time.Second), ProbeNone, ReasonNone)
	if got.Reason != ReasonUnknown {
		t.Fatalf("no evidence must be honest unknown, got %q", got.Reason)
	}
}

// 席1: cf_lasterr wiring.
func TestParseLastErr(t *testing.T) {
	r, d := ParseLastErr("edge-rejected|unauthorized token=abc123secretvalue")
	if r != ReasonEdgeRejected || strings.Contains(d, "abc123") {
		t.Fatalf("got %q %q", r, d)
	}
	if r, _ := ParseLastErr("refused|old word"); r != ReasonEdgeRejected {
		t.Fatalf("legacy refused must normalize, got %q", r)
	}
	if r, _ := ParseLastErr(""); r != ReasonNone {
		t.Fatalf("empty must be none, got %q", r)
	}
	if r, _ := ParseLastErr("brand-new|detail"); r != ReasonUnknown {
		t.Fatalf("unknown code must degrade, got %q", r)
	}
}

// 席4: classification at drain, unmatched lines not swallowed.
func TestClassifyLine(t *testing.T) {
	cases := []struct {
		line   string
		kind   EventKind
		reason Reason
	}{
		{"Registered tunnel connection connIndex=0", EventRegistered, ReasonNone},
		{"Your quick Tunnel has been created! Visit it at https://foo-bar.trycloudflare.com", EventQuickDomain, ReasonNone},
		{"ERR Unauthorized: invalid token", EventError, ReasonEdgeRejected},
		{"dial tcp 198.41.192.7:7844: i/o timeout", EventError, ReasonEdgeUnreachable},
		{"dial tcp: lookup region1.v2.argotunnel.com: no such host", EventError, ReasonDNS},
		{"failed to connect to origin, ingress mismatch", EventError, ReasonIngressMismatch},
		{"connection terminated", EventDisconnected, ReasonStopped},
		{"some ordinary connector chatter", EventNone, ReasonNone},
	}
	for _, c := range cases {
		got := ClassifyLine(c.line)
		if got.Kind != c.kind || got.Reason != c.reason {
			t.Errorf("ClassifyLine(%q)=%v/%q want %v/%q", c.line, got.Kind, got.Reason, c.kind, c.reason)
		}
		if strings.Contains(got.Detail, "trycloudflare.com") || strings.Contains(got.Detail, "198.41") {
			t.Errorf("detail leaked host/ip: %q", got.Detail)
		}
	}
}

// 席3/4: sanitize — no secrets, no hosts, bounded.
func TestSanitize(t *testing.T) {
	secret := "eyJhbGciOiJIUzI1" + "NiIsInR5cCI6IkpX" + "VCJ9payloadsigna" + "ture" // 夹具拼接构造，避免字面量形状
	in := "connect https://abc.trycloudflare.com token=" + secret +
		" uuid=123e4567-e89b-12d3-a456-426614174000 Bearer " + secret +
		" from 203.0.113.9:7844 password: hunter2value"
	out := Sanitize(in)
	for _, leak := range []string{secret, "trycloudflare", "123e4567", "203.0.113.9", "hunter2"} {
		if strings.Contains(out, leak) {
			t.Errorf("sanitize leaked %q in %q", leak, out)
		}
	}
	long := Sanitize(strings.Repeat("错", 1000))
	if len(long) > 512 {
		t.Fatalf("line must truncate to 512B, got %d", len(long))
	}
}

func TestRingBuffer(t *testing.T) {
	r := NewRing()
	for i := 0; i < RingCapacity+50; i++ {
		r.Add("line token=secretvalue123456789")
	}
	lines := r.Lines(20)
	if len(lines) != 20 {
		t.Fatalf("want last 20, got %d", len(lines))
	}
	for _, l := range lines {
		if strings.Contains(l, "secretvalue") {
			t.Fatal("ring must store sanitized only")
		}
	}
	if got := len(r.Lines(0)); got != RingCapacity {
		t.Fatalf("ring must cap at %d, got %d", RingCapacity, got)
	}
	// Concurrent adds must not race or block (run with -race in CI).
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 200; i++ {
				r.Add("x")
			}
		}()
	}
	wg.Wait()
}

// 席3: log discipline.
func TestLogLines(t *testing.T) {
	l := LogLine("tunnel", ReasonEdgeRejected, "fixed register failed, falling back to quick", t0.Add(60*time.Second), t0)
	if !strings.Contains(l, "falling back") || !strings.Contains(l, "(edge-rejected)") || !strings.Contains(l, "retry in 60s") {
		t.Fatalf("log line missing stage/code/retry: %q", l)
	}
	if p := PublishLine([]string{"tcp", "udp"}, ReasonEdgeUnreachable); !strings.Contains(p, "nodes published: 2") || !strings.Contains(p, "ws suppressed: edge-unreachable") {
		t.Fatalf("publish line wrong: %q", p)
	}
	if p := PublishLine([]string{"tcp", "udp", "ws-quick"}, ReasonNone); p != "nodes published: 3 (tcp,udp,ws-quick)" {
		t.Fatalf("publish line wrong: %q", p)
	}
	if e := EngineLine("v1.2.3", "release"); !strings.Contains(e, "engine loaded") || !strings.Contains(e, "v1.2.3") {
		t.Fatalf("engine line wrong: %q", e)
	}
}

func TestSaveOutcomeNeverSwallows(t *testing.T) {
	if got := (SaveOutcome{Saved: true, Err: "rebuild failed token=abcsecret123"}).PanelText(); !strings.Contains(got, "应用失败") || strings.Contains(got, "abcsecret") {
		t.Fatalf("apply failure must surface sanitized: %q", got)
	}
	if got := (SaveOutcome{Saved: true, Queued: true}).PanelText(); !strings.Contains(got, "排队") {
		t.Fatalf("queued must say so: %q", got)
	}
	if got := (SaveOutcome{}).PanelText(); got != "保存失败" {
		t.Fatalf("unsaved must not claim success: %q", got)
	}
}
