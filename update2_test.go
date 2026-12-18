package main

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestParseCountry(t *testing.T) {
	for body, want := range map[string]string{
		"HK": "HK", "hk\n\n": "HK", " JP ": "JP",
		`{"ip":"1.2.3.4","country":"SG"}`:         "SG",
		`{"country":"Japan","country_code":"JP"}`: "JP",
		`{"countryCode":"KR"}`:                    "KR",
		`{"error":true,"reason":"RateLimited"}`:   "",
		"Japan":                                   "", "": "", "<html>HK</html>": "", "H1": "",
	} {
		if got := parseCountry([]byte(body)); got != want {
			t.Fatalf("parseCountry(%q) = %q, want %q", body, got, want)
		}
	}
}

func shrinkCountrySeams(t *testing.T) {
	t.Helper()
	oldB, oldCap, oldAtt, oldLate, oldBack, oldDelay := countryWaitBound, countrySubWaitCap,
		countryAttemptWait, countryLateRetry, countryBackoffs, countryStartDelayMax
	countryBackoffs = []time.Duration{50 * time.Millisecond}
	countryStartDelayMax = 0
	t.Cleanup(func() {
		countryWaitBound, countrySubWaitCap = oldB, oldCap
		countryAttemptWait, countryLateRetry, countryBackoffs = oldAtt, oldLate, oldBack
		countryStartDelayMax = oldDelay
	})
}

// Country lands after a delay: TG holds, then exactly one notice
// carrying the region prefix; subscription names match.
func TestCountryDelayedTGWaitsAndPrefixes(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("STATE_DIR", dir)
	shrinkCountrySeams(t)
	src := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(300 * time.Millisecond)
		_, _ = w.Write([]byte(`{"country":"HK"}`))
	}))
	defer src.Close()
	t.Setenv("COUNTRY_LOOKUP_ENDPOINTS", src.URL)
	cap := newTGCapture(t)
	e := tgEngine()
	e.countryDone = make(chan struct{})
	e.countryDeadline = time.Now().Add(5 * time.Second)
	e.publishNodes()
	if cap.count() != 0 {
		t.Fatal("TG fired before country settled")
	}
	go e.resolveCountry()
	cap.waitCount(t, 1)
	text := cap.text(0)
	if !strings.Contains(text, "HK · 五节点已就绪") {
		t.Fatal("TG title missing region prefix")
	}
	sub := text[strings.LastIndex(text, "<pre>")+5 : strings.LastIndex(text, "</pre>")]
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(sub))
	if err != nil || !strings.Contains(string(raw), "#HK-REALITY") ||
		!strings.Contains(string(raw), "#HK-Hysteria2") {
		t.Fatalf("TG subscription missing HK- names: %v", err)
	}
	for _, link := range e.nodes() {
		if !strings.Contains(link, "HK-") && !strings.HasPrefix(link, "vmess://") {
			t.Fatalf("node without prefix: %s", link)
		}
	}
	e.publishNodes()
	time.Sleep(150 * time.Millisecond)
	if cap.count() != 1 {
		t.Fatalf("TG resent without change: %d", cap.count())
	}
}

// All sources fail: bounded wait expires, TG publishes without a
// prefix (never hangs, never invents one); a late success then
// updates names and sends one debounce-merged follow-up.
func TestCountryFailureBoundedThenLateSuccess(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("STATE_DIR", dir)
	shrinkCountrySeams(t)
	countryLateRetry = 200 * time.Millisecond
	oldWindow := tgDebounceWindow
	tgDebounceWindow = 100 * time.Millisecond
	defer func() { tgDebounceWindow = oldWindow }()
	var ok atomic.Bool
	src := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !ok.Load() {
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"error":true,"reason":"RateLimited"}`))
			return
		}
		_, _ = w.Write([]byte("JP\n"))
	}))
	defer src.Close()
	t.Setenv("COUNTRY_LOOKUP_ENDPOINTS", src.URL)
	cap := newTGCapture(t)
	e := tgEngine()
	e.countryDone = make(chan struct{})
	e.countryDeadline = time.Now().Add(600 * time.Millisecond)
	start := time.Now()
	go e.resolveCountry()
	e.publishNodes()
	cap.waitCount(t, 1)
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("bounded wait overran: %v", elapsed)
	}
	if strings.Contains(cap.text(0), "JP") || strings.Contains(cap.text(0), "HK") {
		t.Fatal("prefix invented on failure")
	}
	ok.Store(true)
	cap.waitCount(t, 2)
	if !strings.Contains(cap.text(1), "JP · 五节点已就绪") {
		t.Fatal("late country did not reach TG follow-up")
	}
	time.Sleep(300 * time.Millisecond)
	if cap.count() != 2 {
		t.Fatalf("TG spam after late success: %d", cap.count())
	}
}

// Subscription fetch holds (bounded) for the country result.
func TestSubscriptionWaitsForCountry(t *testing.T) {
	t.Setenv("STATE_DIR", t.TempDir())
	shrinkCountrySeams(t)
	src := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(300 * time.Millisecond)
		_, _ = w.Write([]byte("SG"))
	}))
	defer src.Close()
	t.Setenv("COUNTRY_LOOKUP_ENDPOINTS", src.URL)
	e := testEngine()
	e.countryDone = make(chan struct{})
	e.countryDeadline = time.Now().Add(5 * time.Second)
	go e.resolveCountry()
	rec := httptest.NewRecorder()
	e.handler().ServeHTTP(rec, httptest.NewRequest("GET", "/zhkarc", nil))
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(rec.Body.String()))
	if rec.Code != 200 || err != nil || !strings.Contains(string(raw), "#SG-REALITY") {
		t.Fatalf("subscription did not wait/prefix: %d %v", rec.Code, err)
	}
}

// A hanging source cannot hang the subscription: handler cap wins.
func TestSubscriptionCountryWaitCapped(t *testing.T) {
	t.Setenv("STATE_DIR", t.TempDir())
	shrinkCountrySeams(t)
	countrySubWaitCap = 300 * time.Millisecond
	countryAttemptWait = 200 * time.Millisecond
	src := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(2 * time.Second)
		_, _ = w.Write([]byte("SG"))
	}))
	defer src.Close()
	t.Setenv("COUNTRY_LOOKUP_ENDPOINTS", src.URL)
	e := testEngine()
	e.countryDone = make(chan struct{})
	e.countryDeadline = time.Now().Add(600 * time.Millisecond)
	go e.resolveCountry()
	start := time.Now()
	rec := httptest.NewRecorder()
	e.handler().ServeHTTP(rec, httptest.NewRequest("GET", "/zhkarc", nil))
	if elapsed := time.Since(start); elapsed > 1500*time.Millisecond {
		t.Fatalf("subscription hung on country: %v", elapsed)
	}
	if rec.Code != 200 {
		t.Fatalf("subscription -> %d, want 200 without prefix", rec.Code)
	}
}

// Hand prefix wins over country; clearing it (tombstone) returns
// to the country even when the launcher still carries a prefix.
func TestManualPrefixPriorityAndClear(t *testing.T) {
	e := testEngine()
	e.country = "HK"
	e.launcher = settings{Prefix: "LA"}
	if got := e.snapshot().prefix; got != "LA" {
		t.Fatalf("launcher prefix = %q, want LA", got)
	}
	e.saved = settings{Prefix: "MY"}
	if got := e.snapshot().prefix; got != "MY" {
		t.Fatalf("hand prefix = %q, want MY", got)
	}
	e.saved = settings{PrefixCleared: true}
	if got := e.snapshot().prefix; got != "HK" {
		t.Fatalf("cleared prefix = %q, want HK (country)", got)
	}
	// Console state surfaces the detected country (inside only).
	st := e.consoleState()
	if st["country"] != "HK" || !strings.Contains(st["prefix_note"].(string), "HK") {
		t.Fatalf("console country note wrong: %v", st["prefix_note"])
	}
}
