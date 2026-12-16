package panelsession

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func newSessions(t *testing.T) (*Sessions, FileKeyStore) {
	t.Helper()
	store := FileKeyStore{Path: filepath.Join(t.TempDir(), "sess.key")}
	s, err := NewSessions(store)
	if err != nil {
		t.Fatal(err)
	}
	return s, store
}

// Seat 1 (session): restart survival is the whole point.
func TestSessionSurvivesRestart(t *testing.T) {
	s, store := newSessions(t)
	cookie, err := s.Mint(ScopeSecret)
	if err != nil {
		t.Fatal(err)
	}
	restarted, err := NewSessions(store) // fresh process, same sealed key
	if err != nil {
		t.Fatal(err)
	}
	sess, ok := restarted.Verify(cookie, ScopeSecret)
	if !ok {
		t.Fatal("cookie rejected after restart: still logs operator out")
	}
	if sess.Renewed != "" {
		t.Fatal("fresh cookie should not renew")
	}
	// CSRF also survives: derived, not stored.
	if !restarted.CSRFOK(sess, s.CSRF(cookie)) {
		t.Fatal("CSRF token changed across restart")
	}
}

func TestTamperExpiryEpochScope(t *testing.T) {
	s, _ := newSessions(t)
	cookie, _ := s.Mint(ScopeAdmin)
	if _, ok := s.Verify(cookie, ScopeSecret); ok {
		t.Fatal("admin-scope cookie opened secret door")
	}
	if _, ok := s.Verify(cookie, ScopeAdmin); !ok {
		t.Fatal("admin cookie rejected at admin door")
	}
	secret, _ := s.Mint(ScopeSecret)
	if _, ok := s.Verify(secret, ScopeAdmin); !ok {
		t.Fatal("secret cookie must work at admin door")
	}
	tampered := cookie[:len(cookie)-1] + "A"
	if tampered == cookie {
		tampered = cookie[:len(cookie)-1] + "B"
	}
	if _, ok := s.Verify(tampered, ScopeAdmin); ok {
		t.Fatal("tampered cookie accepted")
	}
	// Expiry.
	s.now = func() time.Time { return time.Now().Add(SessionLifetime + time.Hour) }
	if _, ok := s.Verify(cookie, ScopeAdmin); ok {
		t.Fatal("expired cookie accepted")
	}
	s.now = time.Now
	// Password change kicks everyone, including after restart.
	if err := s.BumpEpoch(); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.Verify(cookie, ScopeAdmin); ok {
		t.Fatal("pre-password-change cookie survived epoch bump")
	}
	fresh, _ := s.Mint(ScopeAdmin)
	if _, ok := s.Verify(fresh, ScopeAdmin); !ok {
		t.Fatal("post-change cookie rejected")
	}
}

func TestSlidingRenewal(t *testing.T) {
	s, _ := newSessions(t)
	cookie, _ := s.Mint(ScopeSecret)
	s.now = func() time.Time { return time.Now().Add(SessionLifetime - time.Hour) }
	sess, ok := s.Verify(cookie, ScopeSecret)
	if !ok || sess.Renewed == "" {
		t.Fatal("near-expiry cookie should verify and renew")
	}
	if _, ok := s.Verify(sess.Renewed, ScopeSecret); !ok {
		t.Fatal("renewed cookie invalid")
	}
	if !strings.Contains(SetCookie(cookie), "Max-Age=2592000") {
		t.Fatal("Max-Age must equal signed lifetime")
	}
}

// Seat 2 (save pipeline): response waits for persist, never apply.
func TestSaveReturnsBeforeApplyCompletes(t *testing.T) {
	release := make(chan struct{})
	var persisted atomic.Bool
	p := NewPipeline(
		func(map[string]string) error { persisted.Store(true); return nil },
		func(map[string]string) error { <-release; return nil },
	)
	defer p.Close()
	start := time.Now()
	status, loc, err := p.Save("/door", Change{Delta: map[string]string{"TUNNEL_ENABLE": "0"}})
	if err != nil || status != http.StatusSeeOther || loc != "/door?saved=1" {
		t.Fatalf("save outcome = %d %q %v", status, loc, err)
	}
	if time.Since(start) > time.Second {
		t.Fatal("save blocked on apply: 502 path is back")
	}
	if !persisted.Load() {
		t.Fatal("returned before persist: save could be lost")
	}
	if p.Status().State != ApplyRunning {
		t.Fatal("status card should show applying")
	}
	close(release)
	deadline := time.Now().Add(2 * time.Second)
	for p.Status().State != ApplyDone && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if p.Status().State != ApplyDone {
		t.Fatal("apply never completed")
	}
}

func TestPersistFailureNoApply(t *testing.T) {
	var applied atomic.Bool
	p := NewPipeline(
		func(map[string]string) error { return errors.New("disk") },
		func(map[string]string) error { applied.Store(true); return nil },
	)
	defer p.Close()
	status, _, err := p.Save("/door", Change{Delta: map[string]string{"A": "1"}})
	if status != http.StatusInternalServerError || err == nil {
		t.Fatalf("persist failure = %d %v, want 500+err", status, err)
	}
	time.Sleep(50 * time.Millisecond)
	if applied.Load() {
		t.Fatal("apply ran despite persist failure")
	}
}

func TestApplyFailureIsStatusNotSaveError(t *testing.T) {
	p := NewPipeline(
		func(map[string]string) error { return nil },
		func(map[string]string) error { return errors.New("connector down") },
	)
	defer p.Close()
	status, _, err := p.Save("/door", Change{Delta: map[string]string{"A": "1"}})
	if status != http.StatusSeeOther || err != nil {
		t.Fatalf("apply failure leaked into save response: %d %v", status, err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for p.Status().State != ApplyFailed && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if p.Status().State != ApplyFailed || p.Status().Err == "" {
		t.Fatal("apply failure not surfaced in status")
	}
}

func TestApplyCoalescesLatestIntent(t *testing.T) {
	gate := make(chan struct{})
	var mu sync.Mutex
	var batches []map[string]string
	p := NewPipeline(
		func(map[string]string) error { return nil },
		func(d map[string]string) error {
			<-gate
			mu.Lock()
			batches = append(batches, d)
			mu.Unlock()
			return nil
		},
	)
	defer p.Close()
	// Node toggle spam: off/on/off while first apply is stuck.
	for _, v := range []string{"0", "1", "0"} {
		if _, _, err := p.Save("/door", Change{Delta: map[string]string{"NODE_TCP": v}}); err != nil {
			t.Fatal(err)
		}
	}
	close(gate)
	deadline := time.Now().Add(2 * time.Second)
	for p.Status().State != ApplyDone && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	mu.Lock()
	defer mu.Unlock()
	last := batches[len(batches)-1]
	if last["NODE_TCP"] != "0" {
		t.Fatalf("final applied intent = %v, want latest 0", last)
	}
}

// Seat 3 (entry stability): no 404-by-save, no redirect to dying host.
func TestDisruptiveSaveNoRedirectAndDoorPathRejected(t *testing.T) {
	p := NewPipeline(func(map[string]string) error { return nil },
		func(map[string]string) error { return nil })
	defer p.Close()
	status, loc, err := p.Save("/door", Change{
		Delta: map[string]string{"TUNNEL_ENABLE": "0"}, Disruptive: true})
	if status != http.StatusOK || loc != "" || err != nil {
		t.Fatalf("disruptive save = %d %q %v, want 200 interstitial", status, loc, err)
	}
	status, _, _ = p.Save("/door", Change{Delta: map[string]string{"ADMIN_PATH": "/moved"}})
	if status != http.StatusBadRequest {
		t.Fatal("save must never move the door")
	}
	for _, bad := range []string{"", "//evil.example", "https://evil.example", "/door?x=1", "/door#x"} {
		if err := ValidBase(bad); err == nil {
			t.Fatalf("base %q accepted", bad)
		}
	}
}

// Seats 4+5 (boundary + handler): 404 shape, CSRF, size cap,
// session still valid after save.
func TestHandlerBoundary(t *testing.T) {
	s, _ := newSessions(t)
	p := NewPipeline(func(map[string]string) error { return nil },
		func(map[string]string) error { return nil })
	defer p.Close()
	h := SaveHandler{
		Sessions: s, Pipeline: p, Scope: ScopeSecret, Base: "/door",
		Validate: func(form url.Values) (Change, error) {
			return Change{Delta: map[string]string{"A": form.Get("a")}}, nil
		},
		NotFound: func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte("not found"))
		},
		Interstitial: func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) },
		ErrorPage: func(w http.ResponseWriter, status int, msg string) {
			w.WriteHeader(status)
		},
	}
	post := func(cookie, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/door/save", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if cookie != "" {
			req.AddCookie(&http.Cookie{Name: cookieName, Value: cookie})
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	// Unauthenticated at secret door: plain 404, no no-store leak.
	rec := post("", "a=1")
	if rec.Code != http.StatusNotFound || rec.Header().Get("Cache-Control") != "" {
		t.Fatalf("secret unauth = %d cache=%q, want bare 404", rec.Code, rec.Header().Get("Cache-Control"))
	}
	cookie, _ := s.Mint(ScopeSecret)
	if rec := post(cookie, "a=1&csrf=wrong"); rec.Code != http.StatusForbidden {
		t.Fatalf("bad CSRF = %d, want 403", rec.Code)
	}
	if rec := post(cookie, "a="+strings.Repeat("x", MaxFormBytes)); rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversize = %d, want 413", rec.Code)
	}
	rec = post(cookie, "a=1&csrf="+url.QueryEscape(s.CSRF(cookie)))
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/door?saved=1" {
		t.Fatalf("save = %d loc=%q", rec.Code, rec.Header().Get("Location"))
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("authenticated response must be no-store")
	}
	// Still logged in after save (the original complaint).
	if _, ok := s.Verify(cookie, ScopeSecret); !ok {
		t.Fatal("session invalid after save")
	}
}
