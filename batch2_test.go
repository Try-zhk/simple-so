package main

import (
	"bytes"
	"encoding/json"
	"image"
	"image/color"
	"image/jpeg"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func badFiles(t *testing.T, dir, prefix string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, en := range entries {
		if strings.HasPrefix(en.Name(), prefix+".bad-") {
			out = append(out, filepath.Join(dir, en.Name()))
		}
	}
	return out
}

func logRingHas(substr string) bool {
	logMu.Lock()
	defer logMu.Unlock()
	for _, line := range logRing {
		if strings.Contains(line, substr) {
			return true
		}
	}
	return false
}

// P0: a truncated identity state must be preserved as evidence
// and announced, never silently regenerated over the original.
func TestTruncatedStatePreservedNotSilent(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("STATE_DIR", dir)
	st1, err := loadState("example.com")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, stateFileName)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	truncated := raw[:len(raw)/2]
	if err := os.WriteFile(path, truncated, 0o600); err != nil {
		t.Fatal(err)
	}
	st2, err := loadState("example.com")
	if err != nil {
		t.Fatal(err)
	}
	if st2.UUID == "" || st2.UUID == st1.UUID {
		t.Fatalf("expected a fresh identity after unrecoverable truncation")
	}
	bads := badFiles(t, dir, stateFileName)
	if len(bads) != 1 {
		t.Fatalf("expected exactly one .bad backup, got %v", bads)
	}
	kept, err := os.ReadFile(bads[0])
	if err != nil || !bytes.Equal(kept, truncated) {
		t.Fatalf("backup must hold the original damaged bytes")
	}
	if !logRingHas("saved state unreadable") {
		t.Fatalf("damage must be announced in the log")
	}
	// The new state is healthy and stable on the next load.
	st3, err := loadState("example.com")
	if err != nil || st3.UUID != st2.UUID {
		t.Fatalf("identity must be stable after recovery")
	}
	if got := badFiles(t, dir, stateFileName); len(got) != 1 {
		t.Fatalf("healthy reload must not create more backups: %v", got)
	}
}

// Healthy state: zero churn (file bytes unchanged, no backup).
func TestHealthyStateZeroChurn(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("STATE_DIR", dir)
	st1, err := loadState("example.com")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, stateFileName)
	before, _ := os.ReadFile(path)
	st2, err := loadState("example.com")
	if err != nil {
		t.Fatal(err)
	}
	after, _ := os.ReadFile(path)
	if st1.UUID != st2.UUID || !bytes.Equal(before, after) {
		t.Fatalf("healthy reload churned identity or file")
	}
	if got := badFiles(t, dir, stateFileName); len(got) != 0 {
		t.Fatalf("healthy reload created backups: %v", got)
	}
}

// Partial damage (identity present, key missing): backup copy +
// announcement before regenerating the missing piece.
func TestPartialStateBackup(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("STATE_DIR", dir)
	st1, err := loadState("example.com")
	if err != nil {
		t.Fatal(err)
	}
	st1.PrivateKey = ""
	raw, _ := json.Marshal(st1)
	path := filepath.Join(dir, stateFileName)
	if err := os.WriteFile(path, encodeBlob(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	st2, err := loadState("example.com")
	if err != nil {
		t.Fatal(err)
	}
	if st2.UUID != st1.UUID {
		t.Fatalf("partial damage must keep the identity")
	}
	if st2.PrivateKey == "" {
		t.Fatalf("missing key must be regenerated")
	}
	if got := badFiles(t, dir, stateFileName); len(got) != 1 {
		t.Fatalf("partial damage must keep a backup copy: %v", got)
	}
	if !logRingHas("saved state incomplete") {
		t.Fatalf("partial damage must be announced")
	}
}

// P1: damaged prefs are preserved and announced, not silently
// reset (which would undo password/TG-clear/fixed-link settings).
func TestDamagedPrefsPreserved(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("STATE_DIR", dir)
	if err := savePrefs(settings{ConsolePass: "x"}); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, prefsFileName)
	raw, _ := os.ReadFile(path)
	if err := os.WriteFile(path, raw[:len(raw)/3], 0o600); err != nil {
		t.Fatal(err)
	}
	_ = loadSettingsFile(prefsFileName)
	if got := badFiles(t, dir, prefsFileName); len(got) != 1 {
		t.Fatalf("damaged prefs must be preserved: %v", got)
	}
	if !logRingHas("saved settings unreadable") {
		t.Fatalf("prefs damage must be announced")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("damaged prefs original must move to backup, not stay to be overwritten")
	}
}

// P1: the bare-binary local form never sends TG, even with
// explicit credentials, unless explicitly allowed.
func TestBareBinaryNeverSendsTG(t *testing.T) {
	e := testEngine()
	e.saved = settings{BotToken: "tok", ChatID: "123"}
	old := bareBinary
	bareBinary = true
	defer func() { bareBinary = old }()
	if tok, chat := e.tgCreds(); tok != "" || chat != "" {
		t.Fatalf("bare binary must not yield TG credentials")
	}
	t.Setenv("SIMPLE_TG_LOCAL", "1")
	if tok, chat := e.tgCreds(); tok == "" || chat == "" {
		t.Fatalf("explicit local allowance must restore credentials")
	}
	bareBinary = false
	t.Setenv("SIMPLE_TG_LOCAL", "")
	if tok, chat := e.tgCreds(); tok == "" || chat == "" {
		t.Fatalf("launcher form must keep credentials")
	}
}

// P1: login failure timing matches the unknown-path 404 (no
// artificial delay oracle); lockout remains the throttle.
func TestLoginFailureNoTimingOracle(t *testing.T) {
	e := testEngine()
	h := e.handler()
	login := func() time.Duration {
		form := url.Values{"password": {"wrong"}}
		req := httptest.NewRequest(http.MethodPost, consoleBase+"/login", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.RemoteAddr = "198.51.100.9:1234"
		start := time.Now()
		h.ServeHTTP(httptest.NewRecorder(), req)
		return time.Since(start)
	}
	if d := login(); d > 200*time.Millisecond {
		t.Fatalf("wrong-password response took %v; timing oracle remains", d)
	}
}

// P1: oversized-pixel images are rejected before full decode.
func TestPreviewPixelCap(t *testing.T) {
	e := testEngine()
	post := func(img image.Image) int {
		var buf bytes.Buffer
		mw := multipart.NewWriter(&buf)
		fw, _ := mw.CreateFormFile("image", "x.jpg")
		_ = jpeg.Encode(fw, img, nil)
		_ = mw.Close()
		req := httptest.NewRequest(http.MethodPost, "/preview", &buf)
		req.Header.Set("Content-Type", mw.FormDataContentType())
		rec := httptest.NewRecorder()
		e.servePreview(rec, req)
		return rec.Code
	}
	big := image.NewRGBA(image.Rect(0, 0, 4000, 3000)) // 12MP > 8MP cap
	big.Set(0, 0, color.RGBA{255, 0, 0, 255})
	if code := post(big); code != http.StatusRequestEntityTooLarge {
		t.Fatalf("12MP image: got %d, want 413", code)
	}
	small := image.NewRGBA(image.Rect(0, 0, 64, 64))
	if code := post(small); code != http.StatusOK {
		t.Fatalf("small image: got %d, want 200", code)
	}
}

// P1: the connection cap is really wired (acquire/release).
func TestConnCapWired(t *testing.T) {
	e := testEngine()
	e.connSem = make(chan struct{}, 1)
	if !e.acquireConn() {
		t.Fatal("first acquire must succeed")
	}
	if e.acquireConn() {
		t.Fatal("second acquire past cap must fail")
	}
	e.releaseConn()
	if !e.acquireConn() {
		t.Fatal("acquire after release must succeed")
	}
	e.releaseConn()
	e.releaseConn() // over-release must not panic or go negative
	if !e.acquireConn() || e.acquireConn() {
		t.Fatal("cap must still hold after over-release")
	}
	e.releaseConn()
}
