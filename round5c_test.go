package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

var variantNameRe = regexp.MustCompile(`^[a-z]+-[0-9a-f]{6}\.dat$`)

// Round 5C: previous-generation settings/launcher files migrate
// onto settings-<suffix>.dat / launcher-<suffix>.dat with values
// intact, one shared deployment suffix, and no legacy copy left.
func TestSettingsSuffixMigrationRound5c(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("STATE_DIR", dir)
	raw := encodeBlob([]byte(`{"j":"HK","k":"saved-pass"}`))
	if err := os.WriteFile(filepath.Join(dir, prefsFileName), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	got := loadSettingsFile(prefsFileName)
	if got.Prefix != "HK" || got.ConsolePass != "saved-pass" {
		t.Fatalf("settings migration lost values: %+v", got)
	}
	if _, err := os.Stat(filepath.Join(dir, prefsFileName)); !os.IsNotExist(err) {
		t.Fatal("legacy settings file left behind after migration")
	}
	path, suffix, found := findVariantFile(settingsBase, "dat")
	if !found || !variantNameRe.MatchString(filepath.Base(path)) {
		t.Fatalf("migrated settings file = %q found=%v, want settings-<6hex>.dat", path, found)
	}
	// Reload and save keep the same suffix (scan-stable).
	if got := loadSettingsFile(settingsBase); got.Prefix != "HK" {
		t.Fatalf("reload after migration: %+v", got)
	}
	if err := savePrefs(settings{Prefix: "JP"}); err != nil {
		t.Fatal(err)
	}
	if _, suffix2, _ := findVariantFile(settingsBase, "dat"); suffix2 != suffix {
		t.Fatalf("savePrefs changed suffix %q -> %q", suffix, suffix2)
	}
	if got := loadSettingsFile(prefsFileName); got.Prefix != "JP" {
		t.Fatalf("saved prefs not read back: %+v", got)
	}

	// Launcher legacy file migrates onto the same suffix.
	lraw := encodeBlob([]byte(`{"j":"SG"}`))
	if err := os.WriteFile(filepath.Join(dir, launcherFileName), lraw, 0o600); err != nil {
		t.Fatal(err)
	}
	if got := loadSettingsFile(launcherFileName); got.Prefix != "SG" {
		t.Fatalf("launcher migration lost values: %+v", got)
	}
	if _, err := os.Stat(filepath.Join(dir, launcherFileName)); !os.IsNotExist(err) {
		t.Fatal("legacy launcher file left behind after migration")
	}
	lpath, lsuffix, found := findVariantFile(launcherBase, "dat")
	if !found || lsuffix != suffix || !variantNameRe.MatchString(filepath.Base(lpath)) {
		t.Fatalf("launcher file = %q suffix %q, want launcher-%s.dat", lpath, lsuffix, suffix)
	}

	// The branded generation migrates the same way.
	dir2 := t.TempDir()
	t.Setenv("STATE_DIR", dir2)
	if err := os.WriteFile(filepath.Join(dir2, prevPrefsFileName), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if got := loadSettingsFile(prefsFileName); got.Prefix != "HK" {
		t.Fatalf("branded settings migration lost values: %+v", got)
	}
	if _, err := os.Stat(filepath.Join(dir2, prevPrefsFileName)); !os.IsNotExist(err) {
		t.Fatal("branded settings file left behind after migration")
	}
	if _, _, found := findVariantFile(settingsBase, "dat"); !found {
		t.Fatal("no settings-<suffix>.dat after branded migration")
	}
}

// Round 5C: outbound fetches carry the neutral tool UA (correct
// architecture, no browser costume) on country lookup and TG.
func TestOutboundUANoChromeArchRound5c(t *testing.T) {
	e := testEngine()
	e.st.VariantSalt = "round5c-test-salt-0123456789"
	ua := e.outboundUA()
	if strings.Contains(ua, "Chrome") || strings.Contains(ua, "Mozilla") {
		t.Fatalf("outbound UA still wears a browser costume: %q", ua)
	}
	if !strings.Contains(ua, runtime.GOARCH) {
		t.Fatalf("outbound UA %q missing arch %q", ua, runtime.GOARCH)
	}

	var countryUA atomic.Value
	src := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		countryUA.Store(r.UserAgent())
		_, _ = w.Write([]byte(`{"country":"HK"}`))
	}))
	defer src.Close()
	client := &http.Client{Timeout: 2 * time.Second}
	if cc := e.fetchCountry(client, []string{src.URL}); cc != "HK" {
		t.Fatalf("fetchCountry = %q, want HK", cc)
	}
	if got, _ := countryUA.Load().(string); got != ua {
		t.Fatalf("country lookup UA = %q, want %q", got, ua)
	}

	var tgUA atomic.Value
	tg := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tgUA.Store(r.UserAgent())
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer tg.Close()
	t.Setenv("TG_API_BASE", tg.URL)
	e.saved = settings{BotToken: "test-bot", ChatID: "test-chat"}
	if err := e.tgSend("hello"); err != nil {
		t.Fatalf("tgSend: %v", err)
	}
	if got, _ := tgUA.Load().(string); got != ua {
		t.Fatalf("TG UA = %q, want %q", got, ua)
	}
	if _, err := e.tgFetchChatID(); err == nil {
		t.Fatal("tgFetchChatID with no messages must error")
	}
	if got, _ := tgUA.Load().(string); got != ua {
		t.Fatalf("TG getUpdates UA = %q, want %q", got, ua)
	}
}

// Round 5C: preview errors are title-case site pages; the busy
// answer is a polite 429 with Retry-After.
func TestPreview429RetryAfterTitleCaseRound5c(t *testing.T) {
	e := testEngine()
	e.st.VariantSalt = "round5c-test-salt-0123456789"
	previewSem <- struct{}{}
	previewSem <- struct{}{}
	req := httptest.NewRequest("POST", "/preview", strings.NewReader("not multipart"))
	req.Header.Set("Content-Type", "text/plain")
	rec := httptest.NewRecorder()
	e.servePreview(rec, req)
	<-previewSem
	<-previewSem
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("busy preview -> %d, want 429", rec.Code)
	}
	if got := rec.Header().Get("Retry-After"); got != "30" {
		t.Fatalf("429 Retry-After = %q, want 30", got)
	}
	body := rec.Body.String()
	if !strings.Contains(body, "<title>Busy</title>") ||
		!strings.Contains(body, "429 — Busy") {
		t.Fatalf("429 page not title-case site style: %.200q", body)
	}

	req = httptest.NewRequest("POST", "/preview", strings.NewReader("not multipart"))
	req.Header.Set("Content-Type", "text/plain")
	rec = httptest.NewRecorder()
	e.servePreview(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("bad upload -> %d, want 400", rec.Code)
	}
	if body := rec.Body.String(); !strings.Contains(body, "<title>Bad Upload</title>") {
		t.Fatalf("400 page not title-case site style: %.200q", body)
	}
}

// Round 5C: country cache round-trips through misc-<suffix>.dat,
// shares the deployment suffix with settings, reports staleness
// past the TTL, and ignores damaged contents silently.
func TestCountryCacheRoundTripRound5c(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("STATE_DIR", dir)
	if cc, fresh := loadCountryCache(); cc != "" || fresh {
		t.Fatalf("empty cache = %q fresh=%v", cc, fresh)
	}
	saveCountryCache("HK")
	cc, fresh := loadCountryCache()
	if cc != "HK" || !fresh {
		t.Fatalf("cache after save = %q fresh=%v, want HK fresh", cc, fresh)
	}
	gpath, gsuffix, found := findVariantFile(geoBase, "dat")
	if !found || !variantNameRe.MatchString(filepath.Base(gpath)) {
		t.Fatalf("country cache file = %q found=%v, want misc-<6hex>.dat", gpath, found)
	}
	// Settings save independently (round 6: no shared suffix).
	if err := savePrefs(settings{Prefix: "JP"}); err != nil {
		t.Fatal(err)
	}
	if _, _, found := findVariantFile(settingsBase, "dat"); !found {
		t.Fatal("settings file missing after save")
	}
	_ = gsuffix

	// Stale entry: code still readable, fresh=false.
	plain, _ := json.Marshal(countryCache{
		CC: "SG", At: time.Now().Add(-48 * time.Hour).Unix()})
	if err := os.WriteFile(gpath, encodeForSuffix(gsuffix, geoBase, plain), 0o600); err != nil {
		t.Fatal(err)
	}
	if cc, fresh := loadCountryCache(); cc != "SG" || fresh {
		t.Fatalf("stale cache = %q fresh=%v, want SG stale", cc, fresh)
	}

	// Damaged entry: ignored, no code invented.
	if err := os.WriteFile(gpath, []byte("not a blob"), 0o600); err != nil {
		t.Fatal(err)
	}
	if cc, fresh := loadCountryCache(); cc != "" || fresh {
		t.Fatalf("damaged cache = %q fresh=%v, want empty", cc, fresh)
	}
}

// Round 5C: a hand-filled prefix and a fresh cache both skip
// the country lookup entirely (zero outbound hits).
func TestCountryLookupSkippedRound5c(t *testing.T) {
	var hits atomic.Int32
	src := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte("JP"))
	}))
	defer src.Close()
	t.Setenv("COUNTRY_LOOKUP_ENDPOINTS", src.URL)

	dir := t.TempDir()
	t.Setenv("STATE_DIR", dir)
	e := testEngine()
	e.saved = settings{Prefix: "MY"}
	e.countryDone = make(chan struct{})
	e.countryDeadline = time.Now().Add(5 * time.Second)
	e.resolveCountry()
	if hits.Load() != 0 {
		t.Fatalf("manual prefix still queried country (%d hits)", hits.Load())
	}
	if got := e.snapshot().prefix; got != "MY" {
		t.Fatalf("prefix = %q, want MY", got)
	}

	dir2 := t.TempDir()
	t.Setenv("STATE_DIR", dir2)
	saveCountryCache("HK")
	e2 := testEngine()
	e2.countryDone = make(chan struct{})
	e2.countryDeadline = time.Now().Add(5 * time.Second)
	e2.resolveCountry()
	if hits.Load() != 0 {
		t.Fatalf("fresh cache still queried country (%d hits)", hits.Load())
	}
	if e2.country != "HK" || e2.snapshot().prefix != "HK" {
		t.Fatalf("cached country not settled: country=%q prefix=%q",
			e2.country, e2.snapshot().prefix)
	}
}
