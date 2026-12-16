package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Integration handoffs (bug-fix5): gallery exact-first,
// score saved/persisted split, allowScore incremental
// sweep, launcher counter floor, profile provenance.
func TestBugfix5IntGalleryExactFirst(t *testing.T) {
	s := &runtimeState{runtimeDir: tempDirRetry(t)}
	for _, path := range []string{
		"/gallery/img/arena-dawn",      // no .png suffix
		"/gallery/img/arena-dawn.png/", // trailing slash
		"/gallery/download/arena-dawn",
		"/gallery/", //本体 exact only
	} {
		resp := driftRespond(t, s, "GET", path,
			"192.0.2.70:1", nil, "")
		if !strings.Contains(statusLine(resp), " 404 ") {
			t.Errorf("GET %s = %q, want 404", path, statusLine(resp))
		}
	}
	ok := driftRespond(t, s, "GET", "/gallery/img/arena-dawn.png",
		"192.0.2.70:1", nil, "")
	if !strings.Contains(statusLine(ok), " 200 ") {
		t.Fatalf("exact gallery img = %q", statusLine(ok))
	}
	page := driftRespond(t, s, "GET", "/gallery",
		"192.0.2.70:1", nil, "")
	if !strings.Contains(statusLine(page), " 200 ") {
		t.Fatalf("exact /gallery = %q", statusLine(page))
	}
}

func TestBugfix5IntScoreSplitTrimmed(t *testing.T) {
	st := &driftlineState{sessions: map[string]time.Time{}}
	for i := 0; i < driftlineScoreKeep; i++ {
		st.scores = append(st.scores,
			scoreEntry{Name: "top", Score: 1000, At: int64(i)})
	}
	_, saved, persisted := st.addScoreState("", "low", 1, 0)
	if saved || persisted {
		t.Fatalf("trimmed score saved=%v persisted=%v", saved, persisted)
	}
	_, saved, persisted = st.addScoreState("", "ace", 2000, 0)
	if !saved || !persisted {
		t.Fatalf("board score saved=%v persisted=%v", saved, persisted)
	}
}

func TestBugfix5IntAllowScoreSweepBounded(t *testing.T) {
	st := &driftlineState{scoreHits: make(map[string][]time.Time)}
	old := time.Now().Add(-2 * driftlineScoreWindow)
	for i := 0; i < 5000; i++ {
		st.scoreHits[string(rune(i))+"-key"] = []time.Time{old}
	}
	// One call sweeps at most the budget, not the whole
	// table, and a fresh key is still refused while full.
	if st.allowScore("fresh") {
		t.Fatal("fresh key admitted past hard cap")
	}
	if len(st.scoreHits) < 5000-64 {
		t.Fatalf("sweep unbounded: table %d", len(st.scoreHits))
	}
	// Repeated calls drain expired entries incrementally
	// until a fresh key is admitted.
	admitted := false
	for i := 0; i < 200 && !admitted; i++ {
		admitted = st.allowScore("fresh")
	}
	if !admitted {
		t.Fatal("incremental sweep never drained expired table")
	}
}

func TestBugfix5IntLauncherCounterFloor(t *testing.T) {
	dir := tempDirRetry(t)
	s := &runtimeState{runtimeDir: dir}
	body := []byte(`{"version":1,"rollback_counter":50}`)
	digest := strings.Repeat("a", 64)
	if !s.checkVerifiedManifest(body, 50, "net-x86.so", digest) {
		t.Fatal("baseline manifest refused")
	}
	// Launcher verified a newer index for the engine
	// segment: the net segment must refuse the older one.
	cache := `{"_rollback_counter":60,"_index_sha256":"` +
		strings.Repeat("b", 64) + `"}`
	if err := os.WriteFile(filepath.Join(dir,
		"driftline-assets.json"), []byte(cache), 0600); err != nil {
		t.Fatal(err)
	}
	if s.checkVerifiedManifest(body, 50, "net-x86.so", digest) {
		t.Fatal("manifest below launcher floor accepted")
	}
	newer := []byte(`{"version":1,"rollback_counter":61}`)
	if !s.checkVerifiedManifest(newer, 61, "net-x86.so", digest) {
		t.Fatal("manifest above launcher floor refused")
	}
}

func TestBugfix5IntProfileProvenance(t *testing.T) {
	s := &runtimeState{envOverrides: map[string]string{}}
	noteProfileSnapshotKeys(s, map[string]string{
		"NOTIFY_TOKEN": "profile-copy",
	})
	if v, ok := s.profileSnapshotValue("NOTIFY_TOKEN"); !ok ||
		v != "profile-copy" {
		t.Fatalf("profile snapshot = %q %v", v, ok)
	}
	if !s.sourceCopyValue("NOTIFY_TOKEN", "profile-copy") {
		t.Fatal("profile copy not recognised as source copy")
	}
}
