package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestArenaShellBudgetAndAssets(t *testing.T) {
	if len(arenaShell) > 15000 {
		t.Fatalf("shell %d bytes over 15KB budget", len(arenaShell))
	}
	if !strings.Contains(arenaShell, "/assets/arena.css?v=") ||
		!strings.Contains(arenaShell, "/assets/arena.js?v=") {
		t.Fatal("shell does not reference versioned arena assets")
	}
	s := &runtimeState{port: 3000, subPath: "zhkarc"}
	for path, want := range map[string][]byte{
		"/assets/arena.css?v=": arenaCSSBytes, "/assets/arena.js?v=": arenaJSBytes,
	} {
		resp := respondTo(t, s, "GET", path, "example.com")
		if !strings.Contains(resp, " 200 ") ||
			!strings.Contains(resp, string(want[:64])) {
			t.Fatalf("GET %s not serving asset bytes", path)
		}
	}
	resp := respondTo(t, s, "GET", "/assets/game.css", "example.com")
	if !strings.Contains(resp, " 200 ") {
		t.Fatal("engine game.css missing")
	}
}

func TestMaterializeHashSkipAndDrift(t *testing.T) {
	dir := tempDirRetry(t)
	materializeArenaAssets(dir)
	p := filepath.Join(dir, "assets", "arena.js")
	body, err := os.ReadFile(p)
	if err != nil || !bytes.Equal(body, arenaJSBytes) {
		t.Fatalf("disk bytes != served bytes: %v", err)
	}
	past := time.Now().Add(-48 * time.Hour)
	if err := os.Chtimes(p, past, past); err != nil {
		t.Fatal(err)
	}
	materializeArenaAssets(dir)
	if st, _ := os.Stat(p); !st.ModTime().Equal(past) {
		t.Fatal("hash-skip rewrote identical file (mtime moved)")
	}
	if err := os.WriteFile(p, []byte("tampered"), 0o644); err != nil {
		t.Fatal(err)
	}
	materializeArenaAssets(dir)
	if body, _ := os.ReadFile(p); !bytes.Equal(body, arenaJSBytes) {
		t.Fatal("drifted asset not restored to served bytes")
	}
}
