package main

import (
	"os"
	"strings"
	"testing"
)

// 复查二轮 P2-1/P2-2 + P3-1/3/4/5: the four launcher
// fallback faces (python/node x thin/offline) carry the
// same bot split as the engine face, sweep stale tmp
// residue, and keep homepage/about/asset copy in step.
func TestBatch7LauncherFallbackBotSplit(t *testing.T) {
	faces := []string{
		"launcher/python/thin/app.py",
		"launcher/python/offline/app.py",
		"launcher/node/thin/index.js",
		"launcher/node/offline/index.js",
	}
	for _, rel := range faces {
		raw, err := os.ReadFile(rel)
		if err != nil {
			t.Fatalf("%s: %v", rel, err)
		}
		src := string(raw)
		for _, want := range []string{
			// P2-1: split fields + balanced snapshot wording
			"ambient_bots", "humans+ambient_bots==players_online",
			"d.humans", "d.ambient_bots",
			// P2-2: tmp sweep incl. legacy .prev.tmp-
			".prev.tmp-", ".png.tmp-", ".part-",
			// P3-3: about names the split
			"human and ambient bot counts separately",
			// P3-4: homepage declares bots yield
			"bots yield as humans join",
			// P3-5: leaderboard board element for GAME_JS
			"id=board",
		} {
			if !strings.Contains(src, want) {
				t.Errorf("%s missing %q", rel, want)
			}
		}
		// GAME_JS must fetch the leaderboard it renders into.
		if !strings.Contains(src, "/api/leaderboard") {
			t.Errorf("%s GAME_JS lacks leaderboard fetch", rel)
		}
	}
}
