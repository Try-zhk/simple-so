package main

// Group 09 (game face) refactor pins: the extractor layer is
// gone, so these tests pin what must not move -- served bytes,
// asset-table reconciliation, write guards, face coexistence,
// and the one-ledger rule for scores/presence.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Served bytes are pinned (hashes captured from the master tree
// before the split; shell/js re-pinned when the homepage gained
// the ambient-bot declaration and the status-driven room list).
// The single-file page differs only by the merged <style>
// boundary and is not served; shell/css/js must not drift
// without a deliberate re-pin like that one.
func TestGroup09ServedBytesPinned(t *testing.T) {
	for name, tc := range map[string]struct {
		body []byte
		want string
	}{
		"shell": {arenaShellBytes, "b192cf45a48759339a4dfda20a1d8e342827ce75824cf7aea0c056b63969d379"},
		"css":   {arenaCSSBytes, "8cbb16409d22b2be1f1192a2bcc592f8e1f38d427b64507c88fb594576c25195"},
		"js":    {arenaJSBytes, "ee1ce700a623c51a5d4f213d849afe58e9df17243213a57b318a00a965b13653"},
		"json":  {arenaJSONBytes, "27071b10b11eba88c97b1ca2f2f2d2409b07167c96b8ffaa02d1ee2904b41a1b"},
	} {
		sum := sha256.Sum256(tc.body)
		if got := hex.EncodeToString(sum[:]); got != tc.want {
			t.Errorf("%s bytes drifted: sha256=%s want %s", name, got, tc.want)
		}
	}
	// Shell version stamp is the content hash of css+js.
	sum := sha256.Sum256([]byte(arenaCSS + arenaJS))
	ver := hex.EncodeToString(sum[:4])
	for _, ref := range []string{"/assets/arena.css?v=" + ver, "/assets/arena.js?v=" + ver} {
		if !strings.Contains(arenaShell, ref) {
			t.Errorf("shell missing versioned reference %s", ref)
		}
	}
	// No inline style/script left in the shell.
	if strings.Contains(arenaShell, "<style>") ||
		strings.Count(arenaShell, "<script") != 1 {
		t.Error("shell still carries inline style or script")
	}
}

// Every row of the one asset table materializes byte-for-byte,
// and the table covers exactly the six non-gallery assets.
func TestGroup09AssetTableReconciles(t *testing.T) {
	if len(siteAssets) != 6 {
		t.Fatalf("siteAssets has %d rows, want 6", len(siteAssets))
	}
	dir := tempDirRetry(t)
	materializeArenaAssets(dir)
	for _, a := range siteAssets {
		disk, err := os.ReadFile(filepath.Join(dir, "assets", a.name))
		if err != nil {
			t.Errorf("asset %s not materialized: %v", a.name, err)
			continue
		}
		if !bytes.Equal(disk, a.body) {
			t.Errorf("asset %s: disk bytes != served bytes", a.name)
		}
	}
	for _, it := range galleryItems {
		disk, err := os.ReadFile(filepath.Join(dir, "assets", "gallery", it.Slug+".png"))
		if err != nil {
			t.Errorf("gallery %s not materialized: %v", it.Slug, err)
			continue
		}
		// Disk must equal the generated served bytes. (The
		// SHA256/Size pin is the CI encoder's; a toolchain
		// whose PNG bytes differ misses the pin and redraws
		// -- slower, never wrong -- so pin equality itself
		// is asserted by the catalogue pin test under CI.)
		served, _ := galleryPNG(it.Slug)
		if !bytes.Equal(disk, served) {
			t.Errorf("gallery %s: disk bytes != served bytes", it.Slug)
		}
	}
}

// writeIfChanged keeps the planted-file guards: hash-skip
// leaves mtime alone, drift is restored, a symlink at the
// target is replaced (never followed), an oversized file is
// not read whole (it is simply replaced).
func TestGroup09WriteIfChangedGuards(t *testing.T) {
	dir := tempDirRetry(t)
	p := filepath.Join(dir, "sub", "a.txt")
	if !writeIfChanged(p, []byte("hello")) {
		t.Fatal("first write failed")
	}
	past := time.Now().Add(-48 * time.Hour)
	if err := os.Chtimes(p, past, past); err != nil {
		t.Fatal(err)
	}
	if !writeIfChanged(p, []byte("hello")) {
		t.Fatal("hash-skip write failed")
	}
	if st, _ := os.Stat(p); !st.ModTime().Equal(past) {
		t.Fatal("hash-skip rewrote identical file")
	}
	if !writeIfChanged(p, []byte("world!")) {
		t.Fatal("drift restore failed")
	}
	if b, _ := os.ReadFile(p); string(b) != "world!" {
		t.Fatalf("drift not restored: %q", b)
	}
	victim := filepath.Join(dir, "victim.txt")
	if err := os.WriteFile(victim, []byte("keep me"), 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.txt")
	if err := os.Symlink(victim, link); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if !writeIfChanged(link, []byte("new")) {
		t.Fatal("symlink target write failed")
	}
	if b, _ := os.ReadFile(victim); string(b) != "keep me" {
		t.Fatal("write followed symlink and clobbered its target")
	}
	if st, _ := os.Lstat(link); st.Mode()&os.ModeSymlink != 0 {
		t.Fatal("symlink was not replaced by a regular file")
	}
}

// Gallery pins live on the catalogue rows; lookup, total and
// disk check all read the same table.
func TestGroup09GalleryPinsOnRows(t *testing.T) {
	total := 0
	for i := range galleryItems {
		it := &galleryItems[i]
		if it.SHA256 == "" || it.Size <= 0 {
			t.Errorf("%s missing pin", it.Slug)
		}
		if galleryItemBySlug(it.Slug) != it {
			t.Errorf("%s lookup does not return the catalogue row", it.Slug)
		}
		total += it.Size
	}
	if total != galleryCatalogueTotal() || total != 942416 {
		t.Errorf("catalogue total %d, want pinned 942416", total)
	}
	if galleryItemBySlug("no-such-slug") != nil {
		t.Error("unknown slug resolved")
	}
	if galleryDiskCurrent("no-such-slug", "/nonexistent") {
		t.Error("unknown slug reported disk-current")
	}
}

// Coexistence: all seven entrances in the shell nav, and
// spectate reads the same score ledger the leaderboard does.
func TestGroup09FacesCoexistOneLedger(t *testing.T) {
	for _, href := range []string{
		`href="/"`, `href="/leaderboard"`, `href="/spectate"`,
		`href="/media"`, `href="/gallery"`, `href="/about"`,
		`href="/api/status"`,
	} {
		if !strings.Contains(arenaShell, href) {
			t.Errorf("shell nav missing %s", href)
		}
	}
	s := &runtimeState{port: 3000, subPath: "zhkarc"}
	dir := tempDirRetry(t)
	if _, ok := s.driftState().addScore(dir, "group09-pilot", 4242); !ok {
		t.Fatal("score submission rejected")
	}
	var spec struct {
		PlayersOnline int `json:"players_online"`
		Rooms         []struct {
			Name     string `json:"name"`
			Players  int    `json:"players"`
			Capacity int    `json:"capacity"`
		} `json:"rooms"`
		Top struct {
			Scores []struct {
				Name  string `json:"name"`
				Score int    `json:"score"`
			} `json:"scores"`
		} `json:"top"`
	}
	if err := json.Unmarshal(s.spectateJSON(), &spec); err != nil {
		t.Fatalf("spectate JSON invalid: %v", err)
	}
	found := false
	for _, sc := range spec.Top.Scores {
		if sc.Name == "group09-pilot" && sc.Score == 4242 {
			found = true
		}
	}
	if !found {
		t.Error("submitted score missing from spectate top (separate ledger?)")
	}
	roomSum := 0
	for _, r := range spec.Rooms {
		roomSum += r.Players
	}
	if roomSum > spec.PlayersOnline || spec.PlayersOnline > 32 {
		t.Errorf("presence ledger inconsistent: rooms=%d online=%d",
			roomSum, spec.PlayersOnline)
	}
}
