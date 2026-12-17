package main

// Homepage shell + asset split. The arena stylesheet and
// script are source constants (site_content.go) served as
// /assets/arena.css and /assets/arena.js; the homepage itself
// is the slim shell assembled from the same parts, referencing
// them with a content-hash version so a revisit can cache the
// assets and a new build can never pair an old shell with new
// assets. The retired servers mirror the same parts, so every
// face serves the same shell and the same asset bytes; the
// launcher fallback assets are its own smaller lobby script
// (game.css/game.js below, deliberately not the arena pair).

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
)

// arenaAssetVersion binds shell to assets: any byte change in
// either asset changes the version both references carry.
var arenaAssetVersion = func() string {
	sum := sha256.Sum256([]byte(arenaCSS + arenaJS))
	return hex.EncodeToString(sum[:4])
}()

// arenaShell is the homepage: head + versioned stylesheet
// link + body markup + versioned script tag. The blank lines
// where the inline <style> blocks used to sit are kept, so
// the shell bytes are exactly what the old extractor produced.
var arenaShell = arenaHead + "\n\n" +
	`<link rel="stylesheet" href="/assets/arena.css?v=` +
	arenaAssetVersion + `"></head>` +
	strings.TrimPrefix(arenaMarkup, "\n</head>") +
	`<script src="/assets/arena.js?v=` + arenaAssetVersion +
	`"></script></body></html>`

var (
	arenaShellBytes = []byte(arenaShell)
	arenaCSSBytes   = []byte(arenaCSS)
	arenaJSBytes    = []byte(arenaJS)
	// arenaJSONBytes is the static room directory (names and
	// capacities), not live occupancy: live counts come from
	// the one snapshot behind /api/status and /api/spectate.
	arenaJSONBytes = []byte(`{"rooms":[{"name":"arena-1","capacity":16},{"name":"arena-2","capacity":8},{"name":"arena-3","capacity":8}]}`)
)

// siteAsset is one row of the single asset table: the file
// materialized under assets/ and the exact bytes served for
// it. Serving, disk materialization and the asset-pack claim
// all read this table (gallery pictures join it by slug from
// galleryItems), so an asset cannot be served but not landed,
// or landed but not served.
type siteAsset struct {
	name string // path under assets/
	body []byte // served bytes, read-only
}

var siteAssets = []siteAsset{
	{"arena.css", arenaCSSBytes},
	{"arena.js", arenaJSBytes},
	{"arena.json", arenaJSONBytes},
	{"game.css", gameCSSBytes},
	{"game.js", gameJSBytes},
	{"favicon.ico", faviconICO},
}

// writeIfChanged lands body at path unless the disk copy is
// already those exact bytes, and reports whether the disk now
// holds them. The guards are load-bearing, each bought by a
// planted-file bug: bounded compare (Lstat size, then read at
// most the served length) so a pre-placed oversized asset is
// never read whole into memory; O_NONBLOCK + re-stat after
// open so a FIFO or symlink swapped in after the stat cannot
// wedge or redirect the check; unique O_EXCL temp name so a
// pre-planted symlink at a fixed .tmp path cannot truncate
// its target; atomic rename so readers never see a half file.
func writeIfChanged(path string, body []byte) bool {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return false
	}
	if st, err := os.Lstat(path); err == nil &&
		st.Mode().IsRegular() && st.Size() == int64(len(body)) {
		if f, err := os.OpenFile(path,
			os.O_RDONLY|syscall.O_NONBLOCK, 0); err == nil {
			cur, rerr := func() ([]byte, error) {
				defer f.Close()
				if fst, ferr := f.Stat(); ferr != nil ||
					!fst.Mode().IsRegular() ||
					fst.Size() != int64(len(body)) {
					return nil, ferr
				}
				return io.ReadAll(io.LimitReader(f,
					int64(len(body))+1))
			}()
			if rerr == nil && bytes.Equal(cur, body) {
				return true // already current; mtime untouched
			}
		}
	}
	tmp, err := os.CreateTemp(filepath.Dir(path),
		"."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return false
	}
	tmpName := tmp.Name()
	_, werr := tmp.Write(body)
	if werr == nil {
		werr = tmp.Chmod(0o644)
	}
	if cerr := tmp.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil || os.Rename(tmpName, path) != nil {
		_ = os.Remove(tmpName)
		return false
	}
	return true
}

// materializeArenaAssets writes the served CSS/JS bytes to
// assets/ on disk, hash-skipping files that already match so
// mtimes layer naturally. Served bytes and disk bytes are then
// the same bytes by construction. Failure (read-only disk) is
// logged in the console ring only; serving continues from the
// constants and nothing claims the disk copy exists.
// materializeMu serialises materialization: boot now runs it
// off the listen path (see the call site), and an in-process
// restart can overlap the previous run -- two writers racing
// the same files through one fixed .tmp name could rename a
// half-written picture over a good one.
var materializeMu sync.Mutex

// materializeGen supersedes stale runs: an in-process
// restart's materialization used to queue behind the
// previous run, which kept writing the old baseDir (and
// evicting the new generation's warmed pictures) to
// completion. Each call claims a generation before taking
// the lock; a run that is no longer current stops.
var materializeGen atomic.Int64

func materializeArenaAssets(baseDir string) {
	if baseDir == "" {
		return
	}
	gen := materializeGen.Add(1)
	materializeMu.Lock()
	defer materializeMu.Unlock()
	if gen != materializeGen.Load() {
		return // superseded while queued
	}
	current := func() bool {
		return gen == materializeGen.Load()
	}
	dir := filepath.Join(baseDir, "assets")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		consoleLogPush("[warn] 资源目录创建失败，磁盘清单可能与服务不一致：" + err.Error())
		return
	}
	writeFailures := 0
	var writeFailMu sync.Mutex
	noteWriteFailure := func() {
		writeFailMu.Lock()
		writeFailures++
		writeFailMu.Unlock()
	}
	write := func(name string, body []byte) {
		if !writeIfChanged(filepath.Join(dir, name), body) {
			noteWriteFailure()
		}
	}
	for _, a := range siteAssets {
		write(a.name, a.body)
	}
	// Gallery pictures land beside the other assets so the disk
	// listing matches the served library byte for byte. A disk
	// copy already matching the expected hash is left alone
	// WITHOUT drawing first: redrawing all twelve to discover
	// nothing changed delayed listen on every restart. Workers
	// are capped by memory tier: one on low-memory (each
	// in-flight picture holds a full RGBA canvas, and four at
	// once on a 128 MB box spiked RSS at the worst moment --
	// startup), two otherwise. The boot call site runs this
	// off the listen path: a cold or stale disk used to draw
	// all twelve synchronously before the port opened (seconds
	// on a throttled panel CPU, worst on the low-memory tier
	// that then evicted them and redrew on first view). The
	// served bytes never depended on the disk copy; the
	// listing converges moments after listen instead of
	// gating it. Low-memory tiers evict each picture after
	// writing instead of keeping the whole library resident
	// for a page nobody may open.
	// Stale library files: pictures from an older catalogue
	// and orphaned temp files used to stay forever, so the
	// disk listing disagreed with the served library. The
	// gallery directory is generated output; unknown .png
	// files and our own temp pattern are removed, and an
	// empty directory squatting on a slug path is cleared
	// so the write below can land.
	galleryDir := filepath.Join(dir, "gallery")
	// A symlinked assets/ or assets/gallery/ is written
	// to (a deliberate mount) but never cleaned out:
	// unknown .png files there belong to whoever the
	// link points at, and boot used to delete them all.
	linkedDir := false
	for _, d := range []string{dir, galleryDir} {
		if st, err := os.Lstat(d); err == nil &&
			st.Mode()&os.ModeSymlink != 0 {
			linkedDir = true
		}
	}
	if entries, err := os.ReadDir(galleryDir); err == nil &&
		!linkedDir {
		for _, e := range entries {
			name := e.Name()
			slug := strings.TrimSuffix(name, ".png")
			known := galleryItemBySlug(slug) != nil
			switch {
			case !e.IsDir() &&
				(strings.Contains(name, ".png.tmp-") ||
					(strings.HasPrefix(name, ".") &&
						strings.Contains(name, ".tmp-"))):
				// Both temp spellings: the engine's
				// dot-prefixed .slug.png.tmp-* and the
				// launcher/retired slug.png.tmp-*
				// (no dot prefix), whose rename-failure
				// leaks used to accumulate forever
				// because cleanup never matched them.
				_ = os.Remove(filepath.Join(galleryDir, name))
			case strings.HasSuffix(name, ".png") && !known &&
				!e.IsDir():
				_ = os.Remove(filepath.Join(galleryDir, name))
			case strings.HasSuffix(name, ".png") && known &&
				e.IsDir():
				_ = os.Remove(filepath.Join(galleryDir, name))
			}
		}
	}
	var wg sync.WaitGroup
	sem := make(chan struct{}, galleryMaterializeWorkers())
	for i := range galleryItems {
		if !current() {
			break
		}
		slug := galleryItems[i].Slug
		if galleryDiskCurrent(slug,
			filepath.Join(dir, "gallery", slug+".png")) {
			continue
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(slug string) {
			defer wg.Done()
			defer func() { <-sem }()
			data, _ := galleryPNG(slug)
			if len(data) == 0 || !current() {
				return // never materialize an empty picture
			}
			write(filepath.Join("gallery", slug+".png"), data)
			if !lowMemWarmupAllowed() && current() {
				// Low-memory or undecided boot: the disk copy
				// materializes (listing agreement) but the
				// picture is not retained resident; the next
				// request regenerates it. Only a decided
				// roomy boot pre-warms the cache.
				galleryEvict(slug)
			}
		}(slug)
	}
	wg.Wait()
	if writeFailures > 0 {
		// Silent missing pictures used to leave the disk
		// listing disagreeing with the served library
		// with no trace; one summary line per run.
		consoleLogPush("[warn] 资源落盘失败 " +
			strconv.Itoa(writeFailures) +
			" 个文件，磁盘清单可能与服务不一致")
	}
}

// Lobby assets shared byte-for-byte with the launcher fallback
// faces, so the engine and fallback route tables match.
var (
	gameCSSBytes = []byte("body{font-family:system-ui,sans-serif;background:#0b1020;color:#e8ecf8;margin:2rem}h1{letter-spacing:.05em}a{color:#8fd0ff}li{margin:.2rem 0}")
	gameJSBytes  = []byte("fetch('/api/status').then(r=>r.json()).then(d=>{document.getElementById('s').textContent='Online '+d.players_online+' ('+d.humans+' human, '+d.ambient_bots+' ambient bots) - '+d.rooms.map(r=>r.name+' '+r.players+'/'+r.capacity).join(' - ')});fetch('/api/leaderboard').then(r=>r.json()).then(d=>{document.getElementById('board').textContent=d.scores.slice(0,10).map(s=>s.name+' '+s.score).join(' - ')});")
)

// galleryMaterializeWorkers caps parallel gallery drawing at
// startup: 1 on low-memory tiers, 2 on roomy ones.
func galleryMaterializeWorkers() int {
	if lowMemMode {
		return 1
	}
	return 2
}
