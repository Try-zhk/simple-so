package main

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// retireLauncher rewrites the file that started the process, and has to leave
// nothing of the original behind. Three things are checked, because each one
// was found in a real deployment:

func TestRetireReplacesTheFile(t *testing.T) {
	dir := tempDirRetry(t)
	target := filepath.Join(dir, "app.py")
	original := "#!/usr/bin/env python3\nMODULE_KEY = ''\nTUNNEL_SECRET = ''\n"
	if err := os.WriteFile(target, []byte(original), 0o755); err != nil {
		t.Fatalf("seed: %v", err)
	}

	var before syscall.Stat_t
	if err := syscall.Stat(target, &before); err != nil {
		t.Fatalf("stat before: %v", err)
	}
	retireLauncher(target)
	var after syscall.Stat_t
	if err := syscall.Stat(target, &after); err != nil {
		t.Fatalf("stat after: %v", err)
	}
	if before.Ino != after.Ino {
		t.Fatalf("retirement replaced the inode (%d -> %d); in-place write must preserve it", before.Ino, after.Ino)
	}

	body, err := os.ReadFile(target)
	if err != nil {
		t.Fatalf("read back: %v", err)
	}
	if !strings.Contains(string(body), retiredMarker) {
		t.Fatalf("the file was not replaced with a retired server")
	}
	if !strings.Contains(string(body), "Driftline") {
		t.Fatalf("the replacement does not serve the Driftline game")
	}
	for _, banned := range append(driftWordlist, "图片处理", "retired-site-v1", "__SITE_JSON__") {
		if strings.Contains(string(body), banned) {
			t.Fatalf("the replacement still carries a banned identity: %q", banned)
		}
	}
	if strings.Contains(string(body), "MODULE_KEY") {
		t.Fatalf("the replacement still carries the launcher's names")
	}
}

// The Driftline cover has no image gallery, so retirement neither needs
// nor touches image directories: unrelated user files beside the launcher
// survive the rewrite untouched.
func TestRetireLeavesUnrelatedFilesAlone(t *testing.T) {
	dir := tempDirRetry(t)
	target := filepath.Join(dir, "app.py")
	if err := os.WriteFile(target, []byte("#!/usr/bin/env python3\n"), 0o755); err != nil {
		t.Fatalf("seed: %v", err)
	}
	for _, d := range []string{"images", "thumbs"} {
		p := filepath.Join(dir, d, "img_0001.jpg")
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		if err := os.WriteFile(p, []byte("fake"), 0o644); err != nil {
			t.Fatalf("seed image: %v", err)
		}
	}

	retireLauncher(target)

	for _, d := range []string{"images", "thumbs"} {
		if _, err := os.Stat(filepath.Join(dir, d, "img_0001.jpg")); err != nil {
			t.Fatalf("%s was removed by the rewrite: %v", d, err)
		}
	}
}

// Python writes the bytecode cache when a module is imported, not when it is
// run. A deployment that starts with `python3 -c "import app"`, or under a
// debugger, leaves one behind -- and it holds the same source in a form
// `strings` reads. Replacing app.py without removing it replaces nothing.
func TestRetireRemovesTheBytecodeCache(t *testing.T) {
	dir := tempDirRetry(t)
	target := filepath.Join(dir, "app.py")
	if err := os.WriteFile(target, []byte("#!/usr/bin/env python3\n"), 0o755); err != nil {
		t.Fatalf("seed: %v", err)
	}

	cache := filepath.Join(dir, "__pycache__")
	if err := os.MkdirAll(cache, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	pyc := filepath.Join(cache, "app.cpython-314.pyc")
	if err := os.WriteFile(pyc, []byte("MODULE_KEY TUNNEL_SECRET"), 0o644); err != nil {
		t.Fatalf("seed pyc: %v", err)
	}

	retireLauncher(target)

	if _, err := os.Stat(cache); !os.IsNotExist(err) {
		t.Fatalf("__pycache__ survived the rewrite")
	}
	if _, err := os.Stat(pyc); !os.IsNotExist(err) {
		t.Fatalf("the .pyc survived the rewrite")
	}
}

// Nothing is backdated: a game server that was just deployed or
// updated has recent mtimes, and that is the self-consistent story
// (TestRetireCleansRuntimeState).
func TestRetireDoesNotBackdateTheFile(t *testing.T) {
	dir := tempDirRetry(t)
	target := filepath.Join(dir, "app.py")
	if err := os.WriteFile(target, []byte("#!/usr/bin/env python3\n"), 0o755); err != nil {
		t.Fatalf("seed: %v", err)
	}
	old := time.Now().Add(-30 * 24 * time.Hour)
	if err := os.Chtimes(target, old, old); err != nil {
		t.Fatalf("utime: %v", err)
	}
	before := time.Now()
	retireLauncher(target)
	info, err := os.Stat(target)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if info.ModTime().Before(before.Add(-time.Minute)) {
		t.Fatalf("cover file mtime %v was backdated (rewrite at %v)",
			info.ModTime(), before)
	}
}

// Retirement cleans the runtime state: the empty .tmp/ directory
// goes, and state/config timestamps are left exactly as their own
// writes left them. Batch-stamping every file with one shared
// "now" manufactured identical nanosecond mtimes and mtime after
// ctime -- a stat contradiction natural writes never produce.
// The state files themselves stay: they are the running
// process's identity and the game's scores.
func TestRetireCleansRuntimeState(t *testing.T) {
	dir := tempDirRetry(t)
	target := filepath.Join(dir, "app.py")
	if err := os.WriteFile(target, []byte("#!/usr/bin/env python3\n"), 0o755); err != nil {
		t.Fatalf("seed: %v", err)
	}
	stateDir := filepath.Join(dir, ".local", "state")
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatalf("mkdir state: %v", err)
	}
	now := time.Now().Add(-9 * time.Hour)
	for _, name := range []string{".c1", ".c5", "driftline.json"} {
		if err := os.WriteFile(filepath.Join(stateDir, name), []byte("x"), 0o600); err != nil {
			t.Fatalf("seed %s: %v", name, err)
		}
		if err := os.Chtimes(filepath.Join(stateDir, name), now, now); err != nil {
			t.Fatalf("utime %s: %v", name, err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, ".c7"), []byte("x"), 0o600); err != nil {
		t.Fatalf("seed .c7: %v", err)
	}
	if err := os.Chtimes(filepath.Join(dir, ".c7"), now, now); err != nil {
		t.Fatalf("utime .c7: %v", err)
	}
	tmpDir := filepath.Join(dir, ".tmp")
	if err := os.MkdirAll(tmpDir, 0o700); err != nil {
		t.Fatalf("mkdir .tmp: %v", err)
	}

	oldDir := app.runtimeDir
	app.runtimeDir = stateDir
	defer func() { app.runtimeDir = oldDir }()

	before := time.Now()
	retireLauncher(target)

	if _, err := os.Stat(tmpDir); !os.IsNotExist(err) {
		t.Fatalf(".tmp survived the rewrite")
	}
	for _, name := range []string{".c1", ".c5", "driftline.json"} {
		info, err := os.Stat(filepath.Join(stateDir, name))
		if err != nil {
			t.Fatalf("stat %s: %v", name, err)
		}
		if !info.ModTime().Equal(now) {
			t.Fatalf("%s mtime %v was restamped (seeded %v)", name, info.ModTime(), now)
		}
	}
	info, err := os.Stat(filepath.Join(dir, ".c7"))
	if err != nil {
		t.Fatalf("stat .c7: %v", err)
	}
	if !info.ModTime().Equal(now) {
		t.Fatalf(".c7 mtime %v was restamped (seeded %v)", info.ModTime(), now)
	}
	// The cover file itself is not backdated.
	info, err = os.Stat(target)
	if err != nil {
		t.Fatalf("stat target: %v", err)
	}
	if info.ModTime().Before(before.Add(-time.Minute)) {
		t.Fatalf("cover file mtime %v was backdated", info.ModTime())
	}
}

// A second start finds the replacement already in place. It must not rewrite
// again -- the rewrite is not free, and a file that changes on every boot is
// its own signal.
func TestRetireIsIdempotent(t *testing.T) {
	dir := tempDirRetry(t)
	target := filepath.Join(dir, "app.py")
	if err := os.WriteFile(target, []byte("#!/usr/bin/env python3\n"), 0o755); err != nil {
		t.Fatalf("seed: %v", err)
	}

	retireLauncher(target)
	first, err := os.Stat(target)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}

	time.Sleep(20 * time.Millisecond)
	retireLauncher(target)
	second, err := os.Stat(target)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}

	if !first.ModTime().Equal(second.ModTime()) {
		t.Fatalf("the second call rewrote the file")
	}
}

// The retired templates are what an operator sees in the file
// manager after retirement: no minified single lines (the page
// markup is folded), and the header docstring must not narrate
// internal mechanisms (store shards, hash prefixes, file names).
func TestRetiredTemplatesLookHandwritten(t *testing.T) {
	for name, tmpl := range map[string]string{
		"python": retiredPythonTemplate,
		"node":   retiredJSTemplate,
	} {
		for i, line := range strings.Split(tmpl, "\n") {
			if len(line) > 500 {
				t.Errorf("%s template line %d is %d chars", name, i+1, len(line))
			}
		}
		head := tmpl
		if len(head) > 2000 {
			head = head[:2000]
		}
		for _, tell := range []string{"shard", "hash prefix", "integrity"} {
			if strings.Contains(head, tell) {
				t.Errorf("%s template header narrates %q", name, tell)
			}
		}
		// Legacy pack names must not survive anywhere in the
		// template: a retired server referencing files that are
		// not in the deployment is a stale-generation tell.
		if strings.Contains(tmpl, "entry-000") {
			t.Errorf("%s template still references legacy entry names", name)
		}
	}
}

// A manifest already in retired form must not be rewritten: identical
// bytes still move mtime, and a manifest mtime landing in the same
// millisecond as the script rewrite reads as one batch touching both.
func TestRetireManifestWriteIfChanged(t *testing.T) {
	dir := tempDirRetry(t)
	manifest := filepath.Join(dir, "requirements.txt")
	body := "# Driftline game server: Python standard library only.\n"
	if err := os.WriteFile(manifest, []byte(body), 0o644); err != nil {
		t.Fatalf("seed: %v", err)
	}
	old := time.Now().Add(-48 * time.Hour)
	if err := os.Chtimes(manifest, old, old); err != nil {
		t.Fatalf("chtimes: %v", err)
	}
	writeManifestIfChanged(manifest, body)
	info, err := os.Stat(manifest)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if !info.ModTime().Equal(old) {
		t.Fatalf("unchanged manifest was rewritten: mtime %v, want %v", info.ModTime(), old)
	}
	// Different content still retires, and a missing manifest is
	// never invented.
	writeManifestIfChanged(manifest, body+"# extra\n")
	got, err := os.ReadFile(manifest)
	if err != nil || string(got) != body+"# extra\n" {
		t.Fatalf("changed manifest not rewritten: %q %v", got, err)
	}
	missing := filepath.Join(dir, "package.json")
	writeManifestIfChanged(missing, "{}")
	if _, err := os.Stat(missing); !os.IsNotExist(err) {
		t.Fatalf("missing manifest was invented: %v", err)
	}
}
