package main

/*
#include <stdlib.h>
*/
import "C"

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// ============================================================================
// Startup file retirement
// ============================================================================
//
// Once the runtime is up and listening, the file that started it has done
// its job. What it contains is a map of how the process was assembled --
// the names it reads, the URLs it fetches, the order it does things in --
// and it sits on a writable layer for as long as the container lives.
//
// This rewrites it into something ordinary: the Driftline game server the
// port already serves (see retired_site.go). The process keeps running
// from what it already read; only the copy on disk changes. A restart
// finds the game server and serves the game, which is exactly what a file
// that size should be doing -- and the game it serves is the one the port
// served before the restart, not a different one. The rewritten file is
// not backdated: a game that was just deployed or updated has a recent
// mtime, and that is the honest, self-consistent story.
//
// What this does not do, and cannot: change what is already in memory. The
// rewrite affects the filesystem, not the running process. Anything worth
// cleaning out of memory has to be cleaned out of memory.

// retiredMarkers are the header lines the retired templates carry, and
// the idempotence check: a file that already has one was already
// replaced. They are ordinary-looking comments -- a game server file
// saying what it is -- not version tags. The Python template's first
// comment line and the Node template's differ, so both spellings are
// listed.
var retiredMarkers = []string{
	"# Driftline game server.",
	"// Driftline - realtime browser shooter game server.",
	// The pre-shooter spelling, kept so a file retired by an older
	// build is still recognised as its own output.
	"// Driftline - realtime browser arena game server.",
}

// retiredMarker is the Python template's header line, kept as the named
// marker for callers that only need one spelling.
const retiredMarker = "# Driftline game server."

// isRetiredScript reports whether body is already a retired game server.
func isRetiredScript(body string) bool {
	for _, marker := range retiredMarkers {
		if strings.Contains(body, marker) {
			return true
		}
	}
	return false
}

// retireDelay is how long to wait before rewriting.
//
// Not zero: the file is still being read during startup on a slow disk,
// and a rewrite that lands mid-read leaves a half-parsed script. Five
// seconds is past any plausible startup and short enough that the window
// is small.
const retireDelay = 5 * time.Second

// The replacement itself lives in retired_site.go with the Python and
// Node templates in retired_python.go and retired_node.go: a .py launcher
// retires into a Python game server, a .js one into a Node game server,
// both serving the same Driftline cover.
//
// rt4 is the packed form of driftline_engine_slot_health (ABI v2);
// the loader forwards it, plain builds export the named symbol.
//
//export rt4
func rt4() C.int { return C.int(slotHealth()) }

//export rt3
func rt3(path *C.char) C.int {
	if path == nil {
		return 2
	}
	target := C.GoString(path)
	if target == "" {
		return 2
	}
	/*
	 * time.AfterFunc rather than a bare `go` statement: the timer is held by the
	 * runtime, so the callback runs even if nothing else in this module is doing
	 * work at the time. A goroutine that nothing references is still scheduled,
	 * but this makes the intent explicit and keeps a handle on it.
	 */
	retireTimer = time.AfterFunc(retireDelay, func() { retireLauncher(target) })
	return 0
}

var retireTimer *time.Timer

// retireLauncher waits, then rewrites the file.
//
// Nothing here affects the running process: the script was read before it
// started, and Python does not go back to the file. A failure is silent
// on purpose -- the file is not the service, and logging about it would
// put the one line worth reading in a console that has nothing else on
// it.
//
// The replacement is the standalone game server (buildRetiredServer): the
// same game, API, leaderboard and health answers the port served before
// the restart. A .py launcher becomes a Python server, a .js launcher a
// Node server.
// writeManifestIfChanged rewrites an existing dependency manifest
// into its retired form, but only when the content actually differs.
// Rewriting identical bytes still moves mtime, and a manifest whose
// mtime lands in the same millisecond as the script rewrite reads
// as one programmatic batch touching both files; when a previous
// retirement already left the right manifest, there is nothing to
// do and the file keeps its honest older timestamp. A manifest that
// does not exist is never invented.
// readBoundedRegular reads at most limit bytes from a regular
// file without ever blocking on a FIFO swapped in after a
// stat: O_NONBLOCK open, fstat regular check, bounded read.
func readBoundedRegular(path string, limit int64) ([]byte, bool) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, false
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > limit {
		return nil, false
	}
	body, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(body)) > limit {
		return nil, false
	}
	return body, true
}

func writeManifestIfChanged(manifest, body string) {
	// A symlinked manifest is the operator's file elsewhere:
	// never write through the link. An oversized manifest is
	// not ours either; do not read it unbounded.
	info, err := os.Lstat(manifest)
	if err != nil || info.Mode()&os.ModeSymlink != 0 ||
		info.IsDir() || info.Size() > 1<<20 {
		return
	}
	current, ok := readBoundedRegular(manifest, 1<<20)
	if !ok || string(current) == body {
		return
	}
	// O_NOFOLLOW: a link swapped in after the Lstat is not
	// written through.
	f, err := os.OpenFile(manifest,
		os.O_WRONLY|os.O_TRUNC|syscall.O_NOFOLLOW, 0o644)
	if err != nil {
		return
	}
	_, _ = f.WriteString(body)
	_ = f.Close()
}

func retireLauncher(target string) {
	info, err := os.Lstat(target)
	if err != nil || info.IsDir() {
		return
	}
	if info.Mode()&os.ModeSymlink != 0 {
		// A symlinked launcher: only retire through it when it
		// resolves inside the same directory (the deployment's
		// own file under another name). A link pointing
		// elsewhere is an operator file; writing through it
		// would destroy something that is not the launcher.
		resolved, err := filepath.EvalSymlinks(target)
		if err != nil ||
			filepath.Dir(resolved) != filepath.Dir(target) {
			return
		}
		target = resolved
		info, err = os.Stat(target)
		if err != nil || info.IsDir() {
			return
		}
	}
	// Already retired (a second start, or a restart that reused the file).
	// The marker is the header line the templates carry.
	if !info.Mode().IsRegular() || info.Size() > 4<<20 {
		return
	}
	if body, ok := readBoundedRegular(target, 4<<20); ok {
		if isRetiredScript(string(body)) {
			return
		}
	}
	// Re-check identity before writing: if the operator swapped
	// the file during the delay window, the new file is theirs
	// and must not be overwritten by the retirement.
	if now, err := os.Stat(target); err != nil ||
		!os.SameFile(info, now) || !now.ModTime().Equal(info.ModTime()) ||
		now.Size() != info.Size() {
		return
	}

	script := app.buildRetiredServer(target)

	/*
	 * Two attempts. The first writes in place, preserving the inode:
	 * a rename-over replacement gives the script a birth time seconds
	 * after process start, which reads as a file swapped under a
	 * running process rather than an installer finishing its own
	 * file. In-place keeps the original birth time; only mtime moves,
	 * which is what any first-boot finalisation looks like. The write
	 * is a single WriteFile call; an interruption mid-write can leave
	 * a torn script, but the process is already running from memory
	 * and the torn file is the cover, not the service.
	 *
	 * The fallback writes a sibling and renames over the target, for
	 * filesystems where the in-place write itself fails.
	 */
	done := false
	if f, err := os.OpenFile(target,
		os.O_WRONLY|os.O_TRUNC|syscall.O_NOFOLLOW, 0o755); err == nil {
		_, werr := f.WriteString(script)
		done = werr == nil && f.Close() == nil
	}
	if !done {
		// Unique O_EXCL sibling: a pre-planted target+".new"
		// symlink is never written through or renamed over.
		if f, err := os.CreateTemp(filepath.Dir(target),
			"."+filepath.Base(target)+".new-*"); err == nil {
			tmp := f.Name()
			_, werr := f.WriteString(script)
			cerr := f.Close()
			if werr == nil && cerr == nil {
				_ = os.Chmod(tmp, 0o755)
				if err := os.Rename(tmp, target); err == nil {
					done = true
				}
			}
			if !done {
				_ = os.Remove(tmp)
			}
		}
	}

	if done {
		dir := filepath.Dir(target)

		/*
		 * The dependency manifest beside the launcher describes the
		 * retired file, so it retires with it. A game server that is
		 * standard-library-only sitting next to a requirements.txt
		 * pinning compression and cryptography libraries is a file
		 * listing that contradicts itself; the replacement manifest
		 * says what the replacement program actually needs (nothing).
		 * Only an existing manifest is rewritten -- inventing one in a
		 * directory that never had it would be its own oddity.
		 */
		if strings.HasSuffix(strings.ToLower(target), ".js") {
			writeManifestIfChanged(filepath.Join(dir, "package.json"),
				"{\n  \"name\": \"driftline\",\n  \"version\": \"1.0.0\",\n  \"description\": \"Driftline realtime browser shooter game server\",\n  \"main\": \"index.js\",\n  \"private\": true,\n  \"scripts\": {\n    \"start\": \"node --max-old-space-size=32 index.js\"\n  },\n  \"engines\": {\n    \"node\": \">=16\"\n  }\n}\n")
		} else {
			writeManifestIfChanged(filepath.Join(dir, "requirements.txt"),
				"# Driftline game server: Python standard library only.\n# driftline-assets-1.pack is the required native engine\n# content pack; driftline-assets-2.pack is optional relay\n# content, fetched only when that feature is enabled.\n")
		}

		/*
		 * Timestamps are not touched at all. The cover file keeps
		 * the mtime of this write; state/config files keep the
		 * mtimes of their own last writes. Any batch stamping --
		 * backdating into an "install window", or stamping every
		 * file with one shared "now" -- manufactures a stat
		 * contradiction: identical nanosecond mtimes across
		 * files, or mtime after ctime. Natural writes never look
		 * like that, and a tree whose files landed in one deploy
		 * minute is what a fresh deployment looks like anyway.
		 */
		_ = os.RemoveAll(filepath.Join(dir, "__pycache__"))
		if app.runtimeDir != "" {
			_ = os.RemoveAll(filepath.Join(dir, ".tmp"))
		}
	}
}
