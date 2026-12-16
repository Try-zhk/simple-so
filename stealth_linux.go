//go:build linux

package main

/*
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <unistd.h>

extern char **environ;

// wipe_prefix zero-fills the VALUE of matching NAME=... entries and keeps the
// name.
//
// Zero-filling is deliberate. The Go runtime caches pointers into this block,
// so os.Getenv() keeps returning a string whose bytes are now NUL; getEnv()
// treats a NUL-laden value as unset and resolves it from the snapshot taken at
// boot, where the real token still lives. Scrambling the value to letters would
// look like a usable value and silently break callers that read late (the
// Telegram notify path is one), which is exactly what happened once.
static void wipe_prefix(const char *prefix) {
	size_t plen = strlen(prefix);
	char **e;

	if (plen == 0) {
		return;
	}
	for (e = environ; e != NULL && *e != NULL; e++) {
		char *entry = *e;
		char *eq;
		if (strncmp(entry, prefix, plen) != 0) {
			continue;
		}
		eq = strchr(entry, '=');
		if (eq == NULL) {
			continue;
		}
		memset(eq + 1, 0, strlen(eq + 1));
	}
}

// drop_core_limit() and drop_dumpable() are the two halves of what used to
// be one drop_core_dumps(). They are split on purpose: the argv scrub has to
// run between them (see stealthBoot). RLIMIT_CORE=0 alone already stops a
// core file from being written, so there is no window in that order where a
// crash could land a core on disk; PR_SET_DUMPABLE=0 goes last because it is
// the half that locks a non-root process out of its own /proc/self/mem.
static void drop_core_limit(void) {
	struct rlimit rl;
	rl.rlim_cur = 0;
	rl.rlim_max = 0;
	(void)setrlimit(RLIMIT_CORE, &rl);
}

static void drop_dumpable(void) {
	(void)prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
}

static void set_dumpable(int on) {
	(void)prctl(PR_SET_DUMPABLE, on ? 1 : 0, 0, 0, 0);
}

static void unset_env(const char *name) {
	(void)unsetenv(name);
}
*/
import "C"

import (
	"bytes"
	"os"
	"runtime/debug"
	"strconv"
	"strings"
	"unsafe"
)

// sensitivePrefixes are the variables whose values must not survive in the
// environment block once the runtime has copied them into memory.
//
// Both spellings, because both still work: an existing deployment is configured
// with the old names, and the alias table means the runtime reads either. A
// list that named only one set would scrub half of them and leave the rest --
// which is exactly what happened when the rename landed and this list did not.
var sensitivePrefixes = []string{
	// Neutral names (what a new setup uses).
	"TUNNEL_SECRET",
	"ACCESS_TOKEN", "ACCESS_TOKEN_PREV", "ACCESS_TOKEN_PREV_UNTIL",
	"ACCESS_TOKEN_PREV2", "ACCESS_TOKEN_PREV2_UNTIL", "HONEYPOT_TOKEN",
	"NOTIFY_NAME", "INSTANCE_NAME",
	"NOTIFY_TOKEN",
	"PUBLIC_HOST",
	"API_PATH",

	// The names these replaced.
	"ARGO_AUTH",
	"ARGO_DOMAIN",
	"SUB_TOKEN",
	"SUB_PATH",
	"TG_BOT_TOKEN",

	// Never had a neutral name; still worth scrubbing.
	"TUNNEL_TOKEN",
	"TUNNEL_PROXY",

	// S-new2 (red round 5): the identity and notify names the first list
	// missed. UUID is the HY2 password and the VLESS uuid (and its
	// resolveStableUUID aliases UID / TUUID / PASSWORD / PROXY_PASSWORD);
	// NOTIFY_CHAT (alias TG_CHAT_ID) is the Telegram chat id; UDP_MASK_KEY
	// (alias HY2_OBFS_PWD) is the HY2 obfuscation password. Same caveat
	// as the list above: the scrub is a backstop for a value that arrived
	// through the environment at all -- under the file-first policy these
	// live in the launcher file, not in a panel variable, so the trigger
	// is "a secret was passed through the environment anyway". The C
	// loader's list (tools/guard.c) carries the same nine names; both
	// tables must be extended together.
	"UUID",
	"UID",
	"TUUID",
	"PASSWORD",
	"PROXY_PASSWORD",
	"NOTIFY_CHAT",
	"TG_CHAT_ID",
	"UDP_MASK_KEY",
	"HY2_OBFS_PWD",

	// Prototype (harden round 1): a fetched seal key handed to the core by
	// the launcher. The C loader's list does not carry it: stealthBoot
	// scrubs it here, before the loader's second pass ever runs, and the
	// loader only needs the names that predate this key.
	"STATE_SEAL_KEY",
}

// stealthBoot runs first thing in service_start, before any config is read.
//
// Order matters, and the order changed once the environ scrub became
// default-on (2026-12-10, harden round 1):
//
//  1. snapshotEnv() first: everything below works from the snapshot, so
//     blanking the real block cannot take a setting with it.
//  2. scrubEnv() next: the block is wiped while the service still only
//     holds the snapshot. Default-on, not opt-in: the values in the block
//     are live tokens (TUNNEL_SECRET, NOTIFY_TOKEN, ...), the panel user
//     is the process owner so PR_SET_DUMPABLE=0 does not keep them out of
//     /proc/PID/environ, and the tunnel already started before the core
//     was loaded while every later reader uses the snapshot, the Go
//     runtime copy, or the launcher's own dict -- verified, not assumed
//     (see harden_verify_test.go). KSRT_STEALTH=0 still skips it.
//  3. RLIMIT_CORE=0 next: a crash from here on cannot land a core file.
//  4. scrubArgv() (KSRT_HARDEN=1 only, still opt-in): it writes into the
//     stack through /proc/self/mem, which a non-root process can only open
//     while it is still dumpable -- so it must run BEFORE step 5. The old
//     order (dumpable first) made it a silent no-op for every non-root
//     deployment, which is most of them. A bare `python3` with no arguments
//     is itself slightly unusual next to the utterly ordinary
//     `python3 app.py`, and argv carries no secret (no token ever appears
//     on the command line), so argv blanking stays opt-in: the gain is
//     hiding a generic script name, the cost is the odd shape.
//  5. PR_SET_DUMPABLE=0 last: /proc/PID/mem goes root-only from here on.
func stealthBoot() {
	// The C loader may already have cleared dumpable (an operator
	// KSRT_DUMPABLE=0, or an older loader). The environ/argv work
	// below writes through /proc/self/mem, which a non-root process
	// can only open while dumpable, so restore the ordinary value
	// first and re-apply the operator's choice at the end.
	C.set_dumpable(1)
	snapshotEnv()
	if strings.TrimSpace(os.Getenv("KSRT_STEALTH")) == "0" {
		// Fail-safe: the argv/environ work is optional, the service
		// is not. Core dumps still stay off, and the dumpable
		// rollback switch is still honoured.
		C.drop_core_limit()
		applyDumpable()
		return
	}
	debug.SetTraceback("none")
	_ = envSet("GOTRACEBACK", "none")
	scrubEnv()
	C.drop_core_limit()
	if strings.TrimSpace(os.Getenv("KSRT_HARDEN")) == "1" {
		scrubArgv()
	}
	applyDumpable()
	/*
	 * The process name is left alone.
	 *
	 * prctl(PR_SET_NAME) is not called. A comm that does not match cmd is a
	 * contradiction no ordinary process has, and it is the one line in the
	 * process table that invites a second look: `python3 -u app.py` beside a
	 * comm of some library name says that somebody set out to hide something.
	 * A plain interpreter name says nothing at all.
	 *
	 * comm is also 15 bytes, so any longer name arrives truncated mid-word --
	 * which reads as a botched fake rather than as nothing to see.
	 */
}

// applyDumpable leaves dumpable at its ordinary value unless the
// operator explicitly asked for the old anti-inspection behaviour
// with KSRT_DUMPABLE=0. Clearing it only ever blocked same-uid
// inspection -- a host administrator reads /proc regardless and a
// panel user has no shell -- while the refusal itself was the
// loudest line in the process table. RLIMIT_CORE=0 stays either
// way: core dumps are disabled so session tokens and room state
// never land on disk, which is also the public story.
func applyDumpable() {
	if strings.TrimSpace(os.Getenv("KSRT_DUMPABLE")) == "0" {
		C.drop_dumpable()
		return
	}
	C.set_dumpable(1)
}

// snapshotLateKeys are the keys snapshotEnv re-reads through libc even
// when no other source knows about them.
//
// A launcher that sets a variable after the process started (Python
// os.environ / Node process.env, both libc setenv -- which is exactly how
// settings from the startup file arrive) only shows up in the libc
// environ block: the Go runtime already took its copy at initialisation,
// and the kernel does not extend /proc/self/environ afterwards. The loop
// below only re-reads keys the first two sources already knew about, so
// a key that arrived *only* through a late setenv was never captured --
// and then scrubEnv() wiped the libc block right after the snapshot,
// destroying the only copy. The config code then read "" for a key the
// operator had set.
//
// That is the ARGO case: selftest.py used to pop ARGO_DOMAIN and set it
// again before dlopen; the pop took it out of every snapshot source, the
// re-set only reached libc, and the snapshot never saw it. And it is the
// API_PATH case (Z1, 2026-12-11): the launcher wrote API_PATH="zhkarc"
// before dlopen, the scrub wiped the only copy, and initConfig fell back
// to the derived subscription path.
//
// Rule: a name belongs here when it can arrive via a late setenv AND it
// is scrubbed (in sensitivePrefixes above) -- or, for the decision keys,
// when the loader's second scrub pass may wipe it. Keep this list in sync
// with sensitivePrefixes: every name in that table that can arrive late
// must appear here, or it is silently lost. The old comment claimed
// readEnv's per-key libc fallback covered the non-tunnel names "until
// scrubEnv runs" -- that is exactly the problem: scrubEnv runs before
// initConfig, so after the scrub the fallback returns "" and the
// snapshot is the only copy left.
//
// Deliberately NOT listed:
//
//	LINK_FAIL -- a runtime signal written by watchTunnel/watchHost
//	  after boot, read via libc first by design; snapshotting it
//	  would freeze a value that is meant to keep moving.
//	STATE_SEAL_KEY -- fetchedSealKey() reads os.Getenv directly, not
//	  getEnv, so a snapshot entry would never reach it; the seal-key
//	  prototype is default-off and its delivery is its own problem.
//	API_PATH_SEED / SUB_PATH_RANDOM are not in sensitivePrefixes, so
//	  the scrub does not wipe them and readEnv's libc fallback still
//	  finds them; they are listed anyway for symmetry with the other
//	  decision keys, so a future scrub-list extension cannot silently
//	  lose them.
var snapshotLateKeys = []string{
	// Tunnel keys (the original补读, pack-fix §9.1).
	"TUNNEL_SECRET", "ARGO_AUTH", "TUNNEL_TOKEN",
	"PUBLIC_HOST", "ARGO_DOMAIN",
	"TUNNEL_ENABLE",
	"OFFLINE_MODE", "DISABLE_ARGO",
	"CDN_PROTOCOL", "ARGO_PROTOCOL",
	"TUNNEL_DEBUG",
	"UPSTREAM_PROXY", "TUNNEL_PROXY",
	// Subscription path and auth (Z1, 2026-12-11).
	"API_PATH", "SUB_PATH",
	"API_PATH_SEED", "SUB_PATH_RANDOM",
	"ACCESS_TOKEN", "ACCESS_TOKEN_PREV", "ACCESS_TOKEN_PREV_UNTIL",
	"ACCESS_TOKEN_PREV2", "ACCESS_TOKEN_PREV2_UNTIL", "HONEYPOT_TOKEN", "SUB_TOKEN",
	"NOTIFY_NAME", "INSTANCE_NAME",
	// Notification (same hole; without this a file-set token is lost
	// and the core falls back to the compiled-in defaults).
	"NOTIFY_TOKEN", "TG_BOT_TOKEN",
	"NOTIFY_CHAT", "TG_CHAT_ID",
	// Identity (same hole; without this a file-set UUID is lost and
	// the core re-derives it from the panel IP).
	"UUID", "UID", "TUUID",
	"PASSWORD", "PROXY_PASSWORD",
	// HY2 obfuscation key (same hole).
	"UDP_MASK_KEY", "HY2_OBFS_PWD",
}

// snapshotEnv copies the process environment into envOverrides so nothing later
// depends on the block staying readable. File values still win: they are applied
// on top by loadProfileAndEnvFile.
//
// Three sources are merged, because they disagree and only one of them is right
// for a given variable:
//
//	os.Environ()      the Go runtime's copy, taken at initialisation
//	/proc/self/environ what the kernel recorded at exec
//	getenv(3)         the C environ array as it is *now*
//
// A launcher that sets a variable immediately before dlopen only shows up in the
// third: the runtime already took its copy, and the kernel does not extend its
// record when a process calls setenv. Later entries win, so the live block has
// the final say.
func snapshotEnv() {
	app.mu.Lock()
	defer app.mu.Unlock()
	if app.envOverrides == nil {
		app.envOverrides = make(map[string]string)
	}
	// Every name copied out of the environment is recorded as
	// environ-sourced (admin.go): the merged envOverrides view is
	// for readers, but settings persistence must be able to tell
	// these names apart from settings-layer entries so a panel
	// variable is never sealed into the settings file.
	sourced := make(map[string]bool)
	for _, kv := range os.Environ() {
		eq := strings.IndexByte(kv, '=')
		if eq <= 0 {
			continue
		}
		k, v := kv[:eq], kv[eq+1:]
		if strings.TrimSpace(v) == "" {
			// An empty panel variable is not a value and must
			// not poison the sourced registry: registering it
			// made the next console save strip a genuine
			// settings entry under that name.
			continue
		}
		sourced[k] = true
		if _, exists := app.envOverrides[k]; !exists {
			app.envOverrides[k] = v
		}
	}
	if raw, err := os.ReadFile("/proc/self/environ"); err == nil {
		for _, entry := range strings.Split(string(raw), "\x00") {
			eq := strings.IndexByte(entry, '=')
			if eq <= 0 {
				continue
			}
			k, v := entry[:eq], entry[eq+1:]
			if v == "" || strings.IndexByte(v, 0) >= 0 {
				continue
			}
			sourced[k] = true
			app.envOverrides[k] = v
		}
	}
	// Names the first two sources knew about get their value re-read through
	// libc, so a late write or an in-place scrub is reflected rather than
	// remembered.
	for k := range app.envOverrides {
		v, usable, present := envFromLibcPresent(k)
		switch {
		case usable:
			app.envOverrides[k] = v
		case present:
			// Set to an empty string: either the launcher meant it or a scrub
			// zeroed it. Both mean there is no value to serve, and keeping the
			// remembered one would hand out something the block no longer
			// holds. EXCEPT an over-long value, which reads exactly the same
			// way (present-but-empty) because it does not fit the read
			// buffer: it is not a scrub, so the remembered value stays (G2).
			if !envFromLibcTooLong(k) {
				app.envOverrides[k] = ""
			}
		case present == false && v == "" && !usable:
			// Not set at all any more. Leave the remembered value in place:
			// the kernels' /proc view is exec-time only, so absence here does
			// not prove the variable was never there.
		}
	}
	// Known tunnel keys get a libc re-read even when neither of the first
	// two sources knew about them at all. A key that arrived only through
	// a late setenv is in no snapshot source, so the loop above never
	// visits it -- and scrubEnv() runs right after this function, wiping
	// exactly these names out of the libc block. Without this pass the
	// value would be lost entirely; with it, the snapshot holds it before
	// the scrub runs. Only usable (non-empty, fits the buffer) values are
	// stored: a present-but-empty entry means "set to empty" or "already
	// scrubbed", and an absent one means nothing was ever written, so
	// neither may invent a value. Keys already in the map are left to the
	// loop above, which has its own present-but-empty semantics.
	for _, k := range snapshotLateKeys {
		if _, exists := app.envOverrides[k]; exists {
			continue
		}
		if v, usable, _ := envFromLibcPresent(k); usable {
			sourced[k] = true
			app.envOverrides[k] = v
		}
		// Present-but-empty is NOT environ-sourced: an empty
		// panel variable must not strip the console's settings
		// entry under that name on the next save.
	}
	// Names this process deliberately cleared before the snapshot
	// (boot replay: unpaired credential, mode tombstone) must not
	// resurrect from the exec-time views merged above. The one
	// exception is a value the live libc block actually holds
	// now: somebody set it after the clear, so it is current
	// configuration, not residue, and the clear record cancels.
	for k := range app.envOverrides {
		if !envClearedHas(k) {
			continue
		}
		if v, usable, _ := envFromLibcPresent(k); usable {
			app.envOverrides[k] = v
			noteEnvCleared(k, false)
			continue
		}
		delete(app.envOverrides, k)
		delete(sourced, k)
	}
	// Belt and braces: a cleared name pre-populated in the map
	// (or re-added by the libc re-read loop) leaves now.
	for k := range app.envOverrides {
		if envClearedHas(k) {
			delete(app.envOverrides, k)
			delete(sourced, k)
		}
	}
	// Prune names whose final snapshot value is empty, and names
	// we published into the environ ourselves before the snapshot
	// (LOW_MEM tier, TUNNEL_MODE replay, derived CONN_LIMIT):
	// neither is a panel copy, and registering them made console
	// saves strip/lock the very settings they derived from.
	for k := range sourced {
		v := strings.TrimSpace(app.envOverrides[k])
		if v == "" || isSelfPublishedEnv(k, v) {
			delete(sourced, k)
		}
	}
	noteEnvironSnapshotKeys(app, sourced)
}

// environKeep is the allowlist that survives the environ rewrite:
// ordinary panel/runtime variables whose names and values read as a
// plain game-server deployment. Everything else -- tunnel knobs,
// tokens, module URLs, operator switches -- leaves the block
// entirely, name and value. KSRT_DUMPABLE/KSRT_STEALTH survive only
// when set to "0": the tunnel module's loader re-reads the rollback
// switch after the core has booted, and an operator who asked for
// the old behaviour has already accepted the name being visible.
var environKeep = map[string]bool{
	"PATH": true, "LANG": true, "LC_ALL": true, "LC_CTYPE": true,
	"TZ": true, "HOME": true, "USER": true, "LOGNAME": true,
	"SHELL": true, "TERM": true, "LS_COLORS": true, "HOSTNAME": true, "PWD": true,
	"PORT": true, "SERVER_PORT": true, "P_SERVER_PORT": true,
	"ALLOCATION_PORT": true, "APP_PORT": true, "WEB_PORT": true,
	"LOW_MEM": true, "NODE_ENV": true,
	"GOMEMLIMIT": true, "GOGC": true, "GOMAXPROCS": true,
	"GOTRACEBACK": true,
}

func environKeepEntry(name, value string) bool {
	if environKeep[name] {
		return true
	}
	if (name == "KSRT_DUMPABLE" || name == "KSRT_STEALTH") &&
		strings.TrimSpace(value) == "0" {
		return true
	}
	return false
}

// scrubEnv rewrites the environment block into an ordinary panel
// list. The old pass only zeroed sensitive VALUES and kept every
// name: TUNNEL_SECRET= with an empty value is still a readable
// confession to anyone who can read the block, and a host
// administrator always could. Now the initial stack block that
// /proc/PID/environ reports is rewritten in place with only the
// allowlisted entries (the rest of the space is NUL padding, which
// environ readers skip), and the libc environ array is synced by
// unsetting every non-allowlisted name so getenv agrees.
//
// Late readers were audited before this landed: the core reads its
// snapshot (taken before the rewrite), tunnelwrap's getenvLive
// reads LOW_MEM/GOMEMLIMIT/GOMAXPROCS (all allowlisted), the
// launcher keeps its own dict, and LINK_FAIL is written after boot
// by setenv so it is not in the initial block. The Go runtime's
// cached copy is untouched, so os.Getenv semantics for internal
// callers do not change; getEnv already treats NUL values as unset
// and resolves from the snapshot.
//
// If the block cannot be located in the stack mapping, fall back
// to the old value wipe rather than leaving secrets in place.
func scrubEnv() {
	if strings.TrimSpace(os.Getenv("KSRT_STEALTH")) == "0" {
		return
	}
	if !rewriteEnvironBlock() {
		// wipe_prefix rewrites entry strings in place; hold the
		// environ write lock so no envFromLibc copy races it.
		libcEnvMu.Lock()
		for _, p := range sensitivePrefixes {
			cp := C.CString(p)
			C.wipe_prefix(cp)
			C.free(unsafe.Pointer(cp))
		}
		libcEnvMu.Unlock()
	}
	syncEnvironArray()
}

func rewriteEnvironBlock() bool {
	raw, err := os.ReadFile("/proc/self/environ")
	if err != nil || len(raw) == 0 {
		return false
	}
	var kept []byte
	seen := map[string]bool{}
	for _, entry := range strings.Split(string(raw), "\x00") {
		eq := strings.IndexByte(entry, '=')
		if eq <= 0 {
			continue
		}
		name, value := entry[:eq], entry[eq+1:]
		if seen[name] || !environKeepEntry(name, value) {
			continue
		}
		seen[name] = true
		kept = append(kept, entry...)
		kept = append(kept, 0)
	}
	if len(kept) > len(raw) {
		return false
	}
	// Fill most of the leftover space with one ordinary long entry.
	// The block is a fixed size the kernel recorded at exec; leaving
	// the tail as thousands of NUL slots is itself a hard tell that
	// the block was rewritten (a fresh environ has no such hole).
	// LS_COLORS is the one variable that is routinely kilobytes long
	// on a panel shell, so the padding wears that name and a value
	// built from the usual extension=colour pairs. A short NUL tail
	// (<64 bytes) remains, which reads as ordinary slack.
	if !seen["LS_COLORS"] {
		if pad := lsColorsEntry(len(raw) - len(kept)); pad != nil {
			kept = append(kept, pad...)
		}
	}
	block := make([]byte, len(raw))
	copy(block, kept)

	start, end, ok := stackRange()
	if !ok {
		return false
	}
	if end-start > 8<<20 {
		end = start + 8<<20
	}
	mem, err := os.OpenFile("/proc/self/mem", os.O_RDWR, 0)
	if err != nil {
		return false
	}
	defer mem.Close()
	buf := make([]byte, end-start)
	if _, err := mem.ReadAt(buf, int64(start)); err != nil {
		return false
	}
	off := bytes.Index(buf, raw)
	if off < 0 {
		return false
	}
	_, err = mem.WriteAt(block, int64(start)+int64(off))
	return err == nil
}

// lsColorsEntry builds an LS_COLORS entry of at most budget bytes
// (including the trailing NUL), or nil when the budget is too small
// to bother. The value cycles the standard dircolors extension list
// with plausible colours; duplicates later in LS_COLORS simply win,
// so a long value is semantically harmless.
func lsColorsEntry(budget int) []byte {
	const prefix = "LS_COLORS=rs=0:di=01;34:ln=01;36:mh=00:pi=40;33:" +
		"so=01;35:do=01;35:bd=40;33;01:cd=40;33;01:or=40;31;01:" +
		"mi=00:su=37;41:sg=30;43:ca=30;41:tw=30;42:ow=34;42:" +
		"st=37;44:ex=01;32:"
	exts := []string{
		"tar", "tgz", "arc", "arj", "taz", "lha", "lz4", "lzh",
		"lzma", "tlz", "txz", "tzo", "t7z", "zip", "z", "dz",
		"gz", "lrz", "lz", "lzo", "xz", "zst", "tzst", "bz2",
		"bz", "tbz", "tbz2", "tz", "deb", "rpm", "jar", "war",
		"ear", "sar", "rar", "alz", "ace", "zoo", "cpio", "7z",
		"rz", "cab", "wim", "swm", "dwm", "esd", "jpg", "jpeg",
		"mjpg", "mjpeg", "gif", "bmp", "pbm", "pgm", "ppm",
		"tga", "xbm", "xpm", "tif", "tiff", "png", "svg",
		"svgz", "mng", "pcx", "mov", "mpg", "mpeg", "m2v",
		"mkv", "webm", "webp", "ogm", "mp4", "m4v", "mp4v",
		"vob", "qt", "nuv", "wmv", "asf", "rm", "rmvb", "flc",
		"avi", "fli", "flv", "gl", "dl", "xcf", "xwd", "yuv",
		"cgm", "emf", "ogv", "ogx", "aac", "au", "flac", "m4a",
		"mid", "midi", "mka", "mp3", "mpc", "ogg", "ra", "wav",
		"oga", "opus", "spx", "xspf", "pdf", "json", "toml",
		"yaml", "yml", "log", "bak", "tmp", "swp", "orig",
	}
	colours := []string{"01;31", "01;35", "01;32", "00;36", "01;33"}
	if budget < len(prefix)+64 {
		return nil
	}
	var b strings.Builder
	b.WriteString(prefix)
	i := 0
	for {
		pair := "*." + exts[i%len(exts)] + "=" + colours[i%len(colours)] + ":"
		if b.Len()+len(pair)+1 > budget-32 {
			break
		}
		b.WriteString(pair)
		i++
	}
	entry := b.String()
	return append([]byte(entry), 0)
}

// syncEnvironArray unsets every non-allowlisted name from the libc
// environ array so getenv(3) tells the same story as the rewritten
// /proc block. Names are collected from every source that might
// hold one: the Go runtime copy, the snapshot, and the known
// config/sensitive tables (a late setenv name is in none of the
// first two reliably).
func syncEnvironArray() {
	names := map[string]bool{}
	for _, kv := range os.Environ() {
		if eq := strings.IndexByte(kv, '='); eq > 0 {
			names[kv[:eq]] = true
		}
	}
	app.mu.RLock()
	for k := range app.envOverrides {
		names[k] = true
	}
	app.mu.RUnlock()
	for _, k := range snapshotLateKeys {
		names[k] = true
	}
	for _, k := range sensitivePrefixes {
		names[k] = true
	}
	// Names are collected above (app.mu released) so the environ
	// write lock is never held while taking app.mu -- snapshotEnv
	// nests app.mu -> libcEnvMu, and the order must not invert.
	libcEnvMu.Lock()
	for name := range names {
		if environKeep[name] {
			continue
		}
		if (name == "KSRT_DUMPABLE" || name == "KSRT_STEALTH") &&
			strings.TrimSpace(os.Getenv(name)) == "0" {
			continue
		}
		cp := C.CString(name)
		C.unset_env(cp)
		C.free(unsafe.Pointer(cp))
	}
	libcEnvMu.Unlock()
}

// scrubArgv blanks every cmdline argument after argv[0] by writing into the
// mapping through /proc/self/mem. Best effort: if the open or the read is
// refused it returns quietly and only argv[0] stays visible.
func scrubArgv() {
	raw, err := os.ReadFile("/proc/self/cmdline")
	if err != nil || len(raw) < 2 {
		return
	}
	parts := bytes.Split(bytes.TrimRight(raw, "\x00"), []byte{0})
	if len(parts) < 2 {
		return
	}

	start, end, ok := stackRange()
	if !ok {
		return
	}
	if end-start > 8<<20 {
		end = start + 8<<20
	}
	if end <= start {
		return
	}

	mem, err := os.OpenFile("/proc/self/mem", os.O_RDWR, 0)
	if err != nil {
		return
	}
	defer mem.Close()

	buf := make([]byte, end-start)
	if _, err := mem.ReadAt(buf, int64(start)); err != nil {
		return
	}

	// Locate argv as one contiguous block: the parts must appear in order,
	// each followed by exactly one NUL. Anything else means the search landed
	// on an unrelated copy of the text, and writing there would corrupt the
	// process instead of hiding it.
	off := -1
	walk := -1
	for i := 0; i+len(parts[0]) <= len(buf); i++ {
		if !bytes.Equal(buf[i:i+len(parts[0])], parts[0]) {
			continue
		}
		cursor := i
		good := true
		for _, part := range parts {
			if cursor+len(part) > len(buf) || !bytes.Equal(buf[cursor:cursor+len(part)], part) {
				good = false
				break
			}
			cursor += len(part)
			if cursor >= len(buf) || buf[cursor] != 0 {
				good = false
				break
			}
			cursor++
		}
		if good {
			off = i
			walk = cursor
			break
		}
	}
	if off < 0 {
		return
	}

	// Keep argv[0] (it must stay equal to the interpreter for the picture to
	// stay coherent) and zero the rest of the block.
	first := off + len(parts[0])
	if first >= walk {
		return
	}
	zero := make([]byte, walk-first)
	_, _ = mem.WriteAt(zero, int64(start)+int64(first))
	_ = parts
}

// stackRange returns the [start,end) of the [stack] mapping.
func stackRange() (uint64, uint64, bool) {
	maps, err := os.ReadFile("/proc/self/maps")
	if err != nil {
		return 0, 0, false
	}
	for _, line := range strings.Split(string(maps), "\n") {
		if !strings.Contains(line, "[stack]") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		rng := strings.SplitN(fields[0], "-", 2)
		if len(rng) != 2 {
			continue
		}
		lo, err1 := strconv.ParseUint(rng[0], 16, 64)
		hi, err2 := strconv.ParseUint(rng[1], 16, 64)
		if err1 != nil || err2 != nil || hi <= lo {
			continue
		}
		return lo, hi, true
	}
	return 0, 0, false
}
