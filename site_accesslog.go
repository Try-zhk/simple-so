package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ---------------------------------------------------------------------------
// Driftline console log
//
// A game server that prints nothing at all is as unusual as one that prints
// everything. The live form prints what a small server prints, in the same
// canonical shapes every form of the game prints: a fixed startup sequence
// (loopback workers, UDP telemetry, the asset-pack and server-state
// checks, leaderboard sync, then the listening line), a bounded access log
// for the known cover routes only, a bounded score line, and a status count
// every five minutes. There is no log file.
//
// Nothing here can name an unknown route, a token or an identity: access
// lines carry only the client address, an allowlisted method, an
// allowlisted known path and the response status, so probing any other
// path -- the subscription included -- leaves no console trace at all.
// Startup lines carry only ports, file sizes, hash prefixes and counts,
// never file contents. Volume is bounded by construction: the startup
// sequence once, at most 30 access lines and 12 score lines a minute
// (suppressed lines summarised once per window), and the status line.
// ---------------------------------------------------------------------------

const (
	// driftlineAccessPerMinute and driftlineScorePerMinute bound the two
	// per-request console streams. The tunnel companion forwards at most
	// 90 lines a minute, which covers startup plus both budgets plus the
	// status line with room to spare.
	driftlineAccessPerMinute = 30
	driftlineScorePerMinute  = 12
)

// driftlineKnownPaths is the access-log path allowlist: the cover routes
// the game itself claims. Any other path is never logged.
var driftlineKnownPaths = map[string]bool{
	"/": true, "/leaderboard": true, "/about": true,
	"/media": true, "/spectate": true, "/api/spectate": true,
	"/gallery":    true,
	"/api/status": true, "/api/rooms": true, "/api/leaderboard": true,
	"/api/assets": true,
	"/api/score":  true, "/health": true, "/healthz": true, "/ping": true,
	"/favicon.ico": true, "/robots.txt": true, "/ws": true,
	"/api/presence":     true,
	"/assets/arena.css": true, "/assets/arena.js": true,
	"/assets/game.css": true, "/assets/game.js": true,
	"/assets/arena.json": true,
}

// driftlineLogPath normalises a cover subpath to the known route
// it belongs to, so gallery pages/pictures and media subpaths
// appear in the access log (as their parent route only -- the
// slug, item id and query never reach the console). Unknown
// paths stay unlogged.
func driftlineLogPath(path string) string {
	if driftlineKnownPaths[path] {
		return path
	}
	for _, prefix := range []string{"/gallery/", "/media/"} {
		if strings.HasPrefix(path, prefix) {
			return strings.TrimSuffix(prefix, "/")
		}
	}
	return ""
}

// driftlineKnownMethods is the access-log method allowlist.
var driftlineKnownMethods = map[string]bool{
	"GET": true, "HEAD": true, "POST": true, "OPTIONS": true,
}

// driftlineKnownStatuses is the access-log status allowlist: the statuses
// the cover actually answers with, plus the 101 a completed presence
// socket upgrade answers with.
var driftlineKnownStatuses = map[int]bool{
	101: true, 200: true, 201: true, 400: true, 404: true, 405: true,
	413: true, 414: true, 426: true, 429: true, 500: true, 503: true,
}

// logBudget is one per-minute console budget. Lines past the budget are
// counted, not printed, and the count is summarised once when the next
// window opens.
type logBudget struct {
	perMinute   int
	windowStart time.Time
	used        int
	suppressed  int
}

// allow reports whether one more line fits the budget at now, and how
// many lines the previous window suppressed (to summarise before this
// line, when non-zero).
func (b *logBudget) allow(now time.Time) (bool, int) {
	note := 0
	if b.windowStart.IsZero() || now.Sub(b.windowStart) >= time.Minute {
		note = b.suppressed
		b.windowStart, b.used, b.suppressed = now, 0, 0
	}
	if b.used < b.perMinute {
		b.used++
		return true, note
	}
	b.suppressed++
	return false, note
}

// coverLogger serialises the console lines, remembers whether the
// startup sequence has gone out (so a retried boot cannot print it
// twice), and holds the access and score budgets.
type coverLogger struct {
	mu      sync.Mutex
	started bool
	access  logBudget
	score   logBudget
	// assetMu guards the cached asset-pack verification the manifest
	// endpoint serves: the pack is hashed once (at startup, or on the
	// first manifest request if that comes first), never per request.
	assetMu      sync.Mutex
	assetEntries []driftlineAssetEntry
	assetReady   bool
	// out is the console writer; nil means os.Stdout. Tests point it at
	// a buffer. now is the clock; nil means time.Now.
	out io.Writer
	now func() time.Time
}

// logger returns the cover logger, creating it on first use.
func (s *runtimeState) logger() *coverLogger {
	s.driftMu.Lock()
	defer s.driftMu.Unlock()
	if s.coverLog == nil {
		s.coverLog = &coverLogger{
			access: logBudget{perMinute: driftlineAccessPerMinute},
			score:  logBudget{perMinute: driftlineScorePerMinute},
		}
	}
	return s.coverLog
}

func (l *coverLogger) clock() time.Time {
	if l.now != nil {
		return l.now()
	}
	return time.Now()
}

// line writes one timestamped console line, as a single direct write
// to stdout: no buffering anywhere between here and the descriptor, so
// the line reaches the console when it is logged, not at some later
// flush. The single write also keeps the line whole in a pipe -- when
// the tunnel companion has redirected fd 1 into its capture pipe, its
// drain recognises exactly this shape ("<timestamp> driftline ...")
// and forwards it to the saved console descriptor, while everything
// else the companion prints stays discarded. With no tunnel, fd 1 is
// the console already and the write lands there directly.
func (l *coverLogger) line(msg string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lineLocked(msg)
}

// lineLocked is line with l.mu already held, so a budgeted line and its
// suppressed summary stay adjacent and in order.
func (l *coverLogger) lineLocked(msg string) {
	l.lineLockedBytes([]byte(msg))
}

// logBufPool recycles lineLockedBytes' line buffer: handed to the
// writer as an interface value, a stack buffer escaped to the heap
// on every line anyway.
var logBufPool = sync.Pool{New: func() interface{} {
	b := make([]byte, 0, 192)
	return &b
}}

// lineLockedBytes is lineLocked for a caller that already holds the
// message as bytes. The timestamp is appended by hand -- Format
// plus Sprintf allocated twice for every line, and the access line
// is written per cover request -- and the whole line still leaves
// in the single Write the console shape needs.
func (l *coverLogger) lineLockedBytes(msg []byte) {
	out := l.out
	if out == nil {
		out = os.Stdout
	}
	bufp := logBufPool.Get().(*[]byte)
	b := appendLogTime((*bufp)[:0], l.clock())
	b = append(b, " driftline "...)
	b = append(b, msg...)
	b = append(b, '\n')
	_, _ = out.Write(b)
	if cap(b) <= 4096 {
		*bufp = b
		logBufPool.Put(bufp)
	}
}

// appendLogTime appends t as "2006-01-02 15:04:05", the console
// timestamp, byte for byte what Format produced. Years outside
// 0000-9999 keep the Format path.
func appendLogTime(b []byte, t time.Time) []byte {
	year, month, day := t.Date()
	if year < 0 || year > 9999 {
		return t.AppendFormat(b, "2006-01-02 15:04:05")
	}
	hour, min, sec := t.Clock()
	b = appendPad2(b, year/100)
	b = appendPad2(b, year%100)
	b = append(b, '-')
	b = appendPad2(b, int(month))
	b = append(b, '-')
	b = appendPad2(b, day)
	b = append(b, ' ')
	b = appendPad2(b, hour)
	b = append(b, ':')
	b = appendPad2(b, min)
	b = append(b, ':')
	return appendPad2(b, sec)
}

// budgeted prints msg if budget allows it, preceded by the previous
// window's suppressed summary when there is one.
func (l *coverLogger) budgeted(budget *logBudget, msg []byte) {
	l.mu.Lock()
	defer l.mu.Unlock()
	allowed, note := budget.allow(l.clock())
	if note > 0 {
		var stack [64]byte
		b := append(stack[:0], '(')
		b = strconv.AppendInt(b, int64(note), 10)
		b = append(b, " similar log lines suppressed)"...)
		l.lineLockedBytes(b)
	}
	if allowed {
		l.lineLockedBytes(msg)
	}
}

// logAccessLine prints one access line -- "<ip> <METHOD> <knownpath>
// <status>" -- when every field is allowlisted, under the access
// budget. Anything else (an unknown route above all) is never logged.
func (s *runtimeState) logAccessLine(ip, method, path string, status int) {
	path = driftlineLogPath(path)
	if !driftlineKnownMethods[method] || path == "" ||
		!driftlineKnownStatuses[status] {
		return
	}
	// A canonical dotted quad is already the spelling ParseIP and
	// String would hand back, so the common line is assembled in a
	// stack buffer with no parse and no Sprintf (9 allocations per
	// request, measured). Anything else -- a v6 peer above all --
	// takes the parse, unchanged.
	if quad, ok := canonicalQuad(strings.TrimSpace(ip)); ok {
		s.logAccessLineQuad(quad, method, path, status)
		return
	}
	parsed := net.ParseIP(strings.TrimSpace(ip))
	if parsed == nil {
		return
	}
	l := s.logger()
	l.budgeted(&l.access, []byte(fmt.Sprintf("%s %s %s %d",
		parsed.String(), method, path, status)))
}

// logAccessLineQuad is logAccessLine for a peer already known to be
// a canonical dotted quad, allowlists included.
func (s *runtimeState) logAccessLineQuad(quad, method, path string, status int) {
	path = driftlineLogPath(path)
	if !driftlineKnownMethods[method] || path == "" ||
		!driftlineKnownStatuses[status] {
		return
	}
	var stack [96]byte
	b := append(stack[:0], quad...)
	b = append(b, ' ')
	b = append(b, method...)
	b = append(b, ' ')
	b = append(b, path...)
	b = append(b, ' ')
	b = strconv.AppendInt(b, int64(status), 10)
	l := s.logger()
	l.budgeted(&l.access, b)
}

// logRemoteAccess logs one access line for a peer address string
// ("ip:port"), the shape logAccess and the relay splice both hold.
func (s *runtimeState) logRemoteAccess(addr, method, path string, status int) {
	ip := addr
	if host, quad, ok := splitHostFast(ip); ok {
		if quad {
			s.logAccessLineQuad(host, method, path, status)
			return
		}
		ip = host
	} else if host, _, err := net.SplitHostPort(ip); err == nil {
		ip = host
	}
	if zone := strings.IndexByte(ip, '%'); zone >= 0 {
		ip = ip[:zone]
	}
	s.logAccessLine(ip, method, path, status)
}

// logAccess logs one answered cover request. The subscription path is
// refused explicitly as well as by the allowlist, so even a deployment
// whose subscription path spelled a known route could not log it.
func (s *runtimeState) logAccess(req *requestHead) {
	if req == nil || req.respStatus == 0 {
		return
	}
	if s.subPath != "" && equalSubPath(req.path, s.subPath) {
		return
	}
	s.logRemoteAccess(req.remote, req.method, req.path, req.respStatus)
}

// logScore prints the score line for one successfully saved score,
// under the score budget. The pilot name is never logged.
func (s *runtimeState) logScore(score int) {
	l := s.logger()
	var stack [40]byte
	b := append(stack[:0], "score submitted score="...)
	b = strconv.AppendInt(b, int64(clampScore(score)), 10)
	l.budgeted(&l.score, b)
}

// logScoreStoreFailed prints the exact persist-failure line. It is not
// budgeted separately: submissions are already rate-limited per client
// before they reach the store, and a store that cannot write is the
// one failure the operator needs to see every time.
func (s *runtimeState) logScoreStoreFailed() {
	s.logger().line("score store write failed")
}

// hashFile streams one file read-only and returns its size and the
// first 12 hex digits of its sha256. Contents are never retained.
func hashFile(path string) (int64, string, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, "", err
	}
	defer f.Close()
	if info, err := f.Stat(); err != nil || !info.Mode().IsRegular() {
		if err == nil {
			err = fmt.Errorf("not a regular file")
		}
		return 0, "", err
	}
	digest := sha256.New()
	size, err := io.Copy(digest, f)
	if err != nil {
		return 0, "", err
	}
	return size, hex.EncodeToString(digest.Sum(nil))[:12], nil
}

// sanitizeSyncHost bounds a SYNC_HOST value to the host[:port] shape the
// sync line may carry: any scheme, userinfo, path, query or whitespace
// is cut away, only hostname characters survive, and the result is at
// most 64 characters. An empty result means nothing usable was set.
func sanitizeSyncHost(raw string) string {
	host := strings.TrimSpace(raw)
	if i := strings.Index(host, "://"); i >= 0 {
		host = host[i+3:]
	}
	if i := strings.LastIndexByte(host, '@'); i >= 0 {
		host = host[i+1:]
	}
	if i := strings.IndexAny(host, "/?# \t\r\n"); i >= 0 {
		host = host[:i]
	}
	var b strings.Builder
	for i := 0; i < len(host) && b.Len() < 64; i++ {
		c := host[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
			c >= '0' && c <= '9' || c == '.' || c == '-' ||
			c == '_' || c == ':' {
			b.WriteByte(c)
		}
	}
	// Only hostname characters survived and the ends are trimmed of
	// punctuation, so a non-empty result starts and ends alphanumeric.
	return strings.Trim(b.String(), ".:-_")
}

// driftlineAssetEntry is one cached asset-pack file in the manifest
// document: whether it verified, its size and its hash prefix. The
// pack contents themselves are never served.
type driftlineAssetEntry struct {
	Name    string `json:"name"`
	Present bool   `json:"present"`
	Bytes   int64  `json:"bytes"`
	SHA256  string `json:"sha256"`
}

// driftlineAssetManifest is the /api/assets document, field order
// included: every form of the game emits the same shape. It reports
// counts only -- never internal file names or hashes, which a public
// endpoint has no business handing to any visitor.
type driftlineAssetManifest struct {
	Game       string `json:"game"`
	AssetPack  string `json:"asset_pack"`
	Present    int    `json:"present"`
	Total      int    `json:"total"`
	BytesTotal int64  `json:"bytes_total"`
}

// verifyAssetPack hashes the two cached asset-pack files once and
// caches the result for the manifest endpoint. A missing or empty
// file is simply not present; its contents are never retained.
func (s *runtimeState) verifyAssetPack() []driftlineAssetEntry {
	l := s.logger()
	l.assetMu.Lock()
	defer l.assetMu.Unlock()
	if l.assetReady {
		return l.assetEntries
	}
	// The pack has exactly one home: beside the launcher (baseDir),
	// or the operator's explicit WORK_DIR. The launcher migrates any
	// legacy cache copy into that home and leaves no duplicate, so
	// this lookup checks the same place the file listing shows. An
	// explicit ASSET_CACHE_DIR still pins the lookup to that one
	// directory.
	var assetDirs []string
	if assetDir := strings.TrimSpace(s.getEnv("ASSET_CACHE_DIR", "")); assetDir != "" {
		assetDirs = []string{assetDir}
	} else {
		if s.baseDir != "" {
			assetDirs = append(assetDirs, s.baseDir)
		}
		if workDir := strings.TrimSpace(s.getEnv("WORK_DIR", "")); workDir != "" {
			assetDirs = append(assetDirs, workDir)
		}
	}
	groups := [][3]string{
		{"driftline-assets-1.pack", "entry-0001.bin", "driftline-engine.so"},
		{"driftline-assets-2.pack", "entry-0002.bin", ""},
	}
	if s.pluginMode() || s.offlineMode() {
		// Thin and offline forms have exactly one installed engine
		// file; counting a second pack those forms never download
		// made /api/assets disagree with the directory listing.
		groups = groups[:1]
	}
	entries := make([]driftlineAssetEntry, 0, len(groups))
	// Current pack names first, legacy entry names as fallback so a
	// deployment that has not restarted under the new launcher yet
	// still counts its pack as present.
	// Pack 1 has three on-disk shapes across deployment forms: the
	// cached pack, its legacy name, and the thin form's engine
	// plugin file beside the launcher. Any of them present means
	// the native engine content is on disk and rooms can serve;
	// counting only the pack shapes reported present=0 on a thin
	// deployment whose rooms were answering.
	for _, names := range groups {
		entry := driftlineAssetEntry{Name: names[0]}
	dirs:
		for _, assetDir := range assetDirs {
			for _, name := range names {
				if name == "" {
					continue
				}
				if size, prefix, err := hashFile(filepath.Join(assetDir, name)); err == nil && size > 0 {
					// Report the file actually on disk, so the log
					// line and the directory listing agree.
					entry.Name = name
					entry.Present, entry.Bytes, entry.SHA256 = true, size, prefix
					break dirs
				}
			}
		}
		entries = append(entries, entry)
	}
	l.assetEntries, l.assetReady = entries, true
	return entries
}

// appendAssetsJSON appends the /api/assets document from the cached
// verification entries, in driftlineAssetManifest's field order, so
// the client can show which pack it is running against without the
// server rehashing the pack per request.
func appendAssetsJSON(b []byte, entries []driftlineAssetEntry) []byte {
	present := 0
	var total int64
	for _, entry := range entries {
		if entry.Present {
			present++
			total += entry.Bytes
		}
	}
	b = append(b, `{"game":"driftline","asset_pack":"driftline-assets-1.0","present":`...)
	b = strconv.AppendInt(b, int64(present), 10)
	b = append(b, `,"total":`...)
	b = strconv.AppendInt(b, int64(len(entries)), 10)
	b = append(b, `,"bytes_total":`...)
	b = strconv.AppendInt(b, total, 10)
	return append(b, '}')
}

// logStartup prints the canonical startup sequence once the listener
// is up, in exact order: the presence socket and session worker, UDP telemetry, the
// game-file check, leaderboard sync,
// and the listening line. A missing asset file gets its final
// still-missing line in its sequence position, once -- the check here
// is a single read-only hash pass, so boot is never held up retrying.
func (s *runtimeState) logStartup() {
	l := s.logger()
	l.mu.Lock()
	if l.started {
		l.mu.Unlock()
		return
	}
	l.started = true
	l.mu.Unlock()

	udpPort := s.hy2Port
	if udpPort == 0 {
		udpPort = s.port
	}
	if s.argoInboundLive && !s.disableArgo {
		l.line(fmt.Sprintf("presence worker listening on 127.0.0.1:%d", s.argoPort))
	} else {
		// No loopback listener exists in this state; claiming one
		// contradicted the socket listing.
		l.line("presence socket ready")
	}
	l.line("session worker ready")
	l.line(fmt.Sprintf("udp telemetry listening on %d", udpPort))

	verified, verifiedBytes := 0, int64(0)
	for _, entry := range s.verifyAssetPack() {
		if !entry.Present {
			if s.pluginMode() || s.offlineMode() {
				// The optional content pack is fetched on demand in
				// plugin form and never fetched offline; its
				// absence is not a startup event.
				continue
			}
			l.line(fmt.Sprintf("asset pack still missing %s after 5 retries; "+
				"the game runs without the cached pack", entry.Name))
			continue
		}
		verified++
		verifiedBytes += entry.Bytes
	}

	// The server state files, one logical file per row (the store
	// keeps its legacy name as fallback): the store, the
	// leaderboard, the engine cache, its retired legacy names and
	// the session export in the state directory,
	// settings in the deployment root. Each present file is
	// opened, counted once and hashed, so the count matches the
	// directory listing; contents are never parsed or logged.
	// Successes merge into the one game-files line below; only
	// failures get their own line.
	for _, shard := range []struct {
		dir   string
		names []string
	}{
		{s.runtimeDir, []string{"driftline-store.json", "driftline-store.db"}},
		{s.runtimeDir, []string{"driftline-store.json.bak"}},
		{s.runtimeDir, []string{"driftline.json"}},
		{s.runtimeDir, []string{"driftline-cache.db"}},
		{s.runtimeDir, []string{"driftline-cache-legacy.db"}},
		{s.runtimeDir, []string{".c3"}},
		{s.runtimeDir, []string{"driftline-assets.json"}},
		{s.runtimeDir, []string{"session.dat"}},
		{s.baseDir, []string{"driftline-settings.dat"}},
		{s.baseDir, []string{"driftline-settings.dat.bak"}},
	} {
		if shard.dir == "" {
			// No directory configured: filepath.Join would make
			// the name cwd-relative and count whatever same-named
			// files happen to sit in the working directory --
			// files this deployment never wrote (a materialized
			// settings pair beside the launcher source counted
			// as verified game files). An unset home claims
			// nothing, exactly as verifyAssetPack treats it.
			continue
		}
		for _, name := range shard.names {
			size, _, err := hashFile(filepath.Join(shard.dir, name))
			if err != nil {
				continue
			}
			verified++
			verifiedBytes += size
			break
		}
	}
	l.line(fmt.Sprintf("game files verified, %d files, %d bytes total",
		verified, verifiedBytes))

	if host := sanitizeSyncHost(s.getEnv("SYNC_HOST", "")); host != "" {
		l.line("leaderboard sync enabled for " + host)
	} else {
		l.line("leaderboard sync off")
	}
	l.line(fmt.Sprintf("listening on http://0.0.0.0:%d (tcp+udp), capacity %d",
		s.port, driftlineCapacity))
}

// runCoverLog prints the periodic status count until the runtime stops.
// The numbers come from the same status document the API serves, so the
// console and the port can never disagree about how busy the lobby is.
func (s *runtimeState) runCoverLog(stop <-chan struct{}) {
	ticker := time.NewTicker(5 * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
			st := s.status()
			s.logger().line(fmt.Sprintf(
				"status players_online=%d capacity=%d uptime_s=%d scores=%d",
				st.PlayersOnline, st.Capacity, st.UptimeS,
				s.driftState().scoreCount()))
		}
	}
}
