package main

// HLS playlist fetch + rewrite. Every URI in the playlist (bare
// lines and URI="..." attributes) is rewritten to a signed segment
// endpoint bound to that exact target URL, so the segment route
// only ever fetches targets a playlist actually named. DRM
// playlists are declared unsupported on the item page path,
// never cracked or faked.
//
// Bounds that keep a hostile or broken upstream playlist from
// becoming an amplifier: the playlist fetch itself takes a stream
// slot (it used to be free, so playlist polling bypassed the cap),
// one global semaphore serialises the rewrite itself across the
// library and public faces (concurrent 1 MiB-in/2 MiB-out rewrites
// were a memory spike a 128 MB instance cannot afford; waiters
// time out honestly with 429 instead of piling up), the rewrite
// caps URI count and output bytes (a 1 MiB playlist of
// two-byte lines used to expand to ~100 MB of signed URLs), child
// signatures never outlive the parent signature that authorised
// them (nested playlists used to mint a fresh 6 h each hop, so an
// entry link renewed itself forever), and segment targets may only
// use port 80/443 or the item's own port (a playlist could
// otherwise aim the fetcher at any public port).
//
// The public fetch routes reuse the same machinery with a
// stricter policy: no library item, ports 80/443 only on the
// first hop, every redirect hop and every rewritten child,
// child links written as path-relative references and signed
// under the pubseg scope over the exact target URL, and a
// child expiry that never outlives the parent signature.

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
	"time"
)

const (
	mediaHLSMaxURIs    = 4096
	mediaHLSMaxRewrite = 2 << 20
	mediaHLSMaxDepth   = 3
	// mediaHLSMaxTarget bounds a signed segment target: the
	// base64 target rides in the request line, which the head
	// parser caps at 8 KiB. Longer targets get a dead local
	// link instead of a signed URL no client can ever send.
	mediaHLSMaxTarget = 5200
)

// mediaHLSRewriteSem is the one global playlist-rewrite slot,
// shared by the library and public faces (and every nested
// playlist either of them hands over): capacity 1, because the
// rewrite is the memory/CPU peak of the whole media face --
// up to 1 MiB in, a string copy, a builder growing to the
// 2 MiB output cap, per-URI signing -- and the stream caps
// alone allowed up to six of those at once (library 4 +
// public 2) on a 128 MB instance. Serialising only the
// rewrite (fetch and body read stay parallel, bounded by the
// stream slots) keeps one peak at a time; a waiter holds just
// its already-read playlist (<=1 MiB) while queued.
var mediaHLSRewriteSem = make(chan struct{}, 1)

// mediaHLSRewriteWait bounds queueing for the rewrite slot.
// Long enough for a queue of honest playlists to drain (one
// rewrite is milliseconds to, pathologically, ~a second),
// short enough that a stuck queue answers 429 with
// Retry-After -- which players retry -- instead of parking a
// stream slot and a connection until some outer timeout
// kills it mid-answer. A var so tests can shrink it.
var mediaHLSRewriteWait = 5 * time.Second

// mediaHLSRewriteAcquire takes the global rewrite slot,
// waiting up to mediaHLSRewriteWait under a context timeout.
// ok=false means the wait timed out: the caller must refuse
// honestly (429), never rewrite anyway and never serve the
// playlist unrewritten. The returned release must be called
// exactly once.
func mediaHLSRewriteAcquire() (release func(), ok bool) {
	ctx, cancel := context.WithTimeout(context.Background(),
		mediaHLSRewriteWait)
	defer cancel()
	select {
	case mediaHLSRewriteSem <- struct{}{}:
		return func() { <-mediaHLSRewriteSem }, true
	case <-ctx.Done():
		return nil, false
	}
}

func (s *runtimeState) mediaHLS(bw *bufio.Writer, req *requestHead, keep bool, rest string) bool {
	// rest: <id>/index.m3u8  or  <id>/r
	parts := strings.SplitN(rest, "/", 2)
	if len(parts) != 2 {
		s.writeError(bw, req, 404, keep)
		return keep
	}
	id, tail := parts[0], parts[1]
	item := s.mediaFind(id)
	if item == nil {
		s.writeError(bw, req, 404, keep)
		return keep
	}
	exp, _ := strconv.ParseInt(queryValue(req.query, "exp"), 10, 64)
	if tail == "index.m3u8" && (req.method == "GET" || req.method == "HEAD") {
		if !s.mediaVerify("hls", id, queryValue(req.query, "sig"), exp) {
			s.writeError(bw, req, 404, keep)
			return keep
		}
		if !s.mediaAcquire() {
			return mediaWrite429(bw, req, keep)
		}
		defer s.mediaRelease()
		return s.mediaHLSPlaylist(bw, req, keep, item, item.URL, 0, exp)
	}
	if tail == "r" && (req.method == "GET" || req.method == "HEAD") {
		raw, err := base64.RawURLEncoding.DecodeString(queryValue(req.query, "u"))
		if err != nil || len(raw) > mediaHLSMaxTarget {
			s.writeError(bw, req, 400, keep)
			return keep
		}
		target := string(raw)
		depth, derr := strconv.Atoi(queryValue(req.query, "d"))
		// Children of a depth-mediaHLSMaxDepth playlist carry
		// d=max+1 and are segments, not playlists: rejecting
		// them was an off-by-one that dead-linked the deepest
		// legal nesting. Playlist handoff below still caps
		// playlist depth at mediaHLSMaxDepth.
		if derr != nil || depth < 0 || depth > mediaHLSMaxDepth+1 {
			s.writeError(bw, req, 404, keep)
			return keep
		}
		// Depth is signed (below): resetting d=0 by hand must not
		// reopen the nesting budget.
		if !s.mediaVerify("segd", id+"|"+target+"|"+strconv.Itoa(depth),
			queryValue(req.query, "sig"), exp) {
			s.writeError(bw, req, 404, keep)
			return keep
		}
		return s.mediaHLSSegment(bw, req, keep, item, target, depth, exp)
	}
	s.writeError(bw, req, 404, keep)
	return keep
}

// mediaHLSFetch carries what differs between the library-item
// HLS routes and the public fetch routes. item is nil for
// public fetches; id is the stats/rewrite identity ("" for
// public, so public traffic lands in the same ledger without
// naming a library item).
type mediaHLSFetch struct {
	item   *mediaItem
	id     string
	public bool
}

func mediaHLSItemFetch(item *mediaItem) mediaHLSFetch {
	return mediaHLSFetch{item: item, id: item.ID}
}

// mediaPublicTargetOK is the entry shape gate for public
// fetches: http(s) only, no credentials or fragment, a public
// host spelling, and port 80/443 only. The fetch gate repeats
// every check (and resolves the host) on the first hop and
// every redirect hop; this early gate just keeps a malformed
// or off-policy target from taking a stream slot.
func mediaPublicTargetOK(target string) bool {
	u, err := url.Parse(target)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") ||
		u.User != nil || u.Fragment != "" || u.Hostname() == "" {
		return false
	}
	host := strings.ToLower(u.Hostname())
	if mediaHostStaticBlocked(host) {
		return false
	}
	if ip := net.ParseIP(host); ip != nil && mediaIPBlocked(ip) {
		return false
	}
	port := 443
	if u.Scheme == "http" {
		port = 80
	}
	if p := u.Port(); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil {
			return false
		}
		port = n
	}
	return port == 80 || port == 443
}

// mediaPublicHLSPlaylist serves one public playlist fetch:
// the /media/fetch/hls route has already verified the
// caller's signature over target with expiry exp, and
// holds one slot of the public budget for the call: public
// fetches never take a library stream slot, so neither side
// can starve the other. This function re-checks method,
// expiry and target shape, fetches under the strict 80/443
// policy, and rewrites every
// child URI to a path-relative seg reference signed under
// the pubseg scope over the exact child target, expiring no
// later than exp. Relative references resolve against the
// playlist URL itself, so the same rewritten playlist plays
// from any host name the route is reached under, and a
// nested playlist served from the seg route resolves its
// own children back to that same seg route.
func (s *runtimeState) mediaPublicHLSPlaylist(bw *bufio.Writer,
	req *requestHead, keep bool, target string, exp int64) bool {
	if (req.method != "GET" && req.method != "HEAD") ||
		exp < time.Now().Unix() || !mediaPublicTargetOK(target) {
		s.writeError(bw, req, 404, keep)
		return keep
	}
	return s.mediaHLSPlaylistMode(bw, req, keep,
		mediaHLSFetch{public: true}, target, 0, exp, 0)
}

// mediaPublicHLSSegment serves one public segment fetch:
// the /media/fetch/seg route has already verified the
// pubseg signature over target with expiry exp (the
// signature minted by the playlist rewrite above) and
// holds one slot of the public budget for the call, as
// with the playlist entry above. A target
// that turns out to be a nested playlist is rewritten the
// same way, children still bound to exp. The d parameter is
// only a nesting budget for honest players: the signature
// binds target and exp, so resetting d can only re-walk
// playlists already reachable from this signed target
// inside its expiry, under the same port, slot and size
// caps.
func (s *runtimeState) mediaPublicHLSSegment(bw *bufio.Writer,
	req *requestHead, keep bool, target string, exp int64) bool {
	if (req.method != "GET" && req.method != "HEAD") ||
		exp < time.Now().Unix() || len(target) > mediaHLSMaxTarget ||
		!mediaPublicTargetOK(target) {
		s.writeError(bw, req, 404, keep)
		return keep
	}
	depth := 0
	if d := queryValue(req.query, "d"); d != "" {
		n, err := strconv.Atoi(d)
		if err != nil || n < 0 || n > mediaHLSMaxDepth+1 {
			s.writeError(bw, req, 404, keep)
			return keep
		}
		depth = n
	}
	return s.mediaHLSSegmentMode(bw, req, keep,
		mediaHLSFetch{public: true}, target, depth, exp)
}

// mediaItemPort is the explicit (or scheme-default) port of the
// operator-added item URL: the one non-standard port its playlists
// and segments may use.
func mediaItemPort(item *mediaItem) int {
	u, err := url.Parse(item.URL)
	if err != nil {
		return 0
	}
	if p := u.Port(); p != "" {
		n, _ := strconv.Atoi(p)
		return n
	}
	if u.Scheme == "http" {
		return 80
	}
	return 443
}

// mediaHLSRewrite rewrites with a fresh 6 h child expiry. The
// playlist path uses mediaHLSRewriteExp so children never outlive
// the parent signature. Returns "" when the rewrite would exceed
// the URI/output caps; the caller answers 502 rather than serving
// a truncated playlist a player would misread as complete.
func (s *runtimeState) mediaHLSRewrite(playlist, base, id string, depth int) string {
	out, _ := s.mediaHLSRewriteExp(playlist, base, id, depth,
		time.Now().Add(6*time.Hour).Unix())
	return out
}

func (s *runtimeState) mediaHLSRewriteExp(playlist, base, id string,
	depth int, parentExp int64) (string, bool) {
	return s.mediaHLSRewriteMode(playlist, base, depth, parentExp,
		mediaHLSFetch{id: id})
}

// mediaHLSRewriteMode is the shared rewrite. Public mode
// differs in exactly three places: child targets may only
// use port 80/443 (never the playlist's own port), the child
// link is the path-relative seg reference, and its signature
// is the pubseg scope over the exact target URL. Expiry,
// caps, dead-linking and tag scrubbing are identical, so a
// public playlist can leak no more than a library one.
func (s *runtimeState) mediaHLSRewriteMode(playlist, base string,
	depth int, parentExp int64, f mediaHLSFetch) (string, bool) {
	if depth > mediaHLSMaxDepth {
		return "", false
	}
	baseURL, err := url.Parse(base)
	if err != nil {
		return "", false
	}
	exp := time.Now().Add(6 * time.Hour).Unix()
	if parentExp > 0 && parentExp < exp {
		exp = parentExp
	}
	uris := 0
	dead := "/media/hls/" + f.id + "/r?u=&sig=&exp=0&d=0"
	if f.public {
		dead = "seg?u=&sig=&exp=0&d=0"
	}
	rewrite := func(uri string) (string, bool) {
		trimmed := strings.TrimSpace(uri)
		// Inline keys (EXT-X-KEY URI="data:...;base64,...")
		// are part of the playlist, not a fetch target;
		// leave a well-formed base64 data URI
		// byte-identical. Any other data: shape
		// (data:text/plain,https://secret/...) is an
		// unsigned URL smuggled past the rewrite in a
		// bare line or attribute: dead-link it.
		if strings.HasPrefix(strings.ToLower(trimmed), "data:") {
			if mediaDataURIIsInlineKey(trimmed) {
				return uri, true
			}
			return dead, true
		}
		// Empty, query-only, fragment-only and LL-HLS variable
		// references resolve against the base itself: signing
		// them put the upstream playlist URL (query token
		// included) into u= for whoever holds the playlist.
		// They are dead links, never the base.
		if trimmed == "" || strings.HasPrefix(trimmed, "?") ||
			strings.HasPrefix(trimmed, "#") ||
			strings.Contains(trimmed, "{$") {
			return dead, true
		}
		abs, err := baseURL.Parse(trimmed)
		if err == nil {
			// A fragment is client-side only; signing it made
			// every such segment dead on arrival, because the
			// fetcher rejects fragment targets outright.
			abs.Fragment = ""
			abs.RawFragment = ""
		}
		uris++
		if uris > mediaHLSMaxURIs {
			return "", false
		}
		if err != nil || (abs.Scheme != "http" && abs.Scheme != "https") ||
			len(abs.String()) > mediaHLSMaxTarget ||
			!mediaRewriteTargetOKMode(abs, baseURL, f.public) {
			// Never sign a non-http(s) or unsendably long target,
			// and never leak the original URI either: point the
			// player at a dead local path instead.
			return dead, true
		}
		if mediaIsSelfReference(abs, baseURL) {
			// Self-reference (".", the playlist's own name
			// with its token, in any spelling): same base
			// leak as empty URI.
			return dead, true
		}
		target := abs.String()
		if f.public {
			// Path-relative on purpose: resolved against
			// the playlist URL, it lands on the sibling
			// seg route from both the playlist route and
			// a nested playlist served by the seg route,
			// under any host name. The link alphabet
			// (base64url, digits, ?&=) carries no dot,
			// slash or colon, so the tag scrubber below
			// cannot mistake it for an upstream address.
			sig := s.mediaSign("pubseg",
				mediaPubSegSubject(target, depth+1), exp)
			return "seg?u=" +
				base64.RawURLEncoding.EncodeToString([]byte(target)) +
				"&sig=" + sig + "&exp=" + strconv.FormatInt(exp, 10) +
				"&d=" + strconv.Itoa(depth+1), true
		}
		sig := s.mediaSign("segd",
			f.id+"|"+target+"|"+strconv.Itoa(depth+1), exp)
		return "/media/hls/" + f.id + "/r?u=" +
			base64.RawURLEncoding.EncodeToString([]byte(target)) +
			"&sig=" + sig + "&exp=" + strconv.FormatInt(exp, 10) +
			"&d=" + strconv.Itoa(depth+1), true
	}
	// Builder throughout: rebuilding the line string per URI
	// attribute was O(n^2) on a long tag line (104 KiB single
	// line took seconds of CPU -- a playlist-shaped DoS).
	var out strings.Builder
	out.Grow(len(playlist) + 1024)
	for _, line := range strings.Split(playlist, "\n") {
		trim := strings.TrimSpace(line)
		switch {
		case trim == "":
			out.WriteString(line)
		case strings.HasPrefix(strings.ToUpper(trim),
			"#EXT-X-DEFINE"):
			// Variable definitions carry an upstream base
			// (VALUE="https://secret-cdn/...") verbatim and
			// this rewriter does not substitute {$var}
			// references (they dead-link in rewrite above):
			// drop the definition rather than leak it.
			// Declared unsupported, like DRM.
			continue
		case strings.HasPrefix(trim, "#"):
			var tag strings.Builder
			if !mediaHLSRewriteTag(&tag, line, rewrite) {
				return "", false
			}
			// URLs outside URI attributes -- comments,
			// EXTINF titles, NAME=/VALUE= attributes --
			// used to pass through verbatim: an upstream
			// that writes a segment URL in any non-URI
			// position bypassed the whole rewrite.
			out.WriteString(mediaScrubTagURLs(tag.String()))
		default:
			rw, ok := rewrite(trim)
			if !ok {
				return "", false
			}
			out.WriteString(rw)
		}
		out.WriteByte('\n')
		if out.Len() > mediaHLSMaxRewrite {
			return "", false
		}
	}
	return strings.TrimSuffix(out.String(), "\n"), true
}

// mediaDataURIIsInlineKey reports whether a data: URI is
// the inline-key shape: a ;base64 header and a base64
// payload, nothing a holder can read as an address.
func mediaDataURIIsInlineKey(uri string) bool {
	rest := uri[len("data:"):]
	head, payload, ok := strings.Cut(rest, ",")
	if !ok || payload == "" {
		return false
	}
	if !strings.HasSuffix(strings.ToLower(
		strings.TrimSpace(head)), ";base64") {
		return false
	}
	for _, c := range payload {
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' ||
			c >= '0' && c <= '9' || c == '+' || c == '/' ||
			c == '-' || c == '_' || c == '=' ||
			c == ' ' || c == '\t') {
			return false
		}
	}
	return true
}

// mediaCanonicalHost normalises a URL host for
// comparison: lower-case, trailing dot stripped, IP
// literals in canonical form. ORIGIN.example and
// origin.example. are one host spelled two ways, and
// the self-reference check used to sign one of them
// into u= with the base token attached.
func mediaCanonicalHost(u *url.URL) string {
	host := strings.ToLower(u.Hostname())
	host = strings.TrimSuffix(host, ".")
	if ip := net.ParseIP(host); ip != nil {
		host = ip.String()
	}
	return host
}

// mediaIsSelfReference reports whether abs names the
// playlist base itself, in any spelling. Scheme, port
// and query are ignored: an http spelling, an explicit
// :443, or a query variant of the base path on the base
// host still carries the base address (and usually its
// token), and a segment that resolves to the playlist's
// own path is the playlist, never a segment.
func mediaIsSelfReference(abs, baseURL *url.URL) bool {
	return mediaCanonicalHost(abs) ==
		mediaCanonicalHost(baseURL) &&
		path.Clean("/"+abs.Path) ==
			path.Clean("/"+baseURL.Path)
}

// mediaScrubTagURLs removes URL literals from a rewritten
// tag/comment line in ONE pass. URI attributes have already
// been replaced with local signed paths, so any remaining
// address literal is a non-URI position (comment, title,
// NAME, VALUE) leaking an upstream address unsigned. The
// old shape deleted one URL then rescanned and rebuilt
// the whole line: a 160 KiB tag line of short URLs took
// ~48 s of CPU (playlist-shaped DoS, no cancellation).
// Shapes removed: http(s):// in plain, backslash-escaped
// and percent-encoded spellings; protocol-relative
// //host after any delimiter (paren/tab/semicolon forms
// used to pass); bare host/path and bare absolute-path
// tokens. Declared取舍: a title that literally writes a
// host/path or /path/path is mangled -- shape damage
// beats an unsigned upstream address. The rewritten
// local /media/hls/ paths are exempt; the public seg
// references need no exemption, as their alphabet carries
// no dot, slash or colon for the shapes below to match.
func mediaScrubTagURLs(line string) string {
	var out strings.Builder
	out.Grow(len(line))
	for i := 0; i < len(line); {
		if end, ok := mediaScrubTokenAt(line, i); ok {
			i = end
			continue
		}
		out.WriteByte(line[i])
		i++
	}
	return out.String()
}

func mediaScrubTokenEnd(line string, i int) int {
	for i < len(line) {
		switch line[i] {
		case ' ', '\t', '"', '\'', '\r', '<', '>':
			return i
		}
		i++
	}
	return i
}

func mediaScrubBoundary(line string, i int) bool {
	if i == 0 {
		return true
	}
	switch line[i-1] {
	case ' ', '\t', '"', '\'', '=', ',', '(', '[', '{',
		';', ':', '#', '<':
		return true
	}
	return false
}

func mediaScrubHasPrefixFold(s, prefix string) bool {
	return len(s) >= len(prefix) &&
		strings.EqualFold(s[:len(prefix)], prefix)
}

func mediaScrubTokenAt(line string, i int) (int, bool) {
	rest := line[i:]
	// Scheme literals, plain/escaped/encoded. No boundary
	// requirement: NAME=xhttps://... still leaks.
	for _, scheme := range []string{"https", "http"} {
		if !mediaScrubHasPrefixFold(rest, scheme) {
			continue
		}
		tail := rest[len(scheme):]
		for _, sep := range []string{
			"://", `:\/\/`, `:\\/\\/`, ":%2f%2f",
			"%3a%2f%2f", "%3a//", `%3a\/\/`,
		} {
			if mediaScrubHasPrefixFold(tail, sep) {
				return mediaScrubTokenEnd(line, i), true
			}
		}
	}
	if !mediaScrubBoundary(line, i) {
		return 0, false
	}
	// Protocol-relative literals.
	for _, sep := range []string{"//", `\/\/`, `\\/\\/`, "%2f%2f"} {
		if mediaScrubHasPrefixFold(rest, sep) {
			after := i + len(sep)
			if after < len(line) && mediaScrubHostChar(line[after]) {
				return mediaScrubTokenEnd(line, i), true
			}
			return 0, false
		}
	}
	// Bare absolute path (/v/TOKEN/seg.ts in a comment).
	if line[i] == '/' && i+1 < len(line) &&
		mediaScrubHostChar(line[i+1]) &&
		!strings.HasPrefix(rest, "/media/hls/") {
		end := mediaScrubTokenEnd(line, i)
		if strings.Contains(line[i+1:end], "/") {
			return end, true
		}
		return 0, false
	}
	// Bare host/path (secret-cdn.example/seg.ts).
	if end, ok := mediaScrubBareHost(line, i); ok {
		return end, true
	}
	return 0, false
}

func mediaScrubHostChar(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
		c >= '0' && c <= '9'
}

// mediaScrubBareHost recognises host/path at i: dotted
// labels with an alphabetic TLD (or a dotted quad),
// optional :port, then a slash. A host alone (no path)
// is scrubbed only in attribute-value position (after
// a quote or =), where it is an address, not prose.
func mediaScrubBareHost(line string, i int) (int, bool) {
	j := i
	labels := 0
	lastLabelStart := i
	for j < len(line) {
		start := j
		for j < len(line) && (mediaScrubHostChar(line[j]) ||
			line[j] == '-') {
			j++
		}
		if j == start {
			return 0, false
		}
		labels++
		lastLabelStart = start
		if j < len(line) && line[j] == '.' &&
			j+1 < len(line) && mediaScrubHostChar(line[j+1]) {
			j++
			continue
		}
		break
	}
	if labels < 2 {
		return 0, false
	}
	tld := line[lastLabelStart:j]
	alpha, numeric := true, true
	for k := 0; k < len(tld); k++ {
		if !(tld[k] >= 'a' && tld[k] <= 'z' ||
			tld[k] >= 'A' && tld[k] <= 'Z') {
			alpha = false
		}
		if !(tld[k] >= '0' && tld[k] <= '9') {
			numeric = false
		}
	}
	if !(alpha && len(tld) >= 2 || numeric && labels == 4) {
		return 0, false
	}
	k := j
	if k < len(line) && line[k] == ':' {
		m := k + 1
		for m < len(line) && line[m] >= '0' && line[m] <= '9' {
			m++
		}
		if m > k+1 {
			k = m
		}
	}
	if k < len(line) && line[k] == '/' {
		return mediaScrubTokenEnd(line, i), true
	}
	if i > 0 && (line[i-1] == '"' || line[i-1] == '\'' ||
		line[i-1] == '=') {
		return mediaScrubTokenEnd(line, i), true
	}
	return 0, false
}

// mediaHostStaticBlocked reports host spellings that name a
// non-public target without DNS: localhost/.local/.internal
// (trailing dot included), wildcard-DNS services that embed
// an address (nip.io/sslip.io/xip.io), zone-scoped literals,
// and non-canonical IP spellings (pure-number, hex, octal or
// short forms a resolver may still parse as an address).
// Shared by the rewrite gate (never sign them into u=) and
// the fetch gate (never dial them).
func mediaHostStaticBlocked(host string) bool {
	host = strings.ToLower(strings.TrimSpace(host))
	host = strings.TrimSuffix(host, ".")
	if host == "" || strings.Contains(host, "%") {
		return true
	}
	for _, suf := range []string{".localhost", ".local",
		".internal", ".nip.io", ".sslip.io", ".xip.io",
		".lvh.me", ".localtest.me", ".vcap.me"} {
		if strings.HasSuffix(host, suf) {
			return true
		}
	}
	// Wildcard-DNS names that resolve to loopback and
	// cloud metadata names: the fetch-time DNS answer
	// gate would refuse them anyway, but signing them
	// into u= leaked the topology first.
	switch host {
	case "localhost", "lvh.me", "localtest.me", "vcap.me",
		"metadata.goog", "metadata.google.internal",
		"instance-data":
		return true
	}
	if net.ParseIP(host) != nil {
		return false // canonical literal: IP gate decides
	}
	// Non-canonical numeric forms: 2130706433, 0x7f000001,
	// 0177.0.0.1, 127.1 -- all-numeric labels (hex allowed
	// with a 0x prefix) are an address spelling, never a
	// hostname a playlist legitimately names.
	numeric := true
	for _, label := range strings.Split(host, ".") {
		if label == "" {
			numeric = false
			break
		}
		l := strings.TrimPrefix(label, "0x")
		if l == "" {
			numeric = false
			break
		}
		for _, c := range l {
			if !(c >= '0' && c <= '9' ||
				c >= 'a' && c <= 'f') {
				numeric = false
				break
			}
		}
		if !numeric {
			break
		}
		// A label with hex letters but no 0x is a name.
		if !strings.HasPrefix(label, "0x") {
			for _, c := range label {
				if c >= 'a' && c <= 'f' {
					numeric = false
				}
			}
		}
	}
	return numeric
}

// mediaRewriteTargetOK is the static half of the fetch gate,
// applied before signing: the fetch would reject userinfo,
// non-public IP literals and off-policy ports, but signing
// them first put the upstream credentials and internal
// topology into the u= parameter (plain base64) for whoever
// holds the playlist -- exactly what rewriting exists to
// withhold. Ports allowed: 80/443 or the playlist's own port
// (the item port its segments were already fetched under).
// Hostnames are not resolved here; the fetch gate resolves
// and rejects non-public answers at fetch time.
func mediaRewriteTargetOK(abs, baseURL *url.URL) bool {
	return mediaRewriteTargetOKMode(abs, baseURL, false)
}

// mediaRewriteTargetOKMode with public=true drops the
// playlist-base-port allowance: public children may only
// use port 80/443, whatever port the playlist itself used.
// Public mode also dead-links an http child of an https
// playlist base: signing it would make the segment fetch
// downgrade a link the visitor pasted as https (the fetch
// gate refuses downgrade redirects, but a signed http
// target is no redirect). Relative and protocol-relative
// children inherit the base scheme and are unaffected.
func mediaRewriteTargetOKMode(abs, baseURL *url.URL, public bool) bool {
	if abs.User != nil || abs.Hostname() == "" {
		return false
	}
	if public && baseURL.Scheme == "https" && abs.Scheme == "http" {
		return false
	}
	host := strings.ToLower(abs.Hostname())
	if mediaHostStaticBlocked(host) {
		return false
	}
	if ip := net.ParseIP(host); ip != nil && mediaIPBlocked(ip) {
		return false
	}
	port := 443
	if abs.Scheme == "http" {
		port = 80
	}
	if p := abs.Port(); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 {
			return false
		}
		port = n
	}
	if mediaBlockedPorts[port] {
		return false
	}
	if port == 80 || port == 443 {
		return true
	}
	if public {
		return false
	}
	basePort := 443
	if baseURL.Scheme == "http" {
		basePort = 80
	}
	if p := baseURL.Port(); p != "" {
		if n, err := strconv.Atoi(p); err == nil {
			basePort = n
		}
	}
	return port == basePort
}

// mediaHLSRewriteTag rewrites every URI attribute on one tag
// line, including the non-canonical spellings real playlists
// carry -- URI='...', uri="...", URI = "...", URI=unquoted --
// each of which used to pass through untouched and leak the
// upstream URL to the player. Quoted values of other attributes
// are skipped so a URI= inside e.g. a NAME never rewrites.
func mediaHLSRewriteTag(out *strings.Builder, line string,
	rewrite func(string) (string, bool)) bool {
	i := 0
	for i < len(line) {
		c := line[i]
		if c == '"' || c == '\'' {
			// Skip a quoted span only when it is an attribute
			// value (quote right after '='). A stray apostrophe
			// (NAME=Director's,URI=...) used to open a "quoted
			// span" that swallowed the rest of the line, URI
			// included, and leaked it verbatim; an unterminated
			// value likewise falls through to the scanner so a
			// later URI= is still rewritten (fail-safe: mangling
			// a broken attribute beats leaking the upstream).
			prev := i - 1
			for prev >= 0 && (line[prev] == ' ' || line[prev] == '\t') {
				prev--
			}
			if prev >= 0 && line[prev] == '=' {
				if j := strings.IndexByte(line[i+1:], c); j >= 0 {
					out.WriteString(line[i : i+j+2])
					i += j + 2
					continue
				}
			}
		}
		if (c == 'U' || c == 'u') && i+3 <= len(line) &&
			strings.EqualFold(line[i:i+3], "URI") &&
			(i == 0 || line[i-1] == ':' || line[i-1] == ',' ||
				line[i-1] == '-' || line[i-1] == ';' ||
				line[i-1] == ' ' || line[i-1] == '\t') {
			j := i + 3
			for j < len(line) && (line[j] == ' ' || line[j] == '\t') {
				j++
			}
			if j < len(line) && line[j] == '=' {
				j++
				for j < len(line) && (line[j] == ' ' || line[j] == '\t') {
					j++
				}
				var value string
				var end int
				if j < len(line) && (line[j] == '"' || line[j] == '\'') {
					q := line[j]
					k := strings.IndexByte(line[j+1:], q)
					if k < 0 {
						// Unterminated: dead-link the rest of
						// the line rather than leaking it.
						rw, ok := rewrite(line[j+1:])
						if !ok {
							return false
						}
						out.WriteString(`URI="` + rw + `"`)
						return true
					}
					value, end = line[j+1:j+1+k], j+1+k+1
				} else {
					k := j
					for k < len(line) && line[k] != ',' && line[k] != ' ' &&
						line[k] != '\t' && line[k] != '\r' {
						k++
					}
					value, end = line[j:k], k
				}
				rw, ok := rewrite(value)
				if !ok {
					return false
				}
				out.WriteString(`URI="` + rw + `"`)
				i = end
				continue
			}
		}
		out.WriteByte(c)
		i++
	}
	return true
}

// mediaHLSIsPlaylist recognises a nested playlist by content
// type, final URL path (query-proof) or body sniff.
func mediaHLSIsPlaylist(ct, final string, prefix []byte) bool {
	if strings.Contains(strings.ToLower(ct), "mpegurl") {
		return true
	}
	finalPath := final
	if fu, ferr := url.Parse(final); ferr == nil {
		finalPath = fu.Path
	}
	if strings.HasSuffix(strings.ToLower(finalPath), ".m3u8") {
		return true
	}
	return mediaPrefixHasPlaylist(prefix)
}

// mediaSniffMaxPrefix bounds the head scan for a playlist
// marker. 512 bytes was bypassable with blank/comment padding
// before #EXTM3U; scanning line starts up to 64 KiB covers
// padding a tolerant player would skip, with a declared cap.
const mediaSniffMaxPrefix = 64 << 10

// mediaSniffIdle / mediaSniffTotal bound a slow-drip upstream
// during the sniff: it holds a stream slot, so silence (or an
// endless trickle) cancels the fetch instead of parking it.
var (
	mediaSniffIdle  = 10 * time.Second
	mediaSniffTotal = 30 * time.Second
)

// mediaPrefixHasPlaylist reports whether any line in prefix
// starts (after BOM/whitespace) with #EXTM3U.
func mediaPrefixHasPlaylist(prefix []byte) bool {
	rest := bytes.TrimPrefix(prefix, []byte("\xef\xbb\xbf"))
	for len(rest) > 0 {
		line := rest
		if i := bytes.IndexByte(rest, '\n'); i >= 0 {
			line, rest = rest[:i], rest[i+1:]
		} else {
			rest = nil
		}
		if bytes.HasPrefix(bytes.TrimSpace(line), []byte("#EXTM3U")) {
			return true
		}
	}
	return false
}

// mediaSniffBinaryWindow is the minimum head scan before
// a NUL byte may release a body as binary: the old
// any-NUL early exit made the verdict depend on upstream
// chunking (a 1-byte NUL first chunk released the body
// before a playlist marker in the next chunk was seen).
// A marker after this window sits behind at least 4 KiB
// of binary garbage -- not a playlist any player parses
// -- the same declared-cap philosophy as the 64 KiB
// text scan. Low-bitrate binary starts wait for 4 KiB,
// not the full window.
const mediaSniffBinaryWindow = 4 << 10

// mediaSniffScanner is the incremental #EXTM3U line-start
// detector: each byte is examined once, however the
// upstream chunks it (rescanning the whole prefix per
// read was quadratic under 1-byte trickle).
type mediaSniffScanner struct {
	// state: 0 line start (skipping BOM/space), 1 matching
	// the marker, 2 inside a decided line.
	state int
	match int // marker bytes matched so far
	bom   int // BOM bytes matched at stream start, -1 done
}

func (sc *mediaSniffScanner) feed(chunk []byte) bool {
	const marker = "#EXTM3U"
	for _, c := range chunk {
		if sc.bom >= 0 {
			if c == []byte{0xef, 0xbb, 0xbf}[sc.bom] {
				sc.bom++
				if sc.bom == 3 {
					sc.bom = -1
				}
				continue
			}
			sc.bom = -1
			// fall through: c is real content
		}
		switch sc.state {
		case 0: // line start
			switch c {
			case ' ', '\t', '\r', '\v', '\f':
				// still line start (TrimSpace口径)
			case '\n':
				// empty line, still line start
			case '#':
				sc.state, sc.match = 1, 1
			default:
				sc.state = 2
			}
		case 1: // matching marker
			if c == marker[sc.match] {
				sc.match++
				if sc.match == len(marker) {
					return true
				}
			} else if c == '\n' {
				sc.state = 0
			} else {
				sc.state = 2
			}
		default: // decided line: skip to newline
			if c == '\n' {
				sc.state = 0
			}
		}
	}
	return false
}

// mediaReadSniffPrefix reads up to mediaSniffMaxPrefix bytes,
// stopping early once a playlist marker is seen, a binary
// body has filled the decision window, or the body ends.
// The returned prefix must be replayed to the client when
// the body is not a playlist. cancel (may be nil) is the fetch
// context's cancel, fired by the idle/total watchdog.
func mediaReadSniffPrefix(body io.Reader,
	cancel context.CancelFunc) ([]byte, bool, error) {
	var prefix []byte
	var idle, total *time.Timer
	if cancel != nil {
		idle = time.AfterFunc(mediaSniffIdle, cancel)
		defer idle.Stop()
		total = time.AfterFunc(mediaSniffTotal, cancel)
		defer total.Stop()
	}
	buf := make([]byte, 8<<10)
	var scanner mediaSniffScanner
	sawNUL := false
	for len(prefix) < mediaSniffMaxPrefix {
		want := buf
		if rem := mediaSniffMaxPrefix - len(prefix); rem < len(want) {
			want = want[:rem]
		}
		n, err := body.Read(want)
		if n > 0 {
			if idle != nil {
				idle.Reset(mediaSniffIdle)
			}
			chunk := want[:n]
			prefix = append(prefix, chunk...)
			if scanner.feed(chunk) {
				return prefix, true, nil
			}
			if !sawNUL && bytes.IndexByte(chunk, 0) >= 0 {
				sawNUL = true
			}
			if sawNUL && len(prefix) >= mediaSniffBinaryWindow {
				// Binary body, decision window scanned
				// with no marker: release. Waiting for
				// the full 64 KiB delayed low-bitrate
				// audio starts by seconds (and 502'd
				// streams too slow to fill the window
				// inside the sniff total). The verdict
				// depends only on the bytes, never on
				// how they were chunked.
				return prefix, false, nil
			}
		}
		if err != nil {
			if err == io.EOF {
				break
			}
			// Idle/total watchdog or upstream reset: the
			// caller answers 502 instead of streaming a
			// truncated body under a 200 header.
			return prefix, mediaPrefixHasPlaylist(prefix), err
		}
	}
	return prefix, mediaPrefixHasPlaylist(prefix), nil
}

// mediaReadAllIdle reads up to limit+1 bytes with idle and
// total watchdogs, for playlist handoff reads whose fetch
// context may be a 30-minute segment or 6-hour prog context.
// Idle alone let a 1-byte-per-14s drip hold a stream slot for
// the whole context (two such playlists blocked both slots); the
// total cap matches the sniff budget.
var (
	mediaPlaylistIdle  = 15 * time.Second
	mediaPlaylistTotal = 30 * time.Second
)

func mediaReadAllIdle(body io.Reader, limit int64,
	cancel context.CancelFunc) ([]byte, error) {
	var out []byte
	var idle *time.Timer
	if cancel != nil {
		idle = time.AfterFunc(mediaPlaylistIdle, cancel)
		defer idle.Stop()
		total := time.AfterFunc(mediaPlaylistTotal, cancel)
		defer total.Stop()
	}
	buf := make([]byte, 16<<10)
	for int64(len(out)) <= limit {
		n, err := body.Read(buf)
		if n > 0 {
			if idle != nil {
				idle.Reset(mediaPlaylistIdle)
			}
			out = append(out, buf[:n]...)
		}
		if err != nil {
			if err == io.EOF {
				return out, nil
			}
			return out, err
		}
	}
	return out, nil
}

// mediaHLSDowngrade reports an https item aiming at an http
// target: following it would send the operator Referer and the
// segment request in cleartext.
func mediaHLSDowngrade(item *mediaItem, target string) bool {
	iu, ierr := url.Parse(item.URL)
	tu, terr := url.Parse(target)
	return ierr == nil && terr == nil &&
		iu.Scheme == "https" && tu.Scheme == "http"
}

// mediaHLSPlaylist fetches and rewrites one playlist. The caller
// holds a stream slot. parentExp bounds every child signature.
func (s *runtimeState) mediaHLSPlaylist(bw *bufio.Writer, req *requestHead,
	keep bool, item *mediaItem, target string, depth int, parentExp int64) bool {
	return s.mediaHLSPlaylistPort(bw, req, keep, item, target,
		depth, parentExp, mediaItemPort(item))
}

// mediaHLSPlaylistPort is mediaHLSPlaylist with the fetch
// port policy made explicit: the HLS index route uses the
// item port, a prog item recognised as a playlist keeps the
// prog route's redirect freedom (allowedPort 0, same as its
// initial fetch -- refetching under the item port 502'd a
// playlist that had redirected to a non-standard port), and
// a nested playlist keeps its segment's port.
func (s *runtimeState) mediaHLSPlaylistPort(bw *bufio.Writer,
	req *requestHead, keep bool, item *mediaItem, target string,
	depth int, parentExp int64, allowedPort int) bool {
	return s.mediaHLSPlaylistMode(bw, req, keep,
		mediaHLSItemFetch(item), target, depth, parentExp, allowedPort)
}

// mediaHLSPlaylistMode is the shared playlist fetch. Public
// mode has no item (no Referer to send, no downgrade pair to
// check) and fetches with the strict 80/443 policy on every
// hop; allowedPort is ignored there because the strict
// policy is checked first at the fetch gate.
func (s *runtimeState) mediaHLSPlaylistMode(bw *bufio.Writer,
	req *requestHead, keep bool, f mediaHLSFetch, target string,
	depth int, parentExp int64, allowedPort int) bool {
	if depth > mediaHLSMaxDepth {
		s.writeError(bw, req, 502, keep)
		return keep
	}
	if f.item != nil && mediaHLSDowngrade(f.item, target) {
		s.writeError(bw, req, 502, keep)
		return keep
	}
	start := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	hdr := map[string]string{}
	if f.item != nil && f.item.Referer != "" {
		hdr["Referer"] = f.item.Referer
	}
	// Public mode refuses https->http redirect downgrades,
	// same as the public stream route: a pasted https
	// playlist must not silently become a cleartext fetch.
	resp, final, err := s.mediaFetchPolicy(ctx, target, "GET", hdr,
		mediaPolicyHLS(f, allowedPort))
	if err != nil || resp.StatusCode >= 400 {
		status := 502
		if resp != nil {
			status = resp.StatusCode
			_ = resp.Body.Close()
		}
		s.mediaRecord(mediaStat{At: start.Unix(), Item: f.id,
			Kind: "hls-list", Entry: mediaEntryKind(s, req),
			Ms: time.Since(start).Milliseconds(), Status: status})
		s.writeError(bw, req, 502, keep)
		return keep
	}
	return s.mediaHLSPlaylistRespCancelMode(bw, req, keep, f, final,
		depth, parentExp, resp, start, cancel)
}

// mediaHLSPlaylistResp rewrites an already-fetched playlist
// response (the segment route hands its response over instead of
// closing it and fetching the same URL a second time, which
// doubled upstream traffic and hid the first fetch from stats).
func (s *runtimeState) mediaHLSPlaylistResp(bw *bufio.Writer, req *requestHead,
	keep bool, item *mediaItem, final string, depth int, parentExp int64,
	resp *http.Response, start time.Time) bool {
	return s.mediaHLSPlaylistRespCancel(bw, req, keep, item, final,
		depth, parentExp, resp, start, nil)
}

func (s *runtimeState) mediaHLSPlaylistRespCancel(bw *bufio.Writer,
	req *requestHead, keep bool, item *mediaItem, final string,
	depth int, parentExp int64, resp *http.Response, start time.Time,
	cancel context.CancelFunc) bool {
	return s.mediaHLSPlaylistRespCancelMode(bw, req, keep,
		mediaHLSItemFetch(item), final, depth, parentExp, resp,
		start, cancel)
}

func (s *runtimeState) mediaHLSPlaylistRespCancelMode(bw *bufio.Writer,
	req *requestHead, keep bool, f mediaHLSFetch, final string,
	depth int, parentExp int64, resp *http.Response, start time.Time,
	cancel context.CancelFunc) bool {
	defer resp.Body.Close()
	if resp.StatusCode == 300 || resp.StatusCode == 304 {
		// Not a playlist answer: 300 used to rewrite its
		// body as a 200 playlist, 304 has no body to
		// rewrite. Both are upstream errors here.
		s.mediaRecord(mediaStat{At: start.Unix(), Item: f.id,
			Kind: "hls-list", Entry: mediaEntryKind(s, req),
			Ms:     time.Since(start).Milliseconds(),
			Status: 502})
		s.writeError(bw, req, 502, keep)
		return keep
	}
	raw, err := mediaReadAllIdle(resp.Body, 1<<20, cancel)
	// A UTF-8 BOM before #EXTM3U is common from Windows-side
	// encoders; it used to 502 the whole playlist.
	raw = bytes.TrimPrefix(raw, []byte("\xef\xbb\xbf"))
	if err != nil || len(raw) > 1<<20 ||
		!mediaPrefixHasPlaylist(raw) {
		s.mediaRecord(mediaStat{At: start.Unix(), Item: f.id,
			Kind: "hls-list", Entry: mediaEntryKind(s, req),
			In: int64(len(raw)), Ms: time.Since(start).Milliseconds(),
			Status: 502})
		s.writeError(bw, req, 502, keep)
		return keep
	}
	// The one rewrite choke point: library index, nested
	// segment handoff, prog-item playlist and both public
	// routes all rewrite through here, so the global slot
	// taken here covers every face. Queueing past the wait
	// budget is an honest 429 (recorded as such), never a
	// truncated or unrewritten playlist.
	release, acquired := mediaHLSRewriteAcquire()
	if !acquired {
		s.mediaRecord(mediaStat{At: start.Unix(), Item: f.id,
			Kind: "hls-list", Entry: mediaEntryKind(s, req),
			In: int64(len(raw)), Ms: time.Since(start).Milliseconds(),
			Status: 429})
		werr := writeResponse(bw, req, 429, plainContent,
			[]byte("播放列表正在处理，请稍后重试"),
			[]headerPair{{"Retry-After", "2"}}, keep)
		return keep && werr == nil
	}
	out, ok := s.mediaHLSRewriteMode(string(raw), final, depth, parentExp, f)
	release()
	if !ok {
		s.mediaRecord(mediaStat{At: start.Unix(), Item: f.id,
			Kind: "hls-list", Entry: mediaEntryKind(s, req),
			In: int64(len(raw)), Ms: time.Since(start).Milliseconds(),
			Status: 502})
		s.writeError(bw, req, 502, keep)
		return keep
	}
	// Counting口径: the rewritten playlist body is counted
	// once, under media (mediaRecord below: In = raw bytes
	// fetched, Out = rewritten bytes sent, headers uncounted
	// -- the same口径 as segment/prog/img streams, which
	// write manually and never touch the site ledger).
	// writeResponse would also add header+body to site, so
	// the same body landed in both categories and inflated
	// the category sum. Detach req.state for this one write
	// (its only use there is the site ledger) and restore it
	// immediately; wire bytes are unchanged.
	var savedState *runtimeState
	if req != nil {
		savedState, req.state = req.state, nil
	}
	werr := writeResponse(bw, req, 200, "application/vnd.apple.mpegurl",
		[]byte(out), []headerPair{{"Cache-Control", "private, no-store"},
			{"Referrer-Policy", "no-referrer"}}, keep)
	if req != nil {
		req.state = savedState
	}
	outBytes := int64(len(out))
	if werr != nil || req.method == "HEAD" {
		outBytes = 0 // HEAD sends headers only; claim no body bytes
	}
	// Playlist bytes are real traffic: they belong in the same
	// ledger as segment bytes, not in a blind spot.
	s.mediaRecord(mediaStat{At: start.Unix(), Item: f.id,
		Kind: "hls-list", Entry: mediaEntryKind(s, req),
		In: int64(len(raw)), Out: outBytes,
		Ms: time.Since(start).Milliseconds(), Status: 200})
	return keep && werr == nil
}

func (s *runtimeState) mediaHLSSegment(bw *bufio.Writer, req *requestHead,
	keep bool, item *mediaItem, target string, depth int, parentExp int64) bool {
	return s.mediaHLSSegmentMode(bw, req, keep,
		mediaHLSItemFetch(item), target, depth, parentExp)
}

// mediaHLSSegmentMode is the shared segment fetch, including
// nested-playlist recognition and handoff. Public mode has
// no item and fetches with the strict 80/443 policy on every
// hop: the signed target's own port is never adopted as an
// allowance, and the head probe and nested-playlist refetch
// keep the same policy.
func (s *runtimeState) mediaHLSSegmentMode(bw *bufio.Writer, req *requestHead,
	keep bool, f mediaHLSFetch, target string, depth int, parentExp int64) bool {
	if mediaRangeTooLong(req) {
		s.writeError(bw, req, 416, keep)
		return keep
	}
	if !f.public {
		// Library mode takes a library stream slot here.
		// Public mode takes none: the route handler holds
		// a slot of the separate public budget instead.
		if !s.mediaAcquire() {
			return mediaWrite429(bw, req, keep)
		}
		defer s.mediaRelease()
	}
	if f.item != nil && mediaHLSDowngrade(f.item, target) {
		s.writeError(bw, req, 502, keep)
		return keep
	}
	start := time.Now()
	// 30 min, not 2: a long segment on a slow link was cut
	// mid-body. The 90 s idle watchdog in the streamer still
	// bounds a silent upstream.
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()
	hdr := map[string]string{"Range": req.headers["range"],
		"If-Range":          req.headers["if-range"],
		"If-None-Match":     req.headers["if-none-match"],
		"If-Modified-Since": req.headers["if-modified-since"]}
	if f.item != nil && f.item.Referer != "" {
		hdr["Referer"] = f.item.Referer
	}
	// Port policy (library items): 80/443, the item's own
	// port, or the signed target's own port, on the first hop
	// and every redirect hop. The target was signed only after the
	// rewrite gate restricted it to the playlist base port
	// or 80/443; when that base came from a prog item's
	// redirect to a non-standard port, fetching segments
	// under the item port signed links that could never be
	// fetched. A playlist still cannot aim this fetcher at
	// a port its own base did not already use.
	allowedPort := 0
	if f.item != nil {
		allowedPort = mediaItemPort(f.item)
		if tu, terr := url.Parse(target); terr == nil &&
			tu.Port() != "" {
			if n, perr := strconv.Atoi(tu.Port()); perr == nil {
				allowedPort = n
			}
		}
	}
	// Public mode passes f.public as the strict-policy flag:
	// every hop, first and redirects alike, must use port
	// 80/443, whatever port the signed target named.
	resp, final, err := s.mediaFetchPolicy(ctx, target, req.method, hdr,
		mediaPolicyHLS(f, allowedPort))
	if err != nil {
		s.mediaRecord(mediaStat{At: start.Unix(), Item: f.id,
			Kind: "hls-seg", Entry: mediaEntryKind(s, req),
			Ms: time.Since(start).Milliseconds(), Status: 502})
		s.writeError(bw, req, 502, keep)
		return keep
	}
	if resp.StatusCode == 304 {
		// Conditional revalidation answer: frame it
		// bodyless before any CT/sniff verdict (a 304
		// with text/html or no CT used to 502, forcing a
		// full refetch).
		defer resp.Body.Close()
		in, out, complete := s.mediaStreamUpstreamCtx(
			bw, req, resp, 0, cancel)
		s.mediaRecord(mediaStat{At: start.Unix(), Item: f.id,
			Kind: "hls-seg", Entry: mediaEntryKind(s, req),
			In: in, Out: out,
			Ms:     time.Since(start).Milliseconds(),
			Status: 304})
		return keep && req.keepAlive && complete
	}
	if resp.StatusCode == 300 {
		// Multiple Choices has no playable meaning here;
		// a playlist body under it used to be rewritten
		// as 200, a media CT streamed as a bare 300.
		_ = resp.Body.Close()
		s.mediaRecord(mediaStat{At: start.Unix(), Item: f.id,
			Kind: "hls-seg", Entry: mediaEntryKind(s, req),
			Ms:     time.Since(start).Milliseconds(),
			Status: 502})
		s.writeError(bw, req, 502, keep)
		return keep
	}
	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	// Nested-playlist recognition: content type, the final URL
	// *path* (a query string used to defeat the suffix check and
	// the raw playlist -- upstream URLs included -- was streamed
	// to the player), or a body sniff for generic types.
	isPlaylist := mediaHLSIsPlaylist(ct, final, nil)
	var prefix []byte
	// A ranged answer starting past byte 0 cannot be sniffed:
	// Range: bytes=100- on a playlist used to skip the #EXTM3U
	// check and stream the raw fragment, upstream URLs
	// included. Probe the head separately in that case, for
	// EVERY content type: a playlist labelled video/mp4 (or a
	// multipart/byteranges answer to a multi-range request)
	// leaked exactly like a generic-typed one, because the
	// probe used to run only for generic types while the
	// in-place sniff was skipped for head-skipping slices.
	// The status code is not evidence: a 200/203/226
	// carrying a misaligned Content-Range is a slice too,
	// while a plain 200 from byte 0 is sniffed in place.
	// The skip decision trusts the RESPONSE, not the
	// request: a client asking bytes=0-99 (or nothing) whose
	// upstream answers a misaligned 206 from byte 500 used
	// to be sniffed in place, find no marker mid-playlist,
	// and stream the raw slice with its segment URLs.
	skipsHead := mediaRespSkipsHead(resp)
	if !isPlaylist && req.method == "GET" && resp.StatusCode < 400 &&
		skipsHead {
		var conclusive bool
		isPlaylist, conclusive = s.mediaSniffPlaylistMode(ctx, f,
			target, allowedPort)
		if !conclusive {
			// Fail closed: the probe is the leak defence,
			// and an upstream that answers the slice but
			// refuses the probe (403/416/drop) used to
			// switch the defence off and stream raw.
			_ = resp.Body.Close()
			s.mediaRecord(mediaStat{At: start.Unix(),
				Item: f.id, Kind: "hls-seg",
				Entry:  mediaEntryKind(s, req),
				Ms:     time.Since(start).Milliseconds(),
				Status: 502})
			s.writeError(bw, req, 502, keep)
			return keep
		}
		if isPlaylist {
			_ = resp.Body.Close()
			if depth > mediaHLSMaxDepth {
				s.writeError(bw, req, 502, keep)
				return keep
			}
			return s.mediaHLSPlaylistMode(bw, req, keep, f,
				target, depth, parentExp, allowedPort)
		}
	}
	if !isPlaylist && req.method == "GET" && resp.StatusCode < 400 &&
		!skipsHead {
		// Every content type, not just generic ones: a playlist
		// body under a video/* label still leaks its segment
		// URLs to whoever holds the signed link.
		var sniffed bool
		var sniffErr error
		prefix, sniffed, sniffErr = mediaReadSniffPrefix(resp.Body, cancel)
		if sniffErr != nil && !sniffed {
			_ = resp.Body.Close()
			s.mediaRecord(mediaStat{At: start.Unix(), Item: f.id,
				Kind: "hls-seg", Entry: mediaEntryKind(s, req),
				In: int64(len(prefix)),
				Ms: time.Since(start).Milliseconds(), Status: 502})
			s.writeError(bw, req, 502, keep)
			return keep
		}
		resp.Body = io.NopCloser(io.MultiReader(
			bytes.NewReader(prefix), resp.Body))
		isPlaylist = sniffed
	}
	if isPlaylist && req.method == "GET" && resp.StatusCode < 400 {
		if depth > mediaHLSMaxDepth {
			_ = resp.Body.Close()
			s.writeError(bw, req, 502, keep)
			return keep
		}
		if resp.StatusCode == 206 ||
			resp.Header.Get("Content-Range") != "" {
			// Any ranged slice -- including one starting at
			// byte 0 (bytes=0-39), and any status carrying
			// a Content-Range -- is a fragment: refetch
			// whole and rewrite. Rewriting the slice used to
			// serve a truncated playlist as a complete 200,
			// Content-Range swallowed.
			_ = resp.Body.Close()
			return s.mediaHLSPlaylistMode(bw, req, keep, f,
				target, depth, parentExp, allowedPort)
		}
		return s.mediaHLSPlaylistRespCancelMode(bw, req, keep, f, final,
			depth, parentExp, resp, start, cancel)
	}
	defer resp.Body.Close()
	// Key files are small binary: exact octet-stream main type
	// is allowed. A substring test let text/html;charset=
	// octet-stream through as a "key".
	ctMain := strings.TrimSpace(strings.Split(ct, ";")[0])
	if resp.StatusCode < 400 && !mediaContentAllowed(resp.Header.Get("Content-Type")) &&
		ctMain != "application/octet-stream" &&
		ctMain != "binary/octet-stream" {
		s.mediaRecord(mediaStat{At: start.Unix(), Item: f.id,
			Kind: "hls-seg", Entry: mediaEntryKind(s, req),
			In: int64(len(prefix)),
			Ms: time.Since(start).Milliseconds(), Status: 502})
		s.writeError(bw, req, 502, keep)
		return keep
	}
	if resp.StatusCode >= 400 {
		// Never relay an upstream error body, any type: a
		// 404/416 with a playlist-shaped or text body leaked
		// segment URLs the rewrite exists to withhold.
		s.mediaRecord(mediaStat{At: start.Unix(), Item: f.id,
			Kind: "hls-seg", Entry: mediaEntryKind(s, req),
			Ms: time.Since(start).Milliseconds(), Status: resp.StatusCode})
		s.writeError(bw, req, 502, keep)
		return keep
	}
	maxBytes := int64(64 << 20)
	if resp.ContentLength > 0 && resp.ContentLength <= 1<<20 {
		maxBytes = 1 << 20 // key-sized
	}
	if resp.ContentLength > maxBytes {
		s.mediaRecord(mediaStat{At: start.Unix(), Item: f.id,
			Kind: "hls-seg", Entry: mediaEntryKind(s, req),
			Ms: time.Since(start).Milliseconds(), Status: 502})
		s.writeError(bw, req, 502, keep)
		return keep
	}
	in, out, complete := s.mediaStreamUpstreamCtx(bw, req, resp, maxBytes, cancel)
	s.mediaRecord(mediaStat{At: start.Unix(), Item: f.id, Kind: "hls-seg",
		Entry: mediaEntryKind(s, req), In: in, Out: out,
		Ms: time.Since(start).Milliseconds(), Status: resp.StatusCode})
	return keep && req.keepAlive && complete
}

// mediaRangeSkipsHead reports whether a Range header asks for a
// slice that does not start at byte 0 (suffix and multi-range
// included), so the response body cannot be head-sniffed.
func mediaRangeSkipsHead(rng string) bool {
	rng = strings.TrimSpace(strings.ToLower(rng))
	if !strings.HasPrefix(rng, "bytes=") {
		return rng != ""
	}
	spec := strings.TrimSpace(rng[len("bytes="):])
	if spec == "" || strings.Contains(spec, ",") {
		return true
	}
	start, _, _ := strings.Cut(spec, "-")
	start = strings.TrimSpace(start)
	if start == "" {
		return true // suffix range: head not included
	}
	n, err := strconv.ParseInt(start, 10, 64)
	return err != nil || n > 0
}

// mediaGenericCT reports content types that say nothing about
// the body, where only a sniff can tell a playlist from media.
func mediaGenericCT(ct string) bool {
	ct = strings.TrimSpace(strings.Split(ct, ";")[0])
	return ct == "" || ct == "application/octet-stream" ||
		ct == "text/plain" || ct == "binary/octet-stream"
}

// mediaRespSkipsHead reports whether a response body
// provably starts at byte 0. The Content-Range header is
// the evidence, not the client's Range request and not
// the status code: a missing range on a 206, a malformed
// or non-zero-start range at ANY status (200/203/226
// carrying a misaligned Content-Range used to be sniffed
// in place mid-playlist and streamed raw), and a
// multipart answer all count as skipping the head
// (probe or refetch, never sniff-and-stream a slice).
// A plain non-206 with no Content-Range starts at 0.
func mediaRespSkipsHead(resp *http.Response) bool {
	if strings.HasPrefix(strings.ToLower(
		strings.TrimSpace(resp.Header.Get("Content-Type"))),
		"multipart/byteranges") {
		return true
	}
	cr := strings.TrimSpace(resp.Header.Get("Content-Range"))
	if cr == "" {
		return resp.StatusCode == 206
	}
	if !strings.HasPrefix(strings.ToLower(cr), "bytes ") {
		return true
	}
	spec := strings.TrimSpace(cr[len("bytes "):])
	start, _, ok := strings.Cut(spec, "-")
	if !ok {
		return true
	}
	n, err := strconv.ParseInt(strings.TrimSpace(start), 10, 64)
	return err != nil || n != 0
}

// mediaSniffPlaylistMode is the HLS-face adapter over the
// unified head probe (media_pipeline.go): same policy the
// segment fetch itself runs under, library Referer when the
// face has an item, probe bytes recorded as hls-probe.
func (s *runtimeState) mediaSniffPlaylistMode(ctx context.Context,
	f mediaHLSFetch, target string,
	allowedPort int) (isPlaylist, conclusive bool) {
	referer := ""
	if f.item != nil {
		referer = f.item.Referer
	}
	return s.mediaProbePlaylist(ctx, nil, target,
		mediaPolicyHLS(f, allowedPort), referer, f.id,
		"hls-probe")
}

var _ = http.StatusOK
