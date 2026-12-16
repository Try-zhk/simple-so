package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
	"unsafe"
)

// Driftline frontend.
//
// The cover is a realtime shooter game server, and this is its HTTP
// surface: the playable game, leaderboard and about pages, the
// status/rooms/leaderboard API, score submission, health checks, the favicon and
// robots.txt. Responses are written by hand rather than through net/http
// so every form of the game emits the same header set in the same order --
// Server, Date, Content-Type, Content-Length, Cache-Control,
// X-Content-Type-Options -- with no validators and no conditional or
// range handling: the pages are generated per request from live state, so
// there is no file whose mtime or etag could be reported, and a Range or
// conditional header is simply ignored with a full 200.

const (
	frontendToken = "Driftline/1.0"
	// Request-head size limits. A request line or a single header line
	// past 8 KiB is rejected (414 for the request line, 400 for a header
	// line), and a head past 32 KiB is rejected with the same 400,
	// however it is divided into lines. There is no header-count cap:
	// size is the bound.
	maxRequestLine  = 8 << 10
	maxHeaderLine   = 8 << 10
	maxRequestsConn = 100
	idleKeepAlive   = 65 * time.Second
	headReadTimeout = 5 * time.Second
	writeTimeout    = 30 * time.Second

	// Score submission: the body cap, and how much of an oversized or
	// unwanted body is drained to keep the connection usable before
	// giving up and closing it instead.
	maxScoreBody  = 4096
	allowMethods  = "GET, HEAD, OPTIONS"
	allowScore    = "POST, OPTIONS"
	jsonContent   = "application/json"
	htmlContent   = "text/html; charset=utf-8"
	plainContent  = "text/plain; charset=utf-8"
	robotsContent = "text/plain"
)

// 这两项在 128 MB 档要跟着内存一起降（8 KiB / 256 KiB），所以不是常量：
// tuneRuntime 在 rt0 的第一行就把它们定好，之后所有请求路径读到的都是同一个
// 值。默认值仍是原来的 32 KiB / 1 MiB，因此非低内存部署的行为逐字节不变。
var (
	maxRequestHead       = 32 << 10
	maxBodyDrain   int64 = 1 << 20
)

var (
	errHeadTooLarge = errors.New("request head too large")
	errURITooLarge  = errors.New("request uri too large")
	errBadRequest   = errors.New("bad request")
)

// ---------------------------------------------------------------------------
// request parsing
// ---------------------------------------------------------------------------

type requestHead struct {
	method    string
	target    string
	path      string
	query     string
	proto     string
	headers   map[string]string
	keepAlive bool

	// Filled in by serveFrontend from the accepted socket: the peer
	// address ("ip:port") the request arrived on. Lobby sessions and the
	// score rate limit are keyed on it; empty means "unknown".
	remote string

	// rawPath is the path exactly as sent (origin-form component, before
	// percent-decoding and dot-segment normalisation); path is the
	// normalised form the cover routes on. The exact-spelling routes
	// (the WebSocket relay, the subscription, the health endpoints)
	// match rawPath only, so an encoded or normalised spelling can
	// never reach them in a new way; every other cover route matches
	// the normalised path.
	rawPath string
	// respStatus is the status writeResponse answered with, captured
	// for the access log serveFrontend prints after respond returns.
	// Zero means no cover response was written.
	respStatus int

	// extendWrite pushes the socket write deadline out by one
	// writeTimeout. Long media streams call it per chunk: the
	// deadline serveFrontend sets before routing is sized for a
	// cover page, and a stream that outlives it was cut at 30s
	// mid-body (then keep-alive desynced on the truncated frame).
	extendWrite func()

	// authority/absolute record an absolute-form target
	// (GET http://host/path HTTP/1.1): authority is its validated
	// host[:port]. Absolute-form requests route on the cover only.
	authority string
	absolute  bool

	// state is the runtime serving this request, carried so
	// writeResponse can report the bytes it really wrote to
	// that runtime's counters (traffic.go) without a receiver
	// of its own. Nil -- a request built by a test, or one of
	// the relay path's synthetic answers, whose bytes the
	// splice meter counts instead -- means uncounted here, so
	// unit tests never move the live totals.
	state *runtimeState
}

// exactPath is the only spelling the exact routes may match: the raw
// origin-form path, or "" for absolute-form (which is cover-only).
func (r *requestHead) exactPath() string {
	if r.absolute {
		return ""
	}
	if r.rawPath != "" {
		return r.rawPath
	}
	return r.path
}

// readRequestHead reads one request head and returns both the parsed view and
// the exact bytes it consumed.
//
// The raw bytes matter for one call site: a tunnelled WebSocket handshake has
// to be forwarded to the vmess inbound unchanged, and a reconstructed head is
// not guaranteed to say the same thing (header order, spacing and the
// Sec-WebSocket-Key extension list all travel). Re-reading them is impossible
// once the reader has moved on.
func readRequestHead(br *bufio.Reader) ([]byte, *requestHead, error) {
	// Look at the first bytes before blocking on a line.
	//
	// ReadSlice('\n') blocks until a newline arrives or the read deadline
	// expires. A scanner that sends an SSLv3 record -- or any binary
	// prefix -- never sends one and never closes: it waits. Without this
	// peek the connection sat in the head-read deadline and then closed
	// with nothing written, where an application answers 400 immediately.
	// Peek returns as soon as one byte is available, so the decision
	// costs nothing. A letter starts a method token -- lowercase
	// included, so a lowercase method reaches the method gate and gets
	// its 405 instead of a parser 400; anything else is garbage.
	first, err := br.Peek(1)
	if err != nil {
		return nil, nil, err
	}
	if len(first) == 1 {
		c := first[0]
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z') {
			return nil, nil, errBadRequest
		}
	}

	// Presized to a typical browser head: append growth from nil cost
	// several allocations and copies per request for the same bytes.
	head := make([]byte, 0, 512)
	lineLen, lineIdx := 0, 0
	for {
		line, err := br.ReadSlice('\n')
		head = append(head, line...)
		// Enforce the size limits as bytes arrive, not after the
		// whole head is buffered: a single header line past 8 KiB is
		// rejected without reading the rest of it, and the total head
		// is capped at 32 KiB however it is divided into lines.
		// ReadSlice stops at the first newline, so a fragment holds
		// at most one, at its end: the per-byte limit walk this
		// replaces could only ever reject on the fragment's final
		// effective length (an interior CR is counted again by every
		// byte after it; only a CR at the very end -- the CRLF
		// ending, or a fragment boundary just before the LF -- is
		// discounted). Checking that one length is the same verdict
		// without walking every byte of every head.
		content := len(line)
		hasNL := content > 0 && line[content-1] == '\n'
		if hasNL {
			content--
		}
		limit := maxHeaderLine
		if lineIdx == 0 {
			limit = maxRequestLine
		}
		effective := lineLen + content
		if content > 0 && line[content-1] == '\r' {
			effective--
		}
		if effective > limit {
			if lineIdx == 0 {
				return nil, nil, errURITooLarge
			}
			return nil, nil, errHeadTooLarge
		}
		if hasNL {
			lineLen, lineIdx = 0, lineIdx+1
		} else {
			lineLen += content
		}
		if len(head) > maxRequestHead {
			return nil, nil, errHeadTooLarge
		}
		if err == bufio.ErrBufferFull {
			continue
		}
		if err != nil {
			// A peer that sent bytes and then closed without a terminator
			// (a scanner probe, a TLS fragment) is a bad request, not an
			// I/O error. Returning the read error here closed the socket
			// with nothing written, and the probe saw an empty reply
			// instead of the application's 400.
			if len(head) > 0 && (err == io.EOF || err == io.ErrUnexpectedEOF) {
				return head, nil, errBadRequest
			}
			return nil, nil, err
		}
		if n := len(head); n >= 4 && head[n-4] == '\r' && head[n-3] == '\n' &&
			head[n-2] == '\r' && head[n-1] == '\n' {
			break
		}
		// A bare-LF head ends the same way: "\n\n" is the LF-only form of
		// the blank line. Without this the loop only
		// ever ended on a CRLF terminator, so an LF-only request sat here
		// until the 15 s head-read deadline and then closed with no
		// response at all. (CRLF requests are unaffected: they still match
		// the check above first.)
		if n := len(head); n >= 2 && head[n-2] == '\n' && head[n-1] == '\n' {
			break
		}
		if len(head) == 1 && head[0] == '\n' ||
			len(head) == 2 && head[0] == '\r' && head[1] == '\n' {
			break
		}
	}
	req, err := parseRequestHead(head)
	if err != nil {
		return head, nil, err
	}
	return head, req, nil
}

// equalFoldASCII reports whether part equals the lower-case ASCII
// string s, folding A-Z only.
func equalFoldASCII(part, s string) bool {
	if len(part) != len(s) {
		return false
	}
	for i := 0; i < len(part); i++ {
		c := part[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != s[i] {
			return false
		}
	}
	return true
}

// equalFoldASCIIBytes is equalFoldASCII for a byte part. Header
// names are tokens, so no other folding can occur in a name that
// passes validToken.
func equalFoldASCIIBytes(b []byte, s string) bool {
	if len(b) != len(s) {
		return false
	}
	for i := 0; i < len(b); i++ {
		c := b[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != s[i] {
			return false
		}
	}
	return true
}

// internHeaderName returns the lower-case form of a header name. The
// names this application and ordinary browsers actually send are
// returned as constants, so the common case allocates nothing; any
// other name takes the allocating path exactly as before. known
// reports the constant form: the raw bytes are then that token's
// letters in some case, hence a valid token by construction, and
// the caller need not rescan them to learn it.
func internHeaderName(raw []byte) (name string, known bool) {
	// Grouped by length so the common names match in a comparison or
	// two; a table literal here allocated on every call.
	switch len(raw) {
	case 3:
		if equalFoldASCIIBytes(raw, "dnt") {
			return "dnt", true
		}
	case 4:
		if equalFoldASCIIBytes(raw, "host") {
			return "host", true
		}
	case 5:
		if equalFoldASCIIBytes(raw, "range") {
			return "range", true
		}
	case 6:
		for _, name := range [...]string{"accept", "cookie", "expect", "origin", "pragma"} {
			if equalFoldASCIIBytes(raw, name) {
				return name, true
			}
		}
	case 7:
		for _, name := range [...]string{"referer", "upgrade"} {
			if equalFoldASCIIBytes(raw, name) {
				return name, true
			}
		}
	case 9:
		if equalFoldASCIIBytes(raw, "sec-ch-ua") {
			return "sec-ch-ua", true
		}
	case 10:
		for _, name := range [...]string{"connection", "user-agent", "x-real-ip"} {
			if equalFoldASCIIBytes(raw, name) {
				return name, true
			}
		}
	case 11:
		if equalFoldASCIIBytes(raw, "x-sub-token") {
			return "x-sub-token", true
		}
	case 12:
		if equalFoldASCIIBytes(raw, "content-type") {
			return "content-type", true
		}
	case 13:
		for _, name := range [...]string{"authorization", "cache-control"} {
			if equalFoldASCIIBytes(raw, name) {
				return name, true
			}
		}
	case 14:
		for _, name := range [...]string{"accept-charset", "content-length", "sec-fetch-dest", "sec-fetch-mode", "sec-fetch-site", "sec-fetch-user"} {
			if equalFoldASCIIBytes(raw, name) {
				return name, true
			}
		}
	case 15:
		for _, name := range [...]string{"accept-encoding", "accept-language", "x-forwarded-for"} {
			if equalFoldASCIIBytes(raw, name) {
				return name, true
			}
		}
	case 16:
		if equalFoldASCIIBytes(raw, "sec-ch-ua-mobile") {
			return "sec-ch-ua-mobile", true
		}
	case 17:
		for _, name := range [...]string{"if-modified-since", "sec-websocket-key", "transfer-encoding"} {
			if equalFoldASCIIBytes(raw, name) {
				return name, true
			}
		}
	case 18:
		if equalFoldASCIIBytes(raw, "sec-ch-ua-platform") {
			return "sec-ch-ua-platform", true
		}
	case 21:
		if equalFoldASCIIBytes(raw, "sec-websocket-version") {
			return "sec-websocket-version", true
		}
	case 22:
		if equalFoldASCIIBytes(raw, "sec-websocket-protocol") {
			return "sec-websocket-protocol", true
		}
	case 24:
		if equalFoldASCIIBytes(raw, "sec-websocket-extensions") {
			return "sec-websocket-extensions", true
		}
	}
	return strings.ToLower(string(raw)), false
}

// validTokenBytes is validToken over bytes, so the parser need not
// copy a header name to check it.
func validTokenBytes(s []byte) bool {
	if len(s) == 0 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' {
			continue
		}
		switch c {
		case '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~':
			continue
		}
		return false
	}
	return true
}

// containsFoldASCII reports whether s contains the lower-case ASCII
// needle, folding A-Z only -- the same answer
// strings.Contains(strings.ToLower(s), needle) gives for the needles
// used here, whose letters no non-ASCII rune lower-cases into.
func containsFoldASCII(s, needle string) bool {
	// The spelling clients actually send is the needle itself;
	// Contains finds it with memchr instead of the fold walk.
	if strings.Contains(s, needle) {
		return true
	}
	for i := 0; i+len(needle) <= len(s); i++ {
		ok := true
		for j := 0; j < len(needle); j++ {
			c := s[i+j]
			if c >= 'A' && c <= 'Z' {
				c += 'a' - 'A'
			}
			if c != needle[j] {
				ok = false
				break
			}
		}
		if ok {
			return true
		}
	}
	return false
}

// aliasString views b as a string without copying. The request head
// it is used on is never mutated after parsing -- readRequestHead
// finishes appending before it parses, and the relay forwards the
// same bytes read-only -- and nothing retains a header value past
// the request (the session id is concatenated into a fresh string,
// the token only compared), so the view cannot outlive or observe a
// change to the buffer. Copying every value cost one allocation per
// header for bytes the caller already held.
func aliasString(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	return unsafe.String(&b[0], len(b))
}

// aliasBytes views s as bytes without copying, for the one caller
// that hands a held string to writeResponse, which only reads it
// before returning. The subscription string is replaced whole on
// refresh, never mutated, so the view cannot observe a change.
func aliasBytes(s string) []byte {
	if len(s) == 0 {
		return nil
	}
	return unsafe.Slice(unsafe.StringData(s), len(s))
}

var subNotReadyBody = []byte("subscription not ready\n")

func parseRequestHead(raw []byte) (*requestHead, error) {
	// Lines are split in place over raw: CRLF and bare LF both end a
	// line, exactly one trailing CR is the CRLF ending, and a lone CR
	// inside a value is untouched -- the same lines the old
	// ReplaceAll + Split produced, without copying the whole head
	// twice (1792 B and 20 allocations for a ~330 B head, measured)
	// to learn them. Only the fields the request keeps are converted
	// to strings.
	first := raw
	rest := []byte(nil)
	if idx := bytes.IndexByte(raw, '\n'); idx >= 0 {
		first, rest = raw[:idx], raw[idx+1:]
		if n := len(first); n > 0 && first[n-1] == '\r' {
			first = first[:n-1]
		}
	}
	sp1 := bytes.IndexByte(first, ' ')
	if sp1 < 0 {
		return nil, errBadRequest
	}
	sp2rel := bytes.IndexByte(first[sp1+1:], ' ')
	if sp2rel < 0 {
		return nil, errBadRequest
	}
	sp2 := sp1 + 1 + sp2rel
	// The spellings every ordinary client sends are constants, not
	// fresh copies of the same bytes; comparing string(b) against a
	// constant does not allocate.
	method := ""
	switch string(first[:sp1]) {
	case "GET":
		method = "GET"
	case "HEAD":
		method = "HEAD"
	case "POST":
		method = "POST"
	case "OPTIONS":
		method = "OPTIONS"
	default:
		method = string(first[:sp1])
	}
	proto := ""
	switch string(first[sp2+1:]) {
	case "HTTP/1.1":
		proto = "HTTP/1.1"
	case "HTTP/1.0":
		proto = "HTTP/1.0"
	default:
		proto = string(first[sp2+1:])
	}
	r := &requestHead{
		method: method,
		target: aliasString(first[sp1+1 : sp2]),
		proto:  proto,
		// Eight is one map bucket: a browser head carries about
		// that many headers, and the old hint of twelve allocated
		// a second bucket (824 B for the whole parse, measured)
		// that most requests never filled. A longer head grows
		// the map exactly as before.
		headers: make(map[string]string, 8),
	}
	if r.proto != "HTTP/1.0" && r.proto != "HTTP/1.1" {
		return nil, errBadRequest
	}
	// The method must be a token. A recognised method in the wrong case
	// (or an unknown one) is the router's 405 to give; a method with
	// non-token bytes in it is garbage and a 400 here. The four
	// interned spellings above are tokens by construction.
	switch r.method {
	case "GET", "HEAD", "POST", "OPTIONS":
	default:
		if !validToken(r.method) {
			return nil, errBadRequest
		}
	}
	for rest != nil {
		var line []byte
		if idx := bytes.IndexByte(rest, '\n'); idx >= 0 {
			line, rest = rest[:idx], rest[idx+1:]
			if n := len(line); n > 0 && line[n-1] == '\r' {
				line = line[:n-1]
			}
		} else {
			line, rest = rest, nil
		}
		if len(line) == 0 {
			continue
		}
		// No obs-fold and no space before the colon: both are how a
		// header smuggles itself past one parser and into another.
		if line[0] == ' ' || line[0] == '\t' {
			return nil, errBadRequest
		}
		idx := bytes.IndexByte(line, ':')
		if idx <= 0 {
			return nil, errBadRequest
		}
		rawName := line[:idx]
		// A name with surrounding space is not a token either way;
		// validToken alone rejects every spelling TrimSpace would
		// have changed, with the same 400. A known name needs no
		// scan (see internHeaderName); an unknown one is checked
		// exactly as before.
		name, known := internHeaderName(rawName)
		if !known && !validTokenBytes(rawName) {
			return nil, errBadRequest
		}
		val := aliasString(bytes.TrimSpace(line[idx+1:]))
		for i := 0; i < len(val); i++ {
			if (val[i] < 0x20 && val[i] != '\t') || val[i] == 0x7f {
				return nil, errBadRequest
			}
		}
		if prev, ok := r.headers[name]; ok {
			// Duplicate Host / Content-Length: an identical repeat
			// (some proxies and tunnel ingresses restate the header
			// they already forwarded) is one value said twice and is
			// accepted as one; a conflicting repeat is ambiguous
			// framing and stays a 400.
			if name == "host" || name == "content-length" {
				if prev == val || (name == "host" && strings.EqualFold(prev, val)) {
					continue
				}
				return nil, errBadRequest
			}
			r.headers[name] = prev + ", " + val
			continue
		}
		r.headers[name] = val
	}

	// Request-target forms:
	//   origin-form    /path?query           -- the norm
	//   absolute-form  http://host/path      -- accepted, routed as the
	//                                           cover; the authority
	//                                           stands in for Host
	//   authority-form host:port (CONNECT)    -- kept for the method gate
	//   asterisk-form  * (OPTIONS)           -- kept for the method gate
	// Anything else (a non-http scheme, userinfo, a fragment, a bare
	// word) is a 400, as is an authority that is not a host[:port].
	if strings.Contains(r.target, "#") {
		return nil, errBadRequest
	}
	switch {
	case strings.Contains(r.target, "://"):
		scheme, rest, _ := strings.Cut(r.target, "://")
		if !strings.EqualFold(scheme, "http") {
			return nil, errBadRequest
		}
		authority, remainder := rest, ""
		if idx := strings.IndexAny(rest, "/?"); idx >= 0 {
			authority, remainder = rest[:idx], rest[idx:]
		}
		if !validAuthority(authority) {
			return nil, errBadRequest
		}
		r.absolute, r.authority = true, authority
		if remainder == "" {
			remainder = "/"
		} else if strings.HasPrefix(remainder, "?") {
			remainder = "/" + remainder
		}
		if idx := strings.IndexByte(remainder, '?'); idx >= 0 {
			r.rawPath, r.query = remainder[:idx], remainder[idx+1:]
		} else {
			r.rawPath = remainder
		}
	case strings.HasPrefix(r.target, "/"):
		if idx := strings.IndexByte(r.target, '?'); idx >= 0 {
			r.rawPath, r.query = r.target[:idx], r.target[idx+1:]
		} else {
			r.rawPath = r.target
		}
	case r.target == "*" || r.method == "CONNECT":
		r.rawPath = r.target
		r.path = r.target
	default:
		return nil, errBadRequest
	}

	// A URI with an invalid percent escape is a 400, not a decode error
	// surfacing as a 500.
	// IndexByte is a memchr; the escape walk only runs when a
	// percent is actually present to validate.
	if strings.IndexByte(r.rawPath, '%') >= 0 && !validPercentEscapes(r.rawPath) ||
		strings.IndexByte(r.query, '%') >= 0 && !validPercentEscapes(r.query) {
		return nil, errBadRequest
	}

	if r.path == "" {
		// Normalise before routing: percent-decode once, merge repeated
		// slashes, and resolve dot segments. /%61bout, //about, /./about
		// and /x/../about are all /about. The raw spelling stays in
		// rawPath, and only it can reach the exact-spelling routes.
		normalised, ok := normalizePath(r.rawPath)
		if !ok {
			return nil, errBadRequest
		}
		r.path = normalised
	}

	// HTTP/1.1 requires a Host (an absolute-form authority stands in for
	// it); without one the answer is 400. HTTP/1.0 has no such rule and
	// still works hostless. Duplicate Host was rejected above. No
	// legitimate client is affected: browsers and the subscription and
	// relay clients are ordinary HTTP clients that always send Host,
	// and a hostless health check can speak HTTP/1.0.
	// The stored value was TrimSpace'd on the way in, so empty is
	// the whole test the TrimSpace here used to repeat.
	if r.proto != "HTTP/1.0" && !r.absolute && r.headers["host"] == "" {
		return nil, errBadRequest
	}

	// Connection handling: 1.1 keeps alive unless told otherwise, 1.0
	// closes unless told otherwise.
	conn := r.headers["connection"]
	if r.proto == "HTTP/1.0" {
		r.keepAlive = containsFoldASCII(conn, "keep-alive")
	} else {
		r.keepAlive = !containsFoldASCII(conn, "close")
	}
	return r, nil
}

func validPercentEscapes(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] != '%' {
			continue
		}
		if i+2 >= len(s) || !isHex(s[i+1]) || !isHex(s[i+2]) {
			return false
		}
		i += 2
	}
	return true
}

func isHex(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

// hexVal is the value of one hex digit; callers check isHex first.
func hexVal(c byte) byte {
	switch {
	case c >= '0' && c <= '9':
		return c - '0'
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10
	default:
		return c - 'A' + 10
	}
}

// validToken reports whether s is an RFC 7230 token: the shape a method
// and a header name must have.
func validToken(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' {
			continue
		}
		switch c {
		case '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~':
			continue
		}
		return false
	}
	return true
}

// normalizePath is the cover's path normalisation:
// percent-decode exactly once, merge repeated slashes, resolve "."
// resolve "." and ".." segments (never above the root). It reports false
// for a decoded control byte, DEL, NUL or backslash -- spellings that
// must never become a path separator here. Decoding once matters:
// /%2561bout is the literal segment "%61bout", not "about", and a second
// decode would invent routes the game does not have.
func normalizePath(raw string) (string, bool) {
	if raw == "" {
		return "/", true
	}
	// Fast path: a plain absolute path with nothing to decode, merge
	// or resolve is already its own normal form. The scan rejects
	// exactly the spellings the slow path would change or refuse --
	// a percent escape, a merged slash, a dot segment ("/." covers
	// "/./", "/../" and a trailing "/." or "/.."), a control byte,
	// DEL or a backslash -- so returning raw is the same answer,
	// without the decode buffer, the split and the join (4
	// allocations for "/api/status", measured).
	if raw[0] == '/' {
		plain := true
		for i := 0; i < len(raw); i++ {
			c := raw[i]
			if c < 0x20 || c == 0x7f || c == '\\' || c == '%' {
				plain = false
				break
			}
			if c == '/' && i+1 < len(raw) &&
				(raw[i+1] == '/' || raw[i+1] == '.') {
				plain = false
				break
			}
		}
		if plain {
			return raw, true
		}
	}
	dec := make([]byte, 0, len(raw))
	for i := 0; i < len(raw); i++ {
		if raw[i] == '%' && i+2 < len(raw) && isHex(raw[i+1]) && isHex(raw[i+2]) {
			dec = append(dec, hexVal(raw[i+1])<<4|hexVal(raw[i+2]))
			i += 2
			continue
		}
		dec = append(dec, raw[i])
	}
	for _, c := range dec {
		if c < 0x20 || c == 0x7f || c == '\\' {
			return "", false
		}
	}
	text := string(dec)
	trailing := strings.HasSuffix(text, "/") ||
		strings.HasSuffix(text, "/.") || strings.HasSuffix(text, "/..")
	var parts []string
	for _, seg := range strings.Split(text, "/") {
		switch seg {
		case "", ".":
			// merged slash or current directory: no segment
		case "..":
			if len(parts) > 0 {
				parts = parts[:len(parts)-1]
			}
		default:
			parts = append(parts, seg)
		}
	}
	out := "/" + strings.Join(parts, "/")
	if trailing && out != "/" {
		out += "/"
	}
	return out, true
}

// validAuthority reports whether an absolute-form authority is a plain
// host[:port]: no userinfo, no empty host, a numeric port in range,
// IPv6 only in brackets.
func validAuthority(authority string) bool {
	if authority == "" || strings.ContainsAny(authority, "@ \\") {
		return false
	}
	host := authority
	if strings.HasPrefix(authority, "[") {
		end := strings.IndexByte(authority, ']')
		if end < 0 {
			return false
		}
		ip := net.ParseIP(authority[1:end])
		if ip == nil || ip.To4() != nil {
			return false
		}
		host = authority[:end+1]
		rest := authority[end+1:]
		if rest == "" {
			return true
		}
		if !strings.HasPrefix(rest, ":") {
			return false
		}
		return validPort(rest[1:])
	}
	if strings.Count(authority, ":") > 1 {
		return false
	}
	if h, port, ok := strings.Cut(authority, ":"); ok {
		host = h
		if !validPort(port) {
			return false
		}
	}
	if host == "" {
		return false
	}
	for i := 0; i < len(host); i++ {
		c := host[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_' {
			continue
		}
		return false
	}
	return true
}

func validPort(port string) bool {
	if port == "" || len(port) > 5 {
		return false
	}
	n := 0
	for i := 0; i < len(port); i++ {
		if port[i] < '0' || port[i] > '9' {
			return false
		}
		n = n*10 + int(port[i]-'0')
	}
	return n >= 1 && n <= 65535
}

// ---------------------------------------------------------------------------
// response writing
// ---------------------------------------------------------------------------

type headerPair struct{ name, value string }

var (
	httpWeekdays = [...]string{"Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"}
	httpMonths   = [...]string{"Jan", "Feb", "Mar", "Apr", "May", "Jun",
		"Jul", "Aug", "Sep", "Oct", "Nov", "Dec"}
)

// appendPad2 appends n as two digits; callers pass 0-99 fields.
func appendPad2(b []byte, n int) []byte {
	return append(b, byte('0'+n/10), byte('0'+n%10))
}

// appendHTTPDate appends t in httpDate's layout, byte for byte what
// AppendFormat produced, without re-parsing the layout on every
// response: the Date header is on every cover answer, and the
// layout walk was most of writeResponse's remaining cost. Years
// outside 0000-9999 keep the AppendFormat path, whose spelling for
// them this does not try to reproduce.
func appendHTTPDate(b []byte, t time.Time) []byte {
	year, month, day := t.Date()
	if year < 0 || year > 9999 {
		return t.AppendFormat(b, "Mon, 02 Jan 2006 15:04:05 GMT")
	}
	hour, min, sec := t.Clock()
	b = append(b, httpWeekdays[int(t.Weekday())]...)
	b = append(b, ", "...)
	b = appendPad2(b, day)
	b = append(b, ' ')
	b = append(b, httpMonths[int(month)-1]...)
	b = append(b, ' ')
	b = appendPad2(b, year/100)
	b = appendPad2(b, year%100)
	b = append(b, ' ')
	b = appendPad2(b, hour)
	b = append(b, ':')
	b = appendPad2(b, min)
	b = append(b, ':')
	b = appendPad2(b, sec)
	return append(b, " GMT"...)
}

func reasonPhrase(status int) string {
	switch status {
	case 200:
		return "OK"
	case 201:
		return "Created"
	case 303:
		return "See Other"
	case 304:
		return "Not Modified"
	case 400:
		return "Bad Request"
	case 401:
		return "Unauthorized"
	case 403:
		return "Forbidden"
	case 404:
		return "Not Found"
	case 405:
		return "Method Not Allowed"
	case 408:
		return "Request Timeout"
	case 413:
		return "Payload Too Large"
	case 414:
		return "URI Too Long"
	case 426:
		return "Upgrade Required"
	case 429:
		return "Too Many Requests"
	case 500:
		return "Internal Server Error"
	case 503:
		return "Service Unavailable"
	}
	return "Error"
}

// writeResponse emits one cover response with the game's header set, in
// the game's order: Server, Date, Content-Type, Content-Length,
// Cache-Control, X-Content-Type-Options, then any extras. A closing
// connection says so; a kept-alive one needs no header. HEAD carries the
// headers the equivalent GET would, including its Content-Length, and no
// body. Range and conditional headers never reach this function: the
// router ignores them and always serves the full body.
// serveAsset serves a static asset with a day of public cache;
// the shell references carry a content version, and no validator
// headers are emitted (the cover face never sends them).
func serveAsset(bw *bufio.Writer, req *requestHead, body []byte,
	contentType string, keep bool) {
	extras := []headerPair{{"Cache-Control", "public, max-age=86400"}}
	_ = writeResponse(bw, req, 200, contentType, body, extras, keep)
}

func writeResponse(bw *bufio.Writer, req *requestHead, status int, contentType string,
	body []byte, extras []headerPair, keepAlive bool) error {

	// Every cover answer funnels through here -- the JSON answers, writeError
	// and writeMethodNotAllowed included -- so this one capture is the
	// status the access log reports.
	if req != nil {
		req.respStatus = status
	}
	headOnly := req != nil && req.method == "HEAD"

	cacheControl := "no-cache"
	for _, h := range extras {
		if h.name == "Cache-Control" || strings.EqualFold(h.name, "Cache-Control") {
			cacheControl = h.value
		}
	}

	// Header built by appends into the writer's own available
	// buffer: every cover response passes through here, and the
	// bytes.Buffer + fmt.Fprintf form cost ~10 allocations and
	// ~600 B per response for a ~230 B header; even a pre-sized
	// slice was one allocation escaping to the heap. Appending into
	// AvailableBuffer and handing it back to Write is bufio's
	// documented zero-copy path -- Write just advances over bytes
	// already in its buffer. A header past the available space (a
	// long Set-Cookie extra, a nearly full buffer) grows onto the
	// heap and is copied in by Write, exactly as before. The bytes
	// on the wire are unchanged, Date included (appendHTTPDate,
	// httpDate's layout, no intermediate string), and the single
	// Flush at the end keeps the same packet shape.
	b := bw.AvailableBuffer()
	b = append(b, "HTTP/1.1 "...)
	b = strconv.AppendInt(b, int64(status), 10)
	b = append(b, ' ')
	b = append(b, reasonPhrase(status)...)
	b = append(b, "\r\nServer: "...)
	b = append(b, frontendToken...)
	b = append(b, "\r\nDate: "...)
	b = appendHTTPDate(b, time.Now().UTC())
	b = append(b, "\r\nContent-Type: "...)
	b = append(b, contentType...)
	b = append(b, "\r\nContent-Length: "...)
	b = strconv.AppendInt(b, int64(len(body)), 10)
	b = append(b, "\r\nCache-Control: "...)
	b = append(b, cacheControl...)
	b = append(b, "\r\nX-Content-Type-Options: nosniff\r\n"...)
	if !keepAlive {
		b = append(b, "Connection: close\r\n"...)
	}
	for _, h := range extras {
		if h.name == "Cache-Control" || h.name == "X-Content-Type-Options" ||
			strings.EqualFold(h.name, "Cache-Control") ||
			strings.EqualFold(h.name, "X-Content-Type-Options") {
			continue
		}
		b = append(b, h.name...)
		b = append(b, ": "...)
		b = append(b, h.value...)
		b = append(b, "\r\n"...)
	}
	b = append(b, "\r\n"...)

	hn, err := bw.Write(b)
	if err != nil {
		return err
	}
	bn := 0
	if !headOnly && len(body) > 0 {
		if bn, err = bw.Write(body); err != nil {
			return err
		}
	}
	if err := bw.Flush(); err != nil {
		return err
	}
	// Counted only once the flush landed: header plus the body
	// bytes actually written (a HEAD answer writes none), as
	// site out on the serving runtime. A failed flush may have
	// moved a prefix bufio does not report, so it counts
	// nothing rather than guessing.
	if req != nil && req.state != nil {
		req.state.trafficAdd("site", 0, int64(hn+bn))
	}
	return nil
}

// frontendBufPools recycle the per-connection bufio reader and
// writer: a fresh pair was two 4096 B buffers (plus the structs)
// for every accepted connection, scanner sheds included, where a
// pooled pair costs the Reset. Buffers are reset to nil on the
// way back, discarding anything unread or unflushed -- the
// connection is closing either way, and every cover answer
// flushes inside writeResponse, so no wire byte rides on it.
var frontendReaderPool = sync.Pool{New: func() interface{} {
	return bufio.NewReaderSize(nil, 4096)
}}

var frontendWriterPool = sync.Pool{New: func() interface{} {
	return bufio.NewWriterSize(nil, 4096)
}}

func frontendReader(r io.Reader) *bufio.Reader {
	br := frontendReaderPool.Get().(*bufio.Reader)
	br.Reset(r)
	return br
}

func putFrontendReader(br *bufio.Reader) {
	br.Reset(nil)
	frontendReaderPool.Put(br)
}

func frontendWriter(w io.Writer) *bufio.Writer {
	bw := frontendWriterPool.Get().(*bufio.Writer)
	bw.Reset(w)
	return bw
}

func putFrontendWriter(bw *bufio.Writer) {
	bw.Reset(nil)
	frontendWriterPool.Put(bw)
}

// jsonBufPool recycles the JSON documents' build buffer: the status
// poll answers through here every few seconds per browser, and a
// fresh buffer grew from nothing on every answer. A buffer that grew
// past the cap (a long leaderboard) is dropped instead of retained.
var jsonBufPool = sync.Pool{New: func() interface{} {
	b := make([]byte, 0, 256)
	return &b
}}

func jsonBuf() (*[]byte, []byte) {
	bp := jsonBufPool.Get().(*[]byte)
	return bp, (*bp)[:0]
}

func putJSONBuf(bp *[]byte, b []byte) {
	if cap(b) <= 8192 {
		*bp = b
		jsonBufPool.Put(bp)
	}
}

// appendJSONString appends s as a JSON string exactly as
// encoding/json with HTML escaping off spelled it: a pilot name or a
// path in a JSON document is data, not markup, so <, > and & stay
// raw; quote, backslash and the control bytes escape, an invalid
// UTF-8 byte becomes the literal replacement character, and U+2028/U+2029
// escape as encoding/json always escapes them. The reflection
// encoder this replaces cost the status answer 336 B and 4
// allocations (measured) to spell a fixed-shape document.
func appendJSONString(b []byte, s string) []byte {
	b = append(b, '"')
	start := 0
	for i := 0; i < len(s); {
		if c := s[i]; c < utf8.RuneSelf {
			if c >= 0x20 && c != '"' && c != '\\' {
				i++
				continue
			}
			b = append(b, s[start:i]...)
			switch c {
			case '\\', '"':
				b = append(b, '\\', c)
			case '\b':
				b = append(b, '\\', 'b')
			case '\f':
				b = append(b, '\\', 'f')
			case '\n':
				b = append(b, '\\', 'n')
			case '\r':
				b = append(b, '\\', 'r')
			case '\t':
				b = append(b, '\\', 't')
			default:
				b = append(b, '\\', 'u', '0', '0',
					"0123456789abcdef"[c>>4], "0123456789abcdef"[c&0xf])
			}
			i++
			start = i
			continue
		}
		c, size := utf8.DecodeRuneInString(s[i:])
		if c == utf8.RuneError && size == 1 {
			b = append(b, s[start:i]...)
			b = append(b, "�"...)
			i++
			start = i
			continue
		}
		if c == '\u2028' || c == '\u2029' {
			b = append(b, s[start:i]...)
			b = append(b, `\u202`...)
			b = append(b, byte('8'+c-'\u2028'))
			i += size
			start = i
			continue
		}
		i += size
	}
	b = append(b, s[start:]...)
	return append(b, '"')
}

// appendJSONError appends the {"error":...} document, with the path
// named when path is non-empty (the API 404 shape).
func appendJSONError(b []byte, msg, path string) []byte {
	b = append(b, `{"error":`...)
	b = appendJSONString(b, msg)
	if path != "" {
		b = append(b, `,"path":`...)
		b = appendJSONString(b, path)
	}
	return append(b, '}')
}

func writeJSONError(bw *bufio.Writer, req *requestHead, status int,
	msg string, extras []headerPair, keep bool) {
	bp, b := jsonBuf()
	b = appendJSONError(b, msg, "")
	_ = writeResponse(bw, req, status, jsonContent, b, extras, keep)
	putJSONBuf(bp, b)
}

// Constant extra-header sets, shared: writeResponse only reads them,
// and a fresh slice literal per OPTIONS/405/503/429 answer was an
// allocation for two constant pairs.
var (
	allowExtras      = []headerPair{{"Allow", allowMethods}}
	allowScoreExtras = []headerPair{{"Allow", allowScore}}
	subRetryExtras   = []headerPair{{"Retry-After", "10"}, {"Cache-Control", "no-store"}}
	noStoreExtras    = []headerPair{{"Cache-Control", "no-store"}}
	scoreRetryExtras = []headerPair{{"Retry-After", "60"}}
)

// writeError writes an application error: JSON for /api/* routes (with the
// path named on a 404), the game's HTML error page for everything else.
// A request that never parsed has no trustworthy path and gets the HTML
// form. Two statuses override the path-based choice so every form of the
// game answers them identically: a malformed or misframed request is the
// HTML app error even on an /api/* path (the framing, not the route, is
// what failed), and a 405 is the JSON method-not-allowed document with
// the Allow set, on API and page routes alike.
func (s *runtimeState) writeError(bw *bufio.Writer, req *requestHead, status int, keep bool) {
	if req == nil {
		req = &requestHead{}
	}
	// An unparsed request's error answer is still bytes this
	// runtime sent: carry the state so writeResponse counts it.
	if req.state == nil {
		req.state = s
	}
	if status == 405 {
		writeMethodNotAllowed(bw, req, keep)
		return
	}
	if status != 400 && strings.HasPrefix(req.path, "/api/") {
		if status == 404 {
			bp, b := jsonBuf()
			b = appendJSONError(b, "not found", req.path)
			_ = writeResponse(bw, req, status, jsonContent, b, nil, keep)
			putJSONBuf(bp, b)
			return
		}
		writeJSONError(bw, req, status, errorName(status), nil, keep)
		return
	}
	if status == 404 {
		// One 404 shape for every route, built from the
		// requested path alone (see notFoundPageFor): the
		// operator door unauthenticated must not differ
		// from an unknown path of the same length.
		_ = writeResponse(bw, req, status, htmlContent,
			notFoundPageFor(req.path), nil, keep)
		return
	}
	_ = writeResponse(bw, req, status, htmlContent,
		errorPageFor(status), nil, keep)
}

// errorName is the JSON error string for a status.
func errorName(status int) string {
	switch status {
	case 400:
		return "bad request"
	case 404:
		return "not found"
	case 405:
		return "method not allowed"
	case 408:
		return "request timeout"
	case 413:
		return "payload too large"
	case 414:
		return "uri too long"
	case 426:
		return "upgrade required"
	case 429:
		return "too many requests"
	case 503:
		return "server busy"
	}
	return "error"
}

// writeMethodNotAllowed is the 405 every unsupported method gets, with
// the Allow set the game actually implements.
func writeMethodNotAllowed(bw *bufio.Writer, req *requestHead, keep bool) {
	// Allow names only what the route actually implements: POST is
	// the score route alone, so a 405 elsewhere must not claim it.
	extras := allowExtras
	if req.path == "/api/score" {
		extras = allowScoreExtras
	}
	writeJSONError(bw, req, 405, "method not allowed", extras, keep)
}

// writeHeaderTooLarge writes the 400 for an oversized request head and
// closes: the head was never fully read, so the connection cannot be
// reused.
func (s *runtimeState) writeHeaderTooLarge(bw *bufio.Writer, req *requestHead) {
	s.writeError(bw, req, 400, false)
}

// ---------------------------------------------------------------------------
// request body
// ---------------------------------------------------------------------------

// coverBody is what readCoverBody made of a request body: the stored
// bytes (score submissions only), whether a score body was over the cap,
// and whether the connection must close after the response because the
// rest of the body was not drained.
type coverBody struct {
	data       []byte
	tooLarge   bool
	closeAfter bool
	// wire is the body length actually consumed from the
	// connection (decoded length for a chunked body, framing
	// excluded; zero when an over-bound body was left unread),
	// so the caller can report it as site in. Stored data is
	// capped and most bodies are drained unstored, so len(data)
	// cannot stand in for it.
	wire int64
}

// readCoverBody consumes a request body so the connection stays in sync
// for keep-alive, whatever the route then decides.
//
// Only a score submission's body is stored, capped at maxScoreBody: over
// the cap is a 413, with the excess drained (up to maxBodyDrain) so the
// connection can be reused. Every other body is drained and discarded
// under the same drain bound; past it the response is still written and
// the connection closes instead of reading without limit. Chunked bodies
// are decoded; a Content-Length riding along with chunked encoding
// (some tunnel/proxy ingresses restate the length they de-chunked) is
// dropped and the chunked framing wins, as Go's own server does --
// this process is the origin, so no downstream parser can disagree
// about where the body ends. A non-chunked transfer encoding or a
// malformed/conflicting length is a framing error and a 400.
func readCoverBody(br *bufio.Reader, bw *bufio.Writer, req *requestHead) (coverBody, error) {
	adminRoute := req.method == "POST" && app.adminScope(req.path) != ""
	// 媒体表单体也要存：只存 score/admin 时 /media/add 永远拿到
	// 空体、CSRF 必失败 403（bug-hunt P0-3）；/media/fetch 的
	// 粘贴直链与 /media/entry/rotate 的 CSRF 同理，漏存即空体。
	mediaRoute := req.method == "POST" &&
		(req.path == "/media/add" || req.path == "/media/fetch" ||
			req.path == "/media/entry/rotate")
	scoreRoute := req.method == "POST" &&
		(req.path == "/api/score" || adminRoute || mediaRoute)
	bodyCap := int64(maxScoreBody)
	if adminRoute {
		bodyCap = adminMaxBody
	}
	if mediaRoute {
		bodyCap = 16 << 10
	}
	te := req.headers["transfer-encoding"]
	clRaw, hasCL := req.headers["content-length"]
	chunked := false
	// Parts are folded in place: ToLower copied the whole value
	// and Split allocated a slice for a two-word vocabulary. The
	// ASCII fold decides the same spellings -- no non-ASCII rune
	// lower-cases into "chunked" or "identity" -- and TrimSpace
	// still bounds each part exactly as before.
	if te != "" {
		for {
			part, rest, more := strings.Cut(te, ",")
			part = strings.TrimSpace(part)
			switch {
			case equalFoldASCII(part, "chunked"):
				chunked = true
			case equalFoldASCII(part, "identity"):
			default:
				return coverBody{}, errBadRequest
			}
			if !more {
				break
			}
			te = rest
		}
	}
	if !chunked && !hasCL {
		return coverBody{}, nil
	}
	if containsFoldASCII(req.headers["expect"], "100-continue") {
		const interim = "HTTP/1.1 100 Continue\r\n\r\n"
		if _, err := bw.WriteString(interim); err != nil {
			return coverBody{}, err
		}
		if err := bw.Flush(); err != nil {
			return coverBody{}, err
		}
		// The interim answer bypasses writeResponse; count the
		// bytes it really sent here. Nil state (tests) is a
		// no-op inside trafficAdd.
		req.state.trafficAdd("site", 0, int64(len(interim)))
	}
	if chunked {
		return readChunkedBody(br, scoreRoute, bodyCap)
	}

	// Content-Length must be plain decimal digits. A comma-joined
	// repeat of the same value ("27, 27", how a merging proxy
	// restates a duplicated header) is one length said twice;
	// conflicting values are ambiguous framing and a 400.
	if clRaw == "" {
		return coverBody{}, errBadRequest
	}
	length := int64(-1)
	for {
		part, rest, more := strings.Cut(clRaw, ",")
		part = strings.TrimSpace(part)
		if part == "" {
			return coverBody{}, errBadRequest
		}
		n := int64(0)
		for i := 0; i < len(part); i++ {
			if part[i] < '0' || part[i] > '9' {
				return coverBody{}, errBadRequest
			}
			n = n*10 + int64(part[i]-'0')
			if n > maxBodyDrain {
				// Past the drain bound: answer, then close, without
				// reading a body of unbounded size first.
				return coverBody{tooLarge: scoreRoute, closeAfter: true}, nil
			}
		}
		if length >= 0 && n != length {
			return coverBody{}, errBadRequest
		}
		length = n
		if !more {
			break
		}
		clRaw = rest
	}
	if scoreRoute && length > bodyCap {
		if _, err := io.CopyN(io.Discard, br, length); err != nil {
			return coverBody{}, errBadRequest
		}
		return coverBody{tooLarge: true, wire: length}, nil
	}
	if scoreRoute {
		data := make([]byte, length)
		if _, err := io.ReadFull(br, data); err != nil {
			return coverBody{}, errBadRequest
		}
		return coverBody{data: data, wire: length}, nil
	}
	if _, err := io.CopyN(io.Discard, br, length); err != nil {
		return coverBody{}, errBadRequest
	}
	return coverBody{wire: length}, nil
}

// readChunkedBody decodes a chunked body under the same store and drain
// bounds as readCoverBody.
func readChunkedBody(br *bufio.Reader, scoreRoute bool, bodyCap int64) (coverBody, error) {
	var stored bytes.Buffer
	var total int64
	tooLarge := false
	for {
		line, err := readBodyLine(br)
		if err != nil {
			return coverBody{}, errBadRequest
		}
		sizeText, _, _ := strings.Cut(strings.TrimSpace(line), ";")
		size, err := strconv.ParseInt(strings.TrimSpace(sizeText), 16, 64)
		if err != nil || size < 0 {
			return coverBody{}, errBadRequest
		}
		if size == 0 {
			// Trailers, ended by a blank line, under a size bound.
			trailer := 0
			for {
				tline, err := readBodyLine(br)
				if err != nil {
					return coverBody{}, errBadRequest
				}
				trailer += len(tline)
				if trailer > maxRequestHead {
					return coverBody{}, errBadRequest
				}
				if strings.TrimRight(tline, "\r\n") == "" {
					break
				}
			}
			return coverBody{data: stored.Bytes(), tooLarge: tooLarge, wire: total}, nil
		}
		total += size
		if total > maxBodyDrain {
			// This chunk was never read; only the chunks
			// before it were consumed.
			return coverBody{tooLarge: scoreRoute, closeAfter: true, wire: total - size}, nil
		}
		if scoreRoute && total > bodyCap {
			tooLarge = true
		}
		if scoreRoute && !tooLarge {
			if _, err := io.CopyN(&stored, br, size); err != nil {
				return coverBody{}, errBadRequest
			}
		} else {
			if _, err := io.CopyN(io.Discard, br, size); err != nil {
				return coverBody{}, errBadRequest
			}
		}
		// The CRLF after each chunk.
		end, err := readBodyLine(br)
		if err != nil || strings.TrimRight(end, "\r\n") != "" {
			return coverBody{}, errBadRequest
		}
	}
}

// readBodyLine reads one CRLF/LF-terminated line with a size bound.
func readBodyLine(br *bufio.Reader) (string, error) {
	var line []byte
	for {
		part, err := br.ReadSlice('\n')
		line = append(line, part...)
		if len(line) > maxHeaderLine {
			return "", errBadRequest
		}
		if err == bufio.ErrBufferFull {
			continue
		}
		if err != nil {
			return "", err
		}
		return string(line), nil
	}
}

// ---------------------------------------------------------------------------
// routing
// ---------------------------------------------------------------------------

func (s *runtimeState) tokenOK(got, want string) bool {
	if want == "" {
		return false
	}
	gotB, wantB := []byte(got), []byte(want)
	a := sha256.Sum256(gotB)
	b := sha256.Sum256(wantB)
	zeroizeBytes(gotB)
	zeroizeBytes(wantB)
	ok := subtle.ConstantTimeCompare(a[:], b[:]) == 1
	zeroizeBytes(a[:])
	zeroizeBytes(b[:])
	return ok
}
