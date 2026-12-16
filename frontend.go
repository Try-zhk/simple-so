package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// respond answers one request. Returns whether the connection should
// stay open. Routing is on the normalised path for cover routes and on
// the exact raw spelling for the subscription, the relay (handled before
// this point) and the health endpoints.
func (s *runtimeState) respond(bw *bufio.Writer, req *requestHead, body coverBody, keep bool) bool {
	if !s.tunnelGateAllowed(req) {
		s.writeError(bw, req, 404, keep)
		return keep
	}
	keep = keep && !body.closeAfter
	path := req.path
	if strings.ContainsAny(path, "\\\x00") {
		s.writeError(bw, req, 400, false)
		return false
	}
	if len(path) > 4096 {
		s.writeError(bw, req, 414, false)
		return false
	}

	// A honeypot token presented to the subscription path trips
	// the alarm whatever the method: restricting the check to
	// GET/HEAD let a POST probe read the decoy without a sound.
	if s.subPath != "" && equalSubPath(req.exactPath(), s.subPath) &&
		req.method != "GET" && req.method != "HEAD" {
		toks := queryValues(req.query, "token")
		if h := req.headers["x-sub-token"]; h != "" {
			// Duplicate headers arrive comma-joined; check
			// each spelling (whole string kept too: a real
			// token may contain a comma).
			toks = append(toks, h)
			for _, part := range strings.Split(h, ",") {
				if part = strings.TrimSpace(part); part != "" {
					toks = append(toks, part)
				}
			}
		}
		for _, tok := range toks {
			if s.checkHoneypot(tok) {
				s.writeError(bw, req, 404, keep)
				return keep
			}
		}
	}

	// OPTIONS is answered for any cover path, known or unknown, with an
	// empty body and the implemented method set. Answering it before the
	// subscription check keeps an OPTIONS probe of that path
	// indistinguishable from an OPTIONS probe of any other path.
	if req.method == "OPTIONS" {
		extras := allowExtras
		if path == "/api/score" {
			extras = allowScoreExtras
		}
		_ = writeResponse(bw, req, 200, "text/plain", nil, extras, keep)
		return keep
	}

	// Admin doors: /admin (game settings) and the operator path
	// (node variables). Exact raw spelling only, like the
	// subscription: an encoded or normalised spelling is a cover
	// request and gets the game 404.
	if s.adminScope(path) != "" && req.exactPath() == path {
		return s.respondAdmin(bw, req, body, keep)
	}

	// Subscription endpoint. Exact raw spelling only: an encoded,
	// dot-segment or absolute-form spelling of the path is a cover
	// request and falls through to the game's 404, so normalisation can
	// never become a second way in. Unauthenticated (when a token is
	// configured) is the same application 404 an unknown path gets.
	if (req.method == "GET" || req.method == "HEAD") &&
		s.subPath != "" && equalSubPath(req.exactPath(), s.subPath) {
		// The token check runs unconditionally: with no
		// ACCESS_TOKEN configured the subscription is open, but a
		// presented honeypot token must still trip the alarm
		// instead of being served like any other request.
		toks := queryValues(req.query, "token")
		if h := req.headers["x-sub-token"]; h != "" {
			// Duplicate headers arrive comma-joined; check
			// each spelling (whole string kept too: a real
			// token may contain a comma).
			toks = append(toks, h)
			for _, part := range strings.Split(h, ",") {
				if part = strings.TrimSpace(part); part != "" {
					toks = append(toks, part)
				}
			}
		}
		if !s.subTokensAccepted(toks, s.clientRateKey(req)) {
			s.writeError(bw, req, 404, keep)
			return keep
		}
		s.mu.RLock()
		sub := s.cachedSub
		s.mu.RUnlock()
		if sub == "" {
			// Not ready yet: the background goroutine fills cachedSub a
			// few seconds after boot. Do not refresh synchronously here --
			// refreshSubscription calls detectPublicIP when the IP is
			// empty, and that outbound probe would hold this request open
			// for the probe's whole timeout. A 503 with Retry-After is
			// what a subscription client retries on; a placeholder address
			// (127.0.0.1) would be a dead node, which is worse.
			_ = writeResponse(bw, req, 503, plainContent,
				subNotReadyBody, subRetryExtras, keep)
			return keep
		}
		s.publishSubscriptionFile(sub)
		_ = writeResponse(bw, req, 200, plainContent, aliasBytes(sub),
			noStoreExtras, keep)
		return keep
	}

	// Media desk (default on, homepage-linked): while explicitly
	// disabled /media falls through to the ordinary game 404.
	if s.mediaEnabled() && (path == "/media" || strings.HasPrefix(path, "/media/")) {
		return s.respondMedia(bw, req, body, keep)
	}
	if (req.method == "GET" || req.method == "HEAD") &&
		(strings.HasPrefix(path, "/gallery/img/") ||
			strings.HasPrefix(path, "/gallery/download/")) {
		// Exact spelling first, generation second: a mangled,
		// suffix-less or multi-segment name must 404 without
		// drawing (and caching) a picture nobody legitimately
		// asked for. The old last-segment parse also served
		// /gallery/img/x/<slug>.png.
		slug, download, slugOK := gallerySlugFromPath(path)
		if req.exactPath() != path || !slugOK {
			s.writeError(bw, req, 404, keep)
			return keep
		}
		data, item := galleryPNG(slug)
		if data == nil {
			s.writeError(bw, req, 404, keep)
			return keep
		}
		// Same public day-cache the retired forms send; the
		// engine used to fall back to no-cache, so every gallery
		// view re-downloaded the full PNGs through the tunnel.
		extras := []headerPair{{"Cache-Control", "public, max-age=86400"}}
		if download {
			extras = append(extras, headerPair{"Content-Disposition",
				"attachment; filename=\"" + item.Slug + ".png\""})
		}
		_ = writeResponse(bw, req, 200, "image/png", data, extras, keep)
		return keep
	}
	if (req.method == "GET" || req.method == "HEAD") &&
		strings.HasPrefix(path, "/gallery/") {
		// Saturating digit parse, matching the retired forms:
		// strconv.Atoi overflowed on a huge page number and the
		// route fell through to 404 instead of clamping to the
		// last page like /gallery/999 does.
		digits := path[len("/gallery/"):]
		n, digitsOK := 0, digits != ""
		for i := 0; i < len(digits); i++ {
			if digits[i] < '0' || digits[i] > '9' {
				digitsOK = false
				break
			}
			if n < 999999 {
				n = n*10 + int(digits[i]-'0')
				if n > 999999 {
					n = 999999
				}
			}
		}
		if digitsOK && req.exactPath() == path {
			_ = writeResponse(bw, req, 200, htmlContent,
				[]byte(galleryPage(n)), nil, keep)
			return keep
		}
	}

	// Method gate: POST is only for the score route, and every other
	// write or unknown method token is a 405 on any path, known or
	// unknown. GET/HEAD to the score write route is likewise a 405;
	// GET/HEAD anywhere else falls through to the cover routes, where
	// an unknown path -- a plain, non-upgrade /ws included, since the
	// relay only intercepts a GET WebSocket upgrade before this point
	// -- is the app 404. OPTIONS was answered above, for known and
	// unknown paths alike.
	switch req.method {
	case "POST":
		if path != "/api/score" {
			writeMethodNotAllowed(bw, req, keep)
			return keep
		}
		return s.respondScore(bw, req, body, keep)
	case "GET", "HEAD":
		if path == "/api/score" {
			writeMethodNotAllowed(bw, req, keep)
			return keep
		}
		// fall through to the cover routes below
	default:
		// CONNECT, lowercase spellings and every other method token.
		writeMethodNotAllowed(bw, req, keep)
		return keep
	}

	// Tunnel visitors bucket by CF-Connecting-IP (clientRateKey),
	// not the connector loopback address every tunnel session
	// used to share as one lobby pilot.
	key := s.clientRateKey(req)
	switch path {
	case "/":
		// The game page issues the lobby session cookie (when the browser
		// does not already carry a valid one) and keys presence on it,
		// so distinct browsers behind one address count separately.
		// writeResponse carries Set-Cookie through its extras like any
		// other header.
		skey, setCookie := sessionKey(req, key, true)
		// Admission-gated creation (admitHomeSession): a
		// forged distinct cookie per load used to mint a
		// lobby session every time, fill the room and 503
		// the relay permanently, bypassing the presence
		// reserve. The page still serves 200 when a new
		// session is not admitted; it just is not counted.
		s.admitHomeSession(skey, key)
		var extras []headerPair
		if setCookie != "" {
			extras = []headerPair{{"Set-Cookie", setCookie}}
		}
		_ = writeResponse(bw, req, 200, htmlContent,
			arenaShellBytes, extras, keep)
	case "/spectate":
		_ = writeResponse(bw, req, 200, htmlContent,
			[]byte(spectatePage), nil, keep)
	case "/api/spectate":
		_ = writeResponse(bw, req, 200, jsonContent,
			s.spectateJSON(), nil, keep)
	case "/gallery":
		if req.exactPath() != path {
			s.writeError(bw, req, 404, keep)
			return keep
		}
		_ = writeResponse(bw, req, 200, htmlContent,
			[]byte(galleryPage(1)), nil, keep)
	case "/leaderboard":
		bp, b := jsonBuf()
		b = s.driftState().appendLeaderboardHTML(b, 20)
		_ = writeResponse(bw, req, 200, htmlContent, b, nil, keep)
		putJSONBuf(bp, b)
	case "/about":
		_ = writeResponse(bw, req, 200, htmlContent,
			driftlineAboutPageBytes, nil, keep)
	case "/api/status":
		// A status poll is refresh-only on both keys: it extends a
		// lobby session the game page created, by cookie when one is
		// presented and by address otherwise, but never creates one,
		// so a lone API probe invents no pilot. No cookie is issued
		// here either: the game page is where a browser joins the lobby.
		if id := sessionCookieFromRequest(req); id != "" {
			s.driftState().touchSession("c:"+id, false)
		}
		// No cookie, no refresh: a cookieless poll must not keep an
		// address entry alive, or a health checker alone would hold
		// a phantom player in the lobby forever.
		snap, uptime := s.snapshotValues()
		bp, b := jsonBuf()
		b = appendStatusJSON(b, snap, uptime)
		_ = writeResponse(bw, req, 200, jsonContent, b, nil, keep)
		putJSONBuf(bp, b)
	case "/api/rooms":
		snap, _ := s.snapshotValues()
		bp, b := jsonBuf()
		b = appendRoomsJSON(b, snap)
		_ = writeResponse(bw, req, 200, jsonContent, b, nil, keep)
		putJSONBuf(bp, b)
	case "/api/leaderboard":
		bp, b := jsonBuf()
		b = s.driftState().appendScoresJSON(b, 20)
		_ = writeResponse(bw, req, 200, jsonContent, b, nil, keep)
		putJSONBuf(bp, b)
	case "/api/assets":
		bp, b := jsonBuf()
		b = appendAssetsJSON(b, s.verifyAssetPack())
		_ = writeResponse(bw, req, 200, jsonContent, b, nil, keep)
		putJSONBuf(bp, b)
	case "/health", "/healthz", "/ping":
		// Public health, exact spelling only: an encoded, normalised or
		// absolute-form spelling is an unknown cover route.
		if req.exactPath() != path {
			s.writeError(bw, req, 404, keep)
			return keep
		}
		snap, uptime := s.snapshotValues()
		bp, b := jsonBuf()
		b = append(b, `{"status":"ok",`...)
		b = appendStatusFields(b, snap, uptime)
		b = append(b, '}')
		_ = writeResponse(bw, req, 200, jsonContent, b, nil, keep)
		putJSONBuf(bp, b)
	case "/assets/arena.css":
		serveAsset(bw, req, arenaCSSBytes, "text/css; charset=utf-8", keep)
	case "/assets/arena.js":
		serveAsset(bw, req, arenaJSBytes, "text/javascript; charset=utf-8", keep)
	case "/assets/game.css":
		serveAsset(bw, req, gameCSSBytes, "text/css; charset=utf-8", keep)
	case "/assets/game.js":
		serveAsset(bw, req, gameJSBytes, "text/javascript; charset=utf-8", keep)
	case "/assets/arena.json":
		_ = writeResponse(bw, req, 200, jsonContent, arenaJSONBytes, nil, keep)
	case "/favicon.ico":
		_ = writeResponse(bw, req, 200, "image/x-icon", faviconICO, nil, keep)
	case "/robots.txt":
		_ = writeResponse(bw, req, 200, robotsContent, s.robotsBody(), nil, keep)
	default:
		s.writeError(bw, req, 404, keep)
	}
	return keep
}

// sessionKey resolves the lobby session key for one request: the
// driftline_session cookie when a valid one is presented, a freshly
// issued cookie (returned as a Set-Cookie value) when issue is set and
// none was presented, and the client address key otherwise. The "c:"
// prefix keeps cookie sessions and address sessions in one table
// without collisions.
func sessionKey(req *requestHead, addrKey string, issue bool) (key, setCookie string) {
	if id := sessionCookieFromRequest(req); id != "" {
		return "c:" + id, ""
	}
	if issue {
		if id := newSessionID(); id != "" {
			// Presence is keyed by address until the browser presents
			// the cookie back: keying it on the freshly issued id made
			// every cookieless page load a distinct "player", so a few
			// probes from one address reported a lobby that was not
			// there. The cookie is still issued; once it comes back,
			// the address entry is retired (see the game-page route).
			return addrKey, sessionSetCookie(id)
		}
	}
	return addrKey, ""
}

// admitHomeSession creates/refreshes the homepage lobby
// session under the same capacity-reserve口径 as presence:
// a NEW session is admitted only below
// driftlineCapacity-relayReserveSlots, so homepage floods
// can never spend the relay's reserve slots. An existing
// live session always refreshes. The cookie handover (new
// cookie session replacing this address's entry) is net-zero
// and admitted even at the cap, retiring the address entry.
//
// Per-IP distinct-creation rate: at most
// homeSessionDistinctPerIP new sessions per address per
// minute. NAT取舍声明: more than that many genuinely new
// browsers behind one NAT address inside a minute still get
// the page (200) and can play via status poll; only their
// lobby counting waits for the window to slide. One address
// therefore cannot fill even the non-reserve room alone.
// site_time.go owns the session table; this is the core
// call-side admission, atomic under st.mu so check+create
// cannot race a concurrent flood past the cap.
const (
	homeSessionDistinctPerIP = 8
	homeSessionWindow        = time.Minute
)

func (s *runtimeState) admitHomeSession(skey, addrKey string) bool {
	if skey == "" {
		return false
	}
	st := s.driftState()
	now := time.Now()
	s.homeSessMu.Lock()
	defer s.homeSessMu.Unlock()
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.sessions == nil {
		st.sessions = make(map[string]time.Time)
	}
	if seen, ok := st.sessions[skey]; ok &&
		now.Sub(seen) <= driftlineSessionTTL {
		st.sessions[skey] = now
		// No address-entry delete on refresh: that entry may
		// be a cookieless neighbour behind the same NAT, and
		// deleting it on every page load kept erasing them.
		// Handover (new cookie session) below still retires
		// it; otherwise it expires on its own TTL.
		return true
	}
	// New (or expired) session. Handover from a live address
	// entry is net-zero against the cap.
	handover := false
	if skey != addrKey {
		if seen, ok := st.sessions[addrKey]; ok &&
			now.Sub(seen) <= driftlineSessionTTL {
			handover = true
		}
	}
	if !handover &&
		st.countForAdmissionLocked(now) >= driftlineCapacity-relayReserveSlots {
		return false
	}
	// Per-IP distinct rate (handover is not a new pilot),
	// charged to the ONE table presence also charges:
	// two independent 8/min buckets stacked to 16
	// distinct pilots from one address, and with the
	// capped UDP join contribution the non-reserve room
	// filled from a single IP plus spoofed UDP.
	if !handover && addrKey != "" {
		if !st.distinctHits.charge(addrKey, now,
			homeSessionDistinctPerIP, homeSessionWindow) {
			return false
		}
	}
	if handover {
		// Net-zero swap first, so a full table cannot refuse
		// a handover that frees its own slot.
		delete(st.sessions, addrKey)
		st.sessions[skey] = now
		return true
	}
	if !st.admitSessionLocked(now) {
		return false // table full of live sessions: refuse, never overflow it
	}
	st.sessions[skey] = now
	return true
}

// respondScore handles POST /api/score: size cap, JSON payload, name
// sanitisation, score clamp, per-address rate limit, then the store.
func (s *runtimeState) respondScore(bw *bufio.Writer, req *requestHead, body coverBody, keep bool) bool {
	if body.tooLarge {
		writeJSONError(bw, req, 413, "payload too large", nil, keep)
		return keep
	}
	// A null (or otherwise non-object) payload used to decode
	// into the zero struct and land a pilot/0 row on the board.
	// Explicit null fields are the same non-submission.
	if trimmed := bytes.TrimSpace(body.data); len(trimmed) == 0 ||
		trimmed[0] != '{' {
		writeJSONError(bw, req, 400, "bad score payload", nil, keep)
		return keep
	}
	var payload struct {
		Name  *string      `json:"name"`
		Score *json.Number `json:"score"`
	}
	var rawFields map[string]json.RawMessage
	if err := json.Unmarshal(body.data, &rawFields); err != nil {
		writeJSONError(bw, req, 400, "bad score payload", nil, keep)
		return keep
	}
	for _, k := range []string{"name", "score"} {
		if raw, ok := rawFields[k]; ok &&
			string(bytes.TrimSpace(raw)) == "null" {
			writeJSONError(bw, req, 400, "bad score payload", nil, keep)
			return keep
		}
	}
	dec := json.NewDecoder(bytes.NewReader(body.data))
	dec.UseNumber()
	if err := dec.Decode(&payload); err != nil {
		writeJSONError(bw, req, 400, "bad score payload", nil, keep)
		return keep
	}
	// Nothing may trail the JSON document.
	if dec.More() {
		writeJSONError(bw, req, 400, "bad score payload", nil, keep)
		return keep
	}
	name := "pilot"
	if payload.Name != nil {
		name = sanitizeScoreName(*payload.Name)
	}
	score := 0
	if payload.Score != nil {
		score = clampScoreNumber(*payload.Score)
	}
	key := s.clientRateKey(req)
	st := s.driftState()
	if !st.allowScore(key) {
		writeJSONError(bw, req, 429, "too many requests", scoreRetryExtras, keep)
		return keep
	}
	// A score submission is refresh-only like a status poll: it
	// extends an existing cookie or address session but creates
	// neither, and issues no cookie -- the game page is where a browser
	// joins the lobby. The rate limit above stays keyed on the
	// address.
	if id := sessionCookieFromRequest(req); id != "" {
		st.touchSession("c:"+id, false)
	}
	entry, saved, persisted := st.addScoreState(
		s.runtimeDir, name, score, 0)
	switch {
	case persisted:
		s.logScore(entry.Score)
	case saved:
		// On the board but not on disk: the one failure the
		// operator needs to see. A trimmed-off score is
		// neither -- it used to log "store write failed"
		// (unbudgeted) on a healthy disk, so a full board
		// plus rotating sourcesspammed a false alarm forever.
		s.logScoreStoreFailed()
	}
	// Split save state: saved = accepted onto the board
	// (memory, always true at 201), persisted = written to
	// disk. Conflating them told clients a visible score
	// was lost whenever the state directory was read-only.
	bp, b := jsonBuf()
	b = append(b, `{"saved":`...)
	b = strconv.AppendBool(b, saved)
	b = append(b, `,"persisted":`...)
	b = strconv.AppendBool(b, persisted)
	b = append(b, `,"name":`...)
	b = appendJSONString(b, entry.Name)
	b = append(b, `,"score":`...)
	b = strconv.AppendInt(b, int64(entry.Score), 10)
	b = append(b, '}')
	_ = writeResponse(bw, req, 201, jsonContent, b, nil, keep)
	putJSONBuf(bp, b)
	return keep
}

// clampScoreNumber converts a JSON number to a clamped score. A magnitude
// past float64 range clamps by sign rather than failing the submission.
func clampScoreNumber(n json.Number) int {
	f, err := n.Float64()
	if err != nil {
		if strings.HasPrefix(n.String(), "-") {
			return 0
		}
		return 1000000
	}
	if f <= 0 {
		return 0
	}
	if f >= 1000000 {
		return 1000000
	}
	return int(f)
}

// equalSubPath reports whether exact, trailing slashes trimmed,
// equals "/" + sub with trailing slashes trimmed -- the comparison
// respond and logAccess make on every request, without building
// the concatenated string to compare against.
func equalSubPath(exact, sub string) bool {
	a := trimTrailingSlash(exact)
	// Virtual length of "/" + sub after trimming: at least the
	// leading slash itself survives.
	n := 1 + len(sub)
	for n > 1 && sub[n-2] == '/' {
		n--
	}
	return len(a) == n && a[0] == '/' && a[1:] == sub[:n-1]
}

func trimTrailingSlash(p string) string {
	for len(p) > 1 && strings.HasSuffix(p, "/") {
		p = p[:len(p)-1]
	}
	return p
}

// queryValues returns every value presented for key, URL-decoded.
// A token check that only reads the first raw value is evaded by
// "token=wrong&token=<honeypot>" and by percent-encoding the
// decoy; both spellings must reach the checker.
func queryValues(query, key string) []string {
	var out []string
	for query != "" {
		var pair string
		if idx := strings.IndexByte(query, '&'); idx >= 0 {
			pair, query = query[:idx], query[idx+1:]
		} else {
			pair, query = query, ""
		}
		if pair == "" {
			continue
		}
		k, v, _ := strings.Cut(pair, "=")
		if dk, err := url.QueryUnescape(k); err == nil {
			k = dk
		}
		if k != key {
			continue
		}
		if dv, err := url.QueryUnescape(v); err == nil {
			v = dv
		}
		out = append(out, v)
	}
	return out
}

func queryValue(query, key string) string {
	if vals := queryValues(query, key); len(vals) > 0 {
		return vals[0]
	}
	return ""
}

// ---------------------------------------------------------------------------
// connection serving
// ---------------------------------------------------------------------------

// serveFrontend answers HTTP on an already-accepted connection. `first`
// holds bytes the multiplexer consumed while sniffing, and is replayed in
// front.
func (s *runtimeState) serveFrontend(conn net.Conn, first []byte, remote string) {
	// Close with a half-close first, then the full close.
	//
	// A bare conn.Close() right after a write discards whatever is still
	// in the socket buffer and sends RST instead of FIN, so a peer that
	// was answered with a 400 sees ECONNRESET and no response at all.
	// CloseWrite flushes and shuts the send side, which is what makes the
	// 400 reach the scanner; the full Close then releases the descriptor.
	// Held frontend connections are not lobby presence by themselves
	// (see playersOnline): only game sessions and joined presence
	// sockets count, so parallel connections from one browser stay
	// one pilot.
	defer func() {
		if tc, ok := conn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		_ = conn.Close()
	}()
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(30 * time.Second)
	}

	var r io.Reader = conn
	if len(first) > 0 {
		r = io.MultiReader(bytes.NewReader(first), conn)
	}
	br := frontendReader(r)
	bw := frontendWriter(conn)
	defer putFrontendReader(br)
	defer putFrontendWriter(bw)
	// remote is the peer address admitConn formatted once for
	// this connection, not per keep-alive request.

	for served := 0; served < maxRequestsConn; served++ {
		_ = conn.SetReadDeadline(time.Now().Add(headReadTimeout))

		raw, req, err := readRequestHead(br)
		if err == errHeadTooLarge {
			_ = conn.SetWriteDeadline(time.Now().Add(writeTimeout))
			s.writeHeaderTooLarge(bw, nil)
			return
		}
		if err == errURITooLarge {
			_ = conn.SetWriteDeadline(time.Now().Add(writeTimeout))
			s.writeError(bw, nil, 414, false)
			return
		}
		if err != nil {
			if err == errBadRequest {
				_ = conn.SetWriteDeadline(time.Now().Add(writeTimeout))
				s.writeError(bw, nil, 400, false)
			} else if isTimeoutErr(err) {
				_ = conn.SetWriteDeadline(time.Now().Add(writeTimeout))
				s.writeError(bw, nil, 408, false)
			}
			return
		}

		// The peer address rides on the request: lobby sessions and the
		// score rate limit are keyed on it.
		req.remote = remote
		req.state = s
		req.extendWrite = func() {
			_ = conn.SetWriteDeadline(time.Now().Add(writeTimeout))
		}
		// The parsed head is site in -- except a relay upgrade,
		// whose head serveRelay reports as ws in; counting it
		// in both would double it. A relay head shed by the
		// gate or the rate limits below never reaches the
		// splice, so those branches count it as site in
		// instead: the bytes arrived either way.
		relay := s.isRelayUpgrade(req)
		if !relay {
			s.trafficAdd("site", int64(len(raw)), 0)
		}
		// Tunnel-role gate before relay/presence/respond: panel-only
		// fails closed on loopback for everything but console+health.
		if !s.tunnelGateAllowed(req) {
			if relay {
				s.trafficAdd("site", int64(len(raw)), 0)
			}
			_ = conn.SetWriteDeadline(time.Now().Add(writeTimeout))
			s.writeError(bw, req, 404, false)
			_ = bw.Flush()
			return
		}
		// Every loopback request is charged here, not only
		// tunnel-origin ones: the sniff/accept paths exempted
		// loopback so tunnel visitors could bucket per
		// CF-Connecting-IP, and a direct loopback request with no
		// CF headers must still land in its own (peer) bucket or
		// a local flood is unlimited. Non-loopback connections
		// were charged once at the sniff/accept -- for the
		// first request. Keep-alive successors are charged
		// here per request: charging only the connection made
		// the nominal 30 req/s into 100x that on one socket.
		if isLoopbackRemote(remote) && !s.allowLoopbackRequest(req) {
			if relay {
				s.trafficAdd("site", int64(len(raw)), 0)
			}
			_ = conn.SetWriteDeadline(time.Now().Add(writeTimeout))
			_ = writeResponse(bw, req, 503, jsonContent,
				[]byte(`{"error":"room full","capacity":32}`), nil, false)
			_ = bw.Flush()
			return
		}
		if served > 0 && !isLoopbackRemote(remote) &&
			!s.limiter.allow(clientKeyAddr(remote)) {
			if relay {
				s.trafficAdd("site", int64(len(raw)), 0)
			}
			_ = conn.SetWriteDeadline(time.Now().Add(writeTimeout))
			_ = writeResponse(bw, req, 503, jsonContent,
				[]byte(`{"error":"room full","capacity":32}`), nil, false)
			_ = bw.Flush()
			return
		}

		// A relayed client arrives through the connector as plain HTTP on
		// this port. The vmess+ws inbound listens on a loopback-only port,
		// so the upgrade is handed to it here, head bytes unchanged and
		// any early data still buffered in br forwarded with it. The
		// browser client's presence/telemetry join takes the same path:
		// the upgrade is accepted, the join is met with silence (no
		// welcome or state message, as the about page says), and the
		// game keeps playing on its status poll either way.
		if relay {
			s.serveRelay(conn, br, raw)
			return
		}
		// Relay not live: the claimed presence socket still upgrades
		// and joins silently (presence_ws.go), so the game page's
		// socket works in every deployment shape.
		if isPresenceUpgrade(req) {
			s.servePresenceWS(conn, br, bw, req)
			return
		}

		// Consume the body before routing so keep-alive stays in sync
		// whatever the answer is.
		_ = conn.SetReadDeadline(time.Now().Add(headReadTimeout))
		_ = conn.SetWriteDeadline(time.Now().Add(writeTimeout))
		body, err := readCoverBody(br, bw, req)
		if err != nil {
			s.writeError(bw, req, 400, false)
			return
		}
		// The consumed body completes the site-in tally the
		// head started. A body that failed mid-read counts
		// nothing: how much arrived is not reported back.
		if body.wire > 0 {
			s.trafficAdd("site", body.wire, 0)
		}

		// The connection closes after coverKeepaliveRequests responses
		// instead of being held open without limit.
		keep := req.keepAlive && served < coverKeepaliveRequests-1
		more := s.respond(bw, req, body, keep)
		// Access log after the answer: known cover routes only, under
		// budget; unknown routes -- the subscription included -- are
		// never logged (site_accesslog.go).
		s.logAccess(req)
		if !more || !keep {
			return
		}
		// Park on the keep-alive timeout rather than the header timeout.
		_ = conn.SetReadDeadline(time.Now().Add(idleKeepAlive))
	}
}
