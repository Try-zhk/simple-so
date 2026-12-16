package main

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"
)

// serveFrontendListener accepts on a listener the game frontend owns
// directly (the transport on its own port).
// listenFrontend binds synchronously so service_start can report the failure,
// then serves in the background.
func (s *runtimeState) listenFrontend(listenAddr string) error {
	return s.listenFrontendGen(0, listenAddr)
}

// listenFrontendGen is listenFrontend with the rt0
// generation install gate (see listenMultiplexerGen).
func (s *runtimeState) listenFrontendGen(gen uint64, listenAddr string) error {
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return err
	}
	stopCh, ok := s.installListenerGen(gen, ln)
	if !ok {
		return fmt.Errorf("runtime stopped during boot")
	}
	go s.serveFrontendListenerStop(ln, stopCh)
	return nil
}

func (s *runtimeState) serveFrontendListener(ln net.Listener) {
	s.serveFrontendListenerStop(ln, s.stopChan())
}

func (s *runtimeState) serveFrontendListenerStop(ln net.Listener, stopCh <-chan struct{}) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
				time.Sleep(50 * time.Millisecond)
				continue
			}
		}
		admitted, over, key, remote := s.admitConn(conn)
		if !admitted {
			continue
		}
		go func(c net.Conn, over bool, key, remote string) {
			defer s.releaseConn(key, over)
			defer recoverConn()
			if over {
				// Same post-classification shed as the multiplexer:
				// sniff first, then status/health readable and the
				// room-full 503 for other HTTP, silent FIN for TLS.
				_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
				head := make([]byte, 6)
				n, err := io.ReadFull(c, head)
				_ = c.SetReadDeadline(time.Time{})
				if err == nil && n > 0 {
					s.serveOverCapacity(c, head[:n], key, remote)
				}
				_ = c.Close()
				return
			}
			// This listener only ever serves the game frontend, so the
			// rate limit applies to every connection here -- there is no
			// TLS client to confuse. The multiplexer's path applies it
			// after the first-byte sniff instead. Loopback is charged
			// per request in serveFrontend, as on the multiplexer.
			if !isLoopbackRemote(remote) && !s.limiter.allow(key) {
				s.writeServiceUnavailable(c)
				_ = c.Close()
				return
			}
			s.serveFrontend(c, nil, remote)
		}(conn, over, key, remote)
	}
}

// overCapacityReadable reports whether one parsed request is a status
// or health read: the answers that stay readable when the room is at
// capacity. The status route matches on the normalised path, the
// health trio on the exact spelling only, exactly as the router
// serves them; only GET and HEAD read.
func overCapacityReadable(req *requestHead) bool {
	if req == nil || (req.method != "GET" && req.method != "HEAD") {
		return false
	}
	if req.path == "/api/status" {
		return true
	}
	switch req.path {
	case "/health", "/healthz", "/ping":
		return req.exactPath() == req.path
	}
	return false
}

// serveOverCapacity answers one connection past the per-IP or global
// ceiling, after the first-bytes classification. TLS gets the silent
// graceful close it always got. HTTP is parsed -- one bounded head,
// inside the overflow pool that already bounds how many such
// connections can be waiting -- and only a status or health read is
// served, as a single Connection: close response under the same rate
// limit ordinary HTTP answers under; every other request, and a head
// that does not parse, gets the room-full 503. The capacity therefore
// gates joins and game connections without gating the poll that
// reports the room full, in this form and in the retired forms alike.
func (s *runtimeState) serveOverCapacity(conn net.Conn, first []byte, key, remote string) {
	if isTLSClientHello(first) {
		drainAndCloseWrite(conn)
		return
	}
	var r io.Reader = conn
	if len(first) > 0 {
		r = io.MultiReader(bytes.NewReader(first), conn)
	}
	br := frontendReader(r)
	bw := frontendWriter(conn)
	defer putFrontendReader(br)
	defer putFrontendWriter(bw)
	_ = conn.SetReadDeadline(time.Now().Add(headReadTimeout))
	raw, req, err := readRequestHead(br)
	if err == nil {
		req.remote = remote
		req.state = s
		// Tunnel arrivals bucket by CF-Connecting-IP here too;
		// the accept-time key is the connector loopback for all.
		if s.tunnelOrigin(req) {
			key = s.clientRateKey(req)
		}
		// Head bytes are site in, except a relay upgrade the
		// rescue below may splice (serveRelay reports it as
		// ws in; a shed rescue counts it as site in there).
		if !(s.tunnelOrigin(req) && s.isRelayUpgrade(req)) {
			s.trafficAdd("site", int64(len(raw)), 0)
		}
	}
	// Tunnel WebSocket rescue: relay/presence upgrades arrive
	// from the connector loopback, so the aggregate loopback
	// admit bucket filled first and every tunnel WS join got
	// the room-full 503 while direct visitors still joined.
	// A proven tunnel upgrade is re-bucketed per visitor
	// (per-IP ceiling + loopback rate aggregate) and must
	// still take a global connection slot; the overflow slot
	// the caller holds bounds how many rescues can wait.
	// Non-tunnel WS keeps the exact shed.
	if err == nil && s.tunnelOrigin(req) &&
		(s.isRelayUpgrade(req) || isPresenceUpgrade(req)) {
		if !s.tunnelGateAllowed(req) || !s.allowLoopbackRequest(req) ||
			!s.admitIP(key) {
			if s.isRelayUpgrade(req) {
				s.trafficAdd("site", int64(len(raw)), 0)
			}
			s.writeServiceUnavailable(conn)
			return
		}
		defer s.releaseIP(key)
		if s.connSem != nil {
			select {
			case s.connSem <- struct{}{}:
				defer func() { <-s.connSem }()
			default:
				if s.isRelayUpgrade(req) {
					s.trafficAdd("site", int64(len(raw)), 0)
				}
				s.writeServiceUnavailable(conn)
				return
			}
		}
		_ = conn.SetReadDeadline(time.Time{})
		if s.isRelayUpgrade(req) {
			s.serveRelay(conn, br, raw)
		} else {
			s.servePresenceWS(conn, br, bw, req)
		}
		return
	}
	// Tunnel rescue: admission counted the connector loopback
	// as one bucket because CF-Connecting-IP is only visible
	// after the head parses. A request that proves tunnel
	// origin is re-bucketed per visitor here: admitted under
	// that visitor's own per-IP ceiling (released after the
	// single response), instead of shedding every tunnel
	// visitor once the aggregate loopback bucket fills. The
	// overflow pool still bounds how many such rescues wait.
	// Non-tunnel loopback keeps the exact room-capacity shed.
	// Tunnel WebSocket upgrades are rescued above.
	tunnelRescue := err == nil && s.tunnelOrigin(req) &&
		!strings.EqualFold(strings.TrimSpace(req.headers["upgrade"]), "websocket")
	if tunnelRescue {
		if !s.admitIP(key) {
			s.writeServiceUnavailable(conn)
			return
		}
		defer s.releaseIP(key)
	}
	// The rescue is rate-limited like any other loopback arrival:
	// the visitor's own bucket (key, re-bucketed per CF-IP above)
	// plus the loopback aggregate, so rotating CF-Connecting-IP
	// cannot turn the rescue into an unbounded bypass of a full
	// room.
	rateOK := s.limiter.allow(key)
	if rateOK && isLoopbackRemote(remote) {
		rateOK = s.limiter.allowCap(loopbackAggKey, loopbackAggBurst)
	}
	if err != nil || (!tunnelRescue && !overCapacityReadable(req)) ||
		!rateOK {
		s.writeServiceUnavailable(conn)
		return
	}
	if tunnelRescue && !s.tunnelGateAllowed(req) {
		_ = conn.SetWriteDeadline(time.Now().Add(writeTimeout))
		s.writeError(bw, req, 404, false)
		_ = bw.Flush()
		return
	}
	_ = conn.SetWriteDeadline(time.Now().Add(writeTimeout))
	body, err := readCoverBody(br, bw, req)
	if err != nil {
		s.writeError(bw, req, 400, false)
		s.logAccess(req)
		drainAndCloseWrite(conn)
		return
	}
	if body.wire > 0 {
		s.trafficAdd("site", body.wire, 0)
	}
	s.respond(bw, req, body, false)
	s.logAccess(req)
	drainAndCloseWrite(conn)
}

// writeServiceUnavailable writes the room-full 503 -- the same header set
// as every cover response, Connection: close -- and then closes
// gracefully. It is the shed answer for both the connection ceiling and
// the request rate limit, written raw because those paths never parsed a
// request head.
//
// appendServiceUnavailable appends the room-full 503 exactly as
// the concatenated form spelled it. The shed path is the one a
// scanner flood drives, and the old form allocated the body, the
// date string, the joined header and its []byte copy per shed.
func appendServiceUnavailable(b []byte, now time.Time) []byte {
	const body = `{"error":"room full","capacity":32}`
	b = append(b, "HTTP/1.1 503 Service Unavailable\r\nServer: "...)
	b = append(b, frontendToken...)
	b = append(b, "\r\nDate: "...)
	b = appendHTTPDate(b, now.UTC())
	b = append(b, "\r\nContent-Type: "...)
	b = append(b, jsonContent...)
	b = append(b, "\r\nContent-Length: "...)
	b = strconv.AppendInt(b, int64(len(body)), 10)
	b = append(b, "\r\nCache-Control: no-cache\r\n"+
		"X-Content-Type-Options: nosniff\r\n"+
		"Connection: close\r\n\r\n"...)
	return append(b, body...)
}

// writeServiceUnavailable writes appendServiceUnavailable's head
// and closes gracefully (see above). The shed answer bypasses
// writeResponse, so the bytes it really wrote are reported as
// site out here -- under a scanner flood this is most of the
// site's out traffic and must not read as zero.
func (s *runtimeState) writeServiceUnavailable(conn net.Conn) {
	_ = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
	bp, b := jsonBuf()
	b = appendServiceUnavailable(b, time.Now())
	n, _ := conn.Write(b)
	putJSONBuf(bp, b)
	if n > 0 {
		s.trafficAdd("site", 0, int64(n))
	}
	drainAndCloseWrite(conn)
}

// drainAndCloseWrite half-closes the send side, then briefly drains
// whatever the peer already sent before the caller's full Close.
// Closing a socket with unread received bytes is what turns the
// peer's read into ECONNRESET; draining first is what makes the
// close a FIN -- and a 503 already written actually arrive.
func drainAndCloseWrite(conn net.Conn) {
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
	}
	_ = conn.SetReadDeadline(time.Now().Add(250 * time.Millisecond))
	_, _ = io.Copy(io.Discard, io.LimitReader(conn, 64<<10))
	_ = conn.SetReadDeadline(time.Time{})
}

const (
	// maxConnPerIP is the live-connection ceiling for one client key
	// (one v4 address, or one v6 /64). 32 is generous for a single
	// deployment -- a proxy client multiplexes many streams over one TCP
	// connection, and a browser page is a handful -- and small enough
	// that one address can no longer take the whole 512-slot semaphore.
	maxConnPerIP = 32
	// maxConnClients bounds the per-IP table itself. It can only fill
	// while that many keys each hold a live connection, which the 512
	// semaphore already makes impossible; the cap is a backstop against
	// unbounded map growth, and a full table fails closed.
	maxConnClients = 4096
	// maxOverflowConns bounds the pool of over-ceiling connections
	// waiting to be classified and shed (see admitConn). The low-memory
	// profile halves it (overflowChan): each overflow socket is a
	// goroutine plus a sniff, and 32 of them against a 48-connection
	// ceiling is most of the budget spent on shedding.
	maxOverflowConns = 32
	// connLiveIdle is how long an entry may go untouched before the
	// sweep drops it. Entries normally leave the moment their last
	// connection closes, so the sweep only ever fires for a caller
	// that admitted without releasing -- today there is none, both
	// callers defer releaseConn -- and dropping such an entry can only
	// under-count that key, never drop a live connection.
	connLiveIdle = 30 * time.Minute
)

// ipLiveConn is one entry of the per-IP live-connection table.
type ipLiveConn struct {
	count int
	last  time.Time
}

// admitConn implements the concurrency ceiling: a per-IP cap and a
// global semaphore, checked before the first byte is read because the
// request rate limiter only ever sees non-TLS HTTP, and a cap applied
// after the sniff would leave the TLS side unbounded.
//
// A connection past either ceiling is not refused here. It is admitted
// into a small bounded overflow pool and flagged over: the handler
// classifies it first (TLS or HTTP) and then sheds it -- room-full 503
// for HTTP, silent graceful close for TLS, with only the status and
// health reads still served (serveOverCapacity), so a full room can
// still be seen to be full. Refusing at accept time with
// a bare close was an exact-32-plus-RST fingerprint; the game answers
// the excess request with its room-full response, and only a connection
// past the overflow pool as well is closed unseen. The overflow pool is
// what keeps the shed bounded: excess connections cost a goroutine and a
// sniff, never unbounded state, and the ceilings themselves are
// unchanged.
// admitConn also hands back the connection's client key and peer
// address, formatted once here: RemoteAddr().String() allocated
// afresh at admit, at the rate limiter, in serveFrontend and
// again in the release defer -- four copies of one address per
// connection, sheds included.
func (s *runtimeState) admitConn(conn net.Conn) (admitted, over bool, key, remote string) {
	if conn != nil && conn.RemoteAddr() != nil {
		remote = conn.RemoteAddr().String()
	}
	key = clientKeyAddr(remote)
	if s.admitIP(key) {
		select {
		case s.connSem <- struct{}{}:
			return true, false, key, remote
		default:
			s.releaseIP(key)
		}
	}
	// Overflow fairness: one key may hold at most a quarter
	// of the pool (loopback exempt -- it aggregates every
	// tunnel visitor, and its rescue path is what a filled
	// pool used to lock out). Silent holders refresh every
	// sniff deadline, so without this 64 cheap connections
	// owned the pool indefinitely.
	pool := s.overflowChan()
	if key != "" && !isLoopbackRemote(remote) {
		s.connLiveMu.Lock()
		if s.overflowLive == nil {
			s.overflowLive = map[string]int{}
		}
		capPerKey := cap(pool) / 4
		if capPerKey < 2 {
			capPerKey = 2
		}
		if s.overflowLive[key] >= capPerKey {
			s.connLiveMu.Unlock()
			_ = conn.Close()
			return false, false, key, remote
		}
		// Loopback reserve: non-loopback holders may take
		// at most pool-reserve slots, so a quarter of the
		// pool always remains for the tunnel's loopback
		// rescue. The per-key cap alone raised the attack
		// from 1 address to 4 (4 x pool/4 = the whole
		// pool, silently closing the next loopback
		// connection before serveOverCapacity could run).
		reserve := cap(pool) / 4
		if reserve < 2 {
			reserve = 2
		}
		held := 0
		for _, n := range s.overflowLive {
			held += n
		}
		if held >= cap(pool)-reserve {
			s.connLiveMu.Unlock()
			_ = conn.Close()
			return false, false, key, remote
		}
		s.overflowLive[key]++
		s.connLiveMu.Unlock()
		select {
		case pool <- struct{}{}:
			return true, true, key, remote
		default:
			s.releaseOverflowKey(key)
			_ = conn.Close()
			return false, false, key, remote
		}
	}
	select {
	case pool <- struct{}{}:
		return true, true, key, remote
	default:
		_ = conn.Close()
		return false, false, key, remote
	}
}

// releaseOverflowKey drops one overflow refcount for key.
func (s *runtimeState) releaseOverflowKey(key string) {
	if key == "" {
		return
	}
	s.connLiveMu.Lock()
	if s.overflowLive[key] <= 1 {
		delete(s.overflowLive, key)
	} else {
		s.overflowLive[key]--
	}
	s.connLiveMu.Unlock()
}

// overflowChan is the bounded pool excess connections are classified
// in, created on first use so every runtimeState has one.
func (s *runtimeState) overflowChan() chan struct{} {
	s.connLiveMu.Lock()
	defer s.connLiveMu.Unlock()
	if s.overflowSem == nil {
		size := maxOverflowConns
		if lowMemMode {
			size = maxOverflowConns / 2
		}
		s.overflowSem = make(chan struct{}, size)
	}
	return s.overflowSem
}

// perIPConnLimit is the live-connection ceiling for one client key,
// scaled to the global ceiling: half of it, clamped to [8, 32]. A
// fixed 32 against the low-memory profile's global 48 (24 before)
// let one address take the whole semaphore; half keeps a single
// client from starving everyone else while staying generous for a
// browser's parallel connections. No semaphore yet (tests, early
// boot) keeps the historical 32.
func (s *runtimeState) perIPConnLimit() int {
	if s.connSem == nil {
		return maxConnPerIP
	}
	n := cap(s.connSem) / 2
	if cap(s.connSem) >= 16 && n < 8 {
		n = 8
	}
	if n < 1 {
		// Tiny ceilings (CONN_LIMIT down to 1): the old
		// floor of 8 exceeded the whole semaphore, so one
		// address could take every slot. Half the ceiling
		// (at least one) keeps the fairness shape.
		n = 1
	}
	if n > maxConnPerIP {
		n = maxConnPerIP
	}
	return n
}

// admitIP records one live connection for key, refusing when the key is
// already at the per-IP ceiling or when the table itself is full. A key
// with no address to key on (a nil connection, a unix socket) is not
// limited: refusing it would block the callers that have no peer at all.
func (s *runtimeState) admitIP(key string) bool {
	if key == "" {
		return true
	}
	now := time.Now()
	s.connLiveMu.Lock()
	defer s.connLiveMu.Unlock()
	if s.connLive == nil {
		s.connLive = make(map[string]*ipLiveConn)
	}
	// Drop stale entries occasionally, the same shape as the rate
	// limiter's GC: a long-running process that never forgets an
	// address leaks one map entry per source.
	if now.Sub(s.connLiveGC) > time.Minute {
		for k, e := range s.connLive {
			// Only empty entries: last moves on admit/release,
			// so a long-lived connection's entry looks idle
			// while count > 0. Deleting it reset that key's
			// per-IP ceiling every 30 minutes and one address
			// could walk its live count up to the whole
			// global semaphore.
			if e.count == 0 && now.Sub(e.last) > connLiveIdle {
				delete(s.connLive, k)
			}
		}
		s.connLiveGC = now
	}
	if e, ok := s.connLive[key]; ok {
		if e.count >= s.perIPConnLimit() {
			return false
		}
		e.count++
		e.last = now
		return true
	}
	if len(s.connLive) >= maxConnClients {
		return false
	}
	s.connLive[key] = &ipLiveConn{count: 1, last: now}
	return true
}

// releaseIP drops one live connection for key, removing the entry when its
// last connection closes so the table only ever holds live connections.
func (s *runtimeState) releaseIP(key string) {
	if key == "" {
		return
	}
	s.connLiveMu.Lock()
	defer s.connLiveMu.Unlock()
	if s.connLive == nil {
		return
	}
	if e, ok := s.connLive[key]; ok {
		if e.count <= 1 {
			delete(s.connLive, key)
		} else {
			e.count--
			e.last = time.Now()
		}
	}
}

func (s *runtimeState) releaseConn(key string, over bool) {
	if over {
		s.releaseOverflowKey(key)
		select {
		case <-s.overflowChan():
		default:
		}
		return
	}
	s.releaseIP(key)
	select {
	case <-s.connSem:
	default:
	}
}
func isLowerHex(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}
