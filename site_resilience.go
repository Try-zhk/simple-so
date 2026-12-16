package main

import (
	"net"
	"sync"
	"time"
)

// ---------------------------------------------------------------------------
// Scanner resilience
//
// The cover is an application, not a static file tree, so its limits are
// application limits: a per-connection request budget, a generous
// per-address request rate that only a flood trips, and a tight rate on
// the one write endpoint (score submission). Header size limits live with
// the request parser in core.go; there is deliberately no header-count
// cap, because the application this cover mirrors has none -- size is the
// bound that matters.
// ---------------------------------------------------------------------------

const (
	// coverKeepaliveRequests is the per-connection request budget: the
	// connection closes after this many responses instead of being held
	// open without limit.
	coverKeepaliveRequests = 100

	// rateWindow and rateBurst describe the per-address request budget.
	// It has to clear legitimate use comfortably -- a browser loading the
	// game and polling status, a client opening a dozen connections --
	// while a scanner walking a wordlist from one address still trips
	// it. 300 over 10 s is 30 requests per second sustained.
	rateWindow = 10 * time.Second
	rateBurst  = 300

	// loopbackAggBurst caps loopback-arriving requests in aggregate,
	// on top of each visitor's own rateBurst bucket. Loopback is the
	// tunnel connector: visitors bucket per CF-Connecting-IP, but a
	// source that rotates that header (only possible from loopback
	// itself -- Cloudflare overwrites it for real tunnel traffic)
	// would otherwise mint a fresh bucket per request and never
	// shed. Four visitor bursts of aggregate headroom keeps many
	// simultaneous tunnel visitors clear of it -- the pre-bucketing
	// behaviour shared one 300 burst across all of loopback -- while
	// still bounding a rotating-header flood.
	loopbackAggBurst = 4 * rateBurst
	// loopbackAggKey is the aggregate bucket's key. The NUL prefix
	// cannot collide with a client address key.
	loopbackAggKey = "\x00loopback-aggregate"
)

// rateLimiter is a small token bucket keyed by client address.
type rateLimiter struct {
	mu      sync.Mutex
	buckets map[string]*bucket
	lastGC  time.Time
}

type bucket struct {
	tokens float64
	last   time.Time
}

func newRateLimiter() *rateLimiter {
	return &rateLimiter{buckets: make(map[string]*bucket)}
}

// allow returns false when the address has exceeded its budget.
func (r *rateLimiter) allow(addr string) bool {
	return r.allowCap(addr, rateBurst)
}

// allowCap is allow with a caller-chosen burst, refilling at
// burst-per-rateWindow. A key must always be charged at the same
// burst: the bucket carries no record of which cap filled it. The
// only non-default caller is the loopback aggregate bucket.
func (r *rateLimiter) allowCap(addr string, burst int) bool {
	if r == nil {
		return true
	}
	now := time.Now()
	r.mu.Lock()
	defer r.mu.Unlock()

	// Drop stale buckets occasionally; a long-running process that never
	// forgets an address leaks one map entry per source.
	if now.Sub(r.lastGC) > time.Minute {
		for k, b := range r.buckets {
			if now.Sub(b.last) > 3*rateWindow {
				delete(r.buckets, k)
			}
		}
		r.lastGC = now
	}

	b, ok := r.buckets[addr]
	if !ok {
		if len(r.buckets) >= 8192 {
			// Hard cap: GC only drops buckets idle past
			// 3 windows, so a distinct-key flood inside
			// one window grew the map without bound.
			// Bounded sweep, then new keys wait.
			seen := 0
			for k, old := range r.buckets {
				seen++
				if seen > 256 {
					break
				}
				if now.Sub(old.last) > 3*rateWindow {
					delete(r.buckets, k)
				}
			}
			if len(r.buckets) >= 8192 {
				return false
			}
		}
		b = &bucket{tokens: float64(burst), last: now}
		r.buckets[addr] = b
	}
	// Refill.
	per := rateWindow / time.Duration(burst)
	if elapsed := now.Sub(b.last); elapsed > 0 {
		b.tokens += float64(elapsed / per)
		if b.tokens > float64(burst) {
			b.tokens = float64(burst)
		}
		b.last = now
	}
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// allowLoopbackRequest charges one request that arrived over
// loopback: the visitor's own bucket first (CF-Connecting-IP for a
// tunnel visitor, the loopback peer itself for a direct local
// request with no tunnel headers), then the loopback aggregate.
// Visitor-first means one flooding visitor sheds on its own bucket
// without draining the aggregate other visitors share; the
// aggregate is what a rotating-CF-Connecting-IP flood runs into.
// The sniff/accept paths exempt loopback only so this per-visitor
// charge can happen once the head is parsed -- exempting it there
// and charging only tunnel-origin requests here left direct
// loopback floods completely unlimited.
func (s *runtimeState) allowLoopbackRequest(req *requestHead) bool {
	if !s.limiter.allow(s.clientRateKey(req)) {
		return false
	}
	return s.limiter.allowCap(loopbackAggKey, loopbackAggBurst)
}

// clientKeyAddr reduces a peer address ("ip:port" or a bare
// IP). IPv6 addresses are aggregated to their /64: a host that rotates
// addresses inside its own /64 would otherwise wash a limit clean with
// every rotation, and a /64 is the smallest prefix one deployment is
// normally given. A ::ffff:1.2.3.4 address is reduced to the v4 address
// first, so a v4 client arriving over a v6 socket counts as itself.
// splitHostFast is net.SplitHostPort for the two shapes a peer
// address actually arrives in -- a dotted quad with a numeric port,
// and a bracketed literal with a numeric port -- returning the same
// host SplitHostPort returns for them. Anything else reports false
// and the caller takes SplitHostPort unchanged: a service-name
// port, a missing port, a zone without brackets and every other
// spelling keep the library verdict, byte for byte.
func splitHostFast(addr string) (host string, quad, ok bool) {
	if len(addr) > 0 && addr[0] == '[' {
		end := -1
		for i := 1; i < len(addr); i++ {
			if addr[i] == ']' {
				end = i
				break
			}
		}
		if end < 0 || end+1 >= len(addr) || addr[end+1] != ':' {
			return "", false, false
		}
		if !numericPort(addr[end+2:]) {
			return "", false, false
		}
		return addr[1:end], false, true
	}
	colon := -1
	for i := len(addr) - 1; i >= 0; i-- {
		if addr[i] == ':' {
			colon = i
			break
		}
		if addr[i] == '.' || (addr[i] >= '0' && addr[i] <= '9') {
			continue
		}
		return "", false, false
	}
	if colon <= 0 || !numericPort(addr[colon+1:]) {
		return "", false, false
	}
	if _, ok := canonicalQuad(addr[:colon]); !ok {
		return "", false, false
	}
	// quad: the host is already the canonical dotted quad, so the
	// caller need not rescan it to learn that.
	return addr[:colon], true, true
}

// numericPort reports whether port is empty or all digits, the
// port shapes splitHostFast accepts.
func numericPort(port string) bool {
	for i := 0; i < len(port); i++ {
		if port[i] < '0' || port[i] > '9' {
			return false
		}
	}
	return true
}

func clientKeyAddr(addr string) string {
	host := addr
	if h, quad, ok := splitHostFast(host); ok {
		if quad {
			return h
		}
		host = h
	} else if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	// A canonical dotted quad is already its own key: ParseIP plus
	// String allocated a fresh copy of the same text on every
	// request. A ::ffff: mapped address keys on the quad inside it,
	// as the parse below would. Anything else -- leading zeros, a
	// partial quad, a v6 form -- takes the parse, unchanged.
	if quad, ok := canonicalQuad(host); ok {
		return quad
	}
	if len(host) > len("::ffff:") && host[:len("::ffff:")] == "::ffff:" {
		if quad, ok := canonicalQuad(host[len("::ffff:"):]); ok {
			return quad
		}
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return host
	}
	if v4 := ip.To4(); v4 != nil {
		return v4.String()
	}
	return ip.Mask(net.CIDRMask(64, 128)).String()
}

// allowScore applies the score-submission rate limit: at most
// driftlineScoreRate accepted submissions per client key per minute.
// Only submissions that reach the store count; a malformed payload is
// answered on its own merits and does not spend the budget.
func (st *driftlineState) allowScore(key string) bool {
	now := time.Now()
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.scoreHits == nil {
		// Bare state (tests, a caller that skipped
		// driftState): assignment to a nil map panicked.
		st.scoreHits = map[string][]time.Time{}
	}
	if _, known := st.scoreHits[key]; !known && len(st.scoreHits) >= 4096 {
		// Hard cap: pruning only expired entries let a flood of
		// fresh keys inside one window grow the table without
		// bound. New keys are refused until entries expire.
		// The sweep is incremental (bounded per call, random
		// map order gives progress): a full-table scan under
		// the lock on every fresh key was an O(n) amplifier
		// exactly when the table was under flood.
		st.sweepScoreHitsLocked(now, 64)
		if len(st.scoreHits) >= 4096 {
			return false
		}
	}
	hits := st.scoreHits[key][:0]
	for _, at := range st.scoreHits[key] {
		if now.Sub(at) < driftlineScoreWindow {
			hits = append(hits, at)
		}
	}
	if len(hits) >= driftlineScoreRate {
		st.scoreHits[key] = hits
		return false
	}
	st.scoreHits[key] = append(hits, now)
	// Opportunistic incremental prune so expired entries drain
	// without a full scan on the request path.
	if len(st.scoreHits) > 4096 {
		st.sweepScoreHitsLocked(now, 64)
	}
	return true
}

// sweepScoreHitsLocked deletes expired score-hit entries,
// examining at most budget entries. Caller holds st.mu.
func (st *driftlineState) sweepScoreHitsLocked(now time.Time, budget int) {
	seen := 0
	for k, v := range st.scoreHits {
		seen++
		if seen > budget {
			break
		}
		if len(v) == 0 || now.Sub(v[len(v)-1]) >= driftlineScoreWindow {
			delete(st.scoreHits, k)
		}
	}
}

// canonicalQuad returns s itself when s is a dotted quad in the exact
// form net.IP.String would print: four decimal octets, no leading
// zeros, each at most 255.
func canonicalQuad(s string) (string, bool) {
	parts := 0
	start := 0
	for i := 0; i <= len(s); i++ {
		if i < len(s) && s[i] != '.' {
			continue
		}
		octet := s[start:i]
		if len(octet) == 0 || len(octet) > 3 ||
			(len(octet) > 1 && octet[0] == '0') {
			return "", false
		}
		n := 0
		for j := 0; j < len(octet); j++ {
			if octet[j] < '0' || octet[j] > '9' {
				return "", false
			}
			n = n*10 + int(octet[j]-'0')
		}
		if n > 255 {
			return "", false
		}
		parts++
		start = i + 1
	}
	if parts != 4 {
		return "", false
	}
	return s, true
}
