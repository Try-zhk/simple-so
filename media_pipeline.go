package main

// Unified media fetch pipeline (refactor group 10).
//
// One policy table, one stream pipeline, one playlist probe,
// one slot/rate primitive pair. Library prog playback and
// public forwarding used to carry near-identical copies of
// fetch -> status verdict -> playlist sniff/probe -> relay ->
// record; the copies drifted (probe record shape, downgrade
// handling) and every fix had to land two or three times.
// Now the faces differ only in the cfg/policy values below.
//
// Red lines carried over unchanged: per-hop SSRF validation
// with pinned-IP dialing (mediaValidateTarget/mediaFetchPolicy
// in media.go), identity-encoding gate, https-downgrade rules
// per policy, all-type playlist sniffing with fail-closed
// head probe, error bodies never relayed, signed targets,
// independent library/public slot budgets, per-IP rate
// buckets, and recording only bytes that really moved.
// Public limits are NOT cut: 2 slots, 512 MiB per response,
// 2 h links, 20/30/180 per-minute buckets (media.go consts).

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// mediaFetchPolicy is the whole port/downgrade policy for one
// fetch face, replacing the old (publicImg bool, allowedPort
// int, refuseDowngrade bool) triple whose combinations were
// only documented at each call site.
//
//	strictPorts:     every hop (first + redirects) on 80/443.
//	extraPort:       additionally allow this one port (the
//	                 library item's / signed target's own);
//	                 0 = no extra allowance. Ignored when
//	                 strictPorts is set (strict wins, as the
//	                 old validator checked it first).
//	refuseDowngrade: an https->http redirect hop is refused
//	                 before the cleartext request is made.
//	                 When false the hop proceeds but the
//	                 operator Referer is stripped first.
//
// Blocked service ports and non-public addresses apply under
// every policy, on every hop.
type mediaFetchPolicy struct {
	strictPorts     bool
	extraPort       int
	refuseDowngrade bool
}

var (
	// Operator-added library item (prog stream, add probe):
	// the item URL itself may name a non-standard port and
	// redirects keep that freedom; a downgrade hop strips
	// the operator Referer instead of refusing.
	mediaPolicyLibrary = mediaFetchPolicy{}
	// Public forwarding (stream, playlist, segment, probe):
	// 80/443 only, downgrade refused. A pasted https link
	// must not silently become a cleartext fetch.
	mediaPolicyPublic = mediaFetchPolicy{
		strictPorts: true, refuseDowngrade: true}
	// Public image proxy (opt-in): 80/443 only. Downgrade
	// stays allowed as before -- no Referer is ever sent on
	// this face; tightening it is a behaviour change for
	// the operator to call, not a refactor side effect.
	mediaPolicyImg = mediaFetchPolicy{strictPorts: true}
)

// mediaPolicyHLS is the playlist/segment/probe policy for one
// HLS face. Public is the strict public policy. Library
// allows 80/443 plus allowedPort (item or signed-target
// port); an upstream-controlled chain with a port allowance
// may not downgrade, while allowedPort 0 (prog item handed
// to the playlist path, keeping prog redirect freedom) may,
// with the Referer stripped -- exactly the old
// allowedPort>0 downgrade rule, now stated in one place.
func mediaPolicyHLS(f mediaHLSFetch, allowedPort int) mediaFetchPolicy {
	if f.public {
		return mediaPolicyPublic
	}
	return mediaFetchPolicy{
		extraPort:       allowedPort,
		refuseDowngrade: allowedPort > 0,
	}
}

// --- slot / rate primitives ----------------------------------
// Caller holds rt.mu. The counters and bucket maps stay on
// mediaRuntime (tests and stats read them); only the
// duplicated acquire/release and sliding-window logic merge.

// mediaSlotAcquire takes one slot of a budget. Mutex counter,
// not a channel len() check: two acquirers could both send
// into a channel and both read len<=max before either
// counted the other (cap bypass race).
func mediaSlotAcquire(counter *int, max int) bool {
	if *counter >= max {
		return false
	}
	*counter++
	return true
}

func mediaSlotRelease(counter *int) {
	if *counter > 0 {
		*counter--
	}
}

// mediaRateAllow is the per-IP sliding-window limiter shared
// by the public buckets and the image proxy: one-minute
// window, expired-key sweep past 512 keys, hard cap of 1024
// keys (new keys wait for the sweep) so a flood of fresh
// keys inside one minute cannot grow the map without bound.
func mediaRateAllow(buckets map[string][]time.Time, key string,
	limit int, now time.Time) bool {
	if len(buckets) > 512 {
		for k, ts := range buckets {
			alive := false
			for _, t := range ts {
				if now.Sub(t) < time.Minute {
					alive = true
					break
				}
			}
			if !alive {
				delete(buckets, k)
			}
		}
	}
	if _, known := buckets[key]; !known && len(buckets) >= 1024 {
		return false
	}
	hits := buckets[key][:0]
	for _, t := range buckets[key] {
		if now.Sub(t) < time.Minute {
			hits = append(hits, t)
		}
	}
	if len(hits) >= limit {
		buckets[key] = hits
		return false
	}
	buckets[key] = append(hits, now)
	return true
}

// mediaRangeTooLong bounds the client Range header on every
// streaming face (prog, public, segment).
func mediaRangeTooLong(req *requestHead) bool {
	return len(req.headers["range"]) > 256
}

// --- playlist head probe -------------------------------------

// mediaProbePlaylist head-probes a target whose ranged answer
// skipped byte 0, under the caller's fetch policy: is it
// really a playlist in disguise? conclusive=false means the
// probe could not decide (fetch error, error status, a probe
// answer that itself skips the head, a sniff read failure):
// callers fail closed instead of streaming the unverified
// slice. The probe runs under its own child context with its
// own deadline: sharing the caller's cancel let a slow-drip
// probe cancel the original response too. Probe bytes are
// real upstream traffic and are recorded under kind with
// Status 0 (a probe is not a play and must not move
// LastPlay); itemID is "" on the public face.
func (s *runtimeState) mediaProbePlaylist(ctx context.Context,
	req *requestHead, target string, pol mediaFetchPolicy,
	referer, itemID, kind string) (isPlaylist, conclusive bool) {
	probeCtx, probeCancel := context.WithTimeout(ctx,
		mediaSniffTotal+10*time.Second)
	defer probeCancel()
	hdr := map[string]string{
		"Range": "bytes=0-" + strconv.Itoa(mediaSniffMaxPrefix-1)}
	if referer != "" {
		hdr["Referer"] = referer
	}
	start := time.Now()
	resp, final, err := s.mediaFetchPolicy(probeCtx, target,
		"GET", hdr, pol)
	if err != nil {
		return false, false
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 || mediaRespSkipsHead(resp) {
		return false, false // probe answer disobeyed the range
	}
	if mediaHLSIsPlaylist(strings.ToLower(
		resp.Header.Get("Content-Type")), final, nil) {
		return true, true
	}
	prefix, sniffed, sniffErr := mediaReadSniffPrefix(resp.Body,
		probeCancel)
	entry := ""
	if req != nil {
		entry = mediaEntryKind(s, req)
	}
	s.mediaRecord(mediaStat{At: start.Unix(), Item: itemID,
		Kind: kind, Entry: entry,
		In: int64(len(prefix)),
		Ms: time.Since(start).Milliseconds()})
	if sniffErr != nil && !sniffed {
		return false, false
	}
	return sniffed, true
}

// --- unified stream pipeline ---------------------------------

// mediaStreamCfg is everything that differs between the
// library prog face and the public forwarding face. The
// handler owns authentication, rate limiting and the slot
// budget; the pipeline owns fetch, verdicts, sniffing,
// relay and recording.
type mediaStreamCfg struct {
	target    string
	itemID    string // "" on the public face
	kind      string // stats kind: "prog" | "pub"
	probeKind string // head-probe stats kind
	policy    mediaFetchPolicy
	referer   string
	// maxBytes caps one response (public 512 MiB; library
	// 0 = uncapped, the operator's own item).
	maxBytes int64
	ttl      time.Duration
	// onPlaylist takes ownership of resp (close it or hand
	// it to the HLS machinery) once the body is recognised
	// as a playlist. prefix holds the sniffed head bytes
	// already read from resp (nil when recognition came
	// from type/path or the head probe); start/cancel are
	// the pipeline's, for stats and the idle watchdog.
	onPlaylist func(resp *http.Response, final string,
		prefix []byte, start time.Time,
		cancel context.CancelFunc) bool
}

// mediaServeStream is the one fetch->verdict->sniff->relay->
// record pipeline for prog-shaped faces. A playlist arriving
// here is handed to onPlaylist for rewriting, never streamed
// raw: every segment URL would leak to the player.
func (s *runtimeState) mediaServeStream(bw *bufio.Writer,
	req *requestHead, keep bool, cfg mediaStreamCfg) bool {
	start := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), cfg.ttl)
	defer cancel()
	hdr := map[string]string{"Range": req.headers["range"],
		"If-Range":          req.headers["if-range"],
		"If-None-Match":     req.headers["if-none-match"],
		"If-Modified-Since": req.headers["if-modified-since"]}
	if cfg.referer != "" {
		hdr["Referer"] = cfg.referer
	}
	record := func(in, out int64, status int) {
		s.mediaRecord(mediaStat{At: start.Unix(),
			Item: cfg.itemID, Kind: cfg.kind,
			Entry: mediaEntryKind(s, req), In: in, Out: out,
			Ms:     time.Since(start).Milliseconds(),
			Status: status})
	}
	fail := func() bool {
		record(0, 0, 502)
		_ = writeResponse(bw, req, 502, plainContent,
			[]byte("源站取回失败"), nil, keep)
		return keep
	}
	resp, final, err := s.mediaFetchPolicy(ctx, cfg.target,
		req.method, hdr, cfg.policy)
	if err != nil {
		return fail()
	}
	if resp.StatusCode == 304 {
		// Conditional revalidation: frame bodyless before
		// the CT verdict (304 with text/html used to 502).
		defer resp.Body.Close()
		in, out, complete := s.mediaStreamUpstreamCtx(
			bw, req, resp, 0, cancel)
		record(in, out, 304)
		return keep && req.keepAlive && complete
	}
	if resp.StatusCode == 300 {
		_ = resp.Body.Close()
		return fail()
	}
	if req.method == "GET" && resp.StatusCode < 400 {
		ct := strings.ToLower(resp.Header.Get("Content-Type"))
		isPlaylist := mediaHLSIsPlaylist(ct, final, nil)
		var prefix []byte
		// Head probe for a real ranged slice at any
		// status; an upstream ignoring Range answers a
		// plain 200 from byte 0 and that body is sniffed
		// in place below. The slice shape is read off
		// the response Content-Range, not the client's
		// Range header: a misaligned slice to a bytes=0-
		// request skipped both probe and sniff and
		// streamed raw. A probe that cannot decide
		// fails closed (502), never streams the
		// unverified slice.
		skipsHead := mediaRespSkipsHead(resp)
		if !isPlaylist && skipsHead {
			var conclusive bool
			isPlaylist, conclusive = s.mediaProbePlaylist(
				ctx, req, cfg.target, cfg.policy,
				cfg.referer, cfg.itemID, cfg.probeKind)
			if !conclusive {
				_ = resp.Body.Close()
				return fail()
			}
		}
		if !isPlaylist && !skipsHead {
			var sniffed bool
			var sniffErr error
			prefix, sniffed, sniffErr = mediaReadSniffPrefix(
				resp.Body, cancel)
			if sniffErr != nil && !sniffed {
				_ = resp.Body.Close()
				record(int64(len(prefix)), 0, 502)
				_ = writeResponse(bw, req, 502, plainContent,
					[]byte("源站取回失败"), nil, keep)
				return keep
			}
			resp.Body = io.NopCloser(io.MultiReader(
				bytes.NewReader(prefix), resp.Body))
			isPlaylist = sniffed
		}
		if isPlaylist {
			return cfg.onPlaylist(resp, final, prefix,
				start, cancel)
		}
	}
	defer resp.Body.Close()
	// Error bodies are never relayed, any type: a 404/416
	// carrying a playlist-shaped body leaked upstream URLs.
	if resp.StatusCode >= 400 ||
		!mediaContentAllowed(resp.Header.Get("Content-Type")) {
		record(0, 0, resp.StatusCode)
		_ = writeResponse(bw, req, 502, plainContent,
			[]byte("源站返回的不是媒体内容（可能是错误页/登录页）"), nil, keep)
		return keep
	}
	in, out, complete := s.mediaStreamUpstreamCtx(bw, req, resp,
		cfg.maxBytes, cancel)
	record(in, out, resp.StatusCode)
	return keep && req.keepAlive && complete
}
