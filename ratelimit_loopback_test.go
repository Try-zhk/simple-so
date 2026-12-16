package main

import (
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

// Loopback rate limiting: the sniff/accept paths exempt loopback so
// tunnel visitors can be bucketed per CF-Connecting-IP once the head
// parses, but that exemption must not become a hole -- a direct
// loopback flood with no CF headers (the shape
// tools/check_no_false_positive.py drives) and a single tunnel
// visitor flooding under one CF-IP must both shed past the burst,
// while ordinary bursts stay untouched.

func loopbackFloodServe(t *testing.T, s *runtimeState) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go s.serveFrontend(c, nil, c.RemoteAddr().String())
		}
	}()
	return ln.Addr().String()
}

// loopbackFlood sends n one-shot requests with the given extra
// headers and returns (served 200s, shed 503s).
func loopbackFlood(t *testing.T, addr, extra string, n int) (served, shed int) {
	t.Helper()
	for i := 0; i < n; i++ {
		c, err := net.DialTimeout("tcp", addr, 5*time.Second)
		if err != nil {
			t.Fatalf("dial %d: %v", i, err)
		}
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		_, err = fmt.Fprintf(c,
			"GET /api/status HTTP/1.1\r\nHost: example.com\r\n%sConnection: close\r\n\r\n",
			extra)
		if err != nil {
			_ = c.Close()
			t.Fatalf("write %d: %v", i, err)
		}
		out, _ := io.ReadAll(c)
		_ = c.Close()
		switch {
		case strings.HasPrefix(string(out), "HTTP/1.1 200"):
			served++
		case strings.HasPrefix(string(out), "HTTP/1.1 503"):
			shed++
		default:
			t.Fatalf("request %d: unexpected response %.80q", i, out)
		}
	}
	return served, shed
}

func TestLoopbackDirectFloodSheds(t *testing.T) {
	s := &runtimeState{runtimeDir: tempDirRetry(t), limiter: newRateLimiter()}
	addr := loopbackFloodServe(t, s)
	// Legitimate burst first: no false positive.
	served, shed := loopbackFlood(t, addr, "", 60)
	if served != 60 || shed != 0 {
		t.Fatalf("legitimate burst: %d served, %d shed, want 60/0", served, shed)
	}
	// Direct loopback flood, no CF headers: must shed past the burst.
	served, shed = loopbackFlood(t, addr, "", 600)
	if shed == 0 {
		t.Fatalf("direct loopback flood never shed: %d served of 600", served)
	}
}

func TestLoopbackSingleTunnelVisitorFloodSheds(t *testing.T) {
	s := &runtimeState{runtimeDir: tempDirRetry(t), limiter: newRateLimiter()}
	addr := loopbackFloodServe(t, s)
	extra := "CF-Connecting-IP: 203.0.113.7\r\nCF-Ray: test\r\n"
	served, shed := loopbackFlood(t, addr, extra, 600)
	if shed == 0 {
		t.Fatalf("single tunnel visitor flood never shed: %d served of 600", served)
	}
	if served == 0 {
		t.Fatal("single tunnel visitor served nothing; limiter fires on legit traffic")
	}
	// A different visitor keeps its own bucket.
	other := "CF-Connecting-IP: 203.0.113.8\r\nCF-Ray: test\r\n"
	served, shed = loopbackFlood(t, addr, other, 6)
	if served != 6 || shed != 0 {
		t.Fatalf("second visitor: %d served, %d shed, want 6/0", served, shed)
	}
}

func TestLoopbackRotatingCFIPFloodShedsOnAggregate(t *testing.T) {
	s := &runtimeState{limiter: newRateLimiter()}
	mk := func(ip string) *requestHead {
		return &requestHead{remote: "127.0.0.1:9", headers: map[string]string{
			"cf-connecting-ip": ip, "cf-ray": "test"}}
	}
	// One visitor drains only its own bucket: it sheds at rateBurst
	// and a second visitor is still served afterwards.
	allowed := 0
	for s.allowLoopbackRequest(mk("203.0.113.7")) {
		allowed++
		if allowed > rateBurst+60 {
			t.Fatalf("single visitor allowed %d, past burst+refill slack", allowed)
		}
	}
	if allowed < rateBurst {
		t.Fatalf("single visitor allowed only %d, want at least burst %d",
			allowed, rateBurst)
	}
	if !s.allowLoopbackRequest(mk("203.0.113.8")) {
		t.Fatal("second visitor shed by first visitor's flood")
	}
	// Rotating CF-Connecting-IP mints a fresh visitor bucket per
	// request; the loopback aggregate must still shed the flood.
	s2 := &runtimeState{limiter: newRateLimiter()}
	allowed = 0
	for i := 0; ; i++ {
		ip := fmt.Sprintf("198.51.%d.%d", (i>>8)&0xff, i&0xff)
		if !s2.allowLoopbackRequest(mk(ip)) {
			break
		}
		allowed++
		if allowed > loopbackAggBurst+240 {
			t.Fatalf("rotating-header flood allowed %d, past aggregate+slack",
				allowed)
		}
	}
	if allowed < loopbackAggBurst {
		t.Fatalf("rotating-header flood shed at %d, want aggregate %d served first",
			allowed, loopbackAggBurst)
	}
	// Direct loopback (no CF headers) buckets on the peer itself.
	s3 := &runtimeState{limiter: newRateLimiter()}
	direct := &requestHead{remote: "127.0.0.1:9", headers: map[string]string{}}
	allowed = 0
	for s3.allowLoopbackRequest(direct) {
		allowed++
		if allowed > rateBurst+60 {
			t.Fatalf("direct loopback allowed %d, past burst+slack", allowed)
		}
	}
	if allowed < rateBurst {
		t.Fatalf("direct loopback allowed only %d, want burst %d", allowed, rateBurst)
	}
}
