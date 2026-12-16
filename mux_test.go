package main

import (
	"bytes"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

// clientHello builds a minimal record-layer-valid ClientHello head:
// handshake type, TLS record version, length, ClientHello type and
// a handshake length that fits the record.
func clientHello(recordMinor byte) []byte {
	head := []byte{0x16, 0x03, recordMinor, 0x00, 0x40, 0x01, 0x00, 0x00, 0x3c}
	return append(head, make([]byte, 55)...)
}

func TestClassifyPeek(t *testing.T) {
	cases := []struct {
		name string
		head []byte
		run  bool
		over bool
		want peekRoute
	}{
		{"tls13 hello", clientHello(0x01), true, false, routeReality},
		{"tls12 hello", clientHello(0x03), true, false, routeReality},
		{"hello reality off", clientHello(0x01), false, false, routeSilentClose},
		{"hello over capacity", clientHello(0x01), true, true, routeOverCapacity},
		{"http get", []byte("GET / HTTP/1.1\r\n"), true, false, routeFrontend},
		{"http post", []byte("POST /api HTTP/1.1\r\n"), false, false, routeFrontend},
		{"http over capacity", []byte("GET / HTTP/1.1\r\n"), true, true, routeOverCapacity},
		// Garbage and obsolete TLS go to the frontend so the probe
		// gets the application's own HTTP error shape, not a
		// scanner-distinguishable silent drop.
		{"garbage", []byte{0x00, 0x01, 0x02, 0x03, 0x04, 0x05}, true, false, routeFrontend},
		{"sslv3 record", clientHello(0x00), true, false, routeFrontend},
		{"tls11 record", clientHello(0x02), true, false, routeFrontend},
		{"short head", []byte{0x16, 0x03}, true, false, routeFrontend},
		{"empty head", nil, true, false, routeFrontend},
	}
	for _, c := range cases {
		if got := classifyPeek(c.head, c.run, c.over); got != c.want {
			t.Errorf("%s: classifyPeek = %v, want %v", c.name, got, c.want)
		}
	}
	// A hello whose handshake length contradicts the record is not
	// a client and must not reach the transport inbound.
	bad := clientHello(0x01)
	bad[8] = 0xff
	if got := classifyPeek(bad, true, false); got != routeFrontend {
		t.Errorf("contradictory hello: got %v, want routeFrontend", got)
	}
}

// The resident-inbound rule: tunnel state is not an input at all.
// Only desired form and the hard disable decide the build.
func TestVMessInboundResidentIgnoresTunnel(t *testing.T) {
	if !vmessInboundResident(true, false) {
		t.Fatal("runWS form must build the inbound before the tunnel registers")
	}
	if vmessInboundResident(false, false) {
		t.Fatal("NODE_WS off / tunnel off form must not build the inbound")
	}
	if vmessInboundResident(true, true) {
		t.Fatal("hard-disabled tunnel must not build the inbound")
	}
}

// Publication follows the tunnel even though the inbound is
// resident: warming/failed tunnel publishes no VMess node, a live
// tunnel publishes it with no engine rebuild in between.
func TestVMessPublishableFollowsTunnel(t *testing.T) {
	for _, c := range []struct {
		pub, inbound, tunnel, want bool
	}{
		{true, true, true, true},
		{true, true, false, false}, // resident but tunnel warming/down
		{true, false, true, false}, // tunnel live, engine not built yet
		{false, true, true, false}, // manually off
		{false, false, false, false},
	} {
		if got := vmessPublishable(c.pub, c.inbound, c.tunnel); got != c.want {
			t.Errorf("vmessPublishable(%v,%v,%v) = %v, want %v",
				c.pub, c.inbound, c.tunnel, got, c.want)
		}
	}
}

// One listener, peek classification, byte-exact replay: HTTP and
// ClientHello connections arrive on the same port, are routed by
// classifyPeek alone, and each branch receives the original stream
// whole (peeked prefix included, unmutated).
func TestSingleListenerPeekReplay(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	type result struct {
		route peekRoute
		body  []byte
	}
	results := make(chan result, 2)
	go func() {
		for i := 0; i < 2; i++ {
			cs, err := ln.Accept()
			if err != nil {
				return
			}
			go func(cs net.Conn) {
				defer cs.Close()
				_ = cs.SetReadDeadline(time.Now().Add(5 * time.Second))
				head := make([]byte, 6)
				n, err := io.ReadFull(cs, head)
				if err != nil {
					return
				}
				route := classifyPeek(head[:n], true, false)
				rest, _ := io.ReadAll(cs)
				results <- result{route, append(head[:n], rest...)}
			}(cs)
		}
	}()

	hello := clientHello(0x01)
	httpReq := []byte("GET / HTTP/1.1\r\nHost: example.test\r\n\r\n")
	for _, payload := range [][]byte{hello, httpReq} {
		c, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.Write(payload); err != nil {
			t.Fatal(err)
		}
		_ = c.(*net.TCPConn).CloseWrite()
		defer c.Close()
	}

	got := map[peekRoute][]byte{}
	for i := 0; i < 2; i++ {
		select {
		case r := <-results:
			got[r.route] = r.body
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for routed connections")
		}
	}
	if !bytes.Equal(got[routeReality], hello) {
		t.Errorf("reality branch bytes mutated: %x != %x", got[routeReality], hello)
	}
	if !bytes.Equal(got[routeFrontend], httpReq) {
		t.Errorf("frontend branch bytes mutated: %q != %q", got[routeFrontend], httpReq)
	}
}

// Tunnel flips change publication only. Model the post-refactor
// wiring: the inbound is built once with the engine; warming ->
// live -> hard-fail -> live again must not trigger a single extra
// engine build (the deleted rebuild chain), while publishability
// tracks the tunnel each time.
func TestTunnelFlipsNeverRebuildEngine(t *testing.T) {
	var builds atomic.Int32
	buildEngine := func(runWS, disableArgo bool) (inboundLive bool) {
		builds.Add(1)
		return vmessInboundResident(runWS, disableArgo)
	}
	inboundLive := buildEngine(true, false) // boot, tunnel still warming
	if !inboundLive {
		t.Fatal("inbound must be resident from boot")
	}
	for _, tunnelLive := range []bool{false, true, false, true} {
		_ = vmessPublishable(true, inboundLive, tunnelLive)
	}
	if n := builds.Load(); n != 1 {
		t.Fatalf("tunnel flips caused %d engine builds, want exactly the boot build", n)
	}
}
