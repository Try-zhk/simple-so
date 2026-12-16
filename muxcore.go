package main

import (
	"context"
	"fmt"
	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

// ============================================================================
// Single-Port TCP Multiplexer & Disguised HTTP Frontend
// ============================================================================

func (s *runtimeState) handleTCPConn(cs net.Conn, over bool, key, remote string) {
	defer cs.Close()
	if tc, ok := cs.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(30 * time.Second)
	}

	// 10 seconds for the first bytes. A real client (browser, TLS
	// stack) sends its first flight immediately; a socket that says
	// nothing for longer is a scanner or a slow-loris holding one of
	// the bounded connection slots. 60s here let a handful of idle
	// sockets starve the whole ceiling on the 128 MB profile.
	_ = cs.SetReadDeadline(time.Now().Add(10 * time.Second))
	head := make([]byte, 6)
	n, err := io.ReadFull(cs, head)
	_ = cs.SetReadDeadline(time.Time{})
	if err != nil || n == 0 {
		return
	}
	firstBytes := head[:n]
	// Qualified external source + first bytes = TCP proven.
	// Loopback (tunnel origin / self-probe) never counts.

	// One listener, one peek, one routing decision
	// (classifyPeek in mux.go): a TLS ClientHello goes to the
	// REALITY inbound, everything else is the game frontend
	// served on this very connection so its header order and
	// error shapes are the application's own.
	switch classifyPeek(firstBytes, s.currentForm().runTCP, over) {
	case routeOverCapacity:
		// Past the per-IP or global connection ceiling. The
		// answer is decided only now, after classification: a
		// TLS client gets a silent graceful close -- never an
		// HTTP page inside a handshake, and never the bare RST
		// an immediate close of a socket with unread bytes
		// produces -- and an HTTP client gets the game's
		// room-full 503, except that the status and health
		// reads stay readable at capacity (serveOverCapacity).
		s.serveOverCapacity(cs, firstBytes, key, remote)
		return
	case routeSilentClose:
		// REALITY manually off: silent graceful close, never
		// an HTTP page inside a handshake.
		return
	case routeFrontend:
		// The rate limit is applied here, and only here.
		//
		// The multiplexer cannot tell a TLS client from an HTTP one until
		// it has read these bytes, and shedding a TLS connection with an
		// HTTP 503 corrupts the handshake. A scanner walking a wordlist
		// over plain HTTP trips it; ordinary game and browser traffic
		// does not. The shed answer is the room-full 503 with
		// Connection: close, because this branch ends the connection
		// after the sniff.
		// Loopback is the tunnel connector: its visitors are
		// rate-limited per CF-Connecting-IP after the head is
		// parsed (serveFrontend charges every loopback request,
		// tunnel or direct), not as one shared bucket here.
		if !isLoopbackRemote(remote) && !s.limiter.allow(key) {
			s.writeServiceUnavailable(cs)
			return
		}
		s.serveFrontend(cs, firstBytes, remote)
		return
	}
	// routeReality: hand the connection to the REALITY inbound
	// in-process. The
	// inbound binds no socket (listen_port 0 + build overlay), so
	// there is no loopback listener for an inspector to find and
	// no splice hop; the sniffed prefix is replayed through a
	// wrapping conn so the handshake sees the byte stream whole.
	// Metadata mirrors what sing-box's own accept loop would fill:
	// real source, main port as origin destination.
	handler := s.realityHandler()
	if handler == nil {
		return
	}
	var metadata adapter.InboundContext
	metadata.Source = M.SocksaddrFromNet(cs.RemoteAddr()).Unwrap()
	metadata.OriginDestination = M.SocksaddrFromNet(cs.LocalAddr()).Unwrap()
	done := make(chan struct{})
	var once sync.Once
	finish := func() { once.Do(func() { close(done) }) }
	// One accepted node connection, counted at handover; its
	// bytes accumulate on the meter and flush in batches, with
	// the tail flushed here once the handler is done with the
	// conn (Close flushes too; the swap makes both safe).
	s.trafficConn("tcp")
	pc := &prefixConn{Conn: cs, prefix: firstBytes, onClose: finish,
		meter: &trafficMeter{state: s, kind: "tcp"}}
	handler.NewConnection(context.Background(), pc,
		metadata, func(error) { finish() })
	<-done
	pc.meter.flush()
}

// realityHandler returns the injectable REALITY inbound of the
// running engine, or nil while the engine is down/rebuilding.
func (s *runtimeState) realityHandler() adapter.TCPInjectableInbound {
	s.mu.RLock()
	inst := s.boxInst
	s.mu.RUnlock()
	if inst == nil {
		return nil
	}
	inbound, ok := inst.Inbound().Get("in-tcp")
	if !ok {
		return nil
	}
	handler, _ := inbound.(adapter.TCPInjectableInbound)
	return handler
}

// trafficMeter batches one connection's byte counts before
// reporting them: trafficAdd takes a lock, and a relay moving
// small packets must not contend on it per packet. Adds are
// atomic; once either direction holds trafficMeterFlush bytes
// the whole pending tally is swapped out and reported in one
// trafficAdd. The owner flushes the remainder when the
// connection ends, so nothing counted here is lost -- a meter
// nobody flushes would silently drop its tail, so every
// construction site below pairs with a flush on its exit path.
// Concurrent add/flush is safe: the swap hands each byte to
// exactly one report.
type trafficMeter struct {
	state *runtimeState
	kind  string
	in    atomic.Int64
	out   atomic.Int64
}

const trafficMeterFlush = 64 << 10

func (m *trafficMeter) addIn(n int) {
	if m == nil || n <= 0 {
		return
	}
	if m.in.Add(int64(n)) >= trafficMeterFlush {
		m.flush()
	}
}

func (m *trafficMeter) addOut(n int) {
	if m == nil || n <= 0 {
		return
	}
	if m.out.Add(int64(n)) >= trafficMeterFlush {
		m.flush()
	}
}

func (m *trafficMeter) flush() {
	if m == nil {
		return
	}
	in, out := m.in.Swap(0), m.out.Swap(0)
	if in != 0 || out != 0 {
		m.state.trafficAdd(m.kind, in, out)
	}
}

// meterConn counts the bytes written through it on its meter:
// inbound when the write carries client bytes toward the
// loopback inbound, outbound when it carries the answer back
// to the client. Only Write is wrapped; the embedded conn
// keeps deadlines, addresses and CloseWrite as they were. It
// deliberately does not expose ReadFrom, so io.Copy splices
// through Write where the count happens.
type meterConn struct {
	net.Conn
	meter   *trafficMeter
	inbound bool
}

func (c meterConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	if c.inbound {
		c.meter.addIn(n)
	} else {
		c.meter.addOut(n)
	}
	return n, err
}

// prefixConn replays already-sniffed bytes before the live stream.
// Everything else delegates to the wrapped conn, including
// CloseWrite/SetNoDelay through the embedded net.Conn where the
// underlying type provides them via type assertion on the wrapper
// failing soft -- the REALITY service only needs Read/Write/Close
// and deadlines, all of which delegate.
type prefixConn struct {
	net.Conn
	prefix  []byte
	onClose func()
	// meter counts the client-facing leg: bytes read from the
	// client (the sniffed prefix included, as it is replayed)
	// as in, bytes written back as out. Nil in tests that do
	// not care; the add methods are nil-safe.
	meter *trafficMeter
}

func (c *prefixConn) Close() error {
	c.meter.flush()
	err := c.Conn.Close()
	if c.onClose != nil {
		c.onClose()
	}
	return err
}

func (c *prefixConn) Read(b []byte) (int, error) {
	if len(c.prefix) > 0 {
		n := copy(b, c.prefix)
		c.prefix = c.prefix[n:]
		c.meter.addIn(n)
		return n, nil
	}
	n, err := c.Conn.Read(b)
	c.meter.addIn(n)
	if err != nil {
		c.meter.flush()
	}
	return n, err
}

func (c *prefixConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	c.meter.addOut(n)
	if err != nil {
		c.meter.flush()
	}
	return n, err
}

func (c *prefixConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

// listenMultiplexer binds synchronously so service_start can report a failure.
// The old code called net.Listen inside a goroutine and returned on error, so
// service_start reported success while nothing was listening.
func (s *runtimeState) listenMultiplexer() error {
	// gen 0 = unchecked direct install (tests, legacy
	// callers); rt0 always passes its boot generation.
	return s.listenMultiplexerGen(0)
}

// listenMultiplexerGen installs the listener only if gen is
// still the live generation (hunt7 team19 P2-1): rt1 landing
// between engine build and listen used to leave a resurrected
// listener serving behind running=false, unstoppable because
// rt1's early return saw nothing running. A stale install
// closes the fresh listener and errors instead.
func (s *runtimeState) listenMultiplexerGen(gen uint64) error {
	var ln net.Listener
	var err error
	if s.listenFD > 0 {
		// FileListener dups the fd; a bad fd fails closed --
		// self-binding would collide with the launcher socket.
		ln, err = net.FileListener(os.NewFile(
			uintptr(s.listenFD), "driftline-listen"))
		if err != nil {
			return fmt.Errorf("passed listen fd: %w", err)
		}
	} else {
		ln, err = net.Listen("tcp", fmt.Sprintf(":%d", s.port))
		if err != nil {
			return err
		}
	}
	stopCh, ok := s.installListenerGen(gen, ln)
	if !ok {
		return fmt.Errorf("runtime stopped during boot")
	}
	go s.serveMultiplexerStop(ln, stopCh)
	return nil
}

// installListenerGen is the shared install gate for both
// listeners: gen must still be current and running, checked
// under the same lock rt1/abortStart mutate under. On a
// stale gen the listener is closed, never installed.
func (s *runtimeState) installListenerGen(gen uint64, ln net.Listener) (<-chan struct{}, bool) {
	s.mu.Lock()
	if gen != 0 && (gen != s.runGen || !s.running || s.stopCh == nil) {
		s.mu.Unlock()
		_ = ln.Close()
		return nil, false
	}
	s.tcpLn = ln
	stopCh := s.stopCh
	s.mu.Unlock()
	return stopCh, true
}

// recoverConn keeps one connection's panic from taking the process
// down. The frontend parser and the relay filter chew on untrusted
// bytes; a bug there should cost that connection, not every node the
// deployment serves. The panic value goes to the debug log only.
func recoverConn() {
	if r := recover(); r != nil {
		debugf("connection handler panic: %v", r)
	}
}

func (s *runtimeState) serveMultiplexer(ln net.Listener) {
	s.serveMultiplexerStop(ln, s.stopChan())
}

// serveMultiplexerStop serves until ln fails and this
// generation's stopCh is closed. The channel is captured at
// install, not re-read per accept error: after rt1->rt0 the
// field holds the NEW generation's channel, and an old loop
// re-reading it would spin forever on its closed listener.
func (s *runtimeState) serveMultiplexerStop(ln net.Listener, stopCh <-chan struct{}) {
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
			s.handleTCPConn(c, over, key, remote)
		}(conn, over, key, remote)
	}
}
