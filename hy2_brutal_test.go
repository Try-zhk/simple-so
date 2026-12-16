package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	boxTLS "github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-quic/hysteria"
	hy2 "github.com/sagernet/sing-quic/hysteria2"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// Regression test for the comment/code mismatch above hy2InboundConfig:
// the comment promises "with Brutal off the [up/down] fields are omitted
// entirely", but the code used to write them whenever they were >0. With
// Brutal off and UDP_DOWN_MBPS set, the config carried down_mbps together
// with ignore_client_bandwidth=true, and upstream sing-quic then refuses
// clients that declare no bandwidth ("BBR disabled by server", branch A) --
// HY2 stops connecting at all.
func TestHy2InboundConfigBrutalOffOmitsCaps(t *testing.T) {
	cases := []struct {
		name       string
		env        map[string]string
		wantUp     bool
		wantDown   bool
		wantIgnore bool
	}{
		{
			name: "brutal off, down only (the bug)",
			env: map[string]string{
				"UDP_BRUTAL": "0", "UDP_UP_MBPS": "", "UDP_DOWN_MBPS": "50",
			},
			wantUp: false, wantDown: false, wantIgnore: true,
		},
		{
			name: "brutal off, both set",
			env: map[string]string{
				"UDP_BRUTAL": "0", "UDP_UP_MBPS": "100", "UDP_DOWN_MBPS": "50",
			},
			wantUp: false, wantDown: false, wantIgnore: true,
		},
		{
			name: "brutal off, no caps",
			env: map[string]string{
				"UDP_BRUTAL": "0", "UDP_UP_MBPS": "", "UDP_DOWN_MBPS": "",
			},
			wantUp: false, wantDown: false, wantIgnore: true,
		},
		{
			name: "brutal on, explicit 100/50",
			env: map[string]string{
				"UDP_BRUTAL": "1", "UDP_UP_MBPS": "100", "UDP_DOWN_MBPS": "50",
			},
			wantUp: true, wantDown: true, wantIgnore: false,
		},
		{
			name: "brutal on, no caps (defaults 100/50)",
			env: map[string]string{
				"UDP_BRUTAL": "1", "UDP_UP_MBPS": "", "UDP_DOWN_MBPS": "",
			},
			wantUp: true, wantDown: true, wantIgnore: false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := simBoot(t, tc.env)
			cfg := s.hy2InboundConfig([]string{"cert"}, []string{"key"}, "::")
			if _, ok := cfg["up_mbps"]; ok != tc.wantUp {
				t.Fatalf("up_mbps present=%v, want %v (cfg=%v)", ok, tc.wantUp, cfg)
			}
			if _, ok := cfg["down_mbps"]; ok != tc.wantDown {
				t.Fatalf("down_mbps present=%v, want %v (cfg=%v)", ok, tc.wantDown, cfg)
			}
			if got := cfg["ignore_client_bandwidth"]; got != tc.wantIgnore {
				t.Fatalf("ignore_client_bandwidth=%v, want %v", got, tc.wantIgnore)
			}
			if tc.wantUp && cfg["up_mbps"] != 100 {
				t.Fatalf("up_mbps=%v, want 100", cfg["up_mbps"])
			}
			if tc.wantDown && cfg["down_mbps"] != 50 {
				t.Fatalf("down_mbps=%v, want 50", cfg["down_mbps"])
			}
		})
	}
}

// The compiled-in default differs per variant (big mouse: Brutal on with
// 100/50 caps; small mouse: off). Whichever it is, the inbound config must
// agree with it: caps present exactly when Brutal is on.
func TestHy2InboundConfigBrutalDefaultConsistent(t *testing.T) {
	s := simBoot(t, map[string]string{
		"UDP_BRUTAL": "", "UDP_UP_MBPS": "", "UDP_DOWN_MBPS": "",
	})
	cfg := s.hy2InboundConfig([]string{"cert"}, []string{"key"}, "::")
	_, hasUp := cfg["up_mbps"]
	_, hasDown := cfg["down_mbps"]
	if hasUp != s.hy2Brutal || hasDown != s.hy2Brutal {
		t.Fatalf("caps present up=%v down=%v, hy2Brutal=%v (cfg=%v)", hasUp, hasDown, s.hy2Brutal, cfg)
	}
	if cfg["ignore_client_bandwidth"] != !s.hy2Brutal {
		t.Fatalf("ignore_client_bandwidth=%v, hy2Brutal=%v", cfg["ignore_client_bandwidth"], s.hy2Brutal)
	}
	if s.hy2Brutal && (cfg["up_mbps"] != 100 || cfg["down_mbps"] != 50) {
		t.Fatalf("default caps up=%v down=%v, want 100/50", cfg["up_mbps"], cfg["down_mbps"])
	}
}

// captureLogger records every log line the HY2 client emits. The Brutal
// sender, when it is the active congestion controller and BrutalDebug is on,
// logs "[brutal] ..." via Debug; a BBR connection never produces such a
// line. That makes the log the observable proof of which CC is engaged,
// instead of trusting the config alone.
type captureLogger struct {
	mu    sync.Mutex
	lines []string
}

func (l *captureLogger) add(level string, args ...any) {
	l.mu.Lock()
	l.lines = append(l.lines, level+": "+fmt.Sprint(args...))
	l.mu.Unlock()
}

func (l *captureLogger) has(substr string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, line := range l.lines {
		if strings.Contains(line, substr) {
			return true
		}
	}
	return false
}

func (l *captureLogger) Trace(args ...any) { l.add("trace", args...) }
func (l *captureLogger) Debug(args ...any) { l.add("debug", args...) }
func (l *captureLogger) Info(args ...any)  { l.add("info", args...) }
func (l *captureLogger) Warn(args ...any)  { l.add("warn", args...) }
func (l *captureLogger) Error(args ...any) { l.add("error", args...) }
func (l *captureLogger) Fatal(args ...any) { l.add("fatal", args...) }
func (l *captureLogger) Panic(args ...any) { l.add("panic", args...) }
func (l *captureLogger) TraceContext(_ context.Context, args ...any) {
	l.add("trace", args...)
}
func (l *captureLogger) DebugContext(_ context.Context, args ...any) {
	l.add("debug", args...)
}
func (l *captureLogger) InfoContext(_ context.Context, args ...any) {
	l.add("info", args...)
}
func (l *captureLogger) WarnContext(_ context.Context, args ...any) {
	l.add("warn", args...)
}
func (l *captureLogger) ErrorContext(_ context.Context, args ...any) {
	l.add("error", args...)
}
func (l *captureLogger) FatalContext(_ context.Context, args ...any) {
	l.add("fatal", args...)
}
func (l *captureLogger) PanicContext(_ context.Context, args ...any) {
	l.add("panic", args...)
}

var _ logger.ContextLogger = (*captureLogger)(nil)

// udpLoopbackOK checks whether a UDP packet can make a round trip on
// 127.0.0.1. The sandbox blocks UDP replies (a packet sent to a listener is
// received, but the reply never comes back), so a live QUIC dial -- which
// needs both directions -- can never complete here. CI runners have working
// loopback UDP, so the dial tests run there; locally they skip with this
// reason instead of failing on an environment limit.
func udpLoopbackOK(t *testing.T) bool {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		return false
	}
	defer pc.Close()
	addr := pc.LocalAddr().String()
	conn, err := net.Dial("udp", addr)
	if err != nil {
		return false
	}
	defer conn.Close()
	_ = pc.SetReadDeadline(time.Now().Add(3 * time.Second))
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Write([]byte("ping")); err != nil {
		return false
	}
	buf := make([]byte, 64)
	if _, _, err := pc.ReadFrom(buf); err != nil {
		return false
	}
	if _, err := pc.WriteTo([]byte("pong"), conn.LocalAddr()); err != nil {
		return false
	}
	if _, err := conn.Read(buf); err != nil {
		return false
	}
	return true
}

// dialHy2Through starts the engine, dials a local TCP listener through the
// HY2 inbound, pushes bytes both ways, and reports whether the client's
// Brutal sender ever logged. recvBPS/sendBPS are the bandwidth the client
// declares in the auth handshake (0 = declares nothing, the NekoBox
// "no bandwidth filled in" case).
func dialHy2Through(t *testing.T, s *runtimeState, recvBPS, sendBPS uint64) (brutalLogged bool) {
	t.Helper()
	if !udpLoopbackOK(t) {
		t.Skip("no UDP round trip on loopback in this sandbox " +
			"(replies are dropped); the live HY2 dial cannot run here, " +
			"it runs in CI where loopback UDP works")
	}
	// Isolate on a unique free UDP port, the same guard the
	// merge_test.go engine tests carry: simBoot pins hy2Port to
	// the fixed sim port 10385, which a residual listener in
	// this process (an earlier test's heartbeat watcher
	// re-binding on its 2s tick, an unclosed engine) or a
	// parallel test process may legitimately hold. With 10385
	// held, both HY2 ladder binds fail, the engine starts
	// degraded without HY2 and returns nil, and the dial below
	// then waits out its whole context deadline against a
	// socket that is not HY2 -- the aarch64 CI failure this
	// guards against (both dial tests, DialConn context
	// deadline exceeded). The assertions are unchanged, just
	// aimed at a port only this engine could own.
	s.hy2Port = freeUDPPort(t)
	if err := s.startEmbeddedEngine(); err != nil {
		if strings.Contains(err.Error(), "with_utls") {
			t.Skip("engine needs -tags with_utls (the production build tags)")
		}
		t.Fatalf("startEmbeddedEngine: %v", err)
	}
	// Fail fast and say why if the degradation ladder dropped
	// HY2 anyway (bind refused on the isolated port too):
	// dialing a port with no HY2 behind it only surfaces as a
	// 20s DialConn deadline, which reads like a protocol hang.
	if !s.hy2LiveForHeartbeat() {
		t.Fatalf("engine started without a live HY2 inbound on UDP %d "+
			"(degradation ladder dropped it; the dial would only "+
			"time out)", s.hy2Port)
	}
	t.Cleanup(func() {
		s.mu.RLock()
		inst := s.boxInst
		s.mu.RUnlock()
		if inst != nil {
			_ = inst.Close()
		}
	})

	// Target: a plain TCP listener the server reaches via the direct outbound.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen target: %v", err)
	}
	defer ln.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		conn, err := ln.Accept()
		if err == nil {
			accepted <- conn
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	serverAddr := fmt.Sprintf("127.0.0.1:%d", s.hy2Port)
	tlsCfg, err := boxTLS.NewClient(ctx, logger.NOP(), serverAddr, option.OutboundTLSOptions{
		Enabled: true, Insecure: true, ServerName: "localhost",
	})
	if err != nil {
		t.Fatalf("TLS client config: %v", err)
	}
	capLog := &captureLogger{}
	client, err := hy2.NewClient(hy2.ClientOptions{
		Context:       ctx,
		Dialer:        N.SystemDialer,
		Logger:        capLog,
		BrutalDebug:   true,
		ServerAddress: M.ParseSocksaddr(serverAddr),
		Password:      s.uuid,
		TLSConfig:     tlsCfg,
		SendBPS:       sendBPS,
		ReceiveBPS:    recvBPS,
	})
	if err != nil {
		t.Fatalf("HY2 client: %v", err)
	}
	defer client.CloseWithError(nil)

	conn, err := client.DialConn(ctx, M.ParseSocksaddr(ln.Addr().String()))
	if err != nil {
		t.Fatalf("DialConn through HY2: %v", err)
	}
	defer conn.Close()

	// Push 1 MiB so ACKs flow and the congestion controller has something
	// to do; the far end just drains it.
	payload := make([]byte, 1<<20)
	for i := range payload {
		payload[i] = byte(i)
	}
	writeErr := make(chan error, 1)
	go func() {
		_, err := conn.Write(payload)
		writeErr <- err
	}()
	var serverConn net.Conn
	select {
	case serverConn = <-accepted:
	case <-time.After(10 * time.Second):
		t.Fatalf("target listener never accepted the HY2 connection")
	}
	defer serverConn.Close()
	// Drain exactly the payload the client sends, then echo. io.Copy
	// would wait for EOF, but the client keeps the stream open for the
	// echo, so it blocked until the 20s context timeout reset the
	// stream and the echo read failed with "Application error 0x0
	// (local)" -- both dial tests died on this in CI run #14.
	if _, err := io.CopyN(io.Discard, serverConn, 1<<20); err != nil {
		t.Fatalf("drain target: %v", err)
	}
	if err := <-writeErr; err != nil {
		t.Fatalf("write through HY2: %v", err)
	}
	// Echo one byte back to prove the stream is two-way.
	if _, err := serverConn.Write([]byte("k")); err != nil {
		t.Fatalf("echo write: %v", err)
	}
	buf := make([]byte, 1)
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("echo read: %v", err)
	}
	if buf[0] != 'k' {
		t.Fatalf("echo byte = %q, want 'k'", buf)
	}

	// The Brutal sender logs on a ~2s interval once it is active; poll
	// briefly so a slow first line is not mistaken for "BBR".
	deadline := time.Now().Add(6 * time.Second)
	for time.Now().Before(deadline) {
		if capLog.has("[brutal]") {
			return true
		}
		time.Sleep(200 * time.Millisecond)
	}
	return capLog.has("[brutal]")
}

// Live proof for the bug above: Brutal off + UDP_DOWN_MBPS=50 must connect
// normally (BBR), the way the old default did. Before the fix the server
// config carried down_mbps with ignore_client_bandwidth=true, and a client
// that declares no bandwidth was refused outright (upstream branch A).
func TestHy2DialBrutalOffDownOnly(t *testing.T) {
	s := simBoot(t, map[string]string{
		"UDP_BRUTAL": "0", "UDP_UP_MBPS": "", "UDP_DOWN_MBPS": "50",
	})
	if brutalLogged := dialHy2Through(t, s, 0, 0); brutalLogged {
		t.Fatalf("Brutal sender logged with Brutal off (expected BBR)")
	}
}

// Live proof that Brutal 100/50 actually engages: the client declares
// bandwidth, the server answers Rx=50Mbps/RxAuto=false (branch B), and the
// client's Brutal sender -- not BBR -- drives the connection, which is
// visible as "[brutal]" debug lines from the client.
func TestHy2DialBrutalOnDeclared(t *testing.T) {
	s := simBoot(t, map[string]string{
		"UDP_BRUTAL": "1", "UDP_UP_MBPS": "100", "UDP_DOWN_MBPS": "50",
	})
	if !dialHy2Through(t, s, 100*hysteria.MbpsToBps, 50*hysteria.MbpsToBps) {
		t.Fatalf("no [brutal] debug lines with Brutal on + declared bandwidth " +
			"(expected the Brutal sender to engage, not BBR)")
	}
}
