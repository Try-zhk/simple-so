package main

// Standalone UDP game heartbeat listener.
//
// When the HY2 inbound runs, DLG1 game packets are diverted from its
// QUIC socket by the overlay. When HY2 is off (operator switch or
// certificate degradation) that socket does not exist, and the UDP
// telemetry the cover advertises would go unanswered -- the exact
// silence a proxy gives. This listener owns the UDP port in that
// form only: DLG1 packets get the same replies from the same
// handler, everything else is dropped in silence. It never runs
// alongside HY2 (one socket, one owner), never binds when the
// operator turned UDP_GAME off, and reports honestly when it could
// not bind instead of claiming to listen.

import (
	"fmt"
	"net"
	"sync"
	"time"
)

type udpHeartbeat struct {
	mu       sync.Mutex
	conn     *net.UDPConn
	port     int
	partial  bool // bound IPv4-only after the dual-stack bind failed
	err      string
	requests int64
	replies  int64
	watching bool
	watchGen int
}

var udpHeartbeats sync.Map // *runtimeState -> *udpHeartbeat

func (s *runtimeState) heartbeat() *udpHeartbeat {
	h, _ := udpHeartbeats.LoadOrStore(s, &udpHeartbeat{})
	return h.(*udpHeartbeat)
}

// udpHeartbeatWanted: bind only as the settled game-only owner.
// The owner was decided once at the form/build transition
// (udp_owner.go); this only adds the anti-steal guards that are
// about timing, not ownership: a rebuild in flight (queued or
// claimed) or a live HY2 inbound means the port is spoken for
// even if the installed plan predates the transition.
func (s *runtimeState) udpHeartbeatWanted() bool {
	if s.hy2Port <= 0 {
		return false
	}
	plan := s.currentUDPPlan()
	if plan.owner != udpOwnerGameOnly || !plan.settled {
		return false
	}
	r := s.reach()
	r.mu.Lock()
	pending, liveUDP := r.rebuildPending, r.liveUDP
	r.mu.Unlock()
	if pending || liveUDP {
		return false
	}
	s.mu.RLock()
	busy := s.engineRebuildBusy
	s.mu.RUnlock()
	return !busy
}

// syncUDPHeartbeat converges the listener to the wanted state. It is
// idempotent and safe to call on every form change and from the
// watcher tick; bind failures are recorded, never fatal.
func (s *runtimeState) syncUDPHeartbeat() {
	h := s.heartbeat()
	h.mu.Lock()
	defer h.mu.Unlock()
	// want is sampled under h.mu, never before it: a tick that
	// sampled the old form and then queued behind a concurrent
	// stop/sync would act on a stale verdict -- binding onto a
	// port HY2 just took back, or closing a listener that just
	// became wanted. Serialising the sample with the bind/close
	// makes the last sync to hold the lock obey the current
	// form. Lock order h.mu -> r.mu/s.mu is safe: no caller of
	// sync/stop/status holds r.mu or s.mu while taking h.mu.
	want := !s.reachStopped() && s.udpHeartbeatWanted()
	if !want {
		if h.conn != nil {
			_ = h.conn.Close()
			h.conn = nil
			h.port = 0
			h.partial = false
		}
		h.err = ""
		return
	}
	if h.conn != nil && h.port == s.hy2Port {
		return
	}
	if h.conn != nil {
		_ = h.conn.Close()
		h.conn = nil
	}
	var conn *net.UDPConn
	var lastErr error
	partial := false
	for _, network := range []string{"udp", "udp4"} {
		c, err := net.ListenUDP(network, &net.UDPAddr{Port: s.hy2Port})
		if err == nil {
			conn = c
			partial = network == "udp4"
			break
		}
		lastErr = err
	}
	if conn == nil {
		h.err = fmt.Sprintf("bind udp/%d failed: %v", s.hy2Port, lastErr)
		return
	}
	h.conn = conn
	h.port = s.hy2Port
	h.partial = partial
	h.err = ""
	go s.udpHeartbeatLoop(conn)
}

func (s *runtimeState) udpHeartbeatLoop(conn *net.UDPConn) {
	buf := make([]byte, 2048)
	for {
		n, addr, err := conn.ReadFromUDP(buf)
		if err != nil {
			// Honest state: if this loop's socket is still
			// the recorded one, the listener is dead --
			// clear it and record why, so status stops
			// claiming to listen and the watcher rebinds.
			// A socket sync/stop already replaced or
			// cleared is a deliberate close, not an error.
			h := s.heartbeat()
			h.mu.Lock()
			if h.conn == conn {
				h.conn = nil
				h.port = 0
				h.partial = false
				h.err = "read: " + err.Error()
			}
			h.mu.Unlock()
			return
		}
		pkt := append([]byte(nil), buf[:n]...)
		h := s.heartbeat()
		// Requests counts game-shaped packets only: every
		// stray datagram used to inflate it, so the status
		// line's request/reply pair compared garbage
		// against answers.
		if len(pkt) >= udpGameMinRequest &&
			len(pkt) <= udpGameMaxRequest &&
			string(pkt[0:4]) == udpGameMagic &&
			pkt[4] == udpGameVersion {
			h.mu.Lock()
			h.requests++
			h.mu.Unlock()
		}
		reply := s.handleUDPGamePacketStandalone(pkt, addr)
		if reply == nil {
			continue
		}
		if _, err := conn.WriteToUDP(reply, addr); err == nil {
			h.mu.Lock()
			h.replies++
			h.err = "" // a past write error is not current state
			h.mu.Unlock()
		} else {
			h.mu.Lock()
			h.err = "write: " + err.Error()
			h.mu.Unlock()
		}
	}
}

// handleUDPGamePacketStandalone answers with the standalone gate.
func (s *runtimeState) handleUDPGamePacketStandalone(pkt []byte, addr net.Addr) []byte {
	return s.handleUDPGamePacketGate(pkt, addr, true)
}

// stopUDPHeartbeat releases the port immediately (HY2 is taking
// it back; the watcher re-syncs afterwards if still wanted).
func (s *runtimeState) stopUDPHeartbeat() {
	h := s.heartbeat()
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.conn != nil {
		_ = h.conn.Close()
		h.conn = nil
		h.port = 0
		h.partial = false
	}
	// A stopped listener's old bind/write error is not
	// current state; the status line kept reporting it
	// (and ahead of the UDP_GAME=0 line) after the stop.
	h.err = ""
}

// watchUDPHeartbeat starts the convergence watcher once per state:
// form changes, engine rebuilds and degradation all settle through
// the same sync, so no transition can strand the port ownerless or
// double-owned for more than a tick.
func (s *runtimeState) watchUDPHeartbeat() {
	h := s.heartbeat()
	h.mu.Lock()
	// Generation, not a bool: a re-arm that landed while the
	// old watcher was on its way out (rt1 tick in flight) used
	// to see watching=true, spawn nothing, and then the old
	// watcher cleared the flag and exited -- no watcher at
	// all. Each call supersedes the previous generation; the
	// old watcher exits at its next tick without touching
	// state the new one owns.
	h.watchGen++
	gen := h.watchGen
	h.watching = true
	h.mu.Unlock()
	go func() {
		t := time.NewTicker(2 * time.Second)
		defer t.Stop()
		for range t.C {
			h.mu.Lock()
			current := gen == h.watchGen
			h.mu.Unlock()
			if !current {
				return
			}
			if s.reachStopped() {
				// rt1: watcher and socket stop with
				// the runtime; the next rt0 re-arms
				// via connectorLoop/applyForm.
				s.stopUDPHeartbeat()
				h.mu.Lock()
				if gen == h.watchGen {
					h.watching = false
				}
				h.mu.Unlock()
				return
			}
			s.syncUDPHeartbeat()
		}
	}()
}

// hy2LiveForHeartbeat reports whether the HY2 inbound is
// actually live on the shared port right now.
func (s *runtimeState) hy2LiveForHeartbeat() bool {
	r := s.reach()
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.engineBuilt && r.liveUDP
}

// udpHeartbeatStatus is the honest console line, worded from
// the installed owner plan: listening, off by operator choice,
// owned by HY2 (answering or gate-closed), or the bind error.
// Never claims to listen when it does not.
func (s *runtimeState) udpHeartbeatStatus() string {
	h := s.heartbeat()
	h.mu.Lock()
	defer h.mu.Unlock()
	// A write error while the socket is still recorded
	// used to be masked by the listening line: the port
	// claimed to answer while every reply failed.
	errSuffix := ""
	if h.conn != nil && h.err != "" {
		errSuffix = "，最近错误：" + h.err
	}
	plan := s.currentUDPPlan()
	switch {
	case h.conn != nil && h.partial:
		// Dual-stack bind failed and only IPv4 bound: the
		// v6 side has no responder, say so instead of
		// claiming the whole port.
		return fmt.Sprintf("UDP 游戏心跳独立监听中（仅 IPv4，端口 %d，请求 %d/应答 %d%s）", h.port, h.requests, h.replies, errSuffix)
	case h.conn != nil:
		return fmt.Sprintf("UDP 游戏心跳独立监听中（端口 %d，请求 %d/应答 %d%s）", h.port, h.requests, h.replies, errSuffix)
	case !plan.standalone:
		return "UDP 游戏心跳已关（UDP_GAME=0）"
	case h.err != "":
		return "UDP 游戏心跳未监听：" + h.err
	case plan.owner == udpOwnerHY2Game && plan.settled:
		return "UDP 游戏心跳由 HY2 端口应答"
	case plan.owner == udpOwnerHY2Only && plan.settled:
		// Mask/game gate closed on the shared socket: HY2
		// owns the port but game replies are off. With
		// mask on and HY2 later off, standalone answering
		// resumes (no obfuscation object) -- the owner
		// flips to game-only and this line follows it.
		return "UDP 游戏心跳已关（UDP_MASK/UDP_GAME 门控，HY2 端口不应答游戏包）"
	default:
		// Provisional owner / engine not settled and no
		// standalone listener: nobody answers yet. The old
		// line claimed HY2 answered anyway.
		return "UDP 游戏心跳未监听（引擎未就绪）"
	}
}
