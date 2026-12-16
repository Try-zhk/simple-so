package main

import (
	"net"
	"strings"
	"testing"
)

// The four owners, decided once from one facts snapshot.
func TestUDPPlanOwnerMatrix(t *testing.T) {
	cases := []struct {
		name string
		f    udpFacts
		want udpOwner
	}{
		{"hy2+game", udpFacts{wantHY2: true, certOK: true, gameOn: true, boundKnown: true, bound: true}, udpOwnerHY2Game},
		{"hy2 only mask", udpFacts{wantHY2: true, certOK: true, gameOn: true, maskOn: true, boundKnown: true, bound: true}, udpOwnerHY2Only},
		{"hy2 only game off", udpFacts{wantHY2: true, certOK: true, boundKnown: true, bound: true}, udpOwnerHY2Only},
		{"game only node off", udpFacts{gameOn: true, boundKnown: true}, udpOwnerGameOnly},
		{"game only mask+hy2 off", udpFacts{gameOn: true, maskOn: true, boundKnown: true}, udpOwnerGameOnly},
		{"game only cert bad", udpFacts{wantHY2: true, gameOn: true, boundKnown: true}, udpOwnerGameOnly},
		{"game only bind degraded", udpFacts{wantHY2: true, certOK: true, gameOn: true, boundKnown: true}, udpOwnerGameOnly},
		{"none game off hy2 off", udpFacts{boundKnown: true}, udpOwnerNone},
		{"none game off degraded", udpFacts{wantHY2: true, certOK: true, boundKnown: true}, udpOwnerNone},
	}
	for _, c := range cases {
		p := decideUDPPlan(c.f)
		if p.owner != c.want || !p.settled {
			t.Fatalf("%s: owner=%s settled=%v want %s settled", c.name, p.owner, p.settled, c.want)
		}
		// divert is the shared-socket gate boolean; in
		// game-only there is no shared socket to divert on,
		// but the gate value itself is gameOn && !maskOn.
		if p.divert != (c.f.gameOn && !c.f.maskOn) {
			t.Fatalf("%s: divert=%v owner=%s", c.name, p.divert, p.owner)
		}
		if p.standalone != c.f.gameOn {
			t.Fatalf("%s: standalone=%v gameOn=%v", c.name, p.standalone, c.f.gameOn)
		}
	}
	// Provisional: HY2 wanted reserves the port (heartbeat must
	// not bind) even before the bind outcome / cert verdict.
	p := decideUDPPlan(udpFacts{wantHY2: true, gameOn: true})
	if p.owner != udpOwnerHY2Game || p.settled {
		t.Fatalf("provisional wantHY2: %s settled=%v", p.owner, p.settled)
	}
	// Provisional HY2-off settles immediately: nothing incoming.
	p = decideUDPPlan(udpFacts{gameOn: true})
	if p.owner != udpOwnerGameOnly || !p.settled {
		t.Fatalf("provisional hy2-off: %s settled=%v", p.owner, p.settled)
	}
}

// Heartbeat binds only as settled game-only; HY2 taking the port
// back (provisional reservation, then bound) closes it, and a
// settled degradation reopens it. No overlap either way.
func TestUDPHeartbeatFollowsOwner(t *testing.T) {
	s := &runtimeState{runtimeDir: tempDirRetry(t), hy2Port: freeUDPPort(t),
		envOverrides: map[string]string{}}
	defer s.stopUDPHeartbeat()
	listening := func() bool {
		h := s.heartbeat()
		h.mu.Lock()
		defer h.mu.Unlock()
		return h.conn != nil
	}

	// HY2 wanted, build not settled: no bind (anti-steal).
	prov := s.buildUDPPlan(true, true)
	s.syncUDPHeartbeat()
	if listening() {
		t.Fatal("heartbeat bound during provisional HY2 reservation")
	}
	// HY2 bound: still no heartbeat, status says HY2 answers.
	s.settleUDPPlan(prov, true)
	s.syncUDPHeartbeat()
	if listening() {
		t.Fatal("heartbeat bound alongside HY2")
	}
	if st := s.udpHeartbeatStatus(); !strings.Contains(st, "由 HY2 端口应答") {
		t.Fatalf("hy2+game status = %s", st)
	}
	// Degraded settle: heartbeat takes over and answers.
	prov = s.buildUDPPlan(true, true)
	s.settleUDPPlan(prov, false)
	s.syncUDPHeartbeat()
	if !listening() {
		t.Fatalf("heartbeat not bound as game-only: %s", s.udpHeartbeatStatus())
	}
	addr := &net.UDPAddr{IP: net.IPv4(203, 0, 113, 20), Port: 40000}
	pkt := buildUDPGameRequest(udpGamePing, 1, make([]byte, 8), 64)
	if r := s.handleUDPGamePacketStandalone(pkt, addr); len(r) != udpGameReplyLen {
		t.Fatal("game-only standalone handler silent")
	}
	// HY2 wanted again: provisional reservation closes heartbeat
	// before the engine binds.
	s.buildUDPPlan(true, true)
	s.syncUDPHeartbeat()
	if listening() {
		t.Fatal("heartbeat kept port against incoming HY2")
	}
	// Game off + HY2 off: nobody answers, status honest.
	s2 := &runtimeState{hy2Port: freeUDPPort(t),
		envOverrides: map[string]string{"UDP_GAME": "0"}}
	prov2 := s2.buildUDPPlan(false, false)
	if got := s2.settleUDPPlan(prov2, false); got.owner != udpOwnerNone {
		t.Fatalf("game-off owner = %s", got.owner)
	}
	s2.syncUDPHeartbeat()
	defer s2.stopUDPHeartbeat()
	if st := s2.udpHeartbeatStatus(); !strings.Contains(st, "UDP_GAME=0") {
		t.Fatalf("none status = %s", st)
	}
	if r := s2.handleUDPGamePacketStandalone(pkt, addr); r != nil {
		t.Fatal("game-off standalone answered")
	}
}

// Mask: shared socket silent, standalone (HY2 off) still answers,
// and the status line follows the owner instead of claiming the
// gate closed everything.
func TestUDPMaskStandaloneSemantics(t *testing.T) {
	s := &runtimeState{hy2Port: freeUDPPort(t),
		envOverrides: map[string]string{"UDP_MASK": "1"}}
	addr := &net.UDPAddr{IP: net.IPv4(203, 0, 113, 21), Port: 40001}
	pkt := buildUDPGameRequest(udpGamePing, 2, make([]byte, 8), 64)

	prov := s.buildUDPPlan(true, true)
	if got := s.settleUDPPlan(prov, true); got.owner != udpOwnerHY2Only || got.divert {
		t.Fatalf("mask hy2 owner=%s divert=%v", got.owner, got.divert)
	}
	if r := s.handleUDPGamePacket(pkt, addr); r != nil {
		t.Fatal("mask shared socket answered game packet")
	}
	if st := s.udpHeartbeatStatus(); !strings.Contains(st, "不应答游戏包") {
		t.Fatalf("mask hy2 status = %s", st)
	}
	prov = s.buildUDPPlan(false, true)
	if got := s.settleUDPPlan(prov, false); got.owner != udpOwnerGameOnly {
		t.Fatalf("mask hy2-off owner=%s", got.owner)
	}
	if r := s.handleUDPGamePacketStandalone(pkt, addr); len(r) != udpGameReplyLen {
		t.Fatal("mask standalone silent with HY2 off")
	}
}

// The diversion boolean reaches the overlay sink at install
// time, and a periodic refresh with unchanged facts never
// overwrites a settled plan.
func TestUDPPlanSinkAndRefreshStable(t *testing.T) {
	var pushed []bool
	old := udpDivertSink
	udpDivertSink = func(b bool) { pushed = append(pushed, b) }
	defer func() { udpDivertSink = old }()

	s := &runtimeState{envOverrides: map[string]string{}}
	prov := s.buildUDPPlan(true, true)
	s.settleUDPPlan(prov, false) // degraded game-only
	if len(pushed) == 0 || !pushed[len(pushed)-1] {
		t.Fatalf("divert sink pushes = %v", pushed)
	}
	// Simulate periodic applyForm refresh: form still wants
	// HY2, certPin present (proxy says cert fine) -- the
	// settled game-only plan must survive.
	r := s.reach()
	r.mu.Lock()
	r.formInit = true
	r.form = reachForm{runUDP: true}
	r.mu.Unlock()
	s.mu.Lock()
	s.certPin = "pin"
	s.mu.Unlock()
	if got := s.refreshUDPPlan(); got.owner != udpOwnerGameOnly || !got.settled {
		t.Fatalf("refresh overwrote settled plan: %s settled=%v", got.owner, got.settled)
	}
	// Gate change is a new decision: mask on -> hy2-only
	// provisional, divert pushed false.
	s.mu.Lock()
	s.envOverrides["UDP_MASK"] = "1"
	s.mu.Unlock()
	if got := s.refreshUDPPlan(); got.owner != udpOwnerHY2Only || got.divert {
		t.Fatalf("mask refresh owner=%s divert=%v", got.owner, got.divert)
	}
	if pushed[len(pushed)-1] {
		t.Fatalf("divert sink not pushed false: %v", pushed)
	}
}
