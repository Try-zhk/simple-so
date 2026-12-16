package main

import (
	"crypto/rand"
	"encoding/binary"
	"hash/crc32"
	"net"
	"testing"
	"time"
)

// QUIC first-packet samples that must never be diverted to the
// game responder: long-header Initial (0xC0 form + version +
// DCID), short-header 1-RTT (0x40 form + DCID), a Retry, and
// salamander-shaped noise (salt + XOR bytes). Each is padded to
// game-packet sizes so length alone cannot save the classifier.
func quicSamples() [][]byte {
	mk := func(first byte, size int, fill func([]byte)) []byte {
		pkt := make([]byte, size)
		pkt[0] = first
		if fill != nil {
			fill(pkt)
		}
		if _, err := rand.Read(pkt[10:]); err != nil {
			panic(err)
		}
		return pkt
	}
	initial := mk(0xc0, 1200, func(p []byte) {
		binary.BigEndian.PutUint32(p[1:5], 0x00000001) // QUIC v1
		p[5] = 8                                       // DCID len
	})
	initialSmall := mk(0xc3, 64, func(p []byte) {
		binary.BigEndian.PutUint32(p[1:5], 0x6b3343cf) // QUIC v2
		p[5] = 8
	})
	short := mk(0x40, 128, nil)
	shortSpin := mk(0x64, 512, nil)
	retry := mk(0xf0, 128, func(p []byte) {
		binary.BigEndian.PutUint32(p[1:5], 0x00000001)
		p[5] = 8
	})
	salamander := make([]byte, 1200)
	if _, err := rand.Read(salamander); err != nil {
		panic(err)
	}
	salamanderSmall := make([]byte, 64)
	if _, err := rand.Read(salamanderSmall); err != nil {
		panic(err)
	}
	return [][]byte{initial, initialSmall, short, shortSpin, retry, salamander, salamanderSmall}
}

func TestUDPGameClassifierRejectsQUIC(t *testing.T) {
	for i, pkt := range quicSamples() {
		if _, _, _, ok := classifyUDPGamePacket(pkt); ok {
			t.Fatalf("sample %d classified as game packet", i)
		}
	}
	// Random datagrams at game sizes: none may classify. This is
	// the measurable misjudgement bound (magic+padding+CRC).
	for i := 0; i < 20000; i++ {
		pkt := make([]byte, 64+i%449)
		if _, err := rand.Read(pkt); err != nil {
			t.Fatal(err)
		}
		if _, _, _, ok := classifyUDPGamePacket(pkt); ok {
			t.Fatalf("random packet %d classified as game packet", i)
		}
	}
}

func TestUDPGameClassifierAcceptsGame(t *testing.T) {
	nonce := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	for _, typ := range []byte{udpGamePing, udpGameJoin, udpGameHeartbeat, udpGameRooms} {
		pkt := buildUDPGameRequest(typ, 42, nonce, 64)
		gotTyp, seq, gotNonce, ok := classifyUDPGamePacket(pkt)
		if !ok || gotTyp != typ || seq != 42 || string(gotNonce) != string(nonce) {
			t.Fatalf("type %d: ok=%v typ=%d seq=%d nonce=%v", typ, ok, gotTyp, seq, gotNonce)
		}
	}
	// Corruptions must fall back to the QUIC side, never divert.
	good := buildUDPGameRequest(udpGamePing, 1, nonce, 64)
	for name, mut := range map[string]func([]byte){
		"bad crc":     func(p []byte) { p[len(p)-1] ^= 1 },
		"bad magic":   func(p []byte) { p[0] = 'X' },
		"bad version": func(p []byte) { p[4] = 2 },
		"bad type":    func(p []byte) { p[5] = 9 },
		"dirty pad":   func(p []byte) { p[30] = 1 },
	} {
		pkt := append([]byte(nil), good...)
		mut(pkt)
		// Re-seal CRC where the mutation is not the CRC itself, so
		// each check is proven on its own.
		if name != "bad crc" {
			binary.BigEndian.PutUint32(pkt[len(pkt)-4:], crc32.ChecksumIEEE(pkt[:len(pkt)-4]))
		}
		if _, _, _, ok := classifyUDPGamePacket(pkt); ok {
			t.Fatalf("%s classified as game packet", name)
		}
	}
	if _, _, _, ok := classifyUDPGamePacket(good[:63]); ok {
		t.Fatal("short packet classified")
	}
	roomsShort := buildUDPGameRequest(udpGameRooms, 1, nonce, 64)
	roomsShort = roomsShort[:100]
	binary.BigEndian.PutUint32(roomsShort[len(roomsShort)-4:], crc32.ChecksumIEEE(roomsShort[:len(roomsShort)-4]))
	if _, _, _, ok := classifyUDPGamePacket(roomsShort); ok {
		t.Fatal("undersized room-list request classified")
	}
}

func TestUDPGameHandlerJoinHealthConsistent(t *testing.T) {
	s := &runtimeState{envOverrides: make(map[string]string)}
	addr := &net.UDPAddr{IP: net.IPv4(203, 0, 113, 7), Port: 40000}
	nonce := []byte{9, 9, 9, 9, 9, 9, 9, 9}

	reply := s.handleUDPGamePacket(buildUDPGameRequest(udpGamePing, 7, nonce, 64), addr)
	if len(reply) != udpGameReplyLen {
		t.Fatalf("ping reply len %d", len(reply))
	}
	if reply[5] != udpGamePing|0x80 || binary.BigEndian.Uint32(reply[6:10]) != 7 {
		t.Fatalf("ping reply header %v", reply[:10])
	}
	if got := binary.BigEndian.Uint16(reply[18:20]); got != 0 {
		t.Fatalf("ping must not register a player, players=%d", got)
	}

	reply = s.handleUDPGamePacket(buildUDPGameRequest(udpGameJoin, 8, nonce, 64), addr)
	if got := binary.BigEndian.Uint16(reply[18:20]); got != 1 {
		t.Fatalf("join players=%d want 1", got)
	}
	if got := binary.BigEndian.Uint16(reply[20:22]); got != 1 {
		t.Fatalf("rooms=%d want 1", got)
	}
	if got := binary.BigEndian.Uint16(reply[22:24]); got != driftlineCapacity {
		t.Fatalf("capacity=%d want %d", got, driftlineCapacity)
	}
	// HTTP health counts the same pilot.
	if players, _ := s.statusValues(); players != 1 {
		t.Fatalf("health players=%d want 1 after UDP join", players)
	}
	// Reply CRC seals the whole reply.
	if crc32.ChecksumIEEE(reply[:36]) != binary.BigEndian.Uint32(reply[36:40]) {
		t.Fatal("reply CRC mismatch")
	}
	// Heartbeat from the same source does not double-count.
	reply = s.handleUDPGamePacket(buildUDPGameRequest(udpGameHeartbeat, 9, nonce, 64), addr)
	if got := binary.BigEndian.Uint16(reply[18:20]); got != 1 {
		t.Fatalf("heartbeat players=%d want 1", got)
	}
}

func TestUDPGameHandlerGates(t *testing.T) {
	addr := &net.UDPAddr{IP: net.IPv4(203, 0, 113, 8), Port: 40001}
	pkt := buildUDPGameRequest(udpGamePing, 1, make([]byte, 8), 64)

	off := &runtimeState{envOverrides: map[string]string{"UDP_GAME": "0"}}
	if off.handleUDPGamePacket(pkt, addr) != nil {
		t.Fatal("UDP_GAME=0 must stay silent")
	}
	obfs := &runtimeState{envOverrides: make(map[string]string), hy2Obfs: true}
	if obfs.handleUDPGamePacket(pkt, addr) != nil {
		t.Fatal("salamander obfuscation must force the responder off")
	}
	on := &runtimeState{envOverrides: make(map[string]string)}
	if on.handleUDPGamePacket(pkt, addr) == nil {
		t.Fatal("default must answer")
	}
	// QUIC samples get silence from the handler itself too.
	for i, sample := range quicSamples() {
		if on.handleUDPGamePacket(sample, addr) != nil {
			t.Fatalf("QUIC sample %d answered by game handler", i)
		}
	}
}

func TestUDPGameRateLimit(t *testing.T) {
	r := &udpGameRateLimiter{counts: make(map[string]int)}
	addr := &net.UDPAddr{IP: net.IPv4(203, 0, 113, 9), Port: 1}
	now := time.Now()
	for i := 0; i < udpGameRateMax; i++ {
		if !r.allow(addr, now) {
			t.Fatalf("reply %d refused inside budget", i)
		}
	}
	if r.allow(addr, now) {
		t.Fatal("reply beyond budget allowed")
	}
	if !r.allow(addr, now.Add(udpGameRateWindow+time.Millisecond)) {
		t.Fatal("new window must allow again")
	}
}
