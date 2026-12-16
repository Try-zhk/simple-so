package main

// Driftline UDP game protocol: the cover game's realtime channel.
//
// The game site advertises UDP telemetry next to its TCP port, and
// the port does listen on UDP -- but until now nothing answered a
// game-shaped packet, because every datagram went to the QUIC
// service behind the same socket and a non-QUIC packet was dropped
// in silence. An inspector probing the UDP port with a join or a
// ping got exactly the answer a proxy gives, not the answer a game
// server gives. This file is the game server's half of that port.
//
// Wire format (all integers big-endian):
//
//	request:  magic "DLG1" | ver u8 | type u8 | seq u32 |
//	          nonce 8B | padding... | crc32 u32 (over all before it)
//	reply:    magic "DLG1" | ver u8 | type|0x80 u8 | seq u32 |
//	          nonce 8B | players u16 | rooms u16 | capacity u16 |
//	          uptime u32 | server_ms u64 | crc32 u32
//
// Types: 1 ping, 2 join, 3 heartbeat, 4 room list. Join and
// heartbeat register the sender in the lobby count for the same
// TTL the web sessions use, so the UDP answer and the HTTP health
// document count the same pilots. Ping and room list are read-only.
//
// Demultiplexing safety is the whole design. The overlay wraps the
// QUIC service's PacketConn and only diverts a datagram here when
// the magic, version, type, length bounds and CRC32 all check out.
// A QUIC long-header packet starts with a 0xC0-form byte and a
// version; a short-header packet starts with a 0x40-form byte and a
// connection ID; neither carries this magic plus a valid CRC over
// the whole packet except with probability ~2^-64. Salamander
// obfuscation is the one mode that must not share the socket: its
// packets are salt plus XOR noise, so the magic test is meaningless
// there and a diverted first packet would silently kill the node.
// With UDP_MASK on, the game responder therefore stays off (the
// deployment documents say so up front; UDP_GAME=0 also turns it
// off). The socket stays wrapped either way so its remaining
// traffic is counted (handleUDPTraffic); only the diversion is
// gated.
//
// Amplification: requests must be at least as long as the reply
// they earn (64 bytes minimum, room list 128), so a spoofed source
// can never pull more bytes than it sent. Replies are additionally
// rate-limited per source address.

import (
	"encoding/binary"
	"hash/crc32"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

const (
	udpGameMagic   = "DLG1"
	udpGameVersion = 1

	udpGamePing      = 1
	udpGameJoin      = 2
	udpGameHeartbeat = 3
	udpGameRooms     = 4

	// udpGameMinRequest is the smallest request that earns a reply;
	// the reply is 40 bytes, so 64 keeps reply < request.
	udpGameMinRequest = 64
	// udpGameRoomsMinRequest: the room list is the fattest answer
	// in spirit, so it asks for a fatter request.
	udpGameRoomsMinRequest = 128
	udpGameMaxRequest      = 512
	udpGameReplyLen        = 40

	// udpGameRateWindow / udpGameRateMax bound replies per source:
	// a real client pings a few times a second at most.
	udpGameRateWindow = time.Second
	// Per client address (v6 /64), not per IP:port: rotating
	// source ports used to mint a fresh budget per packet and
	// one address could spend the whole global cap. 60/s leaves
	// NAT households (several real clients, a few pings a
	// second each) comfortably inside.
	udpGameRateMax   = 60
	udpGameRateTable = 1024
	// udpGameRateGlobal caps total replies per window across
	// all sources: per-source limits alone allowed
	// table*max replies a second, and every diverted packet
	// is handled inside the QUIC socket's read loop, so a
	// DLG1 flood directly delayed QUIC reads. A real lobby
	// is a handful of clients pinging a few times a second;
	// 500/s is far above legitimate use and bounds the
	// diverted-packet work per second. Checking the global
	// cap before allocating a per-source slot also keeps a
	// many-source flood from filling the table and locking
	// legitimate new sources out for the window.
	udpGameRateGlobal = 500
	// udpGameProcessGlobal bounds DLG1-shaped packets that
	// enter handler processing at all (gate check included),
	// per window. The reply limiter alone left the gate-off
	// path unbounded: every diverted packet paid settings
	// lookups inside the QUIC read loop and never reached the
	// limiter. Twice the reply cap leaves room for the
	// gate/limiter/classify sequence of legitimate packets
	// while a flood is dropped by one atomic increment.
	udpGameProcessGlobal = 1000
)

// The responder gates (shared-socket diversion, standalone
// answering) are decided once per transition in udp_owner.go
// and read from the installed plan; the handler never re-reads
// settings per packet.

// classifyUDPGamePacket is the demultiplexer: it returns the game
// packet type only when the datagram is unambiguously a Driftline
// game packet. Anything else -- QUIC long/short headers, obfuscated
// noise, random probes, truncated or corrupted game packets --
// returns ok=false and belongs to the QUIC service untouched.
func classifyUDPGamePacket(pkt []byte) (typ byte, seq uint32, nonce []byte, ok bool) {
	if len(pkt) < udpGameMinRequest || len(pkt) > udpGameMaxRequest {
		return 0, 0, nil, false
	}
	if string(pkt[0:4]) != udpGameMagic || pkt[4] != udpGameVersion {
		return 0, 0, nil, false
	}
	typ = pkt[5]
	switch typ {
	case udpGamePing, udpGameJoin, udpGameHeartbeat:
	case udpGameRooms:
		if len(pkt) < udpGameRoomsMinRequest {
			return 0, 0, nil, false
		}
	default:
		return 0, 0, nil, false
	}
	// Padding must be zero: a QUIC packet that somehow carried the
	// magic would still have to carry 40+ zero bytes and a valid
	// CRC to be diverted.
	for _, b := range pkt[18 : len(pkt)-4] {
		if b != 0 {
			return 0, 0, nil, false
		}
	}
	want := binary.BigEndian.Uint32(pkt[len(pkt)-4:])
	if crc32.ChecksumIEEE(pkt[:len(pkt)-4]) != want {
		return 0, 0, nil, false
	}
	return typ, binary.BigEndian.Uint32(pkt[6:10]), pkt[10:18], true
}

// buildUDPGameRequest mints a well-formed request; the tests and
// any future client tooling share it so the wire shape has one
// definition.
func buildUDPGameRequest(typ byte, seq uint32, nonce []byte, size int) []byte {
	if size < udpGameMinRequest {
		size = udpGameMinRequest
	}
	if typ == udpGameRooms && size < udpGameRoomsMinRequest {
		size = udpGameRoomsMinRequest
	}
	pkt := make([]byte, size)
	copy(pkt[0:4], udpGameMagic)
	pkt[4] = udpGameVersion
	pkt[5] = typ
	binary.BigEndian.PutUint32(pkt[6:10], seq)
	copy(pkt[10:18], nonce)
	binary.BigEndian.PutUint32(pkt[size-4:], crc32.ChecksumIEEE(pkt[:size-4]))
	return pkt
}

// udpGameRateLimiter is a fixed-window per-source reply cap.
type udpGameRateLimiter struct {
	mu     sync.Mutex
	window time.Time
	counts map[string]int
	total  int
	// procState is the lock-free processing budget (see
	// udpGameProcessGlobal), packed as window-index<<32 |
	// attempts. The window index counts elapsed windows
	// since procEpoch, a monotonic-clock reading: keying
	// the window on UnixNano wall time meant a clock
	// rollback (NTP step, VM snapshot restore) froze an
	// exhausted window until the wall clock caught up --
	// an hour of silent game replies while the status
	// line still claimed the port answers. One packed
	// atomic also removes the reset race between the
	// window CAS winner zeroing the count and losers
	// incrementing it. procWindow/procCount mirror the
	// packed state for observability (and older pins).
	procEpoch  time.Time
	procState  atomic.Uint64
	procWindow atomic.Int64
	procCount  atomic.Int64
}

// processAllow is the cheap front gate: one atomic CAS per
// DLG1-shaped packet, no lock, no address parsing, no
// settings lookup. Past the budget the packet is dropped
// before any of that work happens, gate on or off. now
// carries a monotonic reading on the production path
// (time.Now in the handler), and Sub against procEpoch
// uses it, so wall-clock steps do not move the window.
// udpGameLimiterEpoch is the monotonic origin for
// zero-value limiters (tests): Sub against the zero Time
// saturates the duration and every window looks alike.
var udpGameLimiterEpoch = time.Now()

func (r *udpGameRateLimiter) processAllow(now time.Time) bool {
	epoch := r.procEpoch
	if epoch.IsZero() {
		epoch = udpGameLimiterEpoch
	}
	elapsed := now.Sub(epoch)
	if elapsed < 0 {
		elapsed = 0
	}
	win := uint32(elapsed / udpGameRateWindow)
	for {
		state := r.procState.Load()
		if uint32(state>>32) != win {
			if r.procState.CompareAndSwap(state,
				uint64(win)<<32|1) {
				r.procWindow.Store(int64(win))
				r.procCount.Store(1)
				return true
			}
			continue
		}
		count := uint32(state)
		if r.procState.CompareAndSwap(state,
			uint64(win)<<32|uint64(count+1)) {
			r.procWindow.Store(int64(win))
			r.procCount.Store(int64(count + 1))
			return count < udpGameProcessGlobal
		}
	}
}

func (r *udpGameRateLimiter) allow(addr net.Addr, now time.Time) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if now.Sub(r.window) >= udpGameRateWindow {
		r.window = now
		r.counts = make(map[string]int)
		r.total = 0
	}
	if r.total >= udpGameRateGlobal {
		return false
	}
	key := clientKeyAddr(addr.String())
	if r.counts[key] >= udpGameRateMax {
		return false
	}
	if len(r.counts) >= udpGameRateTable && r.counts[key] == 0 {
		return false
	}
	r.counts[key]++
	r.total++
	return true
}

var udpGameLimiter = &udpGameRateLimiter{counts: make(map[string]int),
	procEpoch: time.Now()}

// handleUDPTraffic records one batched report from the overlay
// socket wrapper: bytes that moved on the shared UDP socket in
// either direction, plus one connection count the first time a
// peer address appears on that socket. Game datagrams diverted
// to handleUDPGamePacket never reach this path, so the counters
// describe the socket's other traffic only, and they keep
// counting with the game gate closed. The wrapper batches bytes
// (64 KiB) before calling, so this stays off the per-packet
// path; a peer's first datagram and socket close flush early.
func (s *runtimeState) handleUDPTraffic(in, out int64, newPeer bool) {
	if in > 0 || out > 0 {
		s.trafficAdd("udp", in, out)
	}
	if newPeer {
		s.trafficConn("udp")
	}
}

// handleUDPGamePacket answers one diverted datagram, or returns
// nil to stay silent (disabled, rate-limited, or not a game packet
// after all). The overlay calls it only for magic-shaped packets;
// classification is repeated here so the handler is safe on its
// own and unit-testable without the overlay.
func (s *runtimeState) handleUDPGamePacket(pkt []byte, addr net.Addr) []byte {
	return s.handleUDPGamePacketGate(pkt, addr, false)
}

// handleUDPGamePacketGate: standalone=true is the HY2-off listener,
// where obfuscation has no object and must not silence the game.
func (s *runtimeState) handleUDPGamePacketGate(pkt []byte, addr net.Addr, standalone bool) []byte {
	// Cheap shape first, then the lock-free processing
	// budget, then the reply limiter, then the plan gate,
	// then classification: this runs inside the QUIC read
	// loop, and every stage before the budgets used to be
	// paid per packet at line rate -- classifying before
	// limiting let a bad-CRC flood burn a core while the
	// limiter counted nothing, and checking the gate (two
	// getEnv lookups) before the limiter left the gate-off
	// path entirely unbounded. Both budgets now bound
	// diverted-packet *processing*, not only replies.
	if len(pkt) < udpGameMinRequest || len(pkt) > udpGameMaxRequest ||
		string(pkt[0:4]) != udpGameMagic || pkt[4] != udpGameVersion {
		return nil
	}
	// Type shape before any budget: the standalone path
	// used to charge invalid types (type=99) against the
	// global processing budget, so 1000 junk packets a
	// second starved legitimate pings from other
	// addresses. The shared-socket overlay already
	// filters types; the handler now agrees.
	switch pkt[5] {
	case udpGamePing, udpGameJoin, udpGameHeartbeat:
	case udpGameRooms:
		if len(pkt) < udpGameRoomsMinRequest {
			return nil
		}
	default:
		return nil
	}
	now := time.Now()
	if !udpGameLimiter.processAllow(now) {
		return nil
	}
	// Classify (CRC over at most 512 bytes, bounded by the
	// processing budget) before the reply limiter, so a
	// bad-CRC flood cannot spend the global reply budget
	// either; only valid packets charge it.
	typ, seq, nonce, ok := classifyUDPGamePacket(pkt)
	if !ok {
		return nil
	}
	plan := s.currentUDPPlan()
	if standalone {
		if !plan.standalone {
			return nil
		}
	} else if !plan.divert {
		return nil
	}
	if addr != nil && !udpGameLimiter.allow(addr, now) {
		return nil
	}
	if (typ == udpGameJoin || typ == udpGameHeartbeat) && addr != nil {
		// Key by client IP (v6 /64), not IP:port: rotating
		// source ports minted a fresh pilot per packet and
		// filled the room / session table from one address.
		s.driftState().udpJoin(clientKeyAddr(addr.String()), now)
	}
	snap, uptime := s.snapshotValues()
	players := snap.players
	reply := make([]byte, udpGameReplyLen)
	copy(reply[0:4], udpGameMagic)
	reply[4] = udpGameVersion
	reply[5] = typ | 0x80
	binary.BigEndian.PutUint32(reply[6:10], seq)
	copy(reply[10:18], nonce)
	binary.BigEndian.PutUint16(reply[18:20], uint16(players))
	binary.BigEndian.PutUint16(reply[20:22], uint16(len(snap.rooms)))
	binary.BigEndian.PutUint16(reply[22:24], driftlineCapacity)
	if uptime > 0xffffffff {
		uptime = 0xffffffff
	}
	binary.BigEndian.PutUint32(reply[24:28], uint32(uptime))
	binary.BigEndian.PutUint64(reply[28:36], uint64(now.UnixMilli()))
	binary.BigEndian.PutUint32(reply[36:40], crc32.ChecksumIEEE(reply[:36]))
	return reply
}
