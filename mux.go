package main

// Single-listener entry classification (refactor group 05).
//
// One TCP listener on the panel-allocated port serves everything:
// the accept loop peeks the first bytes once and classifyPeek routes
// the connection. A TLS ClientHello goes to the REALITY inbound
// (injected in-process, no loopback socket); everything else is the
// cover frontend served on the same connection, so garbage probes
// get the application's own HTTP error shape instead of a tell-tale
// silent drop. The peeked prefix is replayed downstream unchanged
// (prefixConn in core.go); classification never mutates a byte and
// never judges REALITY authentication -- that stays with the
// inbound and its fallback, exactly as REALITY intends.
//
// The VMess-WS inbound is resident: it is built with the engine
// whenever the form runs WS, whether or not the tunnel has
// registered yet. Tunnel state gates only publication of the node
// (vmessPublishable), never the existence of the inbound, so no
// tunnel transition ever rebuilds the engine.

type peekRoute int

const (
	// routeFrontend: plain HTTP (and anything not a ClientHello)
	// is served by the cover frontend on this connection.
	routeFrontend peekRoute = iota
	// routeReality: a TLS ClientHello handed to the REALITY
	// inbound in-process with the peeked prefix replayed.
	routeReality
	// routeSilentClose: a ClientHello while REALITY is manually
	// off. Close silently; never answer a handshake with an
	// HTTP page.
	routeSilentClose
	// routeOverCapacity: past the connection ceiling. The shed
	// answer is still decided after classification (TLS gets a
	// silent graceful close, HTTP gets the room-full page), so
	// this route carries the head bytes to serveOverCapacity.
	routeOverCapacity
)

// classifyPeek is the whole routing decision for one accepted
// connection, as a pure function of the peeked head bytes and two
// facts the accept loop already knows. Keeping it pure is what
// makes the single-listener claim testable without sockets.
func classifyPeek(head []byte, runTCP, overCapacity bool) peekRoute {
	if overCapacity {
		return routeOverCapacity
	}
	if isTLSClientHello(head) {
		if !runTCP {
			return routeSilentClose
		}
		return routeReality
	}
	return routeFrontend
}

// vmessInboundResident reports whether the engine build includes
// the VMess-WS loopback inbound. It depends only on desired form
// (runWS: tunnel wanted and NODE_WS not manually off) and the hard
// tunnel disable -- never on tunnel registration state. A warming
// or failed tunnel therefore leaves a resident loopback listener
// (the declared cost of deleting the rebuild chain; loopback-only,
// and isRelayUpgrade still refuses non-tunnel shapes), and a tunnel
// that registers late finds the inbound already waiting.
func vmessInboundResident(runWS, disableArgo bool) bool {
	return runWS && !disableArgo
}

// vmessPublishable reports whether the VMess node may be
// advertised: the form publishes WS, the resident inbound actually
// bound, and the tunnel is confirmed live. Publication follows the
// tunnel; the inbound does not.
func vmessPublishable(pubWS, inboundLive, tunnelLive bool) bool {
	return pubWS && inboundLive && tunnelLive
}

func isTLSClientHello(buf []byte) bool {
	if len(buf) < 6 {
		return false
	}
	// buf[0] is the handshake content type.
	if buf[0] != 0x16 || buf[1] != 0x03 {
		return false
	}
	// buf[2] is the *record* layer version, and every client that speaks TLS
	// 1.2 or 1.3 sends 0x03 0x01 there: the record layer has been pinned at
	// 1.0 since RFC 5246 so that middleboxes keep working. 0x03 0x03 is what
	// an actual TLS 1.2 implementation may also send, and both are real.
	//
	// Anything else is not a client:
	//   0x00  SSLv3   -- no live client has offered it since POODLE, and
	//                    `openssl s_client -ssl3` / sslscan are the things
	//                    that still do;
	//   0x02  TLS 1.1 -- same story, removed from every current stack;
	//   >=0x04       -- no such record version exists.
	//
	// The previous check was `buf[2] > 0x04`, which accepted 0x00 and 0x02
	// and therefore answered an SSLv3 probe with the static site -- a
	// scanner signature, because a real HTTP application answers it with
	// a 400 from its request parser instead.
	if buf[2] != 0x01 && buf[2] != 0x03 {
		return false
	}
	recLen := (int(buf[3]) << 8) | int(buf[4])
	if recLen < 1 || recLen > 17408 || buf[5] != 0x01 {
		return false
	}
	// When the handshake header is available, its declared length must fit in
	// the record. A probe that starts like a ClientHello and then contradicts
	// is itself not a client, and routing it to the transport is wasted work.
	if len(buf) >= 9 {
		hsLen := (int(buf[6]) << 16) | (int(buf[7]) << 8) | int(buf[8])
		if hsLen < 34 || hsLen > recLen-4 {
			return false
		}
	}
	return true
}
