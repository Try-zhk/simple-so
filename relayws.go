package main

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
)

// isRelayUpgrade reports whether the request is the tunnelled WebSocket
// handshake that belongs to the vmess inbound.
//
// Both conditions are checked. The path alone would let an ordinary probe reach
// the inbound (a needless difference in answers), and the header alone would
// hijack a request aimed at the site's own paths. Together they identify the
// one shape a relayed node produces.
func (s *runtimeState) isRelayUpgrade(req *requestHead) bool {
	if req == nil || req.method != "GET" {
		return false
	}
	if !strings.EqualFold(strings.TrimSpace(req.headers["upgrade"]), "websocket") {
		return false
	}
	s.mu.RLock()
	disabled := s.disableArgo || !s.argoInboundLive
	s.mu.RUnlock()
	if disabled || !s.currentForm().runWS {
		return false
	}
	// Exact spelling only, no trailing-slash tolerance: "/ws" is the
	// relay route (presence lives at /api/presence), so "/ws/" and every
	// other variant are ordinary unknown cover routes and get the
	// app-shaped 404 (Server/Date included), never the bare stack
	// answer the loopback inbound gives a path it does not serve.
	return req.exactPath() == "/ws"
}

// serveRelay forwards an already-parsed WebSocket handshake to the loopback
// vmess inbound and then splices the two connections.
//
// `head` already includes the bytes the multiplexer consumed while sniffing,
// so it is written as-is and nothing is replayed twice. `br` may still hold
// bytes that arrived with the handshake (early data); those are forwarded
// before the splice starts, or the inbound would see a gap. The upstream
// direction (client to inbound) is a plain splice, early data included.
// The downstream direction goes through copyRelayDownstream, which gives
// the 101 answer the game's header set and de-duplicates a doubled close
// frame; everything else passes through byte for byte.
func (s *runtimeState) serveRelay(conn net.Conn, br *bufio.Reader, head []byte) {
	up, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", s.argoPort), 8*time.Second)
	if err != nil {
		// No splice ever existed, so no ws connection; the
		// head the client sent still arrived and counts as
		// site in, the same fallback as a shed upgrade.
		s.trafficAdd("site", int64(len(head)), 0)
		return
	}
	defer up.Close()

	// The HTTP path set deadlines for the head exchange. A tunnel connection is
	// long-lived, so both ends go back to no deadline before the splice.
	// copyRelayDownstream sets its own short read deadlines for the
	// response head and the close-hold window, and clears them after.
	_ = conn.SetDeadline(time.Time{})
	_ = up.SetDeadline(time.Time{})
	if tc, ok := up.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}

	if _, err := up.Write(head); err != nil {
		s.trafficAdd("site", int64(len(head)), 0)
		return
	}
	early := int64(0)
	if n := br.Buffered(); n > 0 {
		copied, err := io.CopyN(up, br, int64(n))
		early = copied
		if err != nil {
			s.trafficAdd("site", int64(len(head))+early, 0)
			return
		}
	}

	// The splice is established: one ws connection, and its
	// client-facing bytes on one meter -- head and early data
	// as in, the upstream splice counted on its way to the
	// inbound, the downstream splice counted on its way back
	// to the client (copyRelayDownstream's own answers ride
	// the same wrapped conn, so its synthetic requests stay
	// stateless and nothing counts twice). The loopback leg
	// is never reported separately. The tail flushes once
	// both directions are done, below.
	s.trafficConn("ws")
	meter := &trafficMeter{state: s, kind: "ws"}
	meter.addIn(len(head) + int(early))
	defer meter.flush()

	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(meterConn{Conn: up, meter: meter, inbound: true}, conn)
		if tc, ok := up.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		done <- struct{}{}
	}()
	go func() {
		s.copyRelayDownstream(meterConn{Conn: conn, meter: meter}, up)
		if tc, ok := conn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		// The downstream side is finished (the inbound closed, or a
		// handshake error was answered with Connection: close):
		// closing the inbound unblocks the upstream splice instead
		// of waiting on a client that has already seen the FIN.
		_ = up.Close()
		done <- struct{}{}
	}()
	<-done
	<-done
}

const (
	// relayHeadTimeout bounds the wait for the head. On expiry the
	// buffered bytes are flushed as-is and the splice continues raw:
	// a slow inbound must not lose bytes to the transformer.
	relayHeadTimeout = 10 * time.Second
	// relayCloseHold is how long a downstream close frame is held
	// waiting for a duplicate to drop. A doubled close is emitted
	// back to back by the same stack, so the window only has to cover
	// one scheduling hiccup; after it the held close is sent, so a
	// peer waiting for the closing handshake is never stalled.
	relayCloseHold = 50 * time.Millisecond
)

// relayHeadLimit bounds the downstream response head buffered while looking for
// its terminator. A real 101 head is a few hundred bytes; past this the stream
// is passed through untouched. It is a variable because the 128 MB profile
// halves it (see lowmemHeadLimit).
var relayHeadLimit = 32 << 10

// copyRelayDownstream splices inbound-to-client traffic, transforming
// only three things, all fail-open:
//
//   - a 101 response head gains the game's Server and Date headers
//     when the inbound omitted them, so the upgrade answer carries the
//     same header set as every other response on the port.
//   - a non-101 error head (a rejected handshake: a bad
//     Sec-WebSocket-Key is a 400, a wrong Sec-WebSocket-Version a 426)
//     is re-answered as the game's own error: the same status, the
//     Driftline header set in the game's order, the HTML app error
//     page as the body, any Sec-WebSocket-Version the inbound named
//     kept as an extra, and Connection: close. The inbound stack's
//     bare library answer -- no Server, no Date, a plain-text
//     handshake-error body -- never reaches the client, so a failed
//     upgrade looks like every other answer on the port, exactly as
//     the retired forms answer it. An error head this cannot parse
//     with confidence (chunked, an absurd Content-Length, a body
//     that never arrives) and an oversized or never-terminating head
//     pass through byte for byte.
//   - after a 101, server-to-client WebSocket frames are parsed
//     incrementally and streamed; close frames are held briefly and a
//     duplicate identical close is dropped, so the client sees one
//     close, not the inbound stack's doubled one. Any parse
//     uncertainty (masked server frame, reserved opcode, malformed
//     control frame, absurd length) flushes what is buffered and
//     falls back to a raw splice for the rest of the connection.
//
// A completed 101 also counts as one relay socket for the lobby
// count (relayReserve/relayLeft, room capacity 32), for exactly
// the life of this splice.
// relayChunkPool recycles the downstream splice's read chunks: a
// fresh 32 KiB (filter) or 4 KiB (head scan) allocation per relay
// connection was pure churn on the tunnel's hot path, and the pool
// bounds what it retains to one chunk per P.
var relayChunkPool = sync.Pool{New: func() interface{} {
	b := make([]byte, lowMemChunk())
	return &b
}}

func relayChunk() *[]byte { return relayChunkPool.Get().(*[]byte) }

func putRelayChunk(bp *[]byte) { relayChunkPool.Put(bp) }

// findRelayHeadEnd finds the response head terminator in buf at or
// after from, with the original search's preference: a CRLF
// terminator anywhere in the searched range wins over an LF one,
// wherever each sits. Callers pass from = the previous length-3 so
// a terminator split across reads is still found, and bytes already
// searched are not rescanned on every 4 KiB chunk of a long head.
func findRelayHeadEnd(buf []byte, from int) int {
	if from < 0 {
		from = 0
	}
	if idx := bytes.Index(buf[from:], []byte("\r\n\r\n")); idx >= 0 {
		return from + idx + 4
	}
	if idx := bytes.Index(buf[from:], []byte("\n\n")); idx >= 0 {
		return from + idx + 2
	}
	return -1
}

func (s *runtimeState) copyRelayDownstream(dst, src net.Conn) {
	_ = src.SetReadDeadline(time.Now().Add(relayHeadTimeout))
	buf := make([]byte, 0, 512)
	chunkp := relayChunk()
	chunk := (*chunkp)[:4096]
	defer putRelayChunk(chunkp)
	headEnd := -1
	scanned := 0
	for headEnd < 0 {
		if idx := findRelayHeadEnd(buf, scanned); idx >= 0 {
			headEnd = idx
			break
		}
		if len(buf) > relayHeadLimit {
			break
		}
		scanned = len(buf) - 3
		n, err := src.Read(chunk)
		if n > 0 {
			buf = append(buf, chunk[:n]...)
		}
		if err != nil {
			// Timeout, EOF or a dead inbound: whatever arrived is
			// flushed untouched. A timeout is not the end -- the
			// splice continues raw, with the deadline cleared.
			_ = src.SetReadDeadline(time.Time{})
			_, _ = dst.Write(buf)
			if isTimeoutErr(err) {
				_, _ = io.Copy(dst, src)
			}
			return
		}
	}
	_ = src.SetReadDeadline(time.Time{})

	if headEnd < 0 || headEnd > relayHeadLimit || !isSwitchingProtocols(buf[:headEnd]) {
		// Not a 101: a parseable error head is re-answered in the
		// game's shape; anything else is byte-for-byte passthrough.
		if headEnd >= 0 && headEnd <= relayHeadLimit &&
			s.writeRelayHandshakeError(dst, src, buf, headEnd) {
			return
		}
		if _, err := dst.Write(buf); err != nil {
			return
		}
		_, _ = io.Copy(dst, src)
		return
	}

	head := injectRelayHeadHeaders(buf[:headEnd])
	rest := buf[headEnd:]
	// Relay sockets hold no lobby session: they count through
	// relayReserve, under the same room capacity (32) every
	// other form enforces. At capacity the upgrade is answered
	// room-full in the game's shape instead of splicing a
	// thirty-third pilot the lobby never reports.
	st := s.driftState()
	if !st.relayReserve() {
		_ = dst.SetWriteDeadline(time.Now().Add(writeTimeout))
		bw := frontendWriter(dst)
		req := &requestHead{method: "GET", path: "/ws",
			headers: map[string]string{}}
		_ = writeResponse(bw, req, 503, jsonContent,
			[]byte(`{"error":"room full","capacity":`+
				strconv.Itoa(driftlineCapacity)+`}`), nil, false)
		putFrontendWriter(bw)
		if dst.RemoteAddr() != nil {
			s.logRemoteAccess(dst.RemoteAddr().String(), "GET", "/ws", 503)
		}
		return
	}
	defer st.relayLeft()
	if _, err := dst.Write(head); err != nil {
		return
	}
	// The completed 101 is one access line, like any other known-route
	// answer; the splice that follows logs nothing.
	if dst.RemoteAddr() != nil {
		s.logRemoteAccess(dst.RemoteAddr().String(), "GET", "/ws", 101)
	}
	f := &wsDownstreamFilter{dst: dst}
	f.run(src, rest)
}

// isTimeoutErr reports whether err is a network read timeout, the one
// read failure after which the connection is still usable.
func isTimeoutErr(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// isSwitchingProtocols reports whether head is an HTTP 101 response
// head: an HTTP status line whose code is 101.
func isSwitchingProtocols(head []byte) bool {
	line := head
	if idx := bytes.IndexByte(line, '\n'); idx >= 0 {
		line = line[:idx]
	}
	fields := strings.Fields(aliasString(line))
	return len(fields) >= 2 && strings.HasPrefix(fields[0], "HTTP/") &&
		fields[1] == "101"
}

// injectRelayHeadHeaders inserts Server and Date -- the game's token
// and the current time, in the game's order -- directly after the
// status line, for whichever of the two the head does not already
// carry. Existing headers are never rewritten or reordered.
func injectRelayHeadHeaders(head []byte) []byte {
	// Lines and names are scanned in place: Split(string(head))
	// copied the head and allocated a slice, and ToLower copied
	// every header name, once per relay handshake. The ASCII
	// fold decides the same names -- no non-ASCII rune
	// lower-cases into "server" or "date" -- and TrimSpace
	// still bounds the name exactly as before.
	hasServer, hasDate := false, false
	for rest := head; ; {
		line := rest
		if idx := bytes.IndexByte(rest, '\n'); idx >= 0 {
			line, rest = rest[:idx], rest[idx+1:]
		} else {
			rest = nil
		}
		if idx := bytes.IndexByte(line, ':'); idx >= 0 {
			name := bytes.TrimSpace(bytes.TrimRight(line[:idx], "\r"))
			switch {
			case equalFoldASCIIBytes(name, "server"):
				hasServer = true
			case equalFoldASCIIBytes(name, "date"):
				hasDate = true
			}
		}
		if rest == nil {
			break
		}
	}
	if hasServer && hasDate {
		return head
	}
	eol := "\n"
	if bytes.Contains(head, []byte("\r\n")) {
		eol = "\r\n"
	}
	idx := bytes.IndexByte(head, '\n')
	if idx < 0 {
		return head
	}
	out := make([]byte, 0, len(head)+96)
	out = append(out, head[:idx+1]...)
	if !hasServer {
		out = append(out, "Server: "...)
		out = append(out, frontendToken...)
		out = append(out, eol...)
	}
	if !hasDate {
		out = append(out, "Date: "...)
		out = appendHTTPDate(out, time.Now().UTC())
		out = append(out, eol...)
	}
	out = append(out, head[idx+1:]...)
	return out
}

// writeRelayHandshakeError re-answers one non-101 error response from
// the loopback inbound in the game's shape, reporting whether it
// handled the stream. Only a head it can parse with confidence is
// touched: an HTTP error status, no chunked framing, and a small
// Content-Length whose body actually arrives. Anything else reports
// false and the caller passes the buffered bytes through untouched --
// a transformer that guesses at framing could eat a real response,
// one that steps aside cannot. The library body is discarded either
// way once the head is accepted: the client gets the HTML app error
// page every other non-API error on the port gets, with the game's
// header set and Connection: close, and the answer is access-logged
// like any other known-route answer.
func (s *runtimeState) writeRelayHandshakeError(dst, src net.Conn, buf []byte, headEnd int) bool {
	// Lines are scanned in place over buf: the string copy,
	// ReplaceAll and Split allocated three times over the same
	// head, and ToLower copied every header name. A trailing CR
	// is trimmed per line, the same lines ReplaceAll produced.
	head := buf[:headEnd]
	first := head
	restLines := []byte(nil)
	if idx := bytes.IndexByte(head, '\n'); idx >= 0 {
		first, restLines = head[:idx], head[idx+1:]
	}
	fields := strings.Fields(aliasString(bytes.TrimRight(first, "\r")))
	if len(fields) < 2 || !strings.HasPrefix(fields[0], "HTTP/") {
		return false
	}
	status, err := strconv.Atoi(fields[1])
	if err != nil || status < 400 || status > 599 {
		return false
	}
	contentLength := -1
	var extras []headerPair
	for restLines != nil {
		var line []byte
		if idx := bytes.IndexByte(restLines, '\n'); idx >= 0 {
			line, restLines = restLines[:idx], restLines[idx+1:]
		} else {
			line, restLines = restLines, nil
		}
		idx := bytes.IndexByte(line, ':')
		if idx < 0 {
			continue
		}
		name := bytes.TrimSpace(line[:idx])
		value := aliasString(bytes.TrimSpace(line[idx+1:]))
		switch {
		case equalFoldASCIIBytes(name, "content-length"):
			n, err := strconv.Atoi(value)
			if err != nil || n < 0 || n > 8192 {
				return false
			}
			contentLength = n
		case equalFoldASCIIBytes(name, "transfer-encoding"):
			return false
		case equalFoldASCIIBytes(name, "sec-websocket-version"):
			// The one library header with protocol meaning: a 426
			// names the version the server speaks. Keep it, in the
			// extras position every other extra takes. The value
			// aliases buf, which outlives the write below.
			if value != "" && len(extras) == 0 {
				extras = append(extras,
					headerPair{"Sec-WebSocket-Version", value})
			}
		}
	}
	if contentLength < 0 {
		return false
	}
	// Consume the library body before answering, so nothing of it can
	// leak after the game's answer on the closing connection.
	rest := buf[headEnd:]
	if len(rest) < contentLength {
		_ = src.SetReadDeadline(time.Now().Add(relayHeadTimeout))
		need := make([]byte, contentLength-len(rest))
		_, err := io.ReadFull(src, need)
		_ = src.SetReadDeadline(time.Time{})
		if err != nil {
			// The body never arrived whole: hand back exactly what
			// did, untouched, and let the splice end on the dead
			// inbound.
			_, _ = dst.Write(buf)
			_, _ = dst.Write(need)
			return true
		}
	}
	body := errorPageFor(status)
	if status == 404 {
		body = notFoundPageFor("/ws")
	}
	_ = dst.SetWriteDeadline(time.Now().Add(writeTimeout))
	bw := frontendWriter(dst)
	defer putFrontendWriter(bw)
	req := &requestHead{method: "GET", path: "/ws",
		headers: map[string]string{}}
	_ = writeResponse(bw, req, status, htmlContent, body, extras, false)
	if dst.RemoteAddr() != nil {
		s.logRemoteAccess(dst.RemoteAddr().String(), "GET", "/ws", status)
	}
	return true
}

// wsDownstreamFilter is the frame-aware half of copyRelayDownstream.
// Non-close frames stream: header and payload are forwarded as their
// bytes arrive, so a frame of any size (a large binary payload, a
// fragmented message) is never buffered whole, and split TCP reads are
// just short feeds. Close frames are the only ones collected -- they
// are at most 127 bytes on the wire -- held for relayCloseHold, and
// dropped when identical to the close already held or already sent.
// The first sign of a stream this parser does not fully understand
// switches it to raw passthrough permanently (fail-open): a filter
// that guesses at framing could corrupt the stream, one that steps
// aside cannot.
type wsDownstreamFilter struct {
	dst io.Writer
	raw bool

	// pendingHeader is a non-close frame header waiting for its first
	// payload segment, so the two go out in one writev instead of a
	// 2-14 byte write followed by the payload (two syscalls and, with
	// NoDelay, a tiny segment per frame). Copied, not aliased: the
	// header may sit at the end of a read chunk the caller reuses.
	pendingHeader []byte

	buf         []byte // fed bytes not yet consumed
	inPayload   bool   // a frame header was consumed, payload streaming
	payloadLeft int64
	holdFrame   bool   // current frame is a close: collect, do not stream
	frameBuf    []byte // header+payload of the close being collected

	heldClose []byte // complete close awaiting its dedupe window
	sentClose []byte // close already sent; identical repeats are dropped
}

// run feeds rest, then splices src through the filter until EOF or a
// write failure. Buffered bytes are flushed as-is at the end, so a
// truncated final frame reaches the client exactly as it arrived.
func (f *wsDownstreamFilter) run(src net.Conn, rest []byte) {
	if err := f.feed(rest); err != nil {
		return
	}
	if f.raw {
		_, _ = io.Copy(f.dst, src)
		return
	}
	chunkp := relayChunk()
	chunk := *chunkp
	defer putRelayChunk(chunkp)
	for {
		// The hold window is a read deadline: data arriving inside it
		// is parsed for a duplicate, silence flushes the held close.
		if f.heldClose != nil {
			_ = src.SetReadDeadline(time.Now().Add(relayCloseHold))
		} else {
			_ = src.SetReadDeadline(time.Time{})
		}
		n, err := src.Read(chunk)
		if n > 0 {
			if ferr := f.feed(chunk[:n]); ferr != nil {
				return
			}
			if f.raw {
				_ = src.SetReadDeadline(time.Time{})
				_, _ = io.Copy(f.dst, src)
				return
			}
		}
		if err != nil {
			if isTimeoutErr(err) && f.heldClose != nil {
				if ferr := f.flushHeld(); ferr != nil {
					return
				}
				continue
			}
			_ = f.flushPendingHeader()
			_ = f.flushHeld()
			if f.holdFrame && len(f.frameBuf) > 0 {
				_, _ = f.dst.Write(f.frameBuf)
			}
			if len(f.buf) > 0 {
				_, _ = f.dst.Write(f.buf)
			}
			return
		}
	}
}

// feed consumes data through the frame parser, writing whatever may go
// out now. It returns only write errors; parse uncertainty is handled
// internally by switching to raw passthrough.
//
// When nothing is buffered, data is parsed in place instead of copied
// into buf first: the downstream splice is the tunnel's hot path, and
// the copy cost a fresh 32 KiB allocation and a memcpy for every chunk
// read (measured: 32768 B/op, one alloc, per 32 KiB feed). Writes are
// synchronous and the same sizes as before, so the wire -- packet
// boundaries included -- is unchanged. Only the unconsumed tail (an
// incomplete header, a few bytes) is copied out before returning,
// because the caller's chunk is reused for the next read; a close
// frame being collected already copies into frameBuf.
func (f *wsDownstreamFilter) feed(data []byte) error {
	if f.raw {
		_, err := f.dst.Write(data)
		return err
	}
	if len(f.buf) > 0 {
		f.buf = append(f.buf, data...)
		return f.feedBuffered()
	}
	f.buf = data
	err := f.feedBuffered()
	if len(f.buf) > 0 {
		f.buf = append(make([]byte, 0, len(f.buf)), f.buf...)
	} else {
		f.buf = nil
	}
	return err
}

// feedBuffered is feed's parser loop over f.buf.
func (f *wsDownstreamFilter) feedBuffered() error {
	for {
		if f.raw {
			if len(f.buf) == 0 {
				return nil
			}
			_, err := f.dst.Write(f.buf)
			f.buf = f.buf[:0]
			return err
		}
		if !f.inPayload {
			progress, err := f.parseHeader()
			if err != nil || !progress {
				return err
			}
			continue
		}
		if len(f.buf) == 0 {
			return nil
		}
		take := int64(len(f.buf))
		if take > f.payloadLeft {
			take = f.payloadLeft
		}
		part := f.buf[:take]
		f.buf = f.buf[take:]
		f.payloadLeft -= take
		if f.holdFrame {
			f.frameBuf = append(f.frameBuf, part...)
		} else if err := f.writePayload(part); err != nil {
			return err
		}
		if f.payloadLeft == 0 {
			f.inPayload = false
			if f.holdFrame {
				f.holdFrame = false
				frame := f.frameBuf
				f.frameBuf = nil
				if err := f.completeClose(frame); err != nil {
					return err
				}
			}
		}
	}
}

// parseHeader consumes one frame header from buf when it is complete,
// reporting progress=false when more bytes are needed. Validation is
// strict where framing depends on it and permissive where it does not:
// RSV1 on a data frame (permessage-deflate) still frames by length and
// streams, while a masked server frame, a reserved opcode, a
// fragmented or oversized control frame, a one-byte close payload or
// a length with the reserved bit set are all parse uncertainty and
// switch the filter to raw passthrough.
func (f *wsDownstreamFilter) parseHeader() (bool, error) {
	if len(f.buf) < 2 {
		return false, nil
	}
	b0, b1 := f.buf[0], f.buf[1]
	fin := b0&0x80 != 0
	rsv := b0 & 0x70
	opcode := b0 & 0x0f
	masked := b1&0x80 != 0
	len7 := int64(b1 & 0x7f)
	ext := 0
	switch len7 {
	case 126:
		ext = 2
	case 127:
		ext = 8
	}
	headerLen := 2 + ext
	if masked {
		headerLen += 4
	}
	control := opcode >= 8
	validOpcode := opcode <= 2 || opcode == 8 || opcode == 9 || opcode == 10
	if masked || !validOpcode || rsv&0x30 != 0 || (control && (rsv != 0 || !fin || len7 > 125)) {
		return true, f.failOpen()
	}
	if len(f.buf) < headerLen {
		return false, nil
	}
	payloadLen := len7
	if ext == 2 {
		payloadLen = int64(f.buf[2])<<8 | int64(f.buf[3])
	} else if ext == 8 {
		if f.buf[2]&0x80 != 0 {
			return true, f.failOpen()
		}
		payloadLen = 0
		for i := 0; i < 8; i++ {
			payloadLen = payloadLen<<8 | int64(f.buf[2+i])
		}
	}
	if opcode == 8 && payloadLen == 1 {
		return true, f.failOpen()
	}
	// A close header is copied into frameBuf (held past this feed);
	// any other header is copied into pendingHeader and written
	// together with its first payload segment (writePayload), so a
	// frame costs one write, not two. The copy is at most 14 bytes
	// into a reused buffer -- no per-frame allocation.
	header := f.buf[:headerLen]
	f.buf = f.buf[headerLen:]
	f.inPayload = true
	f.payloadLeft = payloadLen
	if opcode == 8 {
		f.holdFrame = true
		f.frameBuf = append(make([]byte, 0, headerLen), header...)
	} else {
		// Any non-close frame ends the dedupe window: the held close
		// goes out first, preserving wire order.
		if err := f.flushHeld(); err != nil {
			return true, err
		}
		f.pendingHeader = append(f.pendingHeader[:0], header...)
	}
	if f.payloadLeft == 0 {
		f.inPayload = false
		if f.holdFrame {
			f.holdFrame = false
			frame := f.frameBuf
			f.frameBuf = nil
			if err := f.completeClose(frame); err != nil {
				return true, err
			}
		} else if err := f.flushPendingHeader(); err != nil {
			// Empty-payload frame: no payload segment is coming to
			// merge with, so the header goes out now.
			return true, err
		}
	}
	return true, nil
}

// writePayload writes one payload segment, merging a pending frame
// header into the same write. On a real connection that is one
// writev; on any other writer (tests, discard) it is the same two
// writes as before, byte for byte.
func (f *wsDownstreamFilter) writePayload(part []byte) error {
	if len(f.pendingHeader) == 0 {
		_, err := f.dst.Write(part)
		return err
	}
	header := f.pendingHeader
	f.pendingHeader = f.pendingHeader[:0]
	if conn, ok := f.dst.(net.Conn); ok {
		bufs := net.Buffers{header, part}
		_, err := bufs.WriteTo(conn)
		return err
	}
	if _, err := f.dst.Write(header); err != nil {
		return err
	}
	_, err := f.dst.Write(part)
	return err
}

// flushPendingHeader writes a held frame header on its own: the
// empty-payload frame, the end of the stream, and the fail-open path
// all reach a point where no payload segment will merge with it.
func (f *wsDownstreamFilter) flushPendingHeader() error {
	if len(f.pendingHeader) == 0 {
		return nil
	}
	_, err := f.dst.Write(f.pendingHeader)
	f.pendingHeader = f.pendingHeader[:0]
	return err
}

// completeClose records one whole close frame: dropped when identical
// to the close already held or already sent, otherwise held for the
// dedupe window (flushing any different close held before it, so two
// distinct closes both reach the client, in order).
func (f *wsDownstreamFilter) completeClose(frame []byte) error {
	if bytes.Equal(frame, f.heldClose) || bytes.Equal(frame, f.sentClose) {
		return nil
	}
	if err := f.flushHeld(); err != nil {
		return err
	}
	f.heldClose = frame
	return nil
}

// flushHeld sends the held close, if any, and remembers it so an
// identical repeat arriving after the window is still dropped.
func (f *wsDownstreamFilter) flushHeld() error {
	if f.heldClose == nil {
		return nil
	}
	frame := f.heldClose
	f.heldClose = nil
	f.sentClose = frame
	_, err := f.dst.Write(frame)
	return err
}

// failOpen abandons frame parsing: the held close (which arrived
// first) and every buffered byte go out as-is, and the rest of the
// connection is a raw splice.
func (f *wsDownstreamFilter) failOpen() error {
	if err := f.flushHeld(); err != nil {
		return err
	}
	if err := f.flushPendingHeader(); err != nil {
		return err
	}
	f.raw = true
	if f.holdFrame && len(f.frameBuf) > 0 {
		if _, err := f.dst.Write(f.frameBuf); err != nil {
			return err
		}
		f.frameBuf = nil
		f.holdFrame = false
	}
	return nil
}
