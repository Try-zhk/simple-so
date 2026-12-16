#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Prepare a build tree with a patched sing-box listener.

Also carries the Driftline UDP game demultiplexer: the QUIC
service's PacketConn is always wrapped so non-game datagrams
are counted (batched, see UDPTrafficHandler below) and
game-shaped datagrams (magic "DLG1", see udp_game.go) are
answered by the game responder instead of dying in the QUIC
stack. Only the diversion is gated, by the UDP ownership plan
decided once per transition in the main package (udp_owner.go)
and pushed through the glue into UDPGameEnabled before the
listener builds (off/salamander-on: no diversion, counting
continues).

The REALITY inbound is fed in-process through sing-box's
TCPInjectableInbound API (see core.go handleTCPConn), so its
listener must not bind a loopback port at all: a bound port is
exactly the unexplained non-HTTP loopback listener an inspector
finds first. sing-box has no "inject only, do not listen" option;
ListenPort=0 would bind an OS-chosen ephemeral port instead.

`go build -overlay` cannot replace files beneath GOMODCACHE, so
the patch carrier is a temporary tree: this script copies the
project and the pinned sing-box module into --tree-out, applies
two exact-string replacements to the listener copy, and adds a
replace directive. Nothing is vendored into the repo; the copy is
generated from the pinned version at build time, and every
replacement must match exactly once or preparation fails -- that
failure is the upstream-drift gate. When sing-box is upgraded and
these files change shape, the build stops here for a human to
reconcile instead of silently shipping an unpatched listener.

Usage: python3 tools/make_overlay.py --tree-out /tmp/tree
Prints the tree path on stdout (last line).
"""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys

PATCHES = {
    "common/listener/listener.go": [
        # Start(): a TCP listener with port 0 is inject-only; do not
        # bind, do not run the accept loop. UDP is untouched (the
        # HY2 inbound always carries a real port).
        (
            "\tif common.Contains(l.network, N.NetworkTCP) {\n"
            "\t\t_, err := l.ListenTCP()",
            "\tif common.Contains(l.network, N.NetworkTCP) &&\n"
            "\t\tl.listenOptions.ListenPort != 0 {\n"
            "\t\t_, err := l.ListenTCP()",
        ),
        # The system-proxy block dereferences tcpListener; it is only
        # reachable with setSystemProxy, which inject-only inbounds
        # never set, but keep the guard honest.
        (
            "\tif l.setSystemProxy {\n",
            "\tif l.setSystemProxy && l.tcpListener != nil {\n",
        ),
    ],
    "common/listener/listener_udp.go": [
        # The counting wrapper below needs sync/atomic; the file
        # does not import them upstream.
        (
            '\t"strings"\n\t"syscall"\n',
            '\t"strings"\n\t"sync"\n\t"sync/atomic"\n\t"syscall"\n',
        ),
        # ListenUDPWithConfig(): hand the QUIC service a wrapped
        # PacketConn that counts non-game datagrams and, when the
        # gate is open, diverts Driftline game datagrams to
        # UDPGameHandler. The wrapper deliberately does not expose
        # SyscallConn/ReadMsgUDP, so quic-go takes its basicConn
        # ReadFrom path and cannot bypass the demultiplexer or the
        # counting through the raw fd (that costs batch/ECN
        # optimizations, now paid even with the game gate closed
        # because counting needs the same ReadFrom/WriteTo path).
        (
            "\tl.logger.Info(\"udp server started at \", udpConn.LocalAddr())\n"
            "\treturn udpConn, err\n",
            "\tl.logger.Info(\"udp server started at \", udpConn.LocalAddr())\n"
            "\treturn wrapUDPGameConn(udpConn), err\n",
        ),
    ],
    "common/listener/listener_tcp.go": [
        (
            '\t"strings"\n\t"syscall"\n',
            '\t"strings"\n\t"sync"\n\t"syscall"\n',
        ),
        # ListenTCP(): direct callers (v2ray transports) with port 0
        # get a dummy listener that never accepts, so Serve blocks
        # harmlessly instead of binding an ephemeral port.
        (
            "func (l *Listener) ListenTCP() (net.Listener, error) {\n",
            "func (l *Listener) ListenTCP() (net.Listener, error) {\n"
            "\tif l.listenOptions.ListenPort == 0 {\n"
            "\t\tl.tcpListener = &injectOnlyListener{done: make(chan struct{})}\n"
            "\t\treturn l.tcpListener, nil\n"
            "\t}\n",
        ),
    ],
}

DUMMY = '''
// injectOnlyListener is the overlay's port-0 listener: it never
// accepts, so a transport Serve loop parked on it simply blocks
// until Close. Connections reach the inbound through the
// TCPInjectableInbound API instead of a bound socket.
type injectOnlyListener struct {
	done chan struct{}
	once sync.Once
}

func (d *injectOnlyListener) Accept() (net.Conn, error) {
	<-d.done
	return nil, net.ErrClosed
}

func (d *injectOnlyListener) Close() error {
	d.once.Do(func() { close(d.done) })
	return nil
}

func (d *injectOnlyListener) Addr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0}
}
'''


UDP_GAME = '''
// UDPGameHandler answers one Driftline game datagram (see the
// main package's udp_game.go for the wire format), or returns nil
// to stay silent. Set by the overlay glue file; nil disables the
// demultiplexer even when the socket is wrapped.
var UDPGameHandler func(pkt []byte, addr net.Addr) []byte

// UDPTrafficHandler receives batched byte counts for the
// non-game datagrams on a wrapped socket: in counts bytes read
// from peers, out bytes written to them, and newPeer is true
// when a peer address appears on the socket for the first time
// (one connection count per such appearance). Bytes accumulate
// in atomics and flush every udpTrafficFlushBytes, on a new
// peer, and on Close, so the handler stays off the per-packet
// path. Set by the overlay glue file; nil disables counting.
var UDPTrafficHandler func(in, out int64, newPeer bool)

const (
	// udpTrafficFlushBytes is the batch size for byte counts:
	// large enough that handler calls are rare under load,
	// small enough that a busy socket reports promptly. A
	// quiet socket's tail flushes on the next new peer or on
	// Close.
	udpTrafficFlushBytes = 64 << 10
	// udpTrafficPeerTable bounds remembered peer addresses per
	// socket. Past the bound new peers are no longer recorded
	// (their bytes still count), so a many-source flood cannot
	// grow the table without limit.
	udpTrafficPeerTable = 1024
)

// UDPGameEnabled is the diversion gate, set by the main
// package's ownership plan through the glue file before the
// listener builds: UDP_GAME off or salamander obfuscation
// (mask) closes it -- obfuscated packets are salt plus XOR
// noise, so a magic test on them is meaningless and diverting
// one would kill the service silently. Counting is not gated:
// the socket is wrapped either way and non-game datagrams are
// counted with the gate closed.
var UDPGameEnabled atomic.Bool

// isUDPGameShape is the cheap pre-check: magic, version, a known
// type and length bounds. Full validation (zero padding, CRC32)
// happens in the handler; a packet that passes the shape test but
// fails validation is dropped, never handed to QUIC -- carrying
// the game magic already proves it was not a QUIC packet anyone
// meant to deliver (probability ~2^-40 for a random datagram).
func isUDPGameShape(pkt []byte) bool {
	if len(pkt) < 64 || len(pkt) > 512 {
		return false
	}
	if string(pkt[0:4]) != "DLG1" || pkt[4] != 1 {
		return false
	}
	switch pkt[5] {
	case 1, 2, 3:
		return true
	case 4:
		return len(pkt) >= 128
	}
	return false
}

// udpPeerKey identifies one peer address on a wrapped socket.
// AddrPort keeps the map key allocation-free; zone rides along
// so link-local peers on different interfaces stay distinct.
type udpPeerKey struct {
	ap   netip.AddrPort
	zone string
}

// udpGameConn wraps the QUIC service's socket unconditionally:
// it counts the non-game datagrams in both directions and,
// when game is set, demultiplexes game datagrams out of the
// read path. It embeds net.PacketConn but intentionally does
// not forward SyscallConn/ReadMsgUDP/WriteMsgUDP: quic-go
// would otherwise read through the raw fd and bypass ReadFrom
// -- diversion and counting alike. That stays true with the
// game gate closed, which is the price of counting on this
// socket at all.
type udpGameConn struct {
	net.PacketConn
	game       bool
	mu         sync.Mutex
	peers      map[udpPeerKey]struct{}
	// lastPeer is the most recent peer key: steady-state
	// traffic is one peer in both directions, and the cache
	// keeps the mutex+map off that per-packet path. A stale
	// or racing value only costs a locked lookup.
	lastPeer   atomic.Value // udpPeerKey
	pendingIn  atomic.Int64
	pendingOut atomic.Int64
}

func wrapUDPGameConn(conn net.PacketConn) net.PacketConn {
	if conn == nil {
		return conn
	}
	return &udpGameConn{
		PacketConn: conn,
		game:       UDPGameEnabled.Load(),
		peers:      make(map[udpPeerKey]struct{}),
	}
}

func (c *udpGameConn) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		n, addr, err := c.PacketConn.ReadFrom(p)
		if err != nil {
			if n > 0 {
				c.countTraffic(int64(n), 0, addr)
			}
			return n, addr, err
		}
		if !c.game || UDPGameHandler == nil || !isUDPGameShape(p[:n]) {
			c.countTraffic(int64(n), 0, addr)
			return n, addr, nil
		}
		if reply := UDPGameHandler(p[:n], addr); len(reply) > 0 {
			// Best effort: a failed game reply must not disturb
			// the QUIC service sharing the socket. Written on
			// the raw conn, so game bytes stay out of the
			// counts, matching the diverted request.
			_, _ = c.PacketConn.WriteTo(reply, addr)
		}
	}
}

// WriteTo counts bytes actually written, including a partial
// write that ends in an error. A successful empty write still
// records the peer, matching an empty datagram on ReadFrom.
func (c *udpGameConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	n, err := c.PacketConn.WriteTo(p, addr)
	if n > 0 || err == nil {
		c.countTraffic(0, int64(n), addr)
	}
	return n, err
}

// Close flushes the counting tail before closing, so a quiet
// socket's last bytes are not stranded in the atomics.
func (c *udpGameConn) Close() error {
	c.flushTraffic(false)
	return c.PacketConn.Close()
}

// countTraffic records one datagram's bytes and peer. Byte
// counts batch in the atomics; the handler runs only when a
// batch fills, a new peer appears, or Close flushes.
func (c *udpGameConn) countTraffic(in, out int64, addr net.Addr) {
	if UDPTrafficHandler == nil {
		return
	}
	newPeer := c.notePeer(addr)
	pendingIn := c.pendingIn.Add(in)
	pendingOut := c.pendingOut.Add(out)
	if newPeer || pendingIn >= udpTrafficFlushBytes ||
		pendingOut >= udpTrafficFlushBytes {
		c.flushTraffic(newPeer)
	}
}

// flushTraffic swaps the pending counts out and reports them.
// Concurrent flushers split the total between them; a flush
// that swaps zero and carries no new peer stays silent.
func (c *udpGameConn) flushTraffic(newPeer bool) {
	in := c.pendingIn.Swap(0)
	out := c.pendingOut.Swap(0)
	if handler := UDPTrafficHandler; handler != nil &&
		(in > 0 || out > 0 || newPeer) {
		handler(in, out, newPeer)
	}
}

// notePeer reports whether addr is a peer address not seen
// before on this socket, remembering it unless the table is
// full. Non-UDP addresses and unparseable ones never count as
// peers; their bytes still count in countTraffic.
func (c *udpGameConn) notePeer(addr net.Addr) bool {
	udpAddr, ok := addr.(*net.UDPAddr)
	if !ok || udpAddr == nil || udpAddr.Port < 0 ||
		udpAddr.Port > 65535 {
		return false
	}
	ip, ok := netip.AddrFromSlice(udpAddr.IP)
	if !ok {
		return false
	}
	key := udpPeerKey{
		ap:   netip.AddrPortFrom(ip.Unmap(), uint16(udpAddr.Port)),
		zone: udpAddr.Zone,
	}
	if last, ok := c.lastPeer.Load().(udpPeerKey); ok && last == key {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.peers == nil {
		c.peers = make(map[udpPeerKey]struct{})
	}
	if _, seen := c.peers[key]; seen {
		c.lastPeer.Store(key)
		return false
	}
	if len(c.peers) >= udpTrafficPeerTable {
		return false
	}
	c.peers[key] = struct{}{}
	c.lastPeer.Store(key)
	return true
}
'''

UDP_GAME_GLUE = '''package main

// Overlay-only glue: register the Driftline UDP game responder
// and the UDP traffic counter with the patched sing-box
// listener. Generated by tools/make_overlay.py; not present in
// the repo build.

import "github.com/sagernet/sing-box/common/listener"

func init() {
	listener.UDPGameHandler = app.handleUDPGamePacket
	listener.UDPTrafficHandler = app.handleUDPTraffic
	udpDivertSink = listener.UDPGameEnabled.Store
	listener.UDPGameEnabled.Store(app.currentUDPPlan().divert)
}
'''

IGNORE = shutil.ignore_patterns(
    ".git", "__pycache__", "build", "*.so", "*.h", "*.pack", ".ci-tmp",
    "librt-*", "fetch-*")


def module_dir() -> str:
    # A fresh CI runner has an empty module cache: `go list -m` then
    # reports an empty Dir instead of downloading. Fetch first.
    subprocess.run(["go", "mod", "download", "github.com/sagernet/sing-box"],
                   check=True)
    out = subprocess.run(
        ["go", "list", "-m", "-f", "{{.Dir}}",
         "github.com/sagernet/sing-box"],
        capture_output=True, text=True, check=True)
    path = out.stdout.strip()
    if not path or not os.path.isdir(path):
        raise SystemExit("sing-box module dir not found after download: %r" % path)
    return path


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--tree-out", required=True,
                    help="directory to create the patched build tree in")
    args = ap.parse_args()

    project = os.getcwd()
    tree = os.path.abspath(args.tree_out)
    if os.path.exists(tree):
        shutil.rmtree(tree)
    shutil.copytree(project, tree, ignore=IGNORE)

    sing_box = os.path.join(tree, ".overlay-sing-box")
    shutil.copytree(module_dir(), sing_box)
    for root, dirs, files in os.walk(sing_box):
        os.chmod(root, 0o755)
        for name in files:
            os.chmod(os.path.join(root, name), 0o644)

    for rel, subs in PATCHES.items():
        path = os.path.join(sing_box, rel)
        with open(path, "r", encoding="utf-8") as fh:
            text = fh.read()
        for old, new in subs:
            if text.count(old) != 1:
                print("overlay patch drift: %s: pattern occurs %d times "
                      "(want 1); reconcile tools/make_overlay.py with "
                      "the pinned sing-box" % (rel, text.count(old)),
                      file=sys.stderr)
                return 1
            text = text.replace(old, new)
        if rel.endswith("listener_tcp.go"):
            text += DUMMY
        if rel.endswith("listener_udp.go"):
            text += UDP_GAME
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)

    # Glue between the main package's game responder / traffic
    # counter and the listener wrapper. It only exists in the
    # overlay tree: the repo build (no overlay) has no
    # UDPGameHandler/UDPTrafficHandler symbols to set, and
    # udp_game.go compiles standalone there.
    with open(os.path.join(tree, "udp_game_overlay.go"), "w",
              encoding="utf-8") as fh:
        fh.write(UDP_GAME_GLUE)

    with open(os.path.join(tree, "go.mod"), "a", encoding="utf-8") as fh:
        fh.write("\nreplace github.com/sagernet/sing-box => "
                 "./.overlay-sing-box\n")
    print(tree)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
