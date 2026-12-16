package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/option"
	sjson "github.com/sagernet/sing/common/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// stopChan returns the channel rt1/abortStart close on shutdown.
//
// Every read goes through here, under a read lock: the field is written
// under s.mu in rt0/rt1/abortStart, and a plain read from a notify or
// serve loop was a data race -- the write side held the lock, the read
// side held nothing. Copying the channel value out under the lock is
// enough; receiving on the returned value needs no lock. (Never-nil is
// not an option here: rt0 creates the channel per start and rt1/abortStart
// close it and nil it so a later start can create a fresh one.)
func (s *runtimeState) stopChan() <-chan struct{} {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.stopCh
}

// abortStartGen is abortStart scoped to one boot generation
// (hunt7 team19 P2-1): a stale boot that fails after rt1 and
// a fresh rt0 claim must not tear down the new generation's
// stopCh/running/engine -- the unconditional abort did
// exactly that, leaving the new boot to listen behind a nil
// stopCh with immortal goroutines. Returns false when the
// generation is no longer current (nothing was touched).
func (s *runtimeState) abortStartGen(gen uint64) bool {
	s.mu.Lock()
	if gen != s.runGen {
		s.mu.Unlock()
		return false
	}
	ch := s.stopCh
	s.stopCh = nil
	s.running = false
	s.runGen++
	s.tunnelUp = false
	s.linkGen++
	inst := s.boxInst
	s.boxInst = nil
	ln := s.tcpLn
	s.tcpLn = nil
	latchGen := s.runGen
	s.reachStoppedFast.Store(true)
	s.mu.Unlock()

	// Latch the reach stopped state synchronously, scoped
	// to the post-abort generation: pending rebuilds and
	// applyForm must refuse from now, not whenever the
	// connectorLoop goroutine happens to exit (hunt8
	// team19 P2-1).
	s.latchReachStopped(latchGen)
	if ch != nil {
		close(ch)
	}
	if ln != nil {
		_ = ln.Close()
	}
	if inst != nil {
		_ = inst.Close()
	}
	return true
}

// latchReachStopped sets the reach stopped latch for
// generation gen (the runGen after rt1/abort bumped it),
// unless a newer generation already set or cleared it --
// a delayed rt1 must not latch over the rt0 that followed
// it. Bumping loopGen invalidates the old connectorLoop's
// exit defer, so it cannot re-latch or stop the new
// generation's heartbeat; the heartbeat is stopped here
// instead, synchronously with the stop.
func (s *runtimeState) latchReachStopped(gen uint64) {
	r := s.reach()
	r.mu.Lock()
	if s.reachLatchGen > gen {
		r.mu.Unlock()
		return
	}
	s.reachLatchGen = gen
	r.stopped = true
	r.loopGen++
	r.mu.Unlock()
	s.reachStoppedFast.Store(true)
	// Drain relay.want writers already inside
	// writeRelayWant (hunt9 team19 P2-1 window 1): the
	// gate now sits inside relayWantMu, so a queued writer
	// re-checks after this latch and refuses; a writer
	// already past the gate finishes its rename before
	// the latch returns, linearising its write before the
	// stop. r.mu is released first: writeRelayWant's gate
	// takes r.mu under relayWantMu.
	relayWantMu.Lock()
	relayWantMu.Unlock()
	s.stopUDPHeartbeat()
}

// clearReachStopped is latchReachStopped's counterpart at
// the rt0 tail, before applyForm: the boot apply must not
// be swallowed by the previous generation's latch while
// the new connectorLoop goroutine is still unscheduled
// (hunt8 team19 P2-1). Generation-scoped the same way: a
// stale tail clearing after rt1 latched is refused.
func (s *runtimeState) clearReachStopped(gen uint64) {
	// Take relayWantMu before clearing (hunt9 team19
	// P2-1): a writer queued on it from the stopped
	// generation must meet the gate while the latch is
	// still set and refuse, not slip an on in behind the
	// clear. Lock order relayWantMu -> r.mu matches
	// writeRelayWant's gate.
	relayWantMu.Lock()
	defer relayWantMu.Unlock()
	r := s.reach()
	r.mu.Lock()
	defer r.mu.Unlock()
	if s.reachLatchGen > gen {
		return
	}
	s.reachLatchGen = gen
	r.stopped = false
	r.loopGen++
	s.reachStoppedFast.Store(false)
}

// invalidateReachFormCache drops the cached form at boot:
// currentForm returns the previous generation's cached
// form when formInit is set, so a profile/env-changing
// rt1->rt0 built its engine on the old node set until the
// minute reconcile (hunt8 team19 P2-1). Called after the
// profile load, before the engine build re-derives it.
func (s *runtimeState) invalidateReachFormCache() {
	r := s.reach()
	r.mu.Lock()
	r.formInit = false
	r.mu.Unlock()
}

// runConnectorLoop is connectorLoop's generation gate
// (see connectorLoopMu): a wrapper whose generation is
// no longer current -- delayed past rt1, or past rt1+rt0
// -- returns without entering, so its entry claim and
// exit latch can never land on a newer generation.
func (s *runtimeState) runConnectorLoop(gen uint64, stopCh <-chan struct{}) {
	s.connectorLoopMu.Lock()
	defer s.connectorLoopMu.Unlock()
	if _, ok := s.genCurrent(gen); !ok {
		return
	}
	s.connectorLoop(stopCh)
}

// claimBoot is rt0's claim gate. Exactly one caller wins the
// boot (gen returned, wait nil); a caller that arrives while
// that boot is in flight gets its bootDone channel to wait
// on instead of a false success; a caller that arrives once
// serving gets alreadyRunning. running is claimed with the
// boot (the engine install gate keys off it), booting is
// what tells the two apart.
// bootWait carries one boot's outcome to concurrent rt0
// callers: err is written before done closes, and the
// struct is never reused, so late waiters cannot observe
// a newer boot's result.
type bootWait struct {
	done chan struct{}
	err  string
	// gen is the claim generation that owns this boot;
	// finishBoot only publishes for its owner.
	gen uint64
}

func (s *runtimeState) claimBoot() (gen uint64, wait *bootWait, alreadyRunning bool) {
	gen, wait, alreadyRunning, _ = s.claimBootRetry()
	return gen, wait, alreadyRunning
}

// claimBootRetry is claimBoot plus retryAfterStop: true
// when the caller arrived while a boot was in flight but
// rt1 had already stopped it (running cleared, booting
// latch not yet released by the old boot's finishBoot).
// That caller asked to start after the stop, so rt0 waits
// out the old boot and claims again instead of inheriting
// its "runtime stopped during boot" failure and needing a
// manual retry (hunt8 team19 P2-4). A caller that arrived
// before the rt1 gets retryAfterStop=false: the stop was
// the later intent and must win. The new claim still
// waits for the old boot body to finish -- two rt0Boot
// bodies overlapping would race tuneRuntime/profile load.
func (s *runtimeState) claimBootRetry() (gen uint64, wait *bootWait, alreadyRunning, retryAfterStop bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.booting {
		return s.runGen, s.boot, false, !s.running
	}
	if s.running {
		return s.runGen, nil, true, false
	}
	s.running = true
	s.booting = true
	s.runGen++
	s.stopCh = make(chan struct{})
	s.boot = &bootWait{done: make(chan struct{}), gen: s.runGen}
	return s.runGen, nil, false, false
}

// finishBoot publishes a boot's result to any rt0 waiting on
// it and clears the booting latch. Generation-scoped like
// abortStartGen: a stale boot finishing late must not clear
// a newer boot's latch or overwrite its result.
func (s *runtimeState) finishBoot(gen uint64, errStr string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.booting || s.boot == nil || s.boot.gen != gen {
		// Not the latch owner: a stale or foreign finish
		// must not clear a newer boot's latch or publish
		// over its waiters. The gen parameter used to be
		// explicitly ignored here despite the comment
		// above claiming generation scope (hunt8 team19
		// P2-4). rt1/abort bump runGen but not boot.gen,
		// so the owning boot still finishes normally.
		return
	}
	s.boot.err = errStr
	s.booting = false
	close(s.boot.done)
	s.boot = nil
}

// bootWaitResult reads one boot's outcome after its done
// closed: its recorded error wins; a clean boot is success
// while serving (or while a newer boot is already in
// flight -- the waiter must not be failed by a successor
// claim overwriting shared state); clean boot + stopped
// with nothing newer is the rt1-after-boot note.
func (s *runtimeState) bootWaitResult(w *bootWait) string {
	if w != nil && w.err != "" {
		return w.err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.running || s.booting {
		return ""
	}
	return "runtime stopped during boot"
}

// genCurrent reports whether gen is still the live
// generation with a stop channel: the rt0 tail gate before
// installing listeners/goroutines (hunt7 team19 P2-1).
func (s *runtimeState) genCurrent(gen uint64) (stopCh <-chan struct{}, ok bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if gen != s.runGen || !s.running || s.stopCh == nil {
		return nil, false
	}
	return s.stopCh, true
}

// startEmbeddedEngine builds the in-process engine and starts its listeners.
// hy2InboundConfig builds the hysteria2 inbound.
//
// UDP_BRUTAL=1 switches the congestion control from the default BBR to
// Brutal: the server trusts the bandwidth the client declares in the
// handshake (ignore_client_bandwidth=false) and sends at that rate
// regardless of loss. Brutal only engages when the client declares a
// bandwidth; a client that declares nothing still gets BBR.
//
// UDP_UP_MBPS / UDP_DOWN_MBPS cap the Brutal rate from the phone's point
// of view: up is the download cap (server send rate), down is the upload
// cap (server receive rate). With Brutal on and no explicit values, the
// caps default to 100 / 50 so a client that declares an absurd number
// cannot flood the link. With Brutal off the fields are omitted entirely
// and the behaviour is exactly the old default.
// The bind address is spelled out so startEmbeddedEngine can
// fall back to IPv4-only on a host where binding "::" fails
// (IPv6 disabled in the container) instead of failing the whole
// engine start over the UDP inbound.
func (s *runtimeState) hy2InboundConfig(certList, keyList []string, listen string) map[string]interface{} {
	hy2Inbound := map[string]interface{}{
		"tag":                     "in-udp",
		"type":                    sProtoHy2,
		"listen":                  listen,
		"listen_port":             s.hy2Port,
		"users":                   []map[string]interface{}{{"password": s.uuid}},
		"ignore_client_bandwidth": !s.hy2Brutal,
		"tls": map[string]interface{}{
			"enabled":     true,
			"alpn":        []string{"h3"},
			"certificate": certList,
			"key":         keyList,
		},
	}
	// up/down are Brutal caps and only exist when Brutal is on. With Brutal
	// off they are omitted entirely (see the comment above this function):
	// writing down_mbps while ignore_client_bandwidth is true makes the
	// upstream service refuse clients that declare no bandwidth
	// ("BBR disabled by server", branch A) -- HY2 stops connecting at all.
	if s.hy2Brutal {
		if s.hy2UpMbps > 0 {
			hy2Inbound["up_mbps"] = s.hy2UpMbps
		}
		if s.hy2DownMbps > 0 {
			hy2Inbound["down_mbps"] = s.hy2DownMbps
		}
	}
	if s.hy2Obfs && s.hy2ObfsPwd != "" {
		hy2Inbound["obfs"] = map[string]interface{}{
			"type":     sObfsType,
			"password": s.hy2ObfsPwd,
		}
	} else if s.hy2SNI != "" {
		hy2Inbound["masquerade"] = "https://" + s.hy2SNI
	}
	return hy2Inbound
}

// parseDNSFinal parses a DNS_FINAL override of the form "udp:8.8.8.8" or
// "https:1.1.1.1". Anything else -- no colon, an unknown transport, an
// empty or implausible server -- reports ok=false and the caller keeps
// the compiled default, so a typo degrades to today's behaviour instead
// of a DNS config the engine refuses to start with.
func parseDNSFinal(raw string) (transport, server string, ok bool) {
	raw = strings.TrimSpace(raw)
	idx := strings.Index(raw, ":")
	if idx <= 0 {
		return "", "", false
	}
	transport = strings.ToLower(strings.TrimSpace(raw[:idx]))
	server = strings.TrimSpace(raw[idx+1:])
	if transport != "udp" && transport != "https" {
		return "", "", false
	}
	if server == "" || strings.ContainsAny(server, " \t\r\n/") {
		return "", "", false
	}
	// A bare IP (v4 or v6) or a plain hostname. host:port is rejected:
	// sing-box takes the port as a separate field, so passing it inside
	// "server" would fail the engine start instead of being honoured.
	if net.ParseIP(server) == nil &&
		(strings.Contains(server, ":") || !validAuthority(server)) {
		return "", "", false
	}
	return transport, server, true
}

func (s *runtimeState) startEmbeddedEngine() error {
	// Serialise whole builds (see engineBuildMu): two builds
	// racing close/install over each other leaked an
	// instance and could leave the older config listening.
	s.engineBuildMu.Lock()
	defer s.engineBuildMu.Unlock()
	// Generation this build belongs to. rt1/abortStart bump
	// it under mu; the install point below re-checks it
	// under mu, so a build that was in flight across rt1
	// (or a fast rt1->rt0) closes its instance instead of
	// resurrecting listeners behind a stopped runtime or
	// overwriting the new generation's engine. A plain
	// running/reachStopped check cannot express this: the
	// boot build runs before connectorLoop clears the
	// stopped latch, and a restarted runtime is running
	// again by the time a stale build lands.
	s.mu.RLock()
	buildGen := s.runGen
	buildRunning := s.running
	s.mu.RUnlock()
	cacheDB := filepath.ToSlash(s.statePath("cache.db"))
	// The engine creates its cache with the process umask (0660 in
	// listings); every neighbour in the state directory is 0600.
	// Tighten an existing cache before the engine opens it, and
	// again after a successful start for a freshly created one.
	_ = os.Chmod(cacheDB, 0600)

	// The certificate and key are handed to the engine as PEM strings, not as
	// paths.
	//
	// sing-box's TLS options accept `certificate` / `key` inline, and using them
	// means the two files do not have to exist on disk in the clear at all: they
	// are sealed in .c1 / .c2, read into memory here, and never written back out.
	// The alternative -- keeping them as files and passing paths -- is what put a
	// working private key one `cat` away.
	//
	// The certificate is what the HY2 inbound needs; the VMess and VLESS
	// inbounds do not use it. If it is missing or unusable -- generation
	// failed at boot, or the files were damaged after -- the engine starts
	// without the HY2 inbound instead of failing the whole start: a site
	// with no HY2 node is degraded, a site that never starts is down. The
	// subscription agrees (it only advertises HY2 while certPin is set,
	// and the pin is only set for a pair that parses).
	certPEM, okCert := readStateFile(s.statePath("tls.crt"))
	keyPEM, okKey := readStateFile(s.statePath("tls.key"))
	certOK := okCert && okKey && len(certPEM) >= 100 && len(keyPEM) >= 100
	if certOK {
		if _, err := tls.X509KeyPair(certPEM, keyPEM); err != nil {
			certOK = false
		}
	}
	if !certOK {
		debugf("no usable certificate, starting engine without HY2")
	}

	// Inject-only: listen_port 0 plus the build overlay
	// (tools/make_overlay.py) means no socket is bound at all; the
	// multiplexer hands connections to the inbound directly. A
	// standalone TLS port is the exception -- there the inbound
	// owns a real public port by operator request.
	realBindPort := 0
	realListen := "127.0.0.1"
	if s.realStand {
		realBindPort = s.realityPort
		realListen = "::"
	}

	// The vmess loopback inbound is resident: built whenever the
	// form runs WS, whether or not the tunnel has registered.
	// Tunnel state gates only publication of the node
	// (refreshSubscription / reachPublishable), never the
	// existence of the inbound, so a late-registering tunnel
	// finds it waiting and no tunnel transition rebuilds the
	// engine. Declared cost: a loopback-only listener exists
	// while the tunnel warms or after it hard-fails;
	// isRelayUpgrade still refuses non-tunnel shapes, and a
	// manually-off NODE_WS / hard-disabled tunnel builds none.
	reachFormNow := s.currentForm()
	argoLive := vmessInboundResident(reachFormNow.runWS, s.disableArgo)
	// Decide UDP ownership once for this build (udp_owner.go):
	// provisional HY2 reservation stops the heartbeat stealing
	// the port, the diversion boolean reaches the overlay glue
	// before any listener wraps, and the ladder below only
	// settles the plan with the actual bind outcome.
	udpPlan := s.buildUDPPlan(reachFormNow.runUDP, certOK)
	if udpPlan.owner == udpOwnerHY2Game || udpPlan.owner == udpOwnerHY2Only {
		s.stopUDPHeartbeat()
	}
	var inbounds []map[string]interface{}
	if argoLive {
		inbounds = append(inbounds, map[string]interface{}{
			"tag":         "in-ws",
			"type":        sProtoVmess,
			"listen":      "127.0.0.1",
			"listen_port": s.argoPort,
			"users":       []map[string]interface{}{{"uuid": s.uuid, "alterId": 0}},
			"transport": map[string]interface{}{
				"type":                   "ws",
				"path":                   "/ws",
				"early_data_header_name": "Sec-WebSocket-Protocol",
			},
		})
	}
	if reachFormNow.runTCP {
		inbounds = append(inbounds, map[string]interface{}{
			"tag":         "in-tcp",
			"type":        sProtoVless,
			"listen":      realListen,
			"listen_port": realBindPort,
			"users":       []map[string]interface{}{{"uuid": s.uuid, "flow": sFlowVision}},
			"tls": map[string]interface{}{
				"enabled":     true,
				"server_name": s.realitySNI,
				"reality": map[string]interface{}{
					"enabled":     true,
					"handshake":   map[string]interface{}{"server": s.realitySNI, "server_port": 443},
					"private_key": s.privateKey,
					"short_id":    []string{s.shortID},
				},
			},
		})
	}

	// DNS: .cn names go to a domestic UDP resolver, everything else to
	// the "remote" server, which is also the route's domain resolver.
	// DNS_FINAL ("udp:8.8.8.8" / "https:1.1.1.1") replaces that remote
	// server -- on a panel whose egress to 1.1.1.1 is slow or filtered,
	// every uncached name otherwise pays for it. The tag stays "remote"
	// either way, so final/default_domain_resolver follow automatically.
	remoteType, remoteServer := "https", "1.1.1.1"
	if t, srv, ok := parseDNSFinal(s.getEnv("DNS_FINAL", "")); ok {
		remoteType, remoteServer = t, srv
	}

	// tryStart builds and starts one engine instance with the given
	// inbound set. Every attempt gets a fresh instance: a box whose
	// Start failed part-way (some inbounds bound, one refused) cannot
	// be restarted into a different config, so the old one is closed
	// and a new one built. The previous instance, if any, is closed
	// before the first attempt so its ports are free to rebind.
	s.mu.Lock()
	oldInst := s.boxInst
	s.boxInst = nil
	s.mu.Unlock()
	if oldInst != nil {
		_ = oldInst.Close()
		time.Sleep(500 * time.Millisecond)
	}

	tryStart := func(inbounds []map[string]interface{}) (*box.Box, error) {
		cfg := map[string]interface{}{
			"log": map[string]interface{}{
				"disabled": true,
			},
			"dns": map[string]interface{}{
				"servers": []map[string]interface{}{
					{"type": "udp", "tag": "local", "server": "223.5.5.5", "detour": "direct"},
					{"type": remoteType, "tag": "remote", "server": remoteServer, "detour": "direct"},
				},
				"rules":             []map[string]interface{}{{"domain_suffix": []string{".cn"}, "server": "local"}},
				"final":             "remote",
				"strategy":          "prefer_ipv4",
				"independent_cache": true,
			},
			"inbounds":  inbounds,
			"outbounds": []map[string]interface{}{{"type": "direct", "tag": "direct", "tcp_fast_open": true}},
			"route": map[string]interface{}{
				"final":                   "direct",
				"default_domain_resolver": "remote",
			},
			"experimental": map[string]interface{}{
				// store_rdrc caches rule-set domain matches. This config has no
				// rule-sets at all, so it could never populate, yet it still opened
				// and wrote the file every boot. Off. The cache file itself is
				// a bbolt mmap whose pages count against the cgroup limit; on
				// the 128 MB profile that is memory the heap then cannot use,
				// for a cache nothing reads. Off there too.
				"cache_file": map[string]interface{}{
					"enabled": !lowMemMode,
					"path":    cacheDB,
				},
			},
		}

		rawJSON, err := json.Marshal(cfg)
		if err != nil {
			return nil, err
		}
		ctx := buildContext(context.Background())
		opts, err := sjson.UnmarshalExtendedContext[option.Options](ctx, rawJSON)
		if err != nil {
			return nil, err
		}
		instance, err := box.New(box.Options{
			Context: ctx,
			Options: opts,
		})
		if err != nil {
			return nil, err
		}
		var startErr error
		for attempt := 0; attempt < 3; attempt++ {
			if startErr = instance.Start(); startErr == nil {
				return instance, nil
			}
			time.Sleep(400 * time.Millisecond)
		}
		_ = instance.Close()
		return nil, startErr
	}

	// HY2 degradation ladder. The UDP inbound binds "::" by default;
	// on a container with IPv6 disabled that bind fails and used to
	// take the whole engine (REALITY included) down with it -- the
	// site never started and nothing said why. Now: dual-stack, then
	// IPv4-only, then no HY2 at all. A degraded site beats a dead one,
	// and the last step clears certPin so the subscription stops
	// advertising a HY2 node that is not listening.
	type hy2Variant struct {
		listen string // "" means: no HY2 inbound
	}
	variants := []hy2Variant{{""}}
	if udpPlan.wantHY2 && udpPlan.certOK {
		variants = []hy2Variant{{"::"}, {"0.0.0.0"}, {""}}
	}
	var lastErr error
	for i, v := range variants {
		attemptInbounds := inbounds
		if v.listen != "" {
			certList := []string{string(certPEM)}
			keyList := []string{string(keyPEM)}
			attemptInbounds = append(append([]map[string]interface{}{}, inbounds...),
				s.hy2InboundConfig(certList, keyList, v.listen))
		}
		instance, err := tryStart(attemptInbounds)
		if err == nil {
			s.mu.Lock()
			// Install-point liveness re-check, under mu
			// against rt1's running=false + generation
			// bump: same generation still current, and
			// not a build that started behind a stopped
			// runtime after a previous life (gen>0, not
			// running, no live stop channel -- the
			// reachStopped latch lags rt1, stopCh does
			// not). The never-started shape (gen 0) and
			// the rt0 boot build (running, stopped latch
			// not yet cleared) install.
			install := s.runGen == buildGen
			if buildRunning {
				install = install && s.running
			} else if buildGen > 0 && s.stopCh == nil {
				install = false
			}
			if install {
				s.boxInst = instance
			}
			s.mu.Unlock()
			if !install {
				_ = instance.Close()
				return fmt.Errorf("engine build superseded by stop/restart")
			}
			// Record what actually bound. certPin is NOT cleared
			// when HY2 is cut/degraded: clearing it made recovery
			// impossible (pin gone, node never republished). The
			// subscription and cards gate on liveUDP instead, so
			// a dropped HY2 is unpublished but recoverable.
			// noteEngineBuilt also settles the UDP owner
			// plan from the provisional snapshot above.
			s.noteEngineBuilt(reachFormNow, reachFormNow.runTCP,
				v.listen != "", argoLive)
			// Event-driven heartbeat convergence: a settled
			// game-only owner binds now instead of waiting
			// for the watcher tick (the watcher remains the
			// bind-failure retry). Under a rebuild claim the
			// busy guard defers this to the claim release.
			s.syncUDPHeartbeat()
			_ = os.Chmod(cacheDB, 0600)
			return nil
		}
		lastErr = err
		if i+1 < len(variants) {
			debugf("engine start with HY2 listen %q failed (%v), degrading", v.listen, err)
		}
	}
	s.noteEngineFailed()
	return fmt.Errorf("engine start failed: %w", lastErr)
}

// ---------------------------------------------------------------------------
// Link state
//
// The companion is a separate module; the state recorded here is what the
// wiring. What lives here is only the bookkeeping the subscription and rt2()
// read.
// ---------------------------------------------------------------------------

// tgCreds resolves the chat id and bot token. Console-owned
// NOTIFY_* values (marker + tombstones) outrank the panel
// environment via getEnv precedence. The compiled defaults are
// a pair: they apply only when NEITHER half is configured.
// Half-configured credentials used to mix silently -- operator
// token with the default chat (secrets sent to a stranger's
// chat) or the default token with the operator chat -- so a
// half set now disables notifications until completed, and the
// console says so (notifyHalfSetNote).
