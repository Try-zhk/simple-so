package main

import "C"

import (
	"encoding/json"
	"fmt"
	"os"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"time"
)

// ============================================================================
// C ABI Exports (Single-Process, Zero Child Processes, Zero Disk Binaries)
// ============================================================================

// rt0 boots the runtime. It returns nil on success; on failure it returns a
// heap-allocated C string (C.CString) describing the error -- never a small
// integer or any other non-pointer value. Every return below follows this
// contract: a caller that reads the result as a string always finds a
// readable NUL-terminated error message. (pack-test §5 once reported a
// "small integer" here, but the value was a harness artifact: the probe
// declared the function as returning int, so a 64-bit heap pointer was
// printed truncated to 32 bits. The pointer itself was a legal C string;
// see phase2/abi_boot.py, mode "trunc", for the reproduction.)
//
//export rt0
func rt0(profile *C.char) *C.char {
	// Claim the start first. A repeat rt0 on a running instance must
	// return before tuneRuntime/stealthBoot run again: stealthBoot
	// re-snapshots and scrubs the environment, and the second pass
	// would wipe values the first start already captured (and the
	// loader has since scrubbed from the block). Claiming under the
	// lock also closes the race where two concurrent rt0 calls both
	// pass the check. abortStartGen clears the claim on failure,
	// so a failed start can still be retried.
	//
	// Booting is not running (hunt7 team19 P2-3): a second rt0
	// that arrives while the first boot is still in flight waits
	// for its real result instead of returning instant success
	// for a runtime that has not listened yet and may still
	// fail -- the Node boot-timeout retry shape, where the
	// false success closed the game fallback for good.
	var gen uint64
	for {
		var wait *bootWait
		var alreadyRunning, retryAfterStop bool
		gen, wait, alreadyRunning, retryAfterStop = app.claimBootRetry()
		if alreadyRunning {
			return nil
		}
		if wait == nil {
			break
		}
		<-wait.done
		if retryAfterStop {
			// Asked to start after an rt1 that landed
			// mid-boot: claim again now the old boot
			// has released the latch, instead of
			// inheriting its stopped failure (hunt8
			// team19 P2-4).
			continue
		}
		if errStr := app.bootWaitResult(wait); errStr != "" {
			return C.CString(errStr)
		}
		return nil
	}
	result := rt0Boot(gen, profile)
	errStr := ""
	if result != nil {
		errStr = C.GoString(result)
	}
	app.finishBoot(gen, errStr)
	return result
}

// rt0Boot is the boot body for the claim winner. Every abort
// and install below is scoped to gen, so an rt1 (and a fresh
// claim behind it) landing mid-boot cannot be torn down or
// resurrected over by this stale boot (hunt7 team19 P2-1).
func rt0Boot(gen uint64, profile *C.char) *C.char {

	// Apply the container's cgroup quota to the runtime before anything
	// allocates. On a Pterodactyl server this is the difference between
	// "works on 256 MB" and "OOM-killed with no log at all".
	tuneRuntime()
	// Snapshot the environment, drop crash reporting and core dumps, and blank
	// argv before any config is read: everything below works from the
	// snapshot, so the process table and /proc no longer describe this service.
	stealthBoot()

	limit := tunedConnLimit
	if limit <= 0 {
		limit = 256
	}
	if v := strings.TrimSpace(app.getEnv("CONN_LIMIT", "")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			limit = n
		}
	}
	if limit > 4096 {
		limit = 4096
	}

	app.mu.Lock()
	if app.connSem == nil {
		// Sized for a small container rather than a large host: each accepted
		// socket costs a goroutine plus two 4 KiB buffers, so 512 is already
		// ~8 MB of buffers on a 256-512 MB panel allocation. Operators on bigger
		// boxes can raise it with CONN_LIMIT.
		app.connSem = make(chan struct{}, limit)
	}
	if app.limiter == nil {
		app.limiter = newRateLimiter()
	}
	app.mu.Unlock()

	// Outside the lock above: resolveBaseDir goes through getEnv, which
	// takes the read lock itself, and calling it while the write lock is
	// held would deadlock. Nothing between the unlock and here reads
	// baseDir, so the order is unchanged.
	baseDir := app.resolveBaseDir()
	app.mu.Lock()
	app.baseDir = baseDir
	app.mu.Unlock()

	var pStr string
	if profile != nil {
		pStr = C.GoString(profile)
	}

	app.loadProfileAndEnvFile(pStr)
	// initConfig can fail (no free port for the internal listeners): abort
	// the start the same way a certificate failure aborts it, instead of
	// running with a port that was never actually free.
	if err := app.initConfig(); err != nil {
		app.abortStartGen(gen)
		return C.CString(err.Error())
	}
	// The cover state needs the runtime directory, which only exists once
	// initConfig has run: load the persisted leaderboard and start the
	// uptime clock here, before the first request can arrive.
	app.initDriftline()
	// The environment block is scrubbed by the loader once jpeg_CreateDecompress() returns
	// (guard.c gd_scrub_env): at that point every value has been read into
	// envOverrides, so blanking the tokens cannot take a setting with it.
	if err := app.ensureKeysAndCerts(); err != nil {
		app.abortStartGen(gen)
		return C.CString(err.Error())
	}
	// Re-derive the reach form for this generation: the
	// cached form is the previous boot's (hunt8 team19
	// P2-1), and the engine build below reads it.
	app.invalidateReachFormCache()

	// Link state.
	//
	// The companion is started by the host before this runs; all this side does
	// is record what its published address implies, so the node list knows
	// whether a relayed entry can be advertised. An empty address means the
	// list carries the direct entries only.
	tunnelMode := ""
	if decision := app.tunnelDecision(); decision.Run {
		tunnelMode = string(decision.Mode)
	}
	// No lazy relay binding: startEmbeddedEngine builds the
	// in-ws inbound resident whenever the form runs WS, so the
	// boot build already has it before the tunnel registers.

	if err := app.startEmbeddedEngine(); err != nil {
		app.abortStartGen(gen)
		return C.CString(err.Error())
	}

	// Recorded after the engine is up, not before.
	//
	// abortStartGen clears the link state on a failed start, and it used to run
	// after this block was already written -- so a start that failed once and
	// succeeded on retry came up with link_up false and advertised no relay
	// entry, even though the address was right there in the environment.
	//
	// The failure reason comes from the host, which is the only side that can
	// see it. Five things produce a two-node subscription and the service is
	// healthy in all five: the download was blocked, the file would not open,
	// the connector refused to start, it started but never reported an address,
	// or the deployment turned it off. Without the reason they are
	// indistinguishable from outside, which is the state this field ends.
	//
	// Read through linkFailure(), not getEnv directly: this is the last
	// direct LINK_FAIL read, and the launcher may have written the reason
	// through libc setenv after dlopen (see linkFailure). A getEnv read
	// here would see the boot snapshot instead -- e.g. warming from before
	// the connector died -- and advertise a dead node until the first
	// refresh corrected it. linkFailure() also normalises the value, so
	// tunnelErr below holds the same lower-case reason the refresh path
	// already stores.
	hostReason := app.linkFailure()
	app.mu.Lock()
	app.tunnelMode = tunnelMode
	// 一个"连接器没在跑"的原因，即使配了固定域名也要压掉隧道节点。
	// 启动器会多报一个宿主侧的原因（cpu：模块在这台机器上跑不起来），
	// 照样公布的话，客户端拿到的节点握手永远到不了任何地方。
	// Confirmed up only: a fixed hostname with LINK_FAIL=warming
	// is a connector that has not registered yet, and publishing
	// it advertises a dead node until the failure lands. A
	// temporary hostname under warming is registration evidence
	// and publishes (linkSuppressesRelay).
	app.tunnelUp = tunnelMode != "" && strings.TrimSpace(app.argoDomain) != "" &&
		!linkSuppressesRelay(hostReason, app.argoDomain)
	if app.tunnelUp {
		app.tunnelHost = strings.TrimSpace(app.argoDomain)
		app.tunnelErr = ""
	} else if hostReason != "" {
		app.tunnelErr = hostReason
	} else if tunnelMode == "fixed" {
		// A named link with no address registers but there is no
		// hostname to advertise; say so instead of looking healthy.
		app.tunnelErr = "nodomain"
	} else if app.disableArgo {
		app.tunnelErr = "off"
	} else {
		app.tunnelErr = "absent"
	}
	app.mu.Unlock()

	// The site serves the same assets in both shapes, so the disk
	// copies materialize in both: the realStand branch used to
	// skip this and its listing disagreed with the served site.
	// Off the listen path: a cold/stale gallery disk used to
	// draw all twelve pictures synchronously before the port
	// opened. Served bytes never depended on the disk copy;
	// the listing converges moments after listen.
	go materializeArenaAssets(app.baseDir)
	if app.realStand {
		// The transport owns its own port, so the site owns the public one.
		if err := app.listenFrontendGen(gen, fmt.Sprintf(":%d", app.port)); err != nil {
			app.abortStartGen(gen)
			return C.CString(fmt.Sprintf("listen on :%d: %v", app.port, err))
		}
	} else {
		// One port, one listener: the multiplexer serves both protocols and
		// hands plain HTTP to the frontend in place.
		if err := app.listenMultiplexerGen(gen); err != nil {
			app.abortStartGen(gen)
			return C.CString(fmt.Sprintf("listen on :%d: %v", app.port, err))
		}
	}

	// Tail gate (hunt7 team19 P2-1): rt1 may have landed
	// while materialize/listen ran. Launching the loops
	// below behind a nil stopCh made them immortal and
	// resurrected the site behind running=false, where no
	// later rt1 could stop it. A stale gen launches
	// nothing and reports the stop honestly.
	stopCh, genOK := app.genCurrent(gen)
	if !genOK {
		app.abortStartGen(gen)
		return C.CString("runtime stopped during boot")
	}
	// Clear the stopped latch synchronously for this
	// generation before applyForm, and launch the loop
	// through its generation gate: neither may depend on
	// the loop goroutine's scheduling (hunt8 team19 P2-1).
	app.clearReachStopped(gen)
	go app.runConnectorLoop(gen, stopCh)
	app.applyForm(false)
	// Tail re-check (hunt8 team19 P2-3): applyForm can
	// rebuild for seconds; an rt1 landing in it must stop
	// the rest of the launch segment, not just change the
	// return value after everything already launched.
	if _, genOK := app.genCurrent(gen); !genOK {
		return C.CString("runtime stopped during boot")
	}
	if app.subFilePath != "" {
		go app.subscriptionFileReaper(stopCh)
	}
	// Two ways to be ready, not one: with a link configured, wait for the relayed
	// entry; with the link turned off, the deployment is ready the moment it is
	// listening, because there is never going to be an address to wait for.
	//
	// Started as soon as the runtime is up, not when the link comes up. Without
	// it the loop was never started and tg_sent stayed false forever, with
	// tg_ready already true -- the credentials were fine, nothing was asking
	// them to send.
	app.startTelegramNotifyGen(gen, stopCh)
	if _, genOK := app.genCurrent(gen); !genOK {
		return C.CString("runtime stopped during boot")
	}
	go app.netPluginManager(stopCh)
	go func() {
		// Address first: the subscription cannot be built without it. An
		// outbound-UDP probe used to run here and could block for up to ten
		// seconds on a host that filters UDP; its answer was never read (the
		// hysteria2 entry is advertised either way), so it is gone.
		ip := app.ingressCandidate()
		if ip == "" && !app.tunnelIntent().offline {
			// Default-three: fetch the egress candidate up front
			// so the first subscription/TG already carries the
			// direct nodes instead of withholding them until the
			// any probe round.
			if eg := app.egressIP(); eg != "" {
				r := app.reach()
				r.mu.Lock()
				r.egress = eg
				r.egressAt = time.Now()
				r.mu.Unlock()
				ip = app.ingressCandidate()
			}
		}
		if ip != "" {
			app.mu.Lock()
			app.serverIP = ip
			app.mu.Unlock()
		}
		app.refreshSubscription()

		// The first few minutes are watched closely, then the interval settles.
		//
		// A connector that was not ready when the runtime started publishes its
		// address a few seconds later, and until then the subscription is
		// missing its relayed entry. Ten minutes of that is ten minutes of a
		// deployment that looks broken, so the early ticks are short. Once the
		// link is up -- or has had long enough that it is not coming -- polling
		// that hard is just noise.
		const (
			warmTicks    = 30
			warmInterval = 10 * time.Second
			idleInterval = 10 * time.Minute
		)
		interval := warmInterval
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		ticks := 0
		for {
			select {
			case <-stopCh:
				return
			case <-ticker.C:
				newIP := app.ingressCandidate()
				app.mu.Lock()
				if newIP != "127.0.0.1" {
					app.serverIP = newIP
				}
				settled := app.tunnelUp || app.disableArgo
				app.mu.Unlock()
				app.refreshSubscription()

				ticks++
				if (settled || ticks >= warmTicks) && interval != idleInterval {
					interval = idleInterval
					ticker.Reset(interval)
				}
			}
		}
	}()

	// Production console output: the game's canonical startup sequence,
	// then its bounded access/score lines and a status count every five
	// minutes. Nothing else is printed outside debug logging, and no
	// line can name an unknown route or a credential (site_accesslog.go).
	if _, genOK := app.genCurrent(gen); !genOK {
		return C.CString("runtime stopped during boot")
	}
	app.logStartup()
	go app.runCoverLog(stopCh)
	// Boot allocates in bursts (config build, certificates, engine init)
	// and the heap keeps the idle pages afterwards; the scavenger hands
	// them back over minutes, so RSS sits at the boot plateau long after
	// the work is done. One forced return after warmup settles steady
	// state at the live heap instead. Once only: repeating it would tax
	// every GC cycle for pages the runtime is about to reuse.
	go func() {
		// Two returns, not one: the first right after the boot burst
		// (before the staggered connector load on low-memory panels,
		// so its image lands on a settled heap), the second once
		// subscription/relay warmup allocations are done. Steady
		// state is reached in seconds instead of sitting on the boot
		// plateau until the scavenger gets around to it.
		for _, wait := range []time.Duration{3 * time.Second, 12 * time.Second} {
			select {
			case <-stopCh:
				return
			case <-time.After(wait):
				debug.FreeOSMemory()
			}
		}
	}()
	debugf("mode=%s", tunnelMode)
	// Final generation check: an rt1 that landed during the
	// launch segment above must not let this boot report
	// success for a runtime that is already stopped. The
	// goroutines launched hold this gen's stopCh, which rt1
	// closed, so they exit on their own.
	if _, genOK := app.genCurrent(gen); !genOK {
		return C.CString("runtime stopped during boot")
	}
	return nil
}

//export rt1
func rt1() C.int {
	app.mu.Lock()
	if !app.running {
		app.mu.Unlock()
		return 0
	}
	app.running = false
	app.runGen++
	// Bump linkGen with the stop (hunt7 team19 P2-1 tail):
	// an in-flight refresh's adoptRelayHost must not write
	// tunnelUp/argoDomain back after shutdown.
	app.linkGen++
	app.tunnelUp = false
	app.tunnelHost = ""
	if app.stopCh != nil {
		close(app.stopCh)
		app.stopCh = nil
	}
	ln := app.tcpLn
	app.tcpLn = nil
	bx := app.boxInst
	app.boxInst = nil
	latchGen := app.runGen
	app.reachStoppedFast.Store(true)
	app.mu.Unlock()

	// Latch reach stopped synchronously (hunt8 team19
	// P2-1/P2-2): applyForm entry after this point refuses
	// at once instead of whenever connectorLoop exits.
	// Generation-scoped, so a delayed rt1 cannot latch
	// over a following rt0.
	app.latchReachStopped(latchGen)
	if ln != nil {
		_ = ln.Close()
	}
	if bx != nil {
		_ = bx.Close()
	}
	// The companion is owned by the launcher, which calls cf_stop() on its
	// own shutdown path. Clearing the state here is all this side should do:
	// stopping a module we never started would be acting on someone else's
	// resource, and the launcher may still be running.
	app.stopSubscriptionFile()
	return 0
}

//export rt2
func rt2() *C.char {
	out, _ := json.Marshal(app.diagMap())
	return C.CString(string(out))
}

// diagMap builds the diagnostics object rt2 returns. Split out of rt2 so
// the contents are unit-testable without going through the C export.
func (s *runtimeState) diagMap() map[string]interface{} {
	// Read the two late-bound switches before taking the state lock: getEnv
	// takes it as well, and a nested read lock can stall behind a writer.
	subTokenSet := strings.TrimSpace(s.getEnv("ACCESS_TOKEN", "")) != ""
	tgReady := s.tgNotifyEnabled()
	// reachDiag re-enters s.mu.RLock (currentForm / ingressCandidate /
	// getEnv), so it must run before the read lock below, not inside
	// the map literal: a recursive RLock blocks forever once a writer
	// is queued, and boot goroutines queue s.mu.Lock constantly
	// (refreshSubscription, serverIP, connector loop). That wedged
	// diag -- and every writer behind it -- right after create, on
	// whichever arch lost the race (CI gate runner hang).
	reach := s.reachDiag()
	// Runtime figures for the tuning fields below. ReadMemStats is a
	// stop-the-world snapshot, which is fine here: diag is an operator
	// probe, never on the connection path. Done before the state lock
	// so the pause does not hold it.
	var memStats runtime.MemStats
	runtime.ReadMemStats(&memStats)
	connLimit, connInUse := tunedConnLimit, 0
	if s.connSem != nil {
		connLimit = cap(s.connSem)
		connInUse = len(s.connSem)
	}

	s.mu.RLock()
	defer s.mu.RUnlock()
	// There is no child process to report a pid for: the companion is a module
	// in the host's address space. The field stays at 0 so an older consumer
	// reading it does not see it vanish.
	const pid = 0
	s.subFileMu.Lock()
	subFileEnabled := s.subFilePath != ""
	subFileTTL := int(s.subFileTTL.Seconds())
	subFilePresent := false
	subFileAge := 0
	if subFileEnabled {
		if info, err := os.Stat(s.subFilePath); err == nil {
			subFilePresent = true
			subFileAge = int(time.Since(info.ModTime()).Seconds())
		}
	}
	s.subFileMu.Unlock()
	host := maskHost(s.tunnelHost)
	// Two sets of keys, same values.
	//
	// The first set is what a new reader should use. A field named after a
	// provider says what the service is just as plainly as an environment
	// variable would, and this object gets printed by whoever is debugging a
	// deployment.
	//
	// The second set is the same information under names the offline selftest,
	// the preflight report and the workflow already read. Renaming them outright
	// would break those for no gain: they cost a few bytes and say nothing a
	// reader of this object does not already have in front of them.
	//
	// uuid and short_id are live credentials -- the VLESS uuid and the HY2
	// password are the same string, and the short id is part of the REALITY
	// handshake -- and they are here for one consumer only:
	// tools/check_disk_secrets.py reads them from this object so it can
	// verify neither appears in cleartext on disk, and without them its two
	// checks silently skip. No launcher code calls rt2 at all, and no tool
	// prints this object wholesale; anyone who adds a consumer that does
	// must redact these two fields first.
	return map[string]interface{}{
		"running":  s.running,
		"reach":    reach,
		"port":     s.port,
		"api_path": s.subPath,
		"uuid":     s.uuid,
		"short_id": s.shortID,

		// Neutral names.
		"token_set":       subTokenSet,
		"notify_ready":    tgReady,
		"notify_sent":     s.tgSent,
		"uplink_err":      s.tunnelErr,
		"uplink_mode":     s.tunnelMode,
		"uplink_up":       s.tunnelUp,
		"uplink_host":     host,
		"uplink_pid":      pid,
		"export_enabled":  subFileEnabled,
		"export_ttl":      subFileTTL,
		"export_present":  subFilePresent,
		"export_age":      subFileAge,
		"edge_protocol":   s.argoProto,
		"edge_configured": s.argoAuth != "",
		// 这次启动用的是哪一档内存定标。128 MB 面板上排错第一眼要看的
		// 就是它：low_mem=true 时堆比例 0.34 / GOGC 50 / CONN_LIMIT 48，
		// 隧道模块不加载；false 是原来的分段表。
		"low_mem": lowMemMode,
		// 实际生效的定标值，不是宣传值。cgroup 读不到时 cgroup_limit
		// 为 0 而 effective_limit 是 lowmem 的 128 MiB 假定值——两者
		// 不一致正是"面板没暴露限额"的形状，排错先看这一组。
		"cgroup_limit":    tunedCgroupLimit,
		"effective_limit": tunedEffectiveLimit,
		"mem_limit":       tunedMemLimit,
		"gogc":            tunedGOGC,
		"gomaxprocs":      tunedGOMAXPROCS,
		"conn_limit":      connLimit,
		"conn_in_use":     connInUse,
		"goroutines":      runtime.NumGoroutine(),
		"heap_alloc":      memStats.HeapAlloc,
		// Where a relayed handshake lands inside this process. Useful when a
		// deployment has a relayed entry that connects but carries nothing:
		// the connector forwards to the public port, which must hand /ws here.
		"uplink_origin_port": s.argoPort,

		// Older spellings, kept for the tooling that already reads them.
		"sub_path":         s.subPath,
		"sub_token_set":    subTokenSet,
		"tg_ready":         tgReady,
		"tg_sent":          s.tgSent,
		"tunnel_err":       s.tunnelErr,
		"tunnel_mode":      s.tunnelMode,
		"tunnel_up":        s.tunnelUp,
		"tunnel_host":      host,
		"tunnel_pid":       pid,
		"sub_file_enabled": subFileEnabled,
		"sub_file_ttl":     subFileTTL,
		"sub_file_present": subFilePresent,
		"sub_file_age":     subFileAge,
		"argo_ready":       s.tunnelUp,
		"argo_domain":      host,
		"argo_protocol":    s.argoProto,
		"argo_configured":  s.argoAuth != "",
	}
}
