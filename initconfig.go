package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

func (s *runtimeState) initConfig() error {
	// Capture the launcher-passed listen fd before any env scrub:
	// bind-first launchers hand over their already-listening
	// socket so the game face never has a no-face window.
	if v := strings.TrimSpace(os.Getenv("DRIFTLINE_LISTEN_FD")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 2 {
			s.listenFD = n
		}
		_ = envUnset("DRIFTLINE_LISTEN_FD")
	}
	if s.relayConsoleOwned() {
		// The connector module reads the live environ at cf_start;
		// hand it the console-saved relay values, not stale panel
		// variables or a previous temporary hostname.
		publishRelayEnv(map[string]string{
			"TUNNEL_ENABLE": s.getEnv("TUNNEL_ENABLE", ""),
			"TUNNEL_SECRET": s.configuredRelayValue("TUNNEL_SECRET"),
			"PUBLIC_HOST":   s.configuredRelayValue("PUBLIC_HOST"),
		})
	}
	fp := s.getEnv("FILE_PATH", ".local/state")
	s.runtimeDir = filepath.Join(s.baseDir, fp)
	// The state directory must be writable before anything else runs. An
	// unwritable APP_BASE_DIR used to surface much later as
	// "engine start failed: context canceled" from the engine, which says
	// nothing about the real cause (pack-test §2.3: the only deciding
	// variable was whether this directory was writable). Fail here, naming
	// the directory and the permission problem, so the operator sees it
	// at once instead of chasing a context error.
	if err := os.MkdirAll(s.runtimeDir, 0700); err != nil {
		return fmt.Errorf("state directory %q is not writable (check APP_BASE_DIR): %w", s.runtimeDir, err)
	}
	// A parent directory with setgid hands the bit down to a freshly
	// created state directory (2700 in listings); the state directory
	// is owner-only by design, so normalise an existing one too.
	_ = os.Chmod(s.runtimeDir, 0700)
	// MkdirAll succeeds on a directory that already exists even when it
	// cannot be written to, so a probe write is the real test. The file is
	// removed immediately; it never survives into normal operation.
	probe := filepath.Join(s.runtimeDir, ".wprobe")
	if err := os.WriteFile(probe, []byte("w"), 0600); err != nil {
		return fmt.Errorf("state directory %q is not writable (check APP_BASE_DIR): %w", s.runtimeDir, err)
	}
	_ = os.Remove(probe)
	// Retire the old numbered cache name (.c3) to the readable
	// legacy name once the state directory is known writable.
	// driftline-cache.db itself is the launcher's engine cache
	// and is never touched here.
	s.retireLegacyCache()

	s.uuid = s.resolveStableUUID()

	// The REALITY keypair is loaded (or minted) here, before anything that
	// derives from it: the subscription path (derivedSubPath, below) is
	// seeded from it. Minting it later -- in
	// ensureKeysAndCerts, where it used to live -- would leave both seeded
	// from the UUID instead, which is exactly the IP-derivable value they
	// must not depend on. ensureKeysAndCerts still runs afterwards and adds
	// the short id, the spider path and the certificate; calling the helper
	// twice is a no-op the second time. A generation failure aborts the
	// start, the way it did when the minting lived in ensureKeysAndCerts:
	// without a keypair there is no REALITY node and no seeded subscription
	// path, so starting anyway would publish a subscription that cannot
	// work.
	if err := s.ensureRealityKeypair(); err != nil {
		return err
	}

	mainPort := 3000
	s.portAllocated = false
	// SERVER_PORT is what Pterodactyl exports; P_SERVER_PORT and PORT come from
	// forks and from the panel's own STARTUP template.
	for _, k := range []string{
		"SERVER_PORT", "P_SERVER_PORT", "PORT", "PROT", "WEBSITES_PORT",
		"APP_PORT", "HTTP_PORT", "WEB_PORT", "PORT0", "ALLOCATION_PORT",
	} {
		if v := s.getEnv(k, ""); v != "" {
			if p, err := strconv.Atoi(v); err == nil && p >= 1 && p <= 65535 {
				mainPort = p
				s.portAllocated = true
				break
			}
		}
	}
	s.port = mainPort

	rStr := s.getEnv("TLS_PORT", "")
	hStr := s.getEnv("UDP_PORT", "")

	// A port above 65535 is not a port: sing-box fails to listen on it and
	// the engine never starts. Clamp the top end to 65535, the way getInt
	// clamps EDGE_PORT. The bottom end is deliberately not clamped the same
	// way: a missing, unparsable or non-positive value has always meant
	// "unset, use the main port", and clamping 0 up to 1 would turn that
	// into a privileged port the engine cannot bind instead.
	s.realityPort = mainPort
	if p, err := strconv.Atoi(rStr); err == nil && p > 0 {
		if p > 65535 {
			p = 65535
		}
		s.realityPort = p
	}
	s.hy2Port = mainPort
	if p, err := strconv.Atoi(hStr); err == nil && p > 0 {
		if p > 65535 {
			p = 65535
		}
		s.hy2Port = p
	}

	s.realStand = rStr != "" && s.realityPort != mainPort

	avoid := map[int]bool{mainPort: true, s.realityPort: true}
	argoPort, err := randomLoopbackPort(avoid)
	if err != nil {
		return err
	}
	s.argoPort = argoPort
	// No loopback port for the REALITY inbound: the multiplexer
	// feeds it in-process through the injectable-inbound API (see
	// handleTCPConn), and the build overlay stops sing-box binding
	// port 0. inRealPort stays 0 outside a standalone TLS port.
	s.inRealPort = 0

	manualSub := strings.TrimLeft(s.getEnv("API_PATH", ""), "/")
	if manualSub != "" && !s.validManualSubPath(manualSub) {
		// Environment-direct API_PATH bypassed the console
		// validation: a colliding value (api/..., ws, the
		// secret door) shadowed a live route or locked the
		// operator out, and a malformed one published a
		// subscription URL nothing could fetch. Fall back
		// to the seeded/default path and say so.
		operatorWarnf("API_PATH format or route conflict; falling back to the default subscription path, fix API_PATH and restart")
		manualSub = ""
	}
	if manualSub != "" {
		s.subPath = manualSub
	} else if seeded, _ := subPathSeeded(s.getEnv("API_PATH_SEED", "")); !seeded {
		// Default (unset, or API_PATH_SEED=0/false): the documented
		// fixed subscription path, matching the launcher header
		// ("empty means the default path"). It is guessable by design;
		// operators who want an unguessable per-deployment path set
		// API_PATH_SEED=1 (derived below) or API_PATH, ideally with
		// ACCESS_TOKEN.
		s.subPath = sDefSub
	} else {
		// Default: a per-deployment path seeded from the REALITY private
		// key, not from the UUID. The UUID used to be derived from the
		// public IP (uuidFromSeed("ip|"+IP)), so a path derived from it
		// could be recomputed offline by anyone who can see the port --
		// which is anyone who can probe it; the identity itself is now
		// private-key HMAC too (resolveStableUUID). The private key is minted with
		// crypto/rand on first boot, sealed into .c5, and never leaves the
		// machine (only its public half is published, in the subscription),
		// so the path is unguessable from outside. Deleting .c5 mints a new
		// keypair and therefore a new path -- but the subscription changes
		// wholesale then anyway (new pbk, sid, spx), so no client survives
		// that with a stale address regardless.
		s.subPath = s.derivedSubPath()
	}

	s.realitySNI = s.getEnv("TLS_SNI", "www.iij.ad.jp")
	s.hy2SNI = s.getEnv("UDP_SNI", "www.bing.com")

	s.hy2Obfs = envTruthy(s.getEnv("UDP_MASK", "false"))
	// The salamander password is derived from the REALITY private key, the
	// way the subscription path is -- not from the UUID. The UUID used to
	// be SHA-256("ip|"+public IP), so the old derivation (SHA-256(uuid|obfs))
	// let anyone who knew the IP compute the obfs password offline, without
	// ever seeing the subscription. UDP_MASK_KEY still overrides it
	// explicitly. Note the one-time cost: a deployment that already runs
	// with UDP_MASK=1 gets a new obfs password on the next boot after this
	// change (the REALITY node itself is untouched -- same uuid, same pbk),
	// so its HY2 entry needs a fresh subscription import, once.
	if v := strings.TrimSpace(s.getEnv("UDP_MASK_KEY", "")); v != "" {
		s.hy2ObfsPwd = v
	} else {
		s.hy2ObfsPwd = s.derivedObfsPassword()
	}

	// Brutal congestion control for hysteria2, off by default (standard BBR).
	//
	// UDP_BRUTAL=1 tells the server to trust the bandwidth the client
	// declares in the handshake (ignore_client_bandwidth=false) and send
	// at that rate regardless of loss. It only engages when the client
	// declares a bandwidth; a client that declares nothing still gets BBR.
	//
	// UDP_UP_MBPS caps the phone's download rate (server send rate) and
	// UDP_DOWN_MBPS caps the phone's upload rate (server receive rate).
	// With Brutal on and no explicit caps, they default to 100 / 50 so a
	// client that declares an absurd number cannot flood the link.
	s.hy2Brutal = envTruthy(s.getEnv("UDP_BRUTAL", udpBrutalDefault))
	if n, err := strconv.Atoi(s.getEnv("UDP_UP_MBPS", "")); err == nil && n > 0 {
		s.hy2UpMbps = n
	}
	if n, err := strconv.Atoi(s.getEnv("UDP_DOWN_MBPS", "")); err == nil && n > 0 {
		s.hy2DownMbps = n
	}
	if s.hy2Brutal {
		if s.hy2UpMbps == 0 {
			s.hy2UpMbps = 100
		}
		if s.hy2DownMbps == 0 {
			s.hy2DownMbps = 50
		}
	}

	// One tunnel decision, from the single resolved-config
	// reader: switch unset/on runs (default three nodes),
	// complete pair fixed, otherwise quick; explicit switch
	// off and OFFLINE/DISABLE_ARGO hard off stop it.
	// TUNNEL_MODE never decides.
	tunnelInput := tunnelInputFromEnv(s.configValue, false)
	tunnelDecision := DecideTunnel(tunnelInput)
	s.disableArgo = !tunnelDecision.Run
	// A relay hostname is a name, never an address; relayHost() rejects an IP
	// so a stale launcher fallback cannot become a vmess node's SNI.
	s.argoDomain = s.relayHost()
	s.argoAuth = s.configValue("TUNNEL_SECRET")
	s.argoProto = tunnelInput.Protocol
	s.cfIP = s.getEnv("EDGE_HOST", sDefEdge)
	s.cfPort = s.getInt("EDGE_PORT", 443, 1, 65535)
	s.nodeTag = s.getEnv("NODE_PREFIX", "")

	subFile := strings.TrimSpace(s.getEnv("EXPORT_FILE", ""))
	switch {
	case envExplicitOff(subFile):
		subFile = ""
	case subFile == "" || envTruthy(subFile):
		subFile = filepath.Join(defaultSubDir, defaultSubName)
		// One-time move from the old scratch-directory home.
		oldSub := filepath.Join(s.baseDir, ".tmp", "session.tmp")
		newSub := filepath.Join(s.baseDir, subFile)
		if _, err := os.Stat(newSub); err != nil {
			if _, err := os.Stat(oldSub); err == nil {
				_ = os.MkdirAll(filepath.Dir(newSub), 0700)
				_ = os.Rename(oldSub, newSub)
			}
		}
		_ = os.Remove(filepath.Join(s.baseDir, ".tmp"))
	}
	if subFile != "" {
		if !filepath.IsAbs(subFile) {
			subFile = filepath.Join(s.baseDir, subFile)
		}
		s.subFilePath = filepath.Clean(subFile)
		s.subFileTTL = time.Duration(s.getInt("EXPORT_TTL", 180, 1, 86400)) * time.Second
		s.subFileExpired = false
		s.subFileDeadline = time.Time{}
		s.subFileLast = ""
	}
	s.initReach()
	return nil
}
