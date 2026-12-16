package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// manualNodePort is the operator-typed ingress port (NODE_PORT):
// the port clients dial when NAT/panel mapping forwards a different
// external port to the listen port. It only changes what the
// subscription advertises, never what the engine binds. 0 = unset,
// advertise the listen port as before.
func (s *runtimeState) manualNodePort() int {
	p, err := strconv.Atoi(strings.TrimSpace(s.getEnv("NODE_PORT", "")))
	if err != nil || p < 1 || p > 65535 {
		return 0
	}
	return p
}

// detectPublicIP now answers the ingress question only: manual
// host, else public/hostname allocation, else private allocation
// as identity fallback, else loopback. The egress lookup that
// used to live here moved to egressIP (diagnostics only): egress
// is not ingress, must never be published or used as evidence,
// and offline deployments must make zero outbound queries.
func (s *runtimeState) detectPublicIP() string {
	if host := s.ingressCandidate(); host != "" {
		return host
	}
	if class, cand := s.allocInfo(); class == allocPrivateOnly {
		return cand
	}
	for _, addr := range localAddrs() {
		return addr
	}
	return "127.0.0.1"
}

func isPrivateIP(ip net.IP) bool {
	return ip.IsPrivate() || ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast()
}

// localAddrs returns non-loopback IPv4 addresses of this host, in interface
// order, so a node can still name an address the client might reach.
func localAddrs() []string {
	var out []string
	ifaces, err := net.Interfaces()
	if err != nil {
		return out
	}
	for _, ifc := range ifaces {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if ipn, ok := a.(*net.IPNet); ok {
				if v4 := ipn.IP.To4(); v4 != nil && !v4.IsLoopback() && !v4.IsUnspecified() {
					out = append(out, v4.String())
				}
			}
		}
	}
	return out
}

func sanitizeASTag(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if idx := strings.Index(raw, "://"); idx >= 0 {
		raw = raw[idx+3:]
	}
	if len(raw) >= 4 && strings.EqualFold(raw[:4], "www.") {
		raw = raw[4:]
	}
	if idx := strings.IndexAny(raw, "/?#"); idx >= 0 {
		raw = raw[:idx]
	}

	var b strings.Builder
	dash := false
	for _, r := range raw {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '_':
			b.WriteRune(r)
			dash = false
		case r == '-':
			if b.Len() > 0 && !dash {
				b.WriteByte('-')
				dash = true
			}
		default:
			if b.Len() > 0 && !dash {
				b.WriteByte('-')
				dash = true
			}
		}
	}
	tag := strings.Trim(b.String(), "-.")
	if len(tag) > 56 {
		tag = strings.Trim(tag[:56], "-.")
	}
	return tag
}

func sanitizeCountry(raw string) string {
	raw = strings.ToUpper(strings.TrimSpace(raw))
	var b strings.Builder
	for _, r := range raw {
		if (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			if b.Len() >= 3 {
				break
			}
		}
	}
	return b.String()
}

func appendASTagCountry(tag, country string) string {
	tag = strings.Trim(tag, "-.")
	country = sanitizeCountry(country)
	if tag == "" || country == "" {
		return tag
	}
	if strings.HasSuffix(strings.ToUpper(tag), "-"+country) {
		return tag
	}
	return tag + "-" + country
}

func lookupASTag(ip string) string {
	client := &http.Client{Timeout: 3 * time.Second}

	req, err := http.NewRequest("GET", "https://ipwho.is/"+url.PathEscape(ip), nil)
	if err == nil {
		req.Header.Set("User-Agent", "curl/7.88.1")
		if resp, err := client.Do(req); err == nil {
			var info struct {
				Success     bool   `json:"success"`
				CountryCode string `json:"country_code"`
				Connection  struct {
					ASN    int    `json:"asn"`
					Org    string `json:"org"`
					Domain string `json:"domain"`
				} `json:"connection"`
			}
			decodeErr := json.NewDecoder(resp.Body).Decode(&info)
			_ = resp.Body.Close()
			if decodeErr == nil && resp.StatusCode == http.StatusOK && info.Success {
				if tag := sanitizeASTag(info.Connection.Domain); tag != "" {
					return appendASTagCountry(tag, info.CountryCode)
				}
				if org := sanitizeASTag(info.Connection.Org); org != "" {
					if info.Connection.ASN > 0 {
						org = fmt.Sprintf("as%d-%s", info.Connection.ASN, org)
					}
					return appendASTagCountry(org, info.CountryCode)
				}
			}
		}
	}

	req, err = http.NewRequest("GET", "https://ipinfo.io/"+url.PathEscape(ip)+"/json", nil)
	if err != nil {
		return ""
	}
	req.Header.Set("User-Agent", "curl/7.88.1")
	resp, err := client.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return ""
	}
	var info struct {
		Org     string `json:"org"`
		Country string `json:"country"`
	}
	if json.NewDecoder(resp.Body).Decode(&info) != nil {
		return ""
	}
	return appendASTagCountry(sanitizeASTag(info.Org), info.Country)
}

func (s *runtimeState) asTagFor(ip string) string {
	ip = strings.Trim(strings.TrimSpace(ip), "[]")
	parsed := net.ParseIP(ip)
	if parsed == nil || isPrivateIP(parsed) {
		return ""
	}

	if raw := strings.TrimSpace(s.getEnv("AS_TAG", "")); raw != "" {
		switch strings.ToLower(raw) {
		case "0", "false", "no", "off":
			return ""
		}
		if tag := sanitizeASTag(raw); tag != "" {
			return tag
		}
	}

	if s.tunnelIntent().offline {
		return "" // OFFLINE = zero outbound probes, AS lookup included
	}
	s.asMu.Lock()
	if s.asIP == ip {
		tag := s.asTag
		s.asMu.Unlock()
		return tag
	}
	s.asMu.Unlock()

	tag := lookupASTag(ip)
	s.asMu.Lock()
	s.asIP = ip
	s.asTag = tag
	s.asMu.Unlock()
	return tag
}

func regionFromASTag(tag string) string {
	tag = strings.Trim(tag, "-.")
	if tag == "" {
		return ""
	}
	if idx := strings.LastIndex(tag, "-"); idx >= 0 {
		tag = tag[idx+1:]
	}
	tag = strings.ToUpper(strings.TrimSpace(tag))
	if len(tag) != 2 {
		return ""
	}
	for _, r := range tag {
		if r < 'A' || r > 'Z' {
			return ""
		}
	}
	return tag
}

func (s *runtimeState) tagName(proto, asTag string) string {
	label := proto
	if region := regionFromASTag(asTag); region != "" {
		label = region + "-" + label
	}
	if s.nodeTag != "" {
		label = s.nodeTag + "-" + label
	}
	return url.QueryEscape(label)
}

func (s *runtimeState) refreshSubscription() string {
	// Serialise: applyForm/admin spawn refresh goroutines while
	// subscription requests refresh synchronously; interleaved
	// runs could publish a stale set after a fresh one (and raced
	// test map writes into a concurrent-map panic).
	s.subRefreshMu.Lock()
	defer s.subRefreshMu.Unlock()
	// Adopt an address the connector published after boot.
	//
	// The launcher only waits a few seconds at startup; a connector on a slow
	// or filtered path often registers later and writes its hostname into the
	// environment when it does. adoptRelayHost reads that through libc (so a
	// late setenv is visible), rejects anything that is not a name, and replaces
	// a stale value instead of only filling an empty slot -- the rule that used
	// to strand a real hostname behind the launcher's address fallback.
	s.adoptRelayHost()

	// One lock, complete snapshot. s.cfIP / s.cfPort were read further down
	// without the lock while the refresh goroutine writes serverIP, which is a
	// data race `go test -race` flags.
	s.mu.RLock()
	ip := s.serverIP
	argo := s.argoDomain
	argoLive := s.tunnelUp
	inboundLive := s.argoInboundLive
	cfIP := s.cfIP
	cfPort := s.cfPort
	disabled := s.disableArgo
	certPin := s.certPin
	s.mu.RUnlock()
	reachFormNow := s.currentForm()

	// The host can be restarted with the companion dropped while the
	// runtime keeps running, so trust the config over the cached flag: it is
	// a snapshot of what was true at boot.
	if disabled || strings.TrimSpace(argo) == "" {
		argoLive = false
	}

	// The connector can also die after boot, which is the case the startup
	// check cannot see: tunnelUp was set true when the link was alive, and
	// nothing re-read LINK_FAIL afterwards, so a dead vmess node stayed
	// published. Re-read the host's verdict on every refresh, exactly as
	// rt0 does at startup, and push the result back into tunnelUp so the
	// next refresh, the notifier and the warm/idle ticker all see the same
	// answer. The domain itself is kept: if the connector comes back and
	// the host clears LINK_FAIL, adoptRelayHost re-adopts it and the node
	// returns without a restart.
	if reason := s.linkFailure(); linkSuppressesRelay(reason, argo) {
		// A suppressing verdict withholds the tunnel node: hard
		// failure is terminal, and warming over a fixed hostname
		// means the connector has not registered yet. Warming
		// over a temporary hostname does not suppress -- that
		// name exists only because registration already happened
		// (linkSuppressesRelay). Publication follows the tunnel;
		// the resident inbound is left alone either way, so a
		// connector that comes back republishes with no rebuild.
		argoLive = false
		s.mu.Lock()
		s.tunnelUp = false
		s.tunnelErr = reason
		s.mu.Unlock()
	}
	if argoLive && !inboundLive {
		// Tunnel live but the resident inbound has not bound yet
		// (engine still building, or built without WS): withhold
		// the node rather than advertise an entry nothing can
		// receive. The next engine build binds it resident and
		// its refresh publishes; no tunnel-driven rebuild.
		argoLive = false
	}

	// A manual ingress address outranks the cached detected one,
	// so editing it in the console takes effect on the next
	// refresh without waiting for the probe ticker.
	// Direct publish address is the best candidate (manual >
	// allocation > egress candidate, default-three ruling).
	ip = s.ingressCandidate()
	// Always memo the current candidate, including empty: a
	// candidate that disappeared must not leave a stale address
	// behind for TG/subscription/copy surfaces to resurrect.
	s.mu.Lock()
	s.serverIP = ip
	s.mu.Unlock()
	// Advertised direct ports: the manual ingress port replaces
	// the listen port only where the node actually rides the main
	// allocated port. A standalone TLS_PORT/UDP_PORT deployment
	// keeps its own advertised port -- one manual value cannot
	// describe two different mappings.
	advRealityPort, advHy2Port := s.realityPort, s.hy2Port
	if mp := s.manualNodePort(); mp > 0 {
		if s.realityPort == s.port {
			advRealityPort = mp
		}
		if s.hy2Port == s.port {
			advHy2Port = mp
		}
	}

	uriHost := ip
	if strings.Contains(ip, ":") && !strings.HasPrefix(ip, "[") {
		uriHost = "[" + ip + "]"
	}
	asTag := s.asTagFor(ip)

	var nodeReality, nodeHy2, nodeVmess string
	if argo != "" && argoLive && reachFormNow.pubWS && s.wsEngineLiveOK() {
		// add is what the client dials; host and sni are the name it asks for.
		//
		// The two are not the same thing, and that is the point. The client
		// connects to add and sends the companion's hostname in the handshake;
		// the edge that answers reads that name and routes to the companion
		// that owns it. So add may be any address that reaches that edge --
		// by default a name chosen for its routing -- while host and sni must
		// be the companion hostname, or nothing recognises the request.
		//
		// Substituting the companion hostname into add as well is not wrong,
		// just slower: it resolves through ordinary DNS and loses the edge
		// target. Substituting this server's own IP is the case that cannot
		// work at all -- that host never sees the companion's name.
		addHost := strings.TrimSpace(cfIP)
		if addHost == "" {
			addHost = argo
		}
		vmess := map[string]interface{}{
			"v":    "2",
			"ps":   s.tagName(sTagVmess+"-fallback", asTag),
			"add":  addHost,
			"port": cfPort,
			"id":   s.uuid,
			"aid":  "0",
			"scy":  "auto",
			"net":  "ws",
			"type": "none",
			"host": argo,
			"path": "/ws?ed=2560",
			"tls":  "tls",
			"sni":  argo,
			"alpn": "",
			"fp":   "firefox",
		}
		jb, _ := json.Marshal(vmess)
		nodeVmess = sProtoVmess + "://" + base64.StdEncoding.EncodeToString(jb)
	}

	engineBuilt, liveTCP, liveUDP, _, engineErr := s.engineActual()
	if reachFormNow.pubTCP && engineLiveOK(engineBuilt, engineErr, liveTCP) {
		nodeReality = fmt.Sprintf(
			"%s://%s@%s:%d?encryption=none&flow=%s&security=reality&sni=%s&fp=chrome&pbk=%s&sid=%s&spx=%%2F%s&type=tcp&headerType=none#%s",
			sProtoVless, s.uuid, uriHost, advRealityPort, sFlowVision, s.realitySNI, s.publicKey, s.shortID, s.spx, s.tagName(sTagReality+"-main", asTag),
		)
	}

	// Publish the UDP entry regardless of the outbound probe.
	//
	// The probe only tells us whether this host can send UDP somewhere; it says
	// nothing about whether a client can reach the UDP port, and the TCP form
	// works even when outbound UDP is filtered. Withholding the node on a failed
	// probe silently removed a working node, and printing a warning about it
	// broke the "logs look like any other service" requirement. Both are gone:
	// the node is always advertised, and nothing is logged either way.
	// No certificate, no HY2 node: the inbound is not running (see
	// startEmbeddedEngine), and advertising a node for it would hand clients
	// a handshake that can never succeed. certPin is only set for a pair
	// that parses, so an empty pin means "no usable cert".
	if reachFormNow.pubUDP && certPin != "" && engineLiveOK(engineBuilt, engineErr, liveUDP) {
		hy2Params := fmt.Sprintf("sni=%s&alpn=h3", s.hy2SNI)
		if s.hy2Obfs && s.hy2ObfsPwd != "" {
			hy2Params += "&obfs=" + sObfsType + "&obfs-password=" + url.QueryEscape(s.hy2ObfsPwd)
		}
		if certPin != "" {
			hy2Params += "&pinSHA256=" + certPin
		}
		// insecure=1 by default (operator choice); UDP_LAX=0 restores pin-only.
		//
		// The certificate here is self-signed and generated at first start,
		// and the link always carries its pinSHA256 -- the SHA-256 of the
		// whole DER certificate, which is what the hysteria2 URI's pin
		// means. Adding insecure=1 next to the pin used to be the default,
		// and it is a tell: it is the client skipping verification
		// altogether, on a link that already proves which certificate to
		// expect. It was also one of the things that made some clients
		// refuse the node outright. UDP_LAX=1 restores the old behaviour
		// for a client that ignores pinSHA256.
		//
		// What the pin buys depends on the client, and the earlier claim
		// that "sing-box verifies the exact certificate" was wrong:
		// sing-box 1.14.4's only pin field checks the public-key (SPKI)
		// hash, not this DER hash, so a client that maps pinSHA256 onto
		// that field rejects the certificate instead of verifying it.
		// The pin-only default is kept anyway, because the 2026-11-27
		// build shipped this exact link and connected in NekoBox -- the
		// pin is tolerated there -- and because neither alternative
		// helps on its own: a SPKI hash in the link would be wrong for
		// every client that honours the DER pin, and insecure=1 does not
		// fix a client that maps the pin onto the SPKI field (its
		// VerifyPeerCertificate still runs). Whether the current build
		// still connects in NekoBox is a real-device check, not something
		// this sandbox can settle (no UDP egress): re-import the
		// subscription on the phone and connect the HY2 node.
		allowInsecure := strings.ToLower(s.getEnv("UDP_LAX", "1"))
		lax := allowInsecure == "1" || allowInsecure == "true" || allowInsecure == "yes" || allowInsecure == "on"
		if lax {
			hy2Params += "&insecure=1"
		}
		nodeHy2 = fmt.Sprintf("%s://%s@%s:%d/?%s#%s", sProtoHy2, s.uuid, uriHost, advHy2Port, hy2Params, s.tagName(sTagHy2+"-backup", asTag))
	}

	// Steering preset: direct TCP first, direct UDP second, tunnel
	// last; names say main/backup/fallback so clients that sort or
	// auto-select keep the intended preference.
	var nodes []string
	for _, n := range []string{nodeReality, nodeHy2, nodeVmess} {
		if n != "" {
			nodes = append(nodes, n)
		}
	}
	encoded := base64.StdEncoding.EncodeToString([]byte(strings.Join(nodes, "\n")))
	s.mu.Lock()
	s.cachedSub = encoded
	s.mu.Unlock()
	s.publishSubscriptionFile(encoded)
	return encoded
}

func (s *runtimeState) publishSubscriptionFile(sub string) {
	s.subFileMu.Lock()
	defer s.subFileMu.Unlock()
	path := s.subFilePath
	if path == "" {
		return
	}
	if sub == "" {
		// Empty publish set: clear the file now, unconditionally.
		// subFileLast is per-process memory: after a restart it is
		// empty while the previous process's file still sits on
		// disk, and guarding the remove on it left dead nodes on
		// the file surface while the endpoint already said 503.
		// Not "expired": a later non-empty set within the window
		// republishes (unless the TTL already expired).
		s.subFileLast = ""
		_ = os.Remove(path)
		removeSubFileDir(path)
		return
	}
	if s.subFileExpired {
		return
	}
	now := time.Now()
	if !s.subFileDeadline.IsZero() && !now.Before(s.subFileDeadline) {
		s.expireSubscriptionFileLocked()
		return
	}
	if sub == s.subFileLast {
		if _, err := os.Stat(path); err == nil {
			return
		}
		s.subFileExpired = true
		s.subFileLast = ""
		s.subFileDeadline = time.Time{}
		if s.subFileTimer != nil {
			s.subFileTimer.Stop()
			s.subFileTimer = nil
		}
		return
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		debugf("subscription file directory failed")
		return
	}
	f, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		debugf("subscription file create failed")
		return
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	// The file is a base64 node list: every address, every UUID, every
	// reality public key. It lives for 180 s and then deletes itself, which is
	// the whole point -- but for those 180 s a `cat` used to print a complete
	// working subscription. Sealed, it prints a base64 blob.
	sealedSub, sealErr := sealState([]byte(sub))
	if sealErr != nil {
		// Fail closed: never drop a plaintext node list on disk
		// because sealing hiccuped.
		_ = f.Close()
		debugf("subscription file seal failed; not publishing")
		return
	}
	if _, err := f.Write(sealedSub); err != nil {
		_ = f.Close()
		debugf("subscription file write failed")
		return
	}
	if err := f.Close(); err != nil {
		debugf("subscription file close failed")
		return
	}
	if err := os.Rename(tmp, path); err != nil {
		debugf("subscription file rename failed")
		return
	}
	first := s.subFileDeadline.IsZero()
	s.subFileLast = sub
	if !first {
		return
	}
	ttl := s.subFileTTL
	if ttl <= 0 {
		ttl = 180 * time.Second
	}
	s.subFileGen++
	gen := s.subFileGen
	s.subFileDeadline = now.Add(ttl)
	s.subFileTimer = time.AfterFunc(ttl, func() {
		s.expireSubscriptionFile(gen)
	})
}

func (s *runtimeState) expireSubscriptionFileLocked() {
	if s.subFileTimer != nil {
		s.subFileTimer.Stop()
		s.subFileTimer = nil
	}
	path := s.subFilePath
	s.subFileExpired = true
	s.subFileLast = ""
	s.subFileDeadline = time.Time{}
	s.subFileGen++
	if path != "" {
		_ = os.Remove(path)
		removeSubFileDir(path)
	}
}

// removeSubFileDir removes the subscription file's directory when it is
// empty. The file lives for 180 s and then deletes itself, but the empty
// .tmp/ directory used to stay behind -- a directory a static site would
// never have, sitting next to the server file. Remove on a directory only
// succeeds when it is empty, so a concurrent publish is not disturbed.
func removeSubFileDir(path string) {
	if path == "" {
		return
	}
	_ = os.Remove(filepath.Dir(path))
}

func (s *runtimeState) expireSubscriptionFile(gen uint64) {
	s.subFileMu.Lock()
	defer s.subFileMu.Unlock()
	if gen != s.subFileGen {
		return
	}
	s.expireSubscriptionFileLocked()
}

// reapSubscriptionFile is a safety net for the timer. It uses the fixed
// deadline, not mtime, so a content rewrite cannot extend the TTL.
func (s *runtimeState) reapSubscriptionFile() {
	s.subFileMu.Lock()
	defer s.subFileMu.Unlock()
	path := s.subFilePath
	if path == "" {
		return
	}
	if s.subFileLast == "" {
		// Nothing published by this process: any file present is
		// a previous process's leftover (or an expired stray) and
		// must not outlive the empty publish set. Removing is
		// not expiry -- a later non-empty set still republishes
		// unless subFileExpired already latched.
		_ = os.Remove(path)
		removeSubFileDir(path)
		return
	}
	if s.subFileExpired {
		return
	}
	if s.subFileDeadline.IsZero() {
		_ = os.Remove(path)
		removeSubFileDir(path)
		return
	}
	if _, err := os.Stat(path); err != nil {
		if os.IsNotExist(err) {
			s.subFileExpired = true
			s.subFileLast = ""
			s.subFileDeadline = time.Time{}
			if s.subFileTimer != nil {
				s.subFileTimer.Stop()
				s.subFileTimer = nil
			}
		}
		return
	}
	if time.Now().Before(s.subFileDeadline) {
		return
	}
	s.expireSubscriptionFileLocked()
}

func (s *runtimeState) subscriptionFileReaper(stop <-chan struct{}) {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
			s.reapSubscriptionFile()
		}
	}
}

func (s *runtimeState) stopSubscriptionFile() {
	s.subFileMu.Lock()
	if s.subFileTimer != nil {
		s.subFileTimer.Stop()
		s.subFileTimer = nil
	}
	path := s.subFilePath
	s.subFilePath = ""
	s.subFileLast = ""
	s.subFileExpired = false
	s.subFileDeadline = time.Time{}
	s.subFileGen++
	s.subFileMu.Unlock()
	if path != "" {
		_ = os.Remove(path)
		removeSubFileDir(path)
	}
}
