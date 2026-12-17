package main

import (
	"net"
	"strings"
)

// ============================================================================
// Link state: the relay hostname and nothing else
// ============================================================================
//
// One name, one meaning. PUBLIC_HOST (alias ARGO_DOMAIN) is the *name a relayed
// client puts in its handshake*, and it is never the address a direct client
// dials: the far end routes by the name, and no edge owns this server's
// address. The address question is answered by detectPublicIP and by nothing
// else.
//
// Keeping those two apart is what the old wiring got wrong. When the connector
// had not answered at startup, the launcher fell back to the panel allocation
// and wrote the server's own address into the hostname slot. The runtime then
// advertised a vmess entry whose SNI was an IP -- an entry that cannot work --
// and, worse, its "only fill an empty slot" adoption rule meant the real
// hostname was ignored when it finally arrived.

// normalizeRelayHost returns a usable relay hostname, or "".
//
// An IP literal is rejected on purpose. It is either a stale value from an old
// launcher or a mistaken override, and either way publishing it produces a
// relayed entry that fails during TLS. Failing closed here means such a
// deployment advertises its direct entries -- correct and usable -- instead of a
// node that only looks healthy.
func normalizeRelayHost(raw string) string {
	v := strings.TrimSpace(raw)
	if v == "" {
		return ""
	}
	if i := strings.Index(v, "://"); i >= 0 {
		v = strings.TrimSpace(v[i+3:])
	}
	if i := strings.IndexAny(v, "/?#"); i >= 0 {
		v = strings.TrimSpace(v[:i])
	}
	v = strings.ToLower(strings.TrimRight(v, "."))
	if v == "" || len(v) > 253 {
		return ""
	}
	if strings.ContainsAny(v, " \t\r\n\\@,;:") {
		return ""
	}
	if net.ParseIP(strings.Trim(v, "[]")) != nil {
		return ""
	}
	if strings.EqualFold(v, "localhost") {
		return ""
	}
	// Label syntax, not just "no spaces": a wildcard, an empty
	// label (a..b), an underscore or a leading/trailing hyphen
	// is not a name a client can put in SNI/Host, and publishing
	// it produces the same healthy-looking dead entry as an IP.
	// Punycode labels pass; a raw unicode name does not (the
	// console save rejects it with the format message instead of
	// silently publishing an unusable spelling).
	// All-numeric labels are an address shape, not a name
	// (999.999.999.999, a bare 123): ParseIP rejects the
	// out-of-range form but publishing it is the same dead
	// entry. The classic launchers reject these too.
	allNumeric := true
	for _, label := range strings.Split(v, ".") {
		if label == "" || len(label) > 63 ||
			label[0] == '-' || label[len(label)-1] == '-' {
			return ""
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if c >= '0' && c <= '9' {
				continue
			}
			allNumeric = false
			if c >= 'a' && c <= 'z' || c == '-' {
				continue
			}
			return ""
		}
	}
	if allNumeric {
		return ""
	}
	return v
}

// tempRelayHostValue reports whether a raw configured/environ
// value names a temporary quick-tunnel hostname after the same
// normalisation relayHost applies. isTempRelayHost alone only
// suffix-matches the raw spelling, so a scheme/path, trailing
// dots or upper case (https://old.trycloudflare.com/,
// old.trycloudflare.com..) slipped past every temp check while
// normalizeRelayHost still turned it into the dead temp name
// (hunt9 team02 P2-2). Every temp judgement on a raw value
// goes through here; isTempRelayHost stays for values that
// are already normalised hostnames.
func tempRelayHostValue(raw string) bool {
	host := normalizeRelayHost(raw)
	return host != "" && isTempRelayHost(host)
}

// relayHostCandidate judges one raw hostname value from one
// source. live marks the live environ (libc): the connector
// publishes its temporary hostname there in canonical form
// (lowercase, no scheme, no trailing dot), and that publish
// is the registration evidence warming relies on. A temp
// name in any other shape is not that publish:
//
//   - a non-canonical spelling (scheme/path/case/trailing
//     dots) is operator/panel residue from a previous run,
//     never the running connector's output;
//   - a temp name from a non-live source (boot snapshot,
//     sealed settings, profile, compiled defaults) is
//     configuration, and a temporary hostname is never
//     configuration -- after clearPublished envUnsets the
//     residue, the snapshot copy used to resurrect it under
//     warming and publish a dead entrance (hunt9 team02
//     P2-1).
//
// Fixed hostnames pass from every source, normalised.
func relayHostCandidate(raw string, live bool) string {
	host := normalizeRelayHost(raw)
	if host == "" {
		return ""
	}
	if isTempRelayHost(host) && (!live || strings.TrimSpace(raw) != host) {
		return ""
	}
	return host
}

// relayHost reads the configured relay hostname.
//
// Both spellings are checked separately rather than through the alias chain:
// a launcher that wrote a wrong PUBLIC_HOST would otherwise shadow a correct
// ARGO_DOMAIN, because lookups return the first non-empty name. Trying each
// spelling lets the valid one win.
//
// Each name is read from libc first. A launcher publishes the connector's
// hostname with setenv after this module is already mapped, and the Go
// runtime's copy of the environment is taken at dlopen -- so the plain getEnv
// path would return whatever was there at startup and ignore the fresh value.
// setenv replaces the entry in place, which is the view getenv(3) has.
func (s *runtimeState) relayHost() string {
	// A console-saved fixed hostname wins over the temporary one
	// still sitting in the environ until the connector republishes
	// -- but only as a token+host pair. Host-only (panel env
	// PUBLIC_HOST with no token, console merely toggled the
	// relay) means the connector runs quick and the environ
	// temporary hostname is the live one; the unpaired fixed
	// name was never registered and must not shadow it.
	r := s.reach()
	r.mu.Lock()
	fellBack := r.fixedFallback
	r.mu.Unlock()
	if !fellBack && s.relayConsoleOwned() &&
		strings.TrimSpace(s.configuredRelayValue("TUNNEL_SECRET")) != "" {
		// Configured values are not a live publish: a temp
		// name here (any spelling) is residue and must not
		// shadow the live quick hostname in the environ.
		if host := relayHostCandidate(s.configuredRelayValue("PUBLIC_HOST"), false); host != "" {
			return host
		}
	}
	for _, key := range []string{"PUBLIC_HOST", "ARGO_DOMAIN"} {
		if v, ok := envFromLibc(key); ok {
			// Same fellBack guard as the snapshot branch
			// below: after fixed registration failed this
			// run, a fixed name still sitting in the live
			// environ (uncleared alias, republish race) is
			// the dead pair, not the live host -- only the
			// quick temporary name may win, otherwise it
			// shadows the live temp name under the other
			// spelling and republishes the dead entrance.
			if host := relayHostCandidate(v, true); host != "" &&
				!(fellBack && !isTempRelayHost(host)) {
				return host
			}
		}
		// libc held nothing usable: fall through to the snapshot, the sealed
		// profile and the compiled defaults. A temp name the
		// boot snapshot captured from the live environ is the
		// connector's publish when no clear has since removed
		// it: scrubEnv wipes the libc block right after the
		// snapshot, so the classic/selftest shape (hostname
		// published before boot) only survives in the snapshot
		// (CI selftest tunnel_up absent). Once clearPublished
		// envUnsets the residue, envClearedHas marks it and
		// the snapshot copy must not resurrect it (team02
		// P2-1). Settings/profile/default temp names were
		// never in the snapshot and stay residue.
		snapLive := s.environSnapshotHas(key) && !envClearedHas(key)
		if host := relayHostCandidate(s.getEnv(key, ""), snapLive); host != "" {
			if fellBack && !isTempRelayHost(host) {
				continue
			}
			return host
		}
	}
	return ""
}

// republishConfiguredFixedHost mirrors a configured fixed
// token+host pair back into the live environ in canonical
// form when the environ copy is missing or non-canonical.
//
// The thin manager's clearPublishedHostLocked (net_plugin.go,
// outside this fix's file scope) compares the configured
// value to the published hostname as raw strings, so a panel
// fixed hostname spelled Fixed.Example.COM,
// https://fixed.example.com/ or fixed.example.com. is
// envUnset on the first off/restart; cf_start then sees a
// token with no domain and refuses, and every watchdog
// restart repeats the same death (hunt9 team02 P2-3). The
// core still knows the configured pair (snapshot/settings),
// so republishing it here lets the next start -- manual or
// watchdog -- see both halves; the manager's next clear
// has no published host left to mis-compare and keeps it.
//
// Pair-only on purpose: a host-only fixed name must never
// overwrite the live quick hostname in the environ, and a
// configured temp name (any spelling) is residue, not a
// pair half. No-op when the environ already carries the
// canonical pair.
//
// It also clears non-canonical temp spellings out of the
// environ itself: the manager/launcher residue clears only
// suffix-match the raw value, so a variant spelling stayed
// for cf_start to read as a fixed domain. A canonical temp
// name is the live publish and is never touched here.
func (s *runtimeState) republishConfiguredFixedHost() {
	r := s.reach()
	r.mu.Lock()
	fellBack := r.fixedFallback
	r.mu.Unlock()
	if fellBack {
		return // dead pair must not resurrect behind the quick fallback
	}
	for _, key := range []string{"PUBLIC_HOST", "ARGO_DOMAIN"} {
		if v := environValueOf(key); v != "" &&
			tempRelayHostValue(v) && v != normalizeRelayHost(v) {
			_ = envUnset(key)
		}
	}
	secret := strings.TrimSpace(s.configuredRelayValue("TUNNEL_SECRET"))
	if secret == "" {
		return
	}
	host := relayHostCandidate(s.configuredRelayValue("PUBLIC_HOST"), false)
	if host == "" {
		return
	}
	if environValueOf("PUBLIC_HOST") == host &&
		environValueOf("TUNNEL_SECRET") == secret {
		return
	}
	publishRelayEnv(map[string]string{
		"TUNNEL_SECRET": secret,
		"PUBLIC_HOST":   host,
	})
}

// linkFailure 是宿主报告连接器缺失的原因。
//
// 像 relayHost 一样先读 libc 再回退到 getEnv。LINK_FAIL 是启动器与核心
// 之间的运行时信号量，不是用户配置：启动器在隧道 warming 之后写 stopped
// （Python os.environ / Node process.env，都是 libc setenv），而 Go 的
// os.Getenv 是 dlopen 时冻结的快照，看不到这次迟写。旧读法（只走 getEnv，
// 快照优先）下，启动时快照里的 warming 会永远挡住守护后来写的 stopped，
// 核心就一直公布一个死节点；只有启动时未设 LINK_FAIL（隧道曾正常起来）
// 时，守护的写入才可见。
//
// 只改这一处，不动全局 readEnv：readEnv 既定的优先级（os.Getenv >
// envOverrides > libc）是用户配置的读取顺序，NEW-1 已确认；LINK_FAIL
// 不走那条路——它没有别名、没有编译默认值、从不进 .c7，只在启动器和
// 核心之间传一个实时状态，所以 libc 优先在这里是正确的，relayHost
// 已是先例（PUBLIC_HOST 也是启动器迟写的运行时值）。
//
// 清除语义（fix5）：classic 启动器在固定域名注册成功后
// 清除 LINK_FAIL（pop/delete 缺席，或写空 present-empty，
// 两口径都认），thin 管理器用 envUnset 清除。只要启动快照
// 里这份值来自 environ，libc 无可用值就必须读作已清除，
// 绝不回退快照——快照里的 warming 曾因此永压固定域名
// 节点，restart 环也救不回来。快照并非来自 environ 的值
// （手工注入/密封配置）不是被清掉的那份拷贝，保留回退。
func (s *runtimeState) linkFailure() string {
	v, usable, _ := envFromLibcPresent("LINK_FAIL")
	if usable {
		return strings.ToLower(strings.TrimSpace(v))
	}
	if s.environSnapshotHas("LINK_FAIL") {
		return "" // 缺席/写空即清除，不回退快照
	}
	return strings.ToLower(strings.TrimSpace(s.getEnv("LINK_FAIL", "")))
}

// hardLinkFailure 判断这个原因是否意味着确实没有连接器在跑。
//
// warming 刻意不在此列：连接器已经起来，只是地址还没送到，下一次刷新可能就有了。
// 其余的都意味着当前没有连接器在跑——模块被拒（refused 由 watchdog 长退避重试，
// 但重试成功前照样压制公布）、没下载到、映射不了、起不来、已经死了，
// 或者被关掉（off：部署禁用隧道，或低内存档跳过隧道模块），或者宿主
// 根本跑不了这个模块（arch 架构不对、libc 版本不够、noexec 挂载）。
// off/arch/libc/noexec 必须在列：
// 密封配置里带着固定域名时，启动器跳过隧道只写 LINK_FAIL=off，核心若不认，
// 就会公布一个连接器根本不存在的 vmess 节点。
// nodomain/notoken/nopair 同理（I4）：固定模式凭据对不全时连接器
// 配置拒绝、根本没起，notoken 形态配置里恰好带着固定域名，
// 不在表内就会把死节点公布出去。它们同时进 hardConnectorFailure
// 与 watchdog 已知词表：watchdog 不重试注定被拒的启动（配置不改
// 重试必再拒），手动保存/应用的 heal-restart 仍可信号（操作员
// 修好凭据对后 LINK_FAIL 还是旧词，手动 press 是救活路）。
// 固定隧道的部署无论如何都会在配置里带着域名，所以少了这个判断，核心就会公布一个
// 连接器根本不存在的隧道节点：看起来健康，实际一个字节也带不动。
func hardLinkFailure(reason string) bool {
	switch reason {
	case "refused", "download", "load", "start", "cpu", "stopped", "off",
		"arch", "libc", "noexec", "manifest",
		"nodomain", "notoken", "nopair":
		return true
	}
	return false
}

// linkSuppressesRelay is the one publish verdict for a LINK_FAIL
// reason against the hostname that would be advertised.
//
// Hard failures always suppress: no connector is running, whatever
// name is configured. "warming" splits on the name itself. A fixed
// hostname is operator configuration that exists before the
// connector registers, so warming means it is not live yet and
// publishing it advertises a dead node. A temporary
// *.trycloudflare.com hostname is the opposite evidence: the name
// is assigned by the quick-tunnel registration itself, so knowing
// it at all means the connector already registered -- the warming
// verdict is merely the launcher not having confirmed/cleared it
// yet, and suppressing on it withholds a live node. Empty and
// unknown reasons keep the legacy reading: no verdict, no
// suppression.
func linkSuppressesRelay(reason, domain string) bool {
	if hardLinkFailure(reason) {
		return true
	}
	if reason == "warming" {
		return !tempRelayHostValue(domain)
	}
	return false
}

// adoptRelayHost takes a hostname that arrived after boot.
//
// The connector can register later than the launcher's startup wait; when it
// does, it writes its address into the environment, and the next subscription
// refresh calls this. A value that changes is adopted even when an older one is
// already held -- see the header comment for why the old "empty slot only" rule
// was a bug.
//
// Must be called with s.mu not held: getEnv takes the read lock itself.
func (s *runtimeState) adoptRelayHost() {
	s.mu.RLock()
	disabled := s.disableArgo
	gen := s.linkGen
	hook := s.adoptHook
	s.mu.RUnlock()
	if disabled && !s.currentForm().wantConnector {
		return
	}
	// Heal a mis-cleared non-canonical fixed pair back into
	// the environ before judging the link, so the next
	// connector start sees both halves (see
	// republishConfiguredFixedHost).
	s.republishConfiguredFixedHost()
	host := s.relayHost()
	// 宿主已经说了连接器没在跑（hard），或还没跑起来（warming：
	// 固定域名先到、连接器未确认）。这时候环境里的域名要么是
	// 运维填的固定域名，要么是个过时的值，公布出去就是在造一
	// 个死节点——warming 期间公布固定域名正是“假上线”。
	// 例外是临时域名：*.trycloudflare.com 是注册成功才分配的
	// 名字，已知即已注册，warming 只是启动器还没确认/清除，
	// 不能一刀切压掉一个活节点（linkSuppressesRelay）。
	// 环境里没有新名字时，已持有的域名同样参与判定：固定
	// 域名 warming 要压，临时域名 warming 要恢复公布。
	s.mu.RLock()
	held := s.argoDomain
	s.mu.RUnlock()
	if hook != nil {
		hook()
	}
	effective := host
	if effective == "" {
		effective = held
	}
	if reason := s.linkFailure(); linkSuppressesRelay(reason, effective) {
		// cf_host residue after a self-death must not keep the
		// link marked up for any reader that only checks
		// tunnelUp (refreshSubscription also clears it, but
		// adopt is called from more than one path). The domain
		// itself is kept: a connector that comes back with the
		// same name re-adopts below without a restart.
		s.mu.Lock()
		if gen == s.linkGen && s.tunnelUp {
			s.tunnelUp = false
			s.tunnelErr = reason
		}
		s.mu.Unlock()
		return
	}
	if host == "" {
		// No fresh name in the environment, but a held temporary
		// hostname under warming is itself registration evidence
		// (see above): restore the up flag an earlier one-size
		// suppression cleared, instead of waiting for a name
		// change that will never come.
		if s.linkFailure() == "warming" && tempRelayHostValue(held) {
			s.mu.Lock()
			if gen == s.linkGen {
				s.tunnelUp = true
				s.tunnelHost = held
				s.tunnelErr = ""
			}
			s.mu.Unlock()
		}
		return
	}
	changed := false
	s.mu.Lock()
	if gen != s.linkGen {
		// A clear/off transition landed while this snapshot was
		// being read; it is authoritative and this stale host
		// must not be written back over it. The refresh that
		// transition spawned re-reads the current state.
		s.mu.Unlock()
		return
	}
	if s.argoDomain != host {
		changed = true
		s.argoDomain = host
		s.tunnelHost = host
		s.tunnelUp = true
		s.tunnelErr = ""
		if s.tunnelMode == "" {
			s.tunnelMode = "quick"
		}
	}
	// The link can come back without the domain changing: refreshSubscription
	// clears tunnelUp when the host reports a hard failure, and if the host
	// later clears LINK_FAIL nothing here used to set it again -- the
	// domain-unchanged branch above never ran. A valid host that
	// survived the suppression verdict above (no verdict, an
	// unknown one, or warming over a temporary hostname that
	// registration itself assigned) means the link is up, so
	// restore the flag either way.
	if !s.tunnelUp {
		changed = true
		s.tunnelUp = true
		s.tunnelHost = host
		s.tunnelErr = ""
	}
	s.mu.Unlock()
	if changed {
		// Tunnel registered late (or recovered): the published
		// snapshot changed, so the gate resends the complete
		// card. Hash dedup makes a no-change adoption silent.
		go s.reportNotifySnapshot("relay-adopted")
	}
	if changed {
		// A new hostname is a new card: wake the TG watcher
		// instead of waiting out a permanent/retry_after
		// sleep earned by the old card.
		s.wakeTelegramNotify()
	}
}
