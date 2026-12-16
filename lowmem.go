package main

// 128 MB 专用档（low-memory profile）。
//
// 这个文件只做一件事：把“这台机器只有 128 MB”翻译成一组具体的运行时参数。
// 原来的自适应逻辑（tuneRuntime 里的分段表）是为 256 MB 及以上的面板写的，
// 128 MB 那一档只是把堆比例压到 0.45、连接上限压到 64，仍然按“堆是主体”
// 来分配。128 MB 上不是这样：解压后的核心镜像（约 24 MB，匿名 memfd 页）、
// 启动器解释器、QUIC 的每连接缓冲都在 GOMEMLIMIT 之外，先吃掉将近一半。
//
// 所以 128 MB 档单独有一套数值，并且额外把“堆外”的开销一起压下来：
//
//	                   旧 128 MB 档        128 MB 专用档
//	堆比例             0.45 (57.6 MB)      0.34 (43.5 MB)
//	GOGC               100                 50
//	连接上限           64                  48
//	GOMAXPROCS         2                   2（封顶）
//	relay 缓冲         32 KiB              16 KiB
//	请求头上限         32 KiB              16 KiB
//	坏体排空上限       1 MiB               256 KiB
//
// 数值是存活与速度的折中，不是一味压小：连接 24 时浏览器几十条并行
// 连接就打满、GOGC 30 让 GC 周期数约为默认的 3 倍、8 KiB 请求头会
// 误伤带大 Cookie 的请求。48 连接 / GOGC 50 / 16 KiB 头的内存代价
// （每连接多几 KiB 缓冲）远小于它们换回的可用性，堆比例则不动——
// 那是真正决定会不会被 OOM kill 的一项。
//
// 触发方式（先到先得，显式值压过 cgroup 自动判断）：
//
//	环境 LOW_MEM=1/0        面板变量，最高优先
//	环境 RESOURCE_TIER      strict=128 档，roomy=关低内存档，auto=自动
//	控制台 LOW_MEM=1/0      密封 settings 里保存的值（重启生效）
//	控制台 RESOURCE_TIER    同上，strict/roomy
//	memory.max <= 160MB     自动打开
//
// 控制台那两项必须在这里读：tuneRuntime 是引擎第一段代码，跑在
// settings 加载（loadProfileAndEnvFile）之前，thin 启动器又不读
// 密封 settings（它只是游戏服，不碰机密配置），所以旧实现里
// 控制台设 LOW_MEM 在 thin 形态双向都不生效——大机器设 1 不开、
// 小机器设 0 关不掉（cgroup 自动档照开）。这里在定档前直读一次
// 密封 settings（与 loadProfile 同一文件、同一解封、损坏回退
// .bak），双向都认。决定来自控制台/RESOURCE_TIER 时把结果写回
// environ 的 LOW_MEM：隧道模块是另一个运行时，只认 environ 里的
// LOW_MEM（且它在 scrub 白名单内），不写回它就按 cgroup 自己
// 判断，合影 RESOURCE_TIER=strict/roomy 在隧道侧等于没设。
// cgroup 自动档不写回：自动就是自动，写成显式 1 会让控制台把
// 它误读成操作员的选择并在下次保存时钉死。
//
// 同一次直读顺带把控制台的隧道决定回放到 environ（见
// applyBootSettingsReplay）：TUNNEL_MODE 墓碑、relay 三项与
// CDN_PROTOCOL 传输方式。
// 放在这里是因为这是 scrub/snapshot 之前唯一能改 environ 的
// 时机；面板环境里的旧值若留到 snapshot，getEnv 的环境优先
// 顺序会让它压过 settings，控制台的决定重启后“复活”成旧值。
//
// 160 MB 是上界而不是 128 MB：面板常见写法是 128M，但 cgroup 报出来的
// 数值有时带一点余量（例如 134217728 之外再加 8 MB 的预留），卡在
// 128 MB 整会漏掉这些机器。

import (
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
)

// execEnvironLookup reads one name from the kernel's exec-time
// environ block. A panel variable is there; a value a launcher
// setenv'd after exec (its LOW_MEM pre-write, or its 1/0
// normalisation of a panel spelling) is not -- it exists only in
// the live libc block. readable=false means the block could not
// be read at all, which is NOT evidence of absence: callers that
// distinguish panel variables from launcher publishes must fail
// closed (panel-managed) on it.
func execEnvironLookup(key string) (value string, readable bool) {
	raw, err := os.ReadFile("/proc/self/environ")
	if err != nil {
		return "", false
	}
	for _, entry := range strings.Split(string(raw), "\x00") {
		k, v, found := strings.Cut(entry, "=")
		if found && k == key {
			return strings.TrimSpace(v), true
		}
	}
	return "", true
}

// launcherPublishedLowMemEvidence reports whether the live
// LOW_MEM value is a launcher's pre-write rather than a panel
// variable. Strong evidence is required, all three legs:
//
//   - the exec-time block is readable AND carries no non-empty
//     LOW_MEM (an empty panel value is "auto", the same as
//     absent; any other spelling -- true/off/128/garbage -- is a
//     panel decision the launcher merely normalised to 1/0, and
//     normalising it must not unlock the console field or let a
//     console value override the panel);
//   - the live value is the canonical 1/0 a launcher publishes;
//   - it equals the decision derived without it
//     (tier/settings/cgroup), so a stray setenv that disagrees
//     with every other layer stays an explicit operator value.
//
// Only-RESOURCE_TIER=strict is the canonical true case: no
// exec LOW_MEM, live 1, derived true. Panel LOW_MEM=true with a
// console/tier/cgroup decision that also derives true is the
// canonical false case the old "absent or different" test got
// wrong.
func launcherPublishedLowMemEvidence(execVal string, execReadable bool, liveVal string, derived bool) bool {
	if !execReadable || strings.TrimSpace(execVal) != "" {
		return false
	}
	if liveVal != "1" && liveVal != "0" {
		return false
	}
	return (liveVal == "1") == derived
}

func launcherPublishedLowMem(execVal, liveVal string, derived bool) bool {
	return launcherPublishedLowMemEvidence(execVal, true, liveVal, derived)
}

// lowMemSource names the layer that decided the boot profile.
// The console (admin.go, A group) and the gallery warm-up
// (gallery.go, C group) consume it through lowMemBootDecision /
// lowMemDisplayValue / lowMemWarmupAllowed instead of
// re-deriving provenance from the live environ, where a
// launcher/core publish is indistinguishable from a panel
// variable by value alone.
type lowMemSource string

const (
	lowMemSourcePanel        lowMemSource = "panel"         // exec LOW_MEM, parseable
	lowMemSourcePanelGarbage lowMemSource = "panel-garbage" // exec LOW_MEM, unparseable: blocks lower layers, cgroup decides
	lowMemSourcePanelTier    lowMemSource = "panel-tier"    // exec RESOURCE_TIER strict/roomy
	lowMemSourceConsole      lowMemSource = "console"       // settings LOW_MEM
	lowMemSourceConsoleTier  lowMemSource = "console-tier"  // settings RESOURCE_TIER
	lowMemSourceCgroup       lowMemSource = "cgroup"        // automatic
)

// Boot decision record, written once by lowMemWanted (the
// tuneRuntime call) and read by the console/gallery interfaces
// below. lowMemDecidedAtomic is the happens-before edge for
// goroutines that start before tuneRuntime (gallery init):
// lowMemMode itself is a plain bool assigned by tuneRuntime
// after lowMemWanted returns, so early readers must use
// lowMemModeReady, not lowMemMode.
var (
	lowMemBootOn         bool
	lowMemBootExplicit   bool
	lowMemBootSource     lowMemSource
	lowMemBootPanelValue string // canonical 1/0 for panel source, else ""
	lowMemDecidedAtomic  atomic.Bool
	lowMemOnAtomic       atomic.Bool
)

func recordLowMemBoot(on, explicit bool, source lowMemSource, panelValue string) {
	lowMemBootOn, lowMemBootExplicit = on, explicit
	lowMemBootSource, lowMemBootPanelValue = source, panelValue
	lowMemOnAtomic.Store(on)
	lowMemDecidedAtomic.Store(true)
}

// lowMemBootDecision is the recorded boot decision for the
// console: on/explicit/source. Before tuneRuntime it reports
// the zero value with source "".
func lowMemBootDecision() (on, explicit bool, source lowMemSource) {
	return lowMemBootOn, lowMemBootExplicit, lowMemBootSource
}

// lowMemPanelManaged reports whether a panel LOW_MEM (parseable
// or garbage) owns the field: the console must show it locked
// and a console save must not pretend to override it. A panel
// RESOURCE_TIER does not manage the LOW_MEM field itself (the
// tier field carries that lock); it only outranks a console
// LOW_MEM at boot, which the tier display makes visible.
func lowMemPanelManaged() bool {
	return lowMemBootSource == lowMemSourcePanel ||
		lowMemBootSource == lowMemSourcePanelGarbage
}

// lowMemDisplayValue is the LOW_MEM select value the console
// should render ("", "1", "0" = auto/on/off), given the
// settings-layer value and whether the layer carries the key
// at all. Panel-managed always shows the panel decision;
// otherwise a saved console value shows as saved (pending
// restart); otherwise auto -- including the only-tier-strict
// and cgroup-auto boots whose live environ LOW_MEM=1 is a
// publish, not an operator choice of "on" for this field.
func lowMemDisplayValue(savedValue string, savedSet bool) string {
	if lowMemPanelManaged() {
		return lowMemBootPanelValue
	}
	if savedSet {
		if v, set := parseLowMemRaw(savedValue); set {
			if v {
				return "1"
			}
			return "0"
		}
		return ""
	}
	return ""
}

// lowMemModeReady is the race-safe early read for goroutines
// started before tuneRuntime: decided=false until lowMemWanted
// has run, so callers wait/retry instead of reading the
// not-yet-assigned lowMemMode as "roomy".
func lowMemModeReady() (on, decided bool) {
	return lowMemOnAtomic.Load(), lowMemDecidedAtomic.Load()
}

// lowMemWarmupAllowed gates optional boot work that retains
// memory (gallery pre-generation): only a decided roomy boot
// may pre-warm; low-memory and undecided both refuse, so the
// caller defers and re-checks rather than warming blind.
func lowMemWarmupAllowed() bool {
	on, decided := lowMemModeReady()
	return decided && !on
}

const (
	// lowMemCeiling 是“按 128 MB 档处理”的上界。超过它的机器走原来的分段表。
	lowMemCeiling = 160 << 20
	// lowMemHard 是真正的 128 MB 面板值；低于它的机器再降一档。
	lowMemHard = 128 << 20
	// lowMemFloor 以下（96 MB）连 128 MB 档的数值都嫌大。
	lowMemFloor = 96 << 20
)

// lowMemMode 在 tuneRuntime 里定下来，之后只读。缓冲尺寸、连接上限、
// 订阅生成都读它，避免每个函数各自再判断一次 cgroup。
var lowMemMode bool

// bootEnvRaw 读一个环境变量：Go 运行时副本优先，libc environ
// 兜底。启动器在 dlopen 前一刻 setenv 的值只在 libc 块里，
// os.Getenv 的副本是运行时初始化时拍的，可能错过它。
func bootEnvRaw(key string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	if v, ok := envFromLibc(key); ok {
		return strings.TrimSpace(v)
	}
	return ""
}

// parseLowMemRaw 解析 LOW_MEM 拼写。返回 (值, 是否显式设置)。
func parseLowMemRaw(raw string) (bool, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "":
		return false, false
	case "1", "true", "on", "yes", "y":
		return true, true
	case "0", "false", "off", "no", "n":
		return false, true
	}
	// 不是布尔字面量时按“显式要求”对待：LOW_MEM=128 这类写法也能开。
	if n, err := strconv.Atoi(strings.TrimSpace(raw)); err == nil && n > 0 {
		return true, true
	}
	return false, false
}

// parseResourceTierRaw 解析 RESOURCE_TIER：strict/128 进 128 档，
// roomy/full 关低内存档，auto/空/未知走自动（不显式）。
func parseResourceTierRaw(raw string) (bool, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "strict", "128":
		return true, true
	case "roomy", "full":
		return false, true
	}
	return false, false
}

// bootSettingsBaseDir 是定档时 settings 文件所在的目录：
// app.baseDir 此时还没由 resolveBaseDir 定下（那在 tuneRuntime
// 之后），按同一口径现算：APP_BASE_DIR > 工作目录。
func bootSettingsBaseDir() string {
	if app != nil && strings.TrimSpace(app.baseDir) != "" {
		return app.baseDir
	}
	if v := bootEnvRaw("APP_BASE_DIR"); v != "" {
		return v
	}
	if cwd, err := os.Getwd(); err == nil {
		return cwd
	}
	return "."
}

// bootSettings 直读密封 settings 一次，返回键值表（空值保留：
// TUNNEL_MODE="" 是显式墓碑，不是没设）。候选顺序与
// loadProfile 的 envFilePath 对齐：主文件、主文件损坏/缺失时
// 的 .bak、旧名 .c7/config.env，再加发布包的 default.c7。
// 第一个能解封或像明文 settings 的文件说了算；都读不到返回
// 空表，定档退回环境/cgroup，与旧行为一致。只读不写：迁移、
// 隔离损坏文件、恢复 .bak 都是 loadProfile 的事，这里抢先
// 动文件只会和它打架。
func bootSettings() map[string]string {
	base := bootSettingsBaseDir()
	for _, name := range []string{
		"driftline-settings.dat", "driftline-settings.dat.bak",
		".c7", "config.env", "default.c7",
	} {
		raw, err := os.ReadFile(filepath.Join(base, name))
		if err != nil || len(raw) == 0 || len(raw) > 1<<20 {
			continue
		}
		plain, ok := unsealEnv(raw)
		if !ok {
			if !looksLikePlaintextSettings(raw) {
				continue
			}
			plain = raw
		}
		out := make(map[string]string)
		for _, line := range strings.Split(string(plain), "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") ||
				!strings.Contains(line, "=") {
				continue
			}
			parts := strings.SplitN(line, "=", 2)
			k := strings.TrimSpace(parts[0])
			v := strings.Trim(strings.TrimSpace(parts[1]), `"'`)
			if k == "" || !validSettingsKey(k) || neverPersistSettingsKey(k) {
				continue
			}
			if v != "" && !validSettingsValue(v) {
				continue
			}
			out[k] = v
		}
		// Recognizable file (unsealed or plaintext-shaped)
		// decides even when its table is empty/dead-key only:
		// falling through to .bak/default replayed old
		// decisions the core no longer holds (team01 P2-6).
		return out
	}
	return map[string]string{}
}

// lowMemDecision 是定档的纯决策：环境 LOW_MEM > 环境
// RESOURCE_TIER > 控制台 LOW_MEM > 控制台 RESOURCE_TIER。
// 返回 (值, 是否显式, 是否需要写回 environ)。环境 LOW_MEM
// 本来就在 environ 里（隧道侧直接读得到），不用写回；其余
// 来源隧道侧都看不见，必须写回 LOW_MEM=1/0 它才同档。
func lowMemDecision(saved map[string]string) (on, explicit, publish bool) {
	return lowMemDecisionMode(saved, false)
}

// ignoreEnvLowMem: the live LOW_MEM is the classic launcher's
// pre-write of this same decision, not a panel variable; judge
// from tier/settings so the console field stays editable and a
// console change can actually take effect next boot.
func lowMemDecisionMode(saved map[string]string, ignoreEnvLowMem bool) (on, explicit, publish bool) {
	on, explicit, publish, _ = lowMemDecisionSource(saved, ignoreEnvLowMem)
	return on, explicit, publish
}

// lowMemDecisionSource is lowMemDecisionMode plus provenance.
// Garbage spellings keep one口径 across core/launcher/tunnel:
// a garbage env LOW_MEM blocks every lower layer and falls
// back to cgroup auto (source panel-garbage, not explicit);
// garbage in lower layers (console LOW_MEM, either
// RESOURCE_TIER) is simply not a decision and the next layer
// speaks. The tunnel runtime mirrors the env half
// (lowMemDecisionTier): garbage LOW_MEM blocks the tier there
// too, and console decisions reach it via the publish below.
func lowMemDecisionSource(saved map[string]string, ignoreEnvLowMem bool) (on, explicit, publish bool, source lowMemSource) {
	if raw := bootEnvRaw("LOW_MEM"); raw != "" && !ignoreEnvLowMem {
		if v, set := parseLowMemRaw(raw); set {
			return v, true, false, lowMemSourcePanel
		}
		// 环境里写了看不懂的值：按旧口径退回自动，不让控制台
		// 的值悄悄顶替一个操作员以为生效了的面板变量。
		return false, false, false, lowMemSourcePanelGarbage
	}
	if v, set := parseResourceTierRaw(bootEnvRaw("RESOURCE_TIER")); set {
		return v, true, true, lowMemSourcePanelTier
	}
	if v, set := parseLowMemRaw(saved["LOW_MEM"]); set {
		return v, true, true, lowMemSourceConsole
	}
	if v, set := parseResourceTierRaw(saved["RESOURCE_TIER"]); set {
		return v, true, true, lowMemSourceConsoleTier
	}
	return false, false, false, lowMemSourceCgroup
}

// lowMemExplicit 解析显式低内存决定（环境 + 控制台 settings）。
// 返回 (值, 是否显式设置)。
func lowMemExplicit() (bool, bool) {
	on, explicit, _ := lowMemDecision(bootSettings())
	return on, explicit
}

// applyBootSettingsReplay 把控制台保存的隧道决定回放到
// environ，时机在 snapshot/scrub 之前：
//
//   - TUNNEL_MODE 只要出现在 settings 里就以它为准（含空墓碑
//     ""：控制台开隧道逃生口压过面板 TUNNEL_MODE=off；也含
//     合影只改模式、没夺 relay 所有权的保存——旧实现重启后
//     面板旧模式复活，控制台改的 off/fixed 等于没改）。
//   - RELAY_CONSOLE=1 时 relay 三项同样回放，空值是显式清空，
//     连旧拼写别名一起清，免得 ARGO_* 把旧值带回来（与
//     classic 启动器 apply_console_relay_settings 同口径，
//     只是 classic 漏了 TUNNEL_MODE、thin 根本不回放）。
//   - CDN_PROTOCOL 同入回放名单：连接器只从 environ 读传输
//     方式，控制台存进 settings 的 quic/auto 不回放就永远
//     按 http2 跑、控制台还显示已改。它不是墓碑键，空值
//     不是决定、不压面板变量；无所有权标记时只补缺
//     （environ 两种拼写都空才填，面板变量仍压过 settings，
//     与 lookupEnv 优先级一致），有标记时控制台值说了算
//     并清 ARGO_PROTOCOL 别名。只认 http2/quic/auto 并规范
//     小写，与核心/连接器的校验口径一致，垃圾值不回放。
//   - 无标记的存量 settings 凭据对补缺回放（G2 P1）：旧版
//     把令牌+固定域名封进 settings 却没写 RELAY_CONSOLE，
//     回放不进 environ，连接器按无凭据跑 quick，核心 adopt
//     又公布 settings 里的死固定域名，循环不止。environ 对
//     不完整时用 settings 补齐缺失的一半（两半都缺补两半，
//     一半在面板、一半在 settings 也补成对）；environ 已是
//     完整面板对时一字不动，面板轮换仍说了算。补缺只补
//     能凑成完整对的：settings 落单、域名不合法/是临时
//     域名时不补，落单口径仍走下面的降级/诊断。显式关
//     （mode=off、enable=0、离线）时凭据是停放的，不补；
//     mode=quick 时也不补——quick 本就忽略凭据对，把固定
//     域名塞进 environ 只会让 adopt 公布死域名，quick 与
//     凭据对共存由控制台保存校验拒绝（adminSave）。
//   - 固定域名落单（有域名没令牌）时降级临时隧道（与隧道
//     模块同口径）：警告并清掉固定域名，免得核心把一个没人
//     注册的域名当已上线公布；但隧道请求本身保留——域名本
//     是请求信号时补 TUNNEL_ENABLE=1，否则清完域名请求也
//     没了，降级变 absent、连接器根本不起。临时域名
//     （*.trycloudflare.com）不是固定域名：那是连接器注册
//     成功后发布的结果（selftest 也这样注入），落单正是
//     quick 已上线的形态，不清、不警告。令牌落单不清：
//     连接器会拒绝启动、核心报 nodomain，是诚实的误配信
//     号；在这里清掉反而静默降级成临时隧道，操作员以为
//     固定隧道在跑。面板变量本身不动，操作员在控制台补齐
//     成对保存即可恢复；直连节点不受影响。显式关隧道
//     （TUNNEL_MODE=off / TUNNEL_ENABLE=0 / 离线）时落单值
//     是惰性的，不清也不补请求。
func applyBootSettingsReplay(saved map[string]string) {
	setOrClear := func(key, value string) {
		if strings.TrimSpace(value) == "" {
			_ = envUnset(key)
			noteSelfPublishedEnv(key, "")
		} else {
			_ = envSet(key, value)
			// Settings-derived replay: not a panel variable,
			// must not lock/strip the console field later.
			noteSelfPublishedEnv(key, value)
		}
	}
	if saved["RELAY_CONSOLE"] == "1" {
		for _, key := range []string{
			"TUNNEL_ENABLE", "TUNNEL_SECRET", "PUBLIC_HOST", "TUNNEL_MODE",
			"CDN_PROTOCOL",
		} {
			if v, ok := saved[key]; ok {
				if key == "CDN_PROTOCOL" {
					// Not a tombstone key: an empty
					// settings entry is no decision
					// and must not clear a panel
					// transport; a non-empty one is
					// handled (validated) below.
					continue
				}
				setOrClear(key, v)
			}
		}
		if _, ok := saved["TUNNEL_SECRET"]; ok {
			_ = envUnset("ARGO_AUTH")
			_ = envUnset("TUNNEL_TOKEN")
		}
		if _, ok := saved["PUBLIC_HOST"]; ok {
			_ = envUnset("ARGO_DOMAIN")
		}
	} else if v, ok := saved["TUNNEL_MODE"]; ok {
		setOrClear("TUNNEL_MODE", v)
	}
	// CDN_PROTOCOL replay (see the function comment). Before
	// the explicit-off returns below: the transport must
	// already be in the environ when the tunnel is later
	// enabled hot, not only on boots where it starts on.
	switch proto := strings.ToLower(strings.TrimSpace(saved["CDN_PROTOCOL"])); proto {
	case "http2", "quic", "auto":
		if saved["RELAY_CONSOLE"] == "1" ||
			(bootEnvRaw("CDN_PROTOCOL") == "" &&
				bootEnvRaw("ARGO_PROTOCOL") == "") {
			setOrClear("CDN_PROTOCOL", proto)
			_ = envUnset("ARGO_PROTOCOL")
		}
	}

	mode := strings.ToLower(bootEnvRaw("TUNNEL_MODE"))
	if mode == "off" || mode == "none" || mode == "disabled" {
		return
	}
	if envTruthy(bootEnvRaw("OFFLINE_MODE")) ||
		envTruthy(bootEnvRaw("DISABLE_ARGO")) {
		return
	}
	// An explicit off at any layer (environ, console settings,
	// compiled default) parks the lone hostname: it is inert
	// configuration for a later start, not a fallback to run now,
	// and the request preservation below must never override it.
	if v := bootEnvRaw("TUNNEL_ENABLE"); v != "" && !envTruthy(v) {
		return
	}
	if v, ok := saved["TUNNEL_ENABLE"]; ok &&
		strings.TrimSpace(v) != "" && !envTruthy(v) {
		return
	}
	if envTruthy(saved["OFFLINE_MODE"]) || envTruthy(saved["DISABLE_ARGO"]) {
		return
	}
	if def, ok := buildDefaultValue("TUNNEL_ENABLE"); ok &&
		strings.TrimSpace(def) != "" && !envTruthy(def) {
		return
	}
	for _, key := range []string{"OFFLINE_MODE", "DISABLE_ARGO"} {
		if def, ok := buildDefaultValue(key); ok && envTruthy(def) {
			return
		}
	}
	// Stock settings pair without the ownership marker: fill
	// the missing half (or both) into the environ so the
	// connector starts fixed instead of quick while adopt
	// publishes the settings hostname dead. A complete environ
	// pair is the panel's and is never overwritten; a fill
	// happens only when environ+settings together complete
	// the pair, so a lone settings half stays lone (the
	// downgrade/diagnosis below keeps its meaning). Explicit
	// off already returned above; quick is skipped here for
	// the reason in the function comment. Filled values go
	// through setOrClear, i.e. recorded self-published: the
	// boot snapshot must not reclassify them as panel copies
	// and strip the settings pair on the next console save.
	if saved["RELAY_CONSOLE"] != "1" && mode != "quick" {
		envSecret := bootEnvRaw("TUNNEL_SECRET") != "" ||
			bootEnvRaw("ARGO_AUTH") != "" ||
			bootEnvRaw("TUNNEL_TOKEN") != ""
		// The hostname half as the connector resolves it:
		// first non-empty spelling wins, and a temporary or
		// unusable name there is a missing half, not a pair.
		envHost := ""
		for _, key := range []string{"PUBLIC_HOST", "ARGO_DOMAIN"} {
			raw := bootEnvRaw(key)
			if raw == "" {
				continue
			}
			if host := normalizeRelayHost(raw); host != "" &&
				!isTempRelayHost(host) {
				envHost = host
			}
			break
		}
		// A canonical empty entry is a clear tombstone: an
		// alias-spelled stock value behind it must not
		// resurrect through the fill.
		savedSecret := ""
		if v, ok := saved["TUNNEL_SECRET"]; ok {
			savedSecret = strings.TrimSpace(v)
		} else {
			for _, key := range []string{"ARGO_AUTH", "TUNNEL_TOKEN"} {
				if v := strings.TrimSpace(saved[key]); v != "" {
					savedSecret = v
					break
				}
			}
		}
		savedHost := ""
		if v, ok := saved["PUBLIC_HOST"]; ok {
			if host := normalizeRelayHost(v); host != "" &&
				!isTempRelayHost(host) {
				savedHost = host
			}
		} else if host := normalizeRelayHost(saved["ARGO_DOMAIN"]); host != "" &&
			!isTempRelayHost(host) {
			savedHost = host
		}
		if (envSecret || savedSecret != "") &&
			(envHost != "" || savedHost != "") {
			if !envSecret {
				setOrClear("TUNNEL_SECRET", savedSecret)
				_ = envUnset("ARGO_AUTH")
				_ = envUnset("TUNNEL_TOKEN")
			}
			if envHost == "" {
				setOrClear("PUBLIC_HOST", savedHost)
				_ = envUnset("ARGO_DOMAIN")
			}
		}
	}
	token := bootEnvRaw("TUNNEL_SECRET") != "" ||
		bootEnvRaw("ARGO_AUTH") != "" || bootEnvRaw("TUNNEL_TOKEN") != ""
	if token {
		// Paired, or a lone token the connector refuses with a
		// nodomain diagnosis: either way nothing to rewrite here.
		return
	}
	var fixed []string
	for _, key := range []string{"PUBLIC_HOST", "ARGO_DOMAIN"} {
		host := normalizeRelayHost(bootEnvRaw(key))
		if host != "" && !isTempRelayHost(host) {
			fixed = append(fixed, key)
		}
	}
	if len(fixed) == 0 {
		// No hostname, or only the temporary one a registered
		// quick tunnel published: that is the quick shape itself.
		return
	}
	operatorWarnf("tunnel fixed hostname without a token is ignored " +
		"for this start; falling back to a temporary tunnel " +
		"(set both token and hostname for a fixed tunnel)")
	for _, key := range fixed {
		_ = envUnset(key)
	}
	// The hostname may have been the only tunnel-request signal
	// (tunnelRequested); clearing it must not cancel the request
	// it carried, or the fallback never starts. Explicit-off
	// layers already returned above, so an unset switch here is
	// safe to raise.
	if bootEnvRaw("TUNNEL_ENABLE") == "" {
		_ = envSet("TUNNEL_ENABLE", "1")
		noteSelfPublishedEnv("TUNNEL_ENABLE", "1")
	}
}

// lowMemWanted 决定这次启动是否进入 128 MB 专用档。顺带完成
// 定档时机的 environ 回放（见文件头）：它只在 tuneRuntime
// 调用一次，snapshot/scrub/loadProfile 都在它之后。
func lowMemWanted(limit int64) bool {
	saved := bootSettings()
	applyBootSettingsReplay(saved)
	// Classic launcher pre-writes its LOW_MEM decision into the
	// environ before dlopen. Recognise that publish (exec-block
	// absence + agreement with the derived decision) and record
	// it as self-published, instead of letting it panel-lock
	// the console LOW_MEM field and override console changes.
	ignoreEnvLowMem := false
	if live := bootEnvRaw("LOW_MEM"); live == "1" || live == "0" {
		derivedOn, derivedExplicit, _ := lowMemDecisionMode(saved, true)
		derived := derivedOn
		if !derivedExplicit {
			derived = limit > 0 && limit <= lowMemCeiling
		}
		execVal, execReadable := execEnvironLookup("LOW_MEM")
		if launcherPublishedLowMemEvidence(execVal, execReadable, live, derived) {
			ignoreEnvLowMem = true
			noteSelfPublishedEnv("LOW_MEM", live)
		}
	}
	on, explicit, publish, source := lowMemDecisionSource(saved, ignoreEnvLowMem)
	if explicit {
		if publish {
			// For the tunnel runtime only; recording the
			// publish keeps the console LOW_MEM field editable
			// instead of panel-locked by our own write.
			if on {
				_ = envSet("LOW_MEM", "1")
				noteSelfPublishedEnv("LOW_MEM", "1")
			} else {
				_ = envSet("LOW_MEM", "0")
				noteSelfPublishedEnv("LOW_MEM", "0")
			}
		}
		panelValue := ""
		if source == lowMemSourcePanel {
			if on {
				panelValue = "1"
			} else {
				panelValue = "0"
			}
		}
		recordLowMemBoot(on, true, source, panelValue)
		return on
	}
	auto := limit > 0 && limit <= lowMemCeiling
	// source is cgroup, or panel-garbage (garbage panel value
	// blocked the lower layers and cgroup decided): record it
	// verbatim so the console can lock/show honestly.
	recordLowMemBoot(auto, false, source, "")
	return auto
}

// lowMemTier 把限额分成三档，返回堆比例 / GOGC / 连接上限。
//
// 三档的分界不是拍脑袋：96 MB 以下连核心镜像加启动器都快占满，
// 128-160 MB 是“刚好够”的区间，160 MB 以上交回原来的分段表。
const (
	// lowMemHeapCap caps the core heap target at the top
	// low-memory tier's value (0.34 x 160 MiB), however large
	// the panel is. Explicit LOW_MEM=1 on a big machine is a
	// request for the whole 128 MB profile -- 48 connections,
	// 2 Ps, tunnel heap capped at the same tier (tunnelwrap
	// tunnelMemLimit) -- so the heap must not keep scaling
	// with the limit (0.34 x 512 MiB = 174 MiB of heap behind
	// 48 connections was the档内不一致 hunt6 flagged).
	lowMemHeapCap = lowMemCeiling * 34 / 100
	// lowMemMinHeapTarget floors the small-tier heap target
	// just above core.go's minHeapTarget gate (20 MiB: targets
	// at or under it are not applied at all). Without the
	// floor, 71 MiB x 0.28 = 19.88 MiB got NO GOMEMLIMIT --
	// the smaller the machine, the less protection -- while
	// 72 MiB got one. The floor is a soft limit, not a
	// reservation: at 48 MiB it bounds GC instead of leaving
	// the heap unbounded next to the tunnel's 12 MiB soft
	// limit (48 MiB arithmetic: core 20.06 + tunnel 12 =
	// 32.06 MiB of soft limits, the rest is images/launcher/
	// stacks; such a panel is degraded/tunnel-skip territory,
	// but bounded). If core.go's gate moves, move this too.
	lowMemMinHeapTarget = (20 << 20) + (64 << 10)
)

// lowMemHeapTarget is the core GOMEMLIMIT target lowMemTier's
// fraction produces for a limit, for arithmetic checks:
// 48/64/71 MiB all floor at lowMemMinHeapTarget, 128 MiB is
// 0.34x, and anything above the 160 MiB ceiling caps at
// lowMemHeapCap. limit<=0 is the explicit-profile/no-cgroup
// shape core.go sizes as 128 MiB.
func lowMemHeapTarget(limit int64) int64 {
	effective := limit
	if effective <= 0 {
		effective = lowMemHard
	}
	fraction, _, _ := lowMemTier(limit)
	return int64(float64(effective) * fraction)
}

func lowMemTier(limit int64) (fraction float64, gogc int, conns int) {
	switch {
	case limit > 0 && limit < lowMemFloor:
		fraction = 0.28
		if int64(float64(limit)*fraction) <= 20<<20 {
			fraction = float64(lowMemMinHeapTarget) / float64(limit)
		}
		return fraction, 30, 24
	case limit > 0 && limit < lowMemHard:
		return 0.30, 40, 32
	case limit > lowMemCeiling:
		// Explicit profile on a big panel: same tier as
		// conn/GOMAXPROCS/tunnel caps, heap included.
		return float64(lowMemHeapCap) / float64(limit), 50, 48
	default:
		return 0.34, 50, 48
	}
}

// lowMemChunk 返回 relay 拼接用的读块大小。
//
// relayChunkPool 是 sync.Pool，每个 P 保留一块；32 KiB × 2 个 P 只是
// 64 KiB，但拼接连接一多，单块大小就直接乘上连接数。16 KiB 是折中：
// 48 条连接全满也只是 768 KiB，而 8 KiB 时下行读写系统调用翻倍，
// 省下的内存不值这个倍率。
func lowMemChunk() int {
	if lowMemMode {
		return 16 << 10
	}
	return 32 << 10
}

// lowMemHeadLimit 是请求/响应头的上限。
func lowMemHeadLimit() int {
	if lowMemMode {
		return 16 << 10
	}
	return 32 << 10
}

// lowMemDrainLimit 是超限请求体排空的上限：排空只是为了保住连接，
// 256 KiB 已经够把常见的小 POST 读完。
func lowMemDrainLimit() int64 {
	if lowMemMode {
		return 256 << 10
	}
	return 1 << 20
}

// --- classic 文件头旋钮解析（hunt7 第7队 P1）---
//
// classic 启动器把文件头的 GOMEMLIMIT/GOGC/GOMAXPROCS/CONN_LIMIT
// 在 dlopen 前 setenv 进 libc environ。Go 运行时只在 exec 时读
// 一次 environ，dlopen 后 setenv 的值它看不见：核心若只查
// os.Getenv 判“显式”，文件头四旋钮会被档位值静默覆盖。
// tuneRuntime 因此改读 bootEnvRaw（Go 副本 + libc 兜底），
// 且 libc-only 的值要由核心自己解析后 SetMemoryLimit/
// SetGCPercent/GOMAXPROCS 落地，光跳过覆盖不够——运行时
// 从没按它定过标。下面三个纯解析器就是落地前的校验门：
// 解析不了的值不落地，退回档位值（与 CONN_LIMIT 垃圾值
// 退档位同口径），绝不把垃圾喂给运行时。

// parseGoMemLimit 解析 GOMEMLIMIT 拼写：纯字节数、
// KiB/MiB/GiB/TiB 后缀（KB/MB/GB/TB 按二进制同义接受，
// 操作员在文件头写 30MB 指的就是 30MiB 那一档）、off。
// 返回 (字节数, 是否有效)；off 返回 (-1, true)，调用方
// 以 SetMemoryLimit(MaxInt64) 落地。0/负数/垃圾无效。
// 注意适用面：这套宽容语法只对 libc-only 值成立，核心
// 自己解析落地。面板 exec 值在 dlopen 时先被 Go 运行时
// 按它自己的语法解析，30MB/OFF/NaN 会在任何核心代码
// 运行前 fatal 杀宿主；启动器因此在 dlopen 前把 exec
// environ 字符串原地改写成运行时安全拼写（hunt9 team07
// P2-1：只 unsetenv 改 libc 块无效，运行时读的是 exec
// 块），live 值保留归一/被拒原样供这里解析与退档。
func parseGoMemLimit(raw string) (int64, bool) {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "off" {
		return -1, true
	}
	if s == "" {
		return 0, false
	}
	mult := float64(1)
	// 长后缀先行：map 迭代序随机时 "30mib" 会先撞上 "b"。
	for _, sm := range []struct {
		suffix string
		mult   float64
	}{
		{"tib", 1 << 40}, {"tb", 1 << 40},
		{"gib", 1 << 30}, {"gb", 1 << 30},
		{"mib", 1 << 20}, {"mb", 1 << 20},
		{"kib", 1 << 10}, {"kb", 1 << 10},
		{"b", 1},
	} {
		if strings.HasSuffix(s, sm.suffix) {
			mult = sm.mult
			s = strings.TrimSpace(strings.TrimSuffix(s, sm.suffix))
			break
		}
	}
	n, err := strconv.ParseFloat(s, 64)
	// ParseFloat accepts NaN/+Inf: both comparisons below
	// are false for NaN, so it used to convert to
	// MinInt64 and read as "off" -- silently disabling
	// the limit instead of warning and falling back
	// (hunt8 team07 P2-1 附带).
	if err != nil || math.IsNaN(n) || math.IsInf(n, 0) || n <= 0 {
		return 0, false
	}
	bytes := n * mult
	// 地板 1MiB：GOMEMLIMIT=1 这类误填落地就是 GC 抖死，
	// 按无效退档位。真想压到 1MiB 以下的部署不存在——
	// 核心镜像本身就比这大。
	if bytes < 1<<20 || bytes > float64(int64(1)<<62) {
		return 0, false
	}
	return int64(bytes), true
}

// parseGoGCPercent 解析 GOGC：off -> -1（关 GC），正整数
// 原样。0 在 Go 运行时语义是“每次分配都 GC”，文件头写 0
// 几乎必是误填，按无效退档位。返回 (值, 是否有效)。
func parseGoGCPercent(raw string) (int, bool) {
	s := strings.TrimSpace(raw)
	if strings.EqualFold(s, "off") {
		return -1, true
	}
	n, err := strconv.Atoi(s)
	if err != nil || n <= 0 || n > 100000 {
		return 0, false
	}
	return n, true
}

// parseGoMaxProcs 解析 GOMAXPROCS：正整数，封顶 1024 防
// 误填天文数字把 mcache 铺满。返回 (值, 是否有效)。
func parseGoMaxProcs(raw string) (int, bool) {
	n, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || n <= 0 {
		return 0, false
	}
	if n > 1024 {
		n = 1024
	}
	return n, true
}

// --- Node V8 帽自动档警告（hunt7 第7队 P2-3）---
//
// thin/offline Node 启动器只在显式 LOW_MEM=1 时警告 V8 帽
// 缺席，cgroup 自动档（128MB 面板的默认形态）无帽也无
// 警告；且子串检测让 --max-old-space-size=4096 冒充已戴帽。
// 核心定档时知道 lowMemMode 全口径（显式+控制台+cgroup），
// 在这里补警告：宿主是 node、低内存档、帽缺席或帽值
// >64MiB（32MiB 帽的 heap_size_limit 实测约 224MiB，64
// 已是宽限）时 operatorWarnf。帽值从 NODE_OPTIONS 与
// /proc/self/cmdline 两处解析（蛋启动命令直跑 node 时
// 帽只可能在这两处），逐 token 解析、后写胜出，不认子串。

// parseNodeOldSpaceCap 从一段参数串里解析
// --max-old-space-size 的值（=N 或空格 N，-/_ 等价）。
// 返回 (MiB, 是否出现)。注释/其他 token 里含子串不算。
func parseNodeOldSpaceCap(args string) (int, bool) {
	fields := strings.Fields(args)
	capMiB, found := 0, false
	for i, f := range fields {
		name, value, hasValue := strings.Cut(f, "=")
		if strings.ReplaceAll(name, "_", "-") != "--max-old-space-size" {
			continue
		}
		if !hasValue {
			if i+1 >= len(fields) {
				continue
			}
			value = fields[i+1]
		}
		if n, err := strconv.Atoi(strings.TrimSpace(value)); err == nil {
			capMiB, found = n, true
		}
	}
	return capMiB, found
}

// nodeV8CapWarningNeeded 判低内存档下 Node 宿主是否缺一顶
// 有效的 V8 帽。exeBase 非 node（python 宿主）永不警告。
func nodeV8CapWarningNeeded(lowMem bool, exeBase, nodeOptions, cmdline string) bool {
	if !lowMem || !strings.Contains(strings.ToLower(exeBase), "node") {
		return false
	}
	// cmdline 的帽是 execArgv，压过 NODE_OPTIONS（node 语义
	// 后者先解析、命令行后写胜出），故 cmdline 有值时以它为准。
	capMiB, found := parseNodeOldSpaceCap(cmdline)
	if !found {
		capMiB, found = parseNodeOldSpaceCap(nodeOptions)
	}
	return !found || capMiB <= 0 || capMiB > 64
}
