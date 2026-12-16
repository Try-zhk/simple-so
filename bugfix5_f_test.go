package main

// fix5 F 组回归钉（hunt6 第7队 LOW_MEM + 第6队 cf_stop 接口的
// 核心侧）：发布误判真值表、决策来源/显示接口、堆帽与小档
// GOMEMLIMIT 算术、垃圾值口径、图库预热判定接口。

import (
	"os"
	"testing"
)

// 发布识别强证据真值表：exec 块有任何非空 LOW_MEM（true/off/
// 128/垃圾）都是面板决定，启动器归一成 1/0 不算发布；只有
// exec 缺席（或空=自动）+ live 规范 1/0 + 与派生决定一致，
// 且 exec 块可读，才算启动器发布。
func TestBugfix5FLauncherPublishTruthTable(t *testing.T) {
	cases := []struct {
		execVal  string
		readable bool
		live     string
		derived  bool
		want     bool
		why      string
	}{
		{"", true, "1", true, true, "only RESOURCE_TIER=strict / console on / cgroup auto"},
		{"", true, "0", false, true, "only tier roomy / console off"},
		{"", true, "1", false, false, "live disagrees with derived: stray setenv stays explicit"},
		{"", true, "0", true, false, "live disagrees with derived"},
		{"", true, "true", true, false, "non-canonical live is not a publish spelling"},
		{"true", true, "1", true, false, "panel true normalised by launcher, derived agrees: still panel"},
		{"off", true, "0", false, false, "panel off normalised, derived agrees: still panel"},
		{"1", true, "1", true, false, "panel 1"},
		{"0", true, "0", false, false, "panel 0"},
		{"128", true, "1", true, false, "panel positive-int spelling"},
		{"yes", true, "1", true, false, "panel yes"},
		{"n", true, "0", false, false, "panel n"},
		{"garbage", true, "1", true, false, "panel garbage blocks, never a publish"},
		{"  ", true, "1", true, true, "empty panel value is auto, same as absent"},
		{"", false, "1", true, false, "exec block unreadable: fail closed panel-managed"},
		{"", false, "0", false, false, "exec block unreadable: fail closed"},
	}
	for _, c := range cases {
		if got := launcherPublishedLowMemEvidence(c.execVal, c.readable, c.live, c.derived); got != c.want {
			t.Errorf("evidence(exec=%q readable=%v live=%q derived=%v)=%v want %v (%s)",
				c.execVal, c.readable, c.live, c.derived, got, c.want, c.why)
		}
	}
}

// 决策来源真值表：面板 LOW_MEM 最高、只有 tier 时来源是
// panel-tier 且发布给隧道、控制台双向、垃圾 env 挡下层退
// cgroup、垃圾下层不挡。
func TestBugfix5FDecisionSourceTruthTable(t *testing.T) {
	run := func(env map[string]string, saved map[string]string) (bool, bool, bool, lowMemSource) {
		t.Helper()
		for _, k := range []string{"LOW_MEM", "RESOURCE_TIER"} {
			t.Setenv(k, env[k])
			if env[k] == "" {
				_ = os.Unsetenv(k)
			}
		}
		return lowMemDecisionSource(saved, false)
	}
	cases := []struct {
		env     map[string]string
		saved   map[string]string
		on      bool
		expl    bool
		publish bool
		source  lowMemSource
	}{
		{map[string]string{"LOW_MEM": "true"}, map[string]string{"LOW_MEM": "0"}, true, true, false, lowMemSourcePanel},
		{map[string]string{"LOW_MEM": "off"}, map[string]string{"LOW_MEM": "1"}, false, true, false, lowMemSourcePanel},
		{map[string]string{"RESOURCE_TIER": "strict"}, nil, true, true, true, lowMemSourcePanelTier},
		{map[string]string{"RESOURCE_TIER": "roomy"}, map[string]string{"LOW_MEM": "1"}, false, true, true, lowMemSourcePanelTier},
		{nil, map[string]string{"LOW_MEM": "1"}, true, true, true, lowMemSourceConsole},
		{nil, map[string]string{"LOW_MEM": "0", "RESOURCE_TIER": "strict"}, false, true, true, lowMemSourceConsole},
		{nil, map[string]string{"RESOURCE_TIER": "strict"}, true, true, true, lowMemSourceConsoleTier},
		{nil, map[string]string{"RESOURCE_TIER": "roomy"}, false, true, true, lowMemSourceConsoleTier},
		{map[string]string{"LOW_MEM": "garbage", "RESOURCE_TIER": "strict"},
			map[string]string{"LOW_MEM": "1"}, false, false, false, lowMemSourcePanelGarbage},
		{map[string]string{"RESOURCE_TIER": "garbage"},
			map[string]string{"LOW_MEM": "1"}, true, true, true, lowMemSourceConsole},
		{nil, map[string]string{"LOW_MEM": "garbage", "RESOURCE_TIER": "strict"},
			true, true, true, lowMemSourceConsoleTier},
		{nil, nil, false, false, false, lowMemSourceCgroup},
		{map[string]string{"RESOURCE_TIER": "auto"}, nil, false, false, false, lowMemSourceCgroup},
	}
	for i, c := range cases {
		on, expl, publish, source := run(c.env, c.saved)
		if on != c.on || expl != c.expl || publish != c.publish || source != c.source {
			t.Errorf("case %d env=%v saved=%v -> (%v,%v,%v,%s) want (%v,%v,%v,%s)",
				i, c.env, c.saved, on, expl, publish, source,
				c.on, c.expl, c.publish, c.source)
		}
	}
}

// 控制台改值真生效 + 显示接口：只有 tier strict 时 LOW_MEM
// 字段显示自动（不是被发布值钉成开）且不面板锁定；控制台
// LOW_MEM 双向压 cgroup；面板值显示面板决定并锁定。
func TestBugfix5FConsoleEffectiveAndDisplay(t *testing.T) {
	// Only RESOURCE_TIER=strict, launcher published LOW_MEM=1.
	bootSettingsFixture(t, "")
	t.Setenv("RESOURCE_TIER", "strict")
	t.Setenv("LOW_MEM", "1")
	if !lowMemWanted(512 << 20) {
		t.Fatal("only tier strict must engage low-mem")
	}
	if on, expl, source := lowMemBootDecision(); !on || !expl || source != lowMemSourcePanelTier {
		t.Fatalf("boot decision = (%v,%v,%s), want panel-tier on", on, expl, source)
	}
	if lowMemPanelManaged() {
		t.Fatal("only-tier boot must not panel-lock the LOW_MEM field")
	}
	if got := lowMemDisplayValue("", false); got != "" {
		t.Fatalf("only-tier LOW_MEM display = %q, want auto (\"\")", got)
	}
	if got := lowMemDisplayValue("0", true); got != "0" {
		t.Fatalf("saved console LOW_MEM display = %q, want 0", got)
	}

	// Console off on a small box, classic launcher published 0:
	// recognised as publish, console decision wins over cgroup.
	bootSettingsFixture(t, "LOW_MEM=0\n")
	t.Setenv("LOW_MEM", "0")
	if lowMemWanted(128 << 20) {
		t.Fatal("console LOW_MEM=0 must beat cgroup auto")
	}
	if !isSelfPublishedEnv("LOW_MEM", "0") {
		t.Fatal("launcher publish of console off not recorded self-published")
	}
	if got := lowMemDisplayValue("0", true); got != "0" {
		t.Fatalf("console off display = %q, want 0", got)
	}

	// Console on on a big box, launcher published 1.
	bootSettingsFixture(t, "LOW_MEM=1\n")
	t.Setenv("LOW_MEM", "1")
	if !lowMemWanted(512 << 20) {
		t.Fatal("console LOW_MEM=1 must engage on a big box")
	}
	if got := lowMemDisplayValue("1", true); got != "1" {
		t.Fatalf("console on display = %q, want 1", got)
	}

	// Panel-managed display: panel decision wins over any saved
	// console value, garbage panel shows auto-but-locked.
	recordLowMemBoot(true, true, lowMemSourcePanel, "1")
	if !lowMemPanelManaged() || lowMemDisplayValue("0", true) != "1" {
		t.Fatal("panel on must display 1 and lock")
	}
	recordLowMemBoot(false, true, lowMemSourcePanel, "0")
	if lowMemDisplayValue("1", true) != "0" {
		t.Fatal("panel off must display 0")
	}
	recordLowMemBoot(true, false, lowMemSourcePanelGarbage, "")
	if !lowMemPanelManaged() || lowMemDisplayValue("1", true) != "" {
		t.Fatal("panel garbage must lock and display auto")
	}
	recordLowMemBoot(true, false, lowMemSourceCgroup, "")
	if lowMemPanelManaged() || lowMemDisplayValue("", false) != "" {
		t.Fatal("cgroup auto must display auto, unlocked")
	}
}

// 堆算术钉：48/64/71MiB 小档也有软限（>core 20MiB 门），
// 128-160 档不变，大机器显式档堆帽与 conn/GOGC 同档封顶。
func TestBugfix5FHeapArithmetic(t *testing.T) {
	const mib = 1 << 20
	// Small tier: floored soft limit, tunnel side is 12 MiB
	// (tunnelwrap tunnelMemLimit, pinned there).
	for _, limitMiB := range []int64{48, 64, 71} {
		target := lowMemHeapTarget(limitMiB * mib)
		if target <= 20*mib {
			t.Errorf("%dMiB heap target %d <= 20MiB gate: no GOMEMLIMIT", limitMiB, target)
		}
		if target > lowMemMinHeapTarget {
			t.Errorf("%dMiB heap target %d above floor %d", limitMiB, target, lowMemMinHeapTarget)
		}
		if sum := target + 12*mib; sum >= limitMiB*mib {
			t.Errorf("%dMiB core+tunnel soft limits %d >= limit", limitMiB, sum)
		}
		if _, gogc, conns := lowMemTier(limitMiB * mib); gogc != 30 || conns != 24 {
			t.Errorf("%dMiB tier gogc/conns = %d/%d, want 30/24", limitMiB, gogc, conns)
		}
	}
	// 72MiB crosses back to the plain 0.28 fraction.
	if f, _, _ := lowMemTier(72 * mib); f != 0.28 {
		t.Errorf("72MiB fraction = %v, want 0.28", f)
	}
	// Established tiers unchanged.
	if f, g, c := lowMemTier(128 * mib); f != 0.34 || g != 50 || c != 48 {
		t.Errorf("128MiB tier = %v/%d/%d, want 0.34/50/48", f, g, c)
	}
	if f, _, _ := lowMemTier(160 * mib); f != 0.34 {
		t.Errorf("160MiB fraction = %v, want 0.34", f)
	}
	// Explicit profile on big panels: heap caps at the top
	// tier (0.34x160MiB) with conn/GOGC, at 161MiB and 2GiB
	// alike; no-limit shape sizes as 128MiB.
	for _, limitMiB := range []int64{161, 175, 256, 512, 2048} {
		target := lowMemHeapTarget(limitMiB * mib)
		if target > lowMemHeapCap+1 || target < lowMemHeapCap-mib {
			t.Errorf("%dMiB explicit heap target %d, want cap ~%d", limitMiB, target, lowMemHeapCap)
		}
		if _, gogc, conns := lowMemTier(limitMiB * mib); gogc != 50 || conns != 48 {
			t.Errorf("%dMiB tier gogc/conns = %d/%d, want 50/48", limitMiB, gogc, conns)
		}
	}
	eff128 := int64(128 * mib)
	if target := lowMemHeapTarget(0); target != int64(float64(eff128)*0.34) {
		t.Errorf("no-limit heap target %d, want 128MiB tier", target)
	}
}

// 图库预热判定接口：未定档不预热、低内存不预热、定档宽裕
// 才预热。C 组 gallery.go 用 lowMemWarmupAllowed 替代无条件
// 预热时读 lowMemMode（init goroutine 可能早于 tuneRuntime）。
func TestBugfix5FWarmupGate(t *testing.T) {
	prevDecided, prevOn := lowMemDecidedAtomic.Load(), lowMemOnAtomic.Load()
	prevExpl, prevSource := lowMemBootExplicit, lowMemBootSource
	prevPanel := lowMemBootPanelValue
	t.Cleanup(func() {
		recordLowMemBoot(prevOn, prevExpl, prevSource, prevPanel)
		lowMemDecidedAtomic.Store(prevDecided)
		lowMemOnAtomic.Store(prevOn)
	})
	lowMemDecidedAtomic.Store(false)
	lowMemOnAtomic.Store(false)
	if lowMemWarmupAllowed() {
		t.Fatal("undecided boot must not pre-warm")
	}
	if _, decided := lowMemModeReady(); decided {
		t.Fatal("modeReady decided before lowMemWanted")
	}
	recordLowMemBoot(true, false, lowMemSourceCgroup, "")
	if lowMemWarmupAllowed() {
		t.Fatal("low-memory boot must not pre-warm the full gallery")
	}
	if on, decided := lowMemModeReady(); !on || !decided {
		t.Fatal("modeReady must report decided low-memory")
	}
	recordLowMemBoot(false, false, lowMemSourceCgroup, "")
	if !lowMemWarmupAllowed() {
		t.Fatal("decided roomy boot may pre-warm")
	}
}
