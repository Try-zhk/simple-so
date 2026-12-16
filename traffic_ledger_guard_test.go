package main

// Group-11 refactor guards: delete layers, never change the
// ledger. These pin the accounting itself (known-byte
// injection, old on-disk format, public double row, residual
// labelled not apportioned) so a future simplification that
// quietly moves a number fails here first.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Known bytes in, exact bytes per kind/direction out: no
// cross-kind leakage, no direction flip, no in+out merging.
func TestTrafficKnownByteInjection(t *testing.T) {
	s := trafficTestState(t)
	s.envOverrides = map[string]string{}
	inject := map[string][2]int64{
		"site": {111, 222}, "media": {3333, 4444},
		"tcp": {55, 66}, "udp": {77, 88}, "ws": {99, 1010},
	}
	for kind, v := range inject {
		s.trafficAdd(kind, v[0], v[1])
	}
	today, total := s.trafficSnapshot()
	for kind, v := range inject {
		want := trafficCounters{In: v[0], Out: v[1]}
		if today[kind] != want || total[kind] != want {
			t.Errorf("%s today=%+v total=%+v want %+v", kind, today[kind], total[kind], want)
		}
	}
	// Node bytes must not surface on the public face, in any
	// form: no node names, no category sum, no interface, no
	// residual, no connection counts, no backend names.
	pub := s.trafficPublicHTML()
	for _, banned := range []string{
		"节点", "TCP", "UDP", "WS", "网卡", "残差", "连接",
		"本站合计", "TRAFFIC_", "后台变量", "不摊派",
	} {
		if strings.Contains(pub, banned) {
			t.Errorf("public block leaks %q", banned)
		}
	}
	// Public double row: automatic site+media, then the
	// operator-filled whole-site row, labelled as filled.
	for _, want := range []string{"本站服务", "媒体", "全站汇总·后台填写：未填写"} {
		if !strings.Contains(pub, want) {
			t.Errorf("public block missing %q", want)
		}
	}
	// Console card: node ledger inside the gate, residual
	// labelled and explicitly not apportioned, in/out apart.
	card := s.trafficCardHTML()
	for _, want := range []string{
		"节点 TCP", "节点 UDP", "节点 WS",
		"本站合计（各分类之和，非网卡总量）",
		"残差", "不摊派到任何分类", "今日进", "累计进",
	} {
		if !strings.Contains(card, want) {
			t.Errorf("console card missing %q", want)
		}
	}
}

// The persisted JSON shape is the ledger: a state file in the
// pre-refactor format must load byte-for-byte, and unknown
// kinds / negatives in it must still be dropped/clamped.
func TestTrafficOldFormatStateLoads(t *testing.T) {
	s := trafficTestState(t)
	old := []byte(`{"total":{"site":{"in":10,"out":20,"conns":0},` +
		`"tcp":{"in":-5,"out":7,"conns":3},"bogus":{"in":999,"out":999,"conns":9}},` +
		`"daily":{}}`)
	if err := writeSealedState(s.statePath("traffic.dat"), old); err != nil {
		t.Fatal(err)
	}
	_, total := s.trafficSnapshot()
	if total["site"] != (trafficCounters{In: 10, Out: 20}) {
		t.Errorf("old-format site = %+v", total["site"])
	}
	if total["tcp"] != (trafficCounters{In: 0, Out: 7, Conns: 3}) {
		t.Errorf("old-format tcp (negative clamped) = %+v", total["tcp"])
	}
}

// Damaged main + damaged backup: quarantine to the fixed .bad
// name (no timestamped pile-up), start from zero, never invent.
func TestTrafficDamagedBothQuarantinesFixedName(t *testing.T) {
	s := trafficTestState(t)
	s.trafficAdd("site", 1, 2)
	s.trafficFlush()
	for _, name := range []string{".c8", ".c8.bak"} {
		if err := os.WriteFile(filepath.Join(s.runtimeDir, name), []byte{0, 1, 2}, 0600); err != nil {
			t.Fatal(err)
		}
	}
	s2 := &runtimeState{runtimeDir: s.runtimeDir}
	if _, total := s2.trafficSnapshot(); total["site"] != (trafficCounters{}) {
		t.Errorf("both-damaged total site = %+v, want zero (no invented numbers)", total["site"])
	}
	for _, name := range []string{".c8.bad", ".c8.bak.bad"} {
		if _, err := os.Stat(filepath.Join(s.runtimeDir, name)); err != nil {
			t.Errorf("quarantine file %s missing: %v", name, err)
		}
	}
	entries, _ := os.ReadDir(s.runtimeDir)
	for _, e := range entries {
		if strings.Contains(e.Name(), ".bad-") {
			t.Errorf("timestamped quarantine pile-up remains: %s", e.Name())
		}
	}
}

// Saturation and clamping are ledger guards, not layers:
// counters never wrap negative, negatives never subtract.
func TestTrafficSaturationAndClamp(t *testing.T) {
	if got := trafficAddSat(1<<62, 1<<62); got <= 0 {
		t.Errorf("saturating add wrapped: %d", got)
	}
	s := trafficTestState(t)
	s.trafficAdd("site", 100, 100)
	s.trafficAdd("site", -1000, -1000)
	if _, total := s.trafficSnapshot(); total["site"] != (trafficCounters{In: 100, Out: 100}) {
		t.Errorf("negative add moved counter: %+v", total["site"])
	}
}
