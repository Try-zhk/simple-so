package main

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// trafficTestState returns a state rooted in a fresh dir with the
// debounce timer parked far away, so tests drive flushes by hand
// unless they explicitly shrink the delay.
func trafficTestState(t *testing.T) *runtimeState {
	t.Helper()
	old := trafficSaveDelay
	trafficSaveDelay = time.Hour
	t.Cleanup(func() { trafficSaveDelay = old })
	return &runtimeState{runtimeDir: tempDirRetry(t)}
}

func TestTrafficAddConnSnapshot(t *testing.T) {
	s := trafficTestState(t)
	s.trafficAdd("site", 100, 250)
	s.trafficAdd("site", 50, 0)
	s.trafficAdd("media", 1000, 900)
	s.trafficAdd("tcp", 10, 20)
	s.trafficAdd("udp", 30, 40)
	s.trafficAdd("ws", 5, 6)
	s.trafficConn("tcp")
	s.trafficConn("tcp")
	s.trafficConn("site")
	// Unknown kinds and negative bytes never move a counter.
	s.trafficAdd("bogus", 999, 999)
	s.trafficConn("bogus")
	s.trafficAdd("site", -100, -100)
	s.trafficAdd("site", 0, 0)

	today, total := s.trafficSnapshot()
	want := map[string]trafficCounters{
		"site":  {In: 150, Out: 250, Conns: 1},
		"media": {In: 1000, Out: 900},
		"tcp":   {In: 10, Out: 20, Conns: 2},
		"udp":   {In: 30, Out: 40},
		"ws":    {In: 5, Out: 6},
	}
	for kind, w := range want {
		if today[kind] != w {
			t.Errorf("today[%s] = %+v, want %+v", kind, today[kind], w)
		}
		if total[kind] != w {
			t.Errorf("total[%s] = %+v, want %+v", kind, total[kind], w)
		}
	}
}

func TestTrafficPersistsAcrossRestart(t *testing.T) {
	s := trafficTestState(t)
	s.trafficAdd("site", 123, 456)
	s.trafficAdd("ws", 7, 8)
	s.trafficConn("ws")
	s.trafficFlush()

	// On disk under the neutral name, sealed (no plaintext JSON).
	sealed := filepath.Join(s.runtimeDir, ".c8")
	raw, err := os.ReadFile(sealed)
	if err != nil {
		t.Fatalf("sealed traffic state missing: %v", err)
	}
	if strings.Contains(string(raw), `"total"`) || strings.Contains(string(raw), "site") {
		t.Fatal("traffic state on disk is plaintext")
	}
	if _, err := os.Stat(sealed + ".bak"); err != nil {
		t.Fatalf("traffic backup missing: %v", err)
	}

	// A fresh runtimeState over the same dir (a restart) reads
	// the same counters back.
	s2 := &runtimeState{runtimeDir: s.runtimeDir}
	today, total := s2.trafficSnapshot()
	if total["site"] != (trafficCounters{In: 123, Out: 456}) {
		t.Errorf("restarted total site = %+v", total["site"])
	}
	if today["ws"] != (trafficCounters{In: 7, Out: 8, Conns: 1}) {
		t.Errorf("restarted today ws = %+v", today["ws"])
	}
}

func TestTrafficDebouncedSave(t *testing.T) {
	old := trafficSaveDelay
	trafficSaveDelay = 20 * time.Millisecond
	defer func() { trafficSaveDelay = old }()
	s := &runtimeState{runtimeDir: tempDirRetry(t)}
	s.trafficAdd("media", 1, 2)
	// No explicit flush: the debounce timer must land it.
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, err := os.Stat(filepath.Join(s.runtimeDir, ".c8")); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("debounced save never landed")
		}
		time.Sleep(10 * time.Millisecond)
	}
	s2 := &runtimeState{runtimeDir: s.runtimeDir}
	if _, total := s2.trafficSnapshot(); total["media"] != (trafficCounters{In: 1, Out: 2}) {
		t.Errorf("debounced total media = %+v", total["media"])
	}
}

func TestTrafficFailedSaveDoesNotAdvance(t *testing.T) {
	s := trafficTestState(t)
	// Point the state dir at a regular file so every write fails.
	blocker := filepath.Join(tempDirRetry(t), "not-a-dir")
	if err := os.WriteFile(blocker, []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	s.runtimeDir = blocker
	s.trafficAdd("tcp", 11, 22)
	s.trafficFlush()
	rt := s.trafficRT()
	rt.mu.Lock()
	dirty, written := rt.dirty, rt.writtenVer
	rt.mu.Unlock()
	if !dirty {
		t.Fatal("failed save cleared the dirty flag")
	}
	if written != 0 {
		t.Fatalf("failed save advanced writtenVer to %d", written)
	}
	// Once the disk works again the retry carries everything.
	s.runtimeDir = tempDirRetry(t)
	s.trafficFlush()
	rt.mu.Lock()
	dirty = rt.dirty
	rt.mu.Unlock()
	if dirty {
		t.Fatal("successful retry left dirty set")
	}
	s2 := &runtimeState{runtimeDir: s.runtimeDir}
	if _, total := s2.trafficSnapshot(); total["tcp"] != (trafficCounters{In: 11, Out: 22}) {
		t.Errorf("retried total tcp = %+v", total["tcp"])
	}
}

// TestTrafficAddRacingFlushStaysDirty pins the persistence
// race: an add that lands after a flush snapshot but before
// its write completes is not in that snapshot, so the flush
// must not clear dirty for it -- otherwise the raced bytes
// would never reach disk until some later add re-armed the
// writer. Holding saveMu parks the flush between snapshot and
// write deterministically (snapVer advancing proves the
// snapshot is taken), no sleeps or hooks needed.
func TestTrafficAddRacingFlushStaysDirty(t *testing.T) {
	s := trafficTestState(t)
	s.trafficAdd("site", 100, 200)
	rt := s.trafficRT()

	rt.saveMu.Lock()
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.trafficFlush()
	}()
	// Wait until the flush has snapshotted (snapVer set);
	// it is then parked on saveMu, before writing.
	deadline := time.Now().Add(5 * time.Second)
	for {
		rt.mu.Lock()
		gen := rt.snapVer
		rt.mu.Unlock()
		if gen >= 1 {
			break
		}
		if time.Now().After(deadline) {
			rt.saveMu.Unlock()
			t.Fatal("flush never reached its snapshot")
		}
		time.Sleep(time.Millisecond)
	}
	// This add races the in-flight write: absent from the
	// snapshot the flush is about to land.
	s.trafficAdd("site", 7, 8)
	s.trafficConn("tcp")
	rt.saveMu.Unlock()
	<-done

	rt.mu.Lock()
	dirty, timerArmed := rt.dirty, rt.timer != nil
	rt.mu.Unlock()
	if !dirty {
		t.Fatal("flush cleared dirty for an add that raced its write; raced bytes would never persist")
	}
	if !timerArmed {
		t.Fatal("raced add left no debounce timer armed to persist it")
	}
	// The snapshot that landed holds only the pre-race bytes.
	s2 := &runtimeState{runtimeDir: s.runtimeDir}
	if _, total := s2.trafficSnapshot(); total["site"] != (trafficCounters{In: 100, Out: 200}) {
		t.Fatalf("landed snapshot site = %+v, want pre-race 100/200", total["site"])
	}
	// The next flush carries the raced add and clears dirty.
	s.trafficFlush()
	rt.mu.Lock()
	dirty = rt.dirty
	rt.mu.Unlock()
	if dirty {
		t.Fatal("flush after raced add left dirty set")
	}
	s3 := &runtimeState{runtimeDir: s.runtimeDir}
	_, total := s3.trafficSnapshot()
	if total["site"] != (trafficCounters{In: 107, Out: 208}) {
		t.Errorf("persisted site after raced add = %+v, want 107/208", total["site"])
	}
	if total["tcp"] != (trafficCounters{Conns: 1}) {
		t.Errorf("persisted tcp after raced conn = %+v, want 1 conn", total["tcp"])
	}
}

func TestTrafficDailyPrune90Days(t *testing.T) {
	s := trafficTestState(t)
	s.trafficAdd("site", 1, 1)
	rt := s.trafficRT()
	rt.mu.Lock()
	now := trafficNow()
	rt.st.Daily[trafficDayKey(now.AddDate(0, 0, -89))] = map[string]*trafficCounters{
		"site": {In: 1},
	}
	rt.st.Daily[trafficDayKey(now.AddDate(0, 0, -90))] = map[string]*trafficCounters{
		"site": {In: 2},
	}
	rt.st.Daily["2020-01-01"] = map[string]*trafficCounters{"site": {In: 3}}
	rt.dirty = true
	rt.mu.Unlock()
	s.trafficFlush()
	rt.mu.Lock()
	days := make([]string, 0, len(rt.st.Daily))
	for day := range rt.st.Daily {
		days = append(days, day)
	}
	rt.mu.Unlock()
	for _, day := range days {
		if day < trafficDayKey(now.AddDate(0, 0, -89)) {
			t.Errorf("day %s survived the 90-day prune (days=%v)", day, days)
		}
	}
	if len(days) != 2 { // today + 89 days ago
		t.Errorf("retained days = %v, want today and -89d", days)
	}
}

func TestTrafficManualLine(t *testing.T) {
	s := trafficTestState(t)
	s.envOverrides = map[string]string{}
	if line := s.trafficManualLine(); !strings.Contains(line, "全站汇总·后台填写") ||
		!strings.Contains(line, "未填写") ||
		!strings.Contains(line, "TRAFFIC_MANUAL_TOTAL_BYTES") {
		t.Errorf("unset console manual line = %q", line)
	}
	// Public face: unfilled is just 未填写 -- no backend
	// variable name, no filling instructions.
	if line := s.trafficManualLinePublic(); !strings.Contains(line, "未填写") ||
		strings.Contains(line, "TRAFFIC_") || strings.Contains(line, "后台变量") {
		t.Errorf("unset public manual line = %q", line)
	}
	s.envOverrides["TRAFFIC_MANUAL_TOTAL_BYTES"] = "1073741824"
	s.envOverrides["TRAFFIC_MANUAL_NOTE"] = "<b>五月</b>"
	line := s.trafficManualLine()
	if !strings.Contains(line, "1.00 GB") || !strings.Contains(line, "1073741824 字节") {
		t.Errorf("filled manual line = %q", line)
	}
	if strings.Contains(line, "<b>") || !strings.Contains(line, "&lt;b&gt;") {
		t.Errorf("manual note not escaped: %q", line)
	}
	// The console labels the note publicly visible; the public
	// line shows the note itself without that warning label.
	if !strings.Contains(line, "备注（公开可见）") {
		t.Errorf("console manual line does not mark note public: %q", line)
	}
	if pub := s.trafficManualLinePublic(); !strings.Contains(pub, "备注：&lt;b&gt;五月&lt;/b&gt;") ||
		strings.Contains(pub, "TRAFFIC_") {
		t.Errorf("filled public manual line = %q", pub)
	}
	s.envOverrides["TRAFFIC_MANUAL_TOTAL_BYTES"] = "很多"
	if line := s.trafficManualLine(); !strings.Contains(line, "无法识别") {
		t.Errorf("invalid manual line = %q", line)
	}
	if line := s.trafficManualLinePublic(); !strings.Contains(line, "未填写") ||
		strings.Contains(line, "无法识别") || strings.Contains(line, "TRAFFIC_") {
		t.Errorf("invalid public manual line = %q", line)
	}
	s.envOverrides["TRAFFIC_MANUAL_TOTAL_BYTES"] = "-5"
	if line := s.trafficManualLine(); !strings.Contains(line, "无法识别") {
		t.Errorf("negative manual line = %q", line)
	}
}

func TestTrafficCardAndPublicHTML(t *testing.T) {
	s := trafficTestState(t)
	s.envOverrides = map[string]string{"TRAFFIC_MANUAL_TOTAL_BYTES": "2048"}
	s.trafficAdd("site", 1024, 2048)
	s.trafficAdd("media", 4096, 8192)
	s.trafficAdd("tcp", 100, 200)
	s.trafficAdd("udp", 300, 400)
	s.trafficAdd("ws", 500, 600)
	s.trafficConn("tcp")

	card := s.trafficCardHTML()
	for _, want := range []string{
		"流量统计", "本站真实自动统计", "站点 HTTP", "媒体",
		"节点 TCP", "节点 UDP", "节点 WS", "连接 1 次",
		"今日", "累计", "本站合计（各分类之和，非网卡总量）",
		"全站汇总·后台填写", "网卡对照",
		// Honest counting-point copy: differing points, media
		// both legs, node client leg only, residual labelled
		// and not apportioned, note marked publicly visible.
		"各分类计数点不同", "媒体进为从源站取回、出为发给播放端",
		"同一内容进出各计一次（双腿）",
		"只计与客户端往来的一腿", "与目标往来的一腿不计",
		"残差", "不摊派到任何分类",
		"备注为公开可见文字",
	} {
		if !strings.Contains(card, want) {
			t.Errorf("console card missing %q", want)
		}
	}
	// Site/media record no connection count: their rows must
	// not show a measured-looking 连接 0 次. Node rows do
	// record connections and keep showing theirs (incl. 0).
	for _, row := range strings.Split(card, `<p class="note">`) {
		if strings.HasPrefix(row, "站点 HTTP") || strings.HasPrefix(row, "媒体：") {
			if strings.Contains(row, "连接") {
				t.Errorf("site/media row shows connection count: %q", row)
			}
		}
		if strings.HasPrefix(row, "节点 UDP") && !strings.Contains(row, "连接 0 次") {
			t.Errorf("node row lost its connection count: %q", row)
		}
	}

	pub := s.trafficPublicHTML()
	for _, want := range []string{
		"本站服务", "媒体", "今日", "累计", "全站汇总·后台填写",
		"各分类计数点不同", "媒体进为从源站取回、出为发给播放端",
		"同一内容进出各计一次",
	} {
		if !strings.Contains(pub, want) {
			t.Errorf("public block missing %q", want)
		}
	}
	if strings.Contains(pub, "TRAFFIC_") || strings.Contains(pub, "后台变量") {
		t.Errorf("public block leaks backend variable name: %s", pub)
	}
	// Unfilled whole-site figure on the public face is just
	// 未填写, still with no backend variable name.
	s.envOverrides = map[string]string{}
	if pub := s.trafficPublicHTML(); !strings.Contains(pub, "全站汇总·后台填写：未填写") ||
		strings.Contains(pub, "TRAFFIC_") || strings.Contains(pub, "后台变量") {
		t.Errorf("unfilled public block = %s", pub)
	}
	for _, banned := range []string{"节点", "TCP", "UDP", "WS", "网卡"} {
		if strings.Contains(pub, banned) {
			t.Errorf("public block leaks %q: %s", banned, pub)
		}
	}

	// Self-report wording must not appear on either surface.
	for _, word := range []string{
		"多路复用", "伪装", "猫鼠", "门面", "取回台", "入站", "出站",
		"中继", "分流", "回源", "站长", "蜜罐", "哨兵", "探针", "指纹",
	} {
		if strings.Contains(card, word) || strings.Contains(pub, word) {
			t.Errorf("traffic HTML contains banned word %q", word)
		}
	}
}

func TestTrafficNetDevParseAndIfaceLine(t *testing.T) {
	dir := tempDirRetry(t)
	fixture := filepath.Join(dir, "dev")
	body := "Inter-|   Receive                                                |  Transmit\n" +
		" face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n" +
		"    lo: 999999 10 0 0 0 0 0 0 888888 10 0 0 0 0 0 0\n" +
		"  eth0: 1000 10 0 0 0 0 0 0 2000 10 0 0 0 0 0 0\n" +
		"  eth1: 500 5 0 0 0 0 0 0 700 5 0 0 0 0 0 0\n"
	if err := os.WriteFile(fixture, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	oldPath, oldIn, oldOut, oldOK := trafficNetDevPath, trafficIfaceBaseIn, trafficIfaceBaseOut, trafficIfaceBaseOK
	defer func() {
		trafficNetDevPath, trafficIfaceBaseIn, trafficIfaceBaseOut, trafficIfaceBaseOK = oldPath, oldIn, oldOut, oldOK
	}()
	trafficNetDevPath = fixture
	in, out, ok := trafficReadNetDev()
	if !ok || in != 1500 || out != 2700 {
		t.Fatalf("netdev parse = %d/%d ok=%v, want 1500/2700 (loopback excluded)", in, out, ok)
	}
	trafficIfaceBaseIn, trafficIfaceBaseOut, trafficIfaceBaseOK = 500, 700, true
	if line := trafficIfaceLine(); !strings.Contains(line, "本进程启动以来") ||
		!strings.Contains(line, "1000 B") || !strings.Contains(line, "1.95 KB") ||
		!strings.Contains(line, "残差") || !strings.Contains(line, "不摊派到任何分类") {
		t.Errorf("iface line = %q", line)
	}
	// Unreadable counters are stated plainly, never faked.
	trafficNetDevPath = filepath.Join(dir, "missing")
	if line := trafficIfaceLine(); !strings.Contains(line, "读不到") {
		t.Errorf("unreadable iface line = %q", line)
	}
	trafficIfaceBaseOK = false
	if line := trafficIfaceLine(); !strings.Contains(line, "读不到") {
		t.Errorf("no-baseline iface line = %q", line)
	}
}

func TestTrafficConcurrentAdds(t *testing.T) {
	s := trafficTestState(t)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 250; j++ {
				s.trafficAdd("udp", 2, 3)
				s.trafficConn("udp")
			}
		}()
	}
	wg.Wait()
	_, total := s.trafficSnapshot()
	want := trafficCounters{In: 4000, Out: 6000, Conns: 2000}
	if total["udp"] != want {
		t.Errorf("concurrent total udp = %+v, want %+v", total["udp"], want)
	}
}

// Adds racing flushes continuously must still all persist:
// after the dust settles one final flush lands the full
// counters a restart reads back.
func TestTrafficConcurrentFlushAndAdd(t *testing.T) {
	s := trafficTestState(t)
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				s.trafficAdd("ws", 1, 2)
			}
		}()
	}
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				s.trafficFlush()
			}
		}()
	}
	wg.Wait()
	s.trafficFlush()
	rt := s.trafficRT()
	rt.mu.Lock()
	dirty := rt.dirty
	rt.mu.Unlock()
	if dirty {
		t.Fatal("final flush left dirty set")
	}
	s2 := &runtimeState{runtimeDir: s.runtimeDir}
	if _, total := s2.trafficSnapshot(); total["ws"] != (trafficCounters{In: 800, Out: 1600}) {
		t.Errorf("persisted ws after concurrent flush/add = %+v, want 800/1600", total["ws"])
	}
}

func TestTrafficDamagedStateRecoversFromBackup(t *testing.T) {
	s := trafficTestState(t)
	s.trafficAdd("site", 42, 43)
	s.trafficFlush()
	// Corrupt the main sealed file; the .bak must carry the day.
	main := filepath.Join(s.runtimeDir, ".c8")
	if err := os.WriteFile(main, []byte{0x00, 0x01, 0x02, 0x03}, 0600); err != nil {
		t.Fatal(err)
	}
	s2 := &runtimeState{runtimeDir: s.runtimeDir}
	if _, total := s2.trafficSnapshot(); total["site"] != (trafficCounters{In: 42, Out: 43}) {
		t.Errorf("backup-recovered total site = %+v", total["site"])
	}
}
