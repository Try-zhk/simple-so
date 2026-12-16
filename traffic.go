package main

// Traffic true-ledger: counters for bytes that actually moved
// through this process, per day (90 days) plus a running total,
// persisted sealed (traffic.dat, on disk .c8) so restarts keep
// them. Nothing estimates or invents numbers.
//
// Counting contract (trafficAdd / trafficConn):
//   - kind: "site" (site HTTP), "media" (fetch + playback),
//     "tcp"/"udp"/"ws" (node transports). Unknown kinds ignored.
//   - in = received by this process, out = sent by it. In/out
//     are always recorded and shown separately, never netted
//     or merged into one figure.
//   - Counting points differ per kind and the cards say so:
//     site = HTTP bytes with the visitor; media = both legs,
//     body only (in = fetched from origin, out = sent to the
//     player; same content counted once per direction); node
//     kinds = client-facing leg only, target leg never counted.
//     Not in the ledger: presence, UDP game datagrams, the
//     encrypted tunnel leg, this process's own other outbound,
//     TLS/TCP/IP headers and retransmissions. Connection counts
//     differ too (tcp: accepted incl. unauthenticated; ws:
//     accepted incl. failed handshakes; udp: each new peer).
//   - The category sum is not an interface total. The gap to
//     the interface counters is a residual (headers, other
//     processes, uncounted legs, different time windows),
//     labelled as residual and never apportioned across kinds.
//   - Negatives clamp to zero; a failed transfer counts only
//     bytes that really moved, which callers report honestly
//     from actual read/write returns (never declared lengths,
//     never estimates to fill a zero-copy blind spot).
//   - The whole-site total across deployments cannot be
//     measured here: shown only as an operator-filled value,
//     always labelled 后台填写, never derived from this ledger.
//
// Persistence: adds touch memory only; a debounced writer
// (15s) seals state + .bak. A failed write clears nothing and
// the next tick retries with the full counters.

import (
	"encoding/json"
	"fmt"
	"html"
	"math"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Fixed counter set in display order; labels/hasConns parallel.
var (
	trafficKinds    = []string{"site", "media", "tcp", "udp", "ws"}
	trafficLabels   = []string{"站点 HTTP", "媒体", "节点 TCP", "节点 UDP", "节点 WS"}
	trafficHasConns = []bool{false, false, true, true, true}
)

func trafficKindIndex(kind string) int {
	for i, k := range trafficKinds {
		if k == kind {
			return i
		}
	}
	return -1
}

type trafficCounters struct {
	In    int64 `json:"in"`
	Out   int64 `json:"out"`
	Conns int64 `json:"conns"`
}

// Persisted shape (unchanged): total per kind + per-day tallies
// by local date. Daily pruned to 90 days on write; total never.
type trafficState struct {
	Total map[string]*trafficCounters            `json:"total"`
	Daily map[string]map[string]*trafficCounters `json:"daily"`
}

type trafficRuntime struct {
	mu     sync.Mutex
	loaded bool
	st     *trafficState
	dirty  bool
	timer  *time.Timer
	// One version domain replaces the old three generation
	// counters: ver bumps on every counted add/conn; a flush
	// snapshots it (snapVer) with the counters and may clear
	// dirty only if ver has not moved since (a raced add is
	// not in the snapshot); writtenVer is the newest snapshot
	// known on disk, so an older snapshot landing late is
	// dropped and a failed write advances nothing.
	ver        int64
	snapVer    int64
	writtenVer int64
	saveMu     sync.Mutex
	saveWarnAt time.Time
}

var trafficRTs sync.Map // *runtimeState -> *trafficRuntime

func (s *runtimeState) trafficRT() *trafficRuntime {
	rt, _ := trafficRTs.LoadOrStore(s, &trafficRuntime{})
	return rt.(*trafficRuntime)
}

var (
	trafficSaveDelay = 15 * time.Second // var: tests shrink it
	trafficNow       = time.Now         // var: day-bucket clock
)

func trafficDayKey(t time.Time) string { return t.Format("2006-01-02") }

// Zone label for "today" (server's day, never the viewer's).
func trafficDayZoneLabel() string {
	name, off := trafficNow().Zone()
	sign := "+"
	if off < 0 {
		sign, off = "-", -off
	}
	label := fmt.Sprintf("UTC%s%02d:%02d", sign, off/3600, off%3600/60)
	if name != "" {
		return "服务器时区 " + name + "（" + label + "）"
	}
	return "服务器时区（" + label + "）"
}

// quarantine moves a damaged state file aside (fixed .bad name,
// latest copy only) so no save silently overwrites the evidence.
func trafficQuarantine(path, what string) {
	if err := os.Rename(path, path+".bad"); err == nil {
		_ = os.Chmod(path+".bad", 0600)
		consoleLogPush("[warn] " + what + "损坏，原件已隔离为 " + path + ".bad")
	} else {
		consoleLogPush("[warn] " + what + "损坏且隔离失败")
	}
}

// trafficLoadLocked reads sealed state once. Caller holds rt.mu.
// Damaged main is quarantined and .bak tried; only then counters
// start from zero, with a console warning either way.
func (s *runtimeState) trafficLoadLocked(rt *trafficRuntime) *trafficState {
	if rt.loaded {
		return rt.st
	}
	rt.loaded = true
	rt.st = &trafficState{
		Total: map[string]*trafficCounters{},
		Daily: map[string]map[string]*trafficCounters{},
	}
	path := s.statePath("traffic.dat")
	parse := func(raw []byte) *trafficState {
		var st trafficState
		if json.Unmarshal(raw, &st) != nil {
			return nil
		}
		if st.Total == nil {
			st.Total = map[string]*trafficCounters{}
		}
		if st.Daily == nil {
			st.Daily = map[string]map[string]*trafficCounters{}
		}
		// Drop unknown kinds, clamp negatives: a hand-edited or
		// torn file must not mint unlabelled counters.
		clean := func(m map[string]*trafficCounters) {
			for kind, c := range m {
				if trafficKindIndex(kind) < 0 || c == nil {
					delete(m, kind)
					continue
				}
				c.In, c.Out, c.Conns = max(c.In, 0), max(c.Out, 0), max(c.Conns, 0)
			}
		}
		clean(st.Total)
		for day, kinds := range st.Daily {
			if kinds == nil {
				delete(st.Daily, day)
				continue
			}
			clean(kinds)
		}
		return &st
	}
	if raw, ok := readStateFile(path); ok && len(raw) > 0 {
		if st := parse(raw); st != nil {
			rt.st = st
			return rt.st
		}
		trafficQuarantine(path, "流量统计状态")
	} else if _, err := os.Stat(path); err == nil {
		trafficQuarantine(path, "流量统计状态") // exists, seal damaged
	}
	if raw, ok := readStateFile(path + ".bak"); ok && len(raw) > 0 {
		if st := parse(raw); st != nil {
			rt.st = st
			consoleLogPush("[warn] 流量统计已从备份恢复")
			rt.dirty = true
			rt.ver++
			s.trafficScheduleLocked(rt)
			return rt.st
		}
		trafficQuarantine(path+".bak", "流量统计备份")
	} else if _, err := os.Stat(path + ".bak"); err == nil {
		trafficQuarantine(path+".bak", "流量统计备份") // seal damaged
	}
	return rt.st
}

// Saturating add: a wrapped-negative counter would read as
// traffic going backwards.
func trafficAddSat(cur, delta int64) int64 {
	if delta <= 0 {
		return cur
	}
	if cur > math.MaxInt64-delta {
		return math.MaxInt64
	}
	return cur + delta
}

// trafficBumpLocked applies a delta to today + total.
// Caller holds rt.mu and has loaded state.
func (s *runtimeState) trafficBumpLocked(rt *trafficRuntime, kind string, in, out, conns int64) {
	day := trafficDayKey(trafficNow())
	kinds, ok := rt.st.Daily[day]
	if !ok {
		kinds = map[string]*trafficCounters{}
		rt.st.Daily[day] = kinds
	}
	for _, m := range []map[string]*trafficCounters{rt.st.Total, kinds} {
		c, ok := m[kind]
		if !ok {
			c = &trafficCounters{}
			m[kind] = c
		}
		c.In = trafficAddSat(c.In, in)
		c.Out = trafficAddSat(c.Out, out)
		c.Conns = trafficAddSat(c.Conns, conns)
	}
	rt.dirty = true
	rt.ver++
	s.trafficScheduleLocked(rt)
}

// trafficAdd records bytes that really moved (see contract).
// Concurrent-safe; never blocks on disk.
func (s *runtimeState) trafficAdd(kind string, in, out int64) {
	if s == nil || trafficKindIndex(kind) < 0 {
		return
	}
	in, out = max(in, 0), max(out, 0)
	if in == 0 && out == 0 {
		return
	}
	rt := s.trafficRT()
	rt.mu.Lock()
	s.trafficLoadLocked(rt)
	s.trafficBumpLocked(rt, kind, in, out, 0)
	rt.mu.Unlock()
}

// trafficConn records one accepted connection/session for kind.
func (s *runtimeState) trafficConn(kind string) {
	if s == nil || trafficKindIndex(kind) < 0 {
		return
	}
	rt := s.trafficRT()
	rt.mu.Lock()
	s.trafficLoadLocked(rt)
	s.trafficBumpLocked(rt, kind, 0, 0, 1)
	rt.mu.Unlock()
}

// Debounce: first dirty add arms the window; later adds inside
// it coalesce, bounding persistence lag to one window.
func (s *runtimeState) trafficScheduleLocked(rt *trafficRuntime) {
	if rt.timer != nil {
		return
	}
	rt.timer = time.AfterFunc(trafficSaveDelay, func() {
		rt.mu.Lock()
		rt.timer = nil
		rt.mu.Unlock()
		s.trafficFlush()
	})
}

// trafficFlush writes counters if dirty. Failure advances
// nothing and re-arms the retry; an add racing the write keeps
// dirty set (ver moved) and re-arms, so it persists next tick.
func (s *runtimeState) trafficFlush() {
	rt := s.trafficRT()
	rt.mu.Lock()
	s.trafficLoadLocked(rt)
	if !rt.dirty {
		rt.mu.Unlock()
		return
	}
	cutoff := trafficDayKey(trafficNow().AddDate(0, 0, -89))
	for day := range rt.st.Daily {
		if day < cutoff {
			delete(rt.st.Daily, day)
		}
	}
	raw, err := json.Marshal(rt.st)
	if err != nil {
		rt.mu.Unlock()
		consoleLogPush("[warn] 流量统计保存失败：" + err.Error())
		return
	}
	rt.snapVer = rt.ver
	snap := rt.ver
	rt.mu.Unlock()

	rt.saveMu.Lock()
	defer rt.saveMu.Unlock()
	if snap <= rt.writtenVer {
		return // a newer snapshot already landed
	}
	path := s.statePath("traffic.dat")
	if err := writeSealedState(path, raw); err != nil {
		rt.mu.Lock()
		warn := trafficNow().Sub(rt.saveWarnAt) >= time.Minute
		if warn {
			rt.saveWarnAt = trafficNow()
		}
		s.trafficScheduleLocked(rt)
		rt.mu.Unlock()
		if warn {
			consoleLogPush("[warn] 流量统计保存失败：" + err.Error())
		}
		return
	}
	rt.writtenVer = snap
	_ = writeSealedState(path+".bak", raw) // best-effort backup
	rt.mu.Lock()
	if rt.ver == snap {
		rt.dirty = false
	} else {
		rt.dirty = true
		s.trafficScheduleLocked(rt)
	}
	rt.mu.Unlock()
}

// trafficSnapshot: copies of today + total per kind. Console
// card and public block render from this one snapshot, so the
// two faces can never show different numbers.
func (s *runtimeState) trafficSnapshot() (today, total map[string]trafficCounters) {
	rt := s.trafficRT()
	rt.mu.Lock()
	defer rt.mu.Unlock()
	st := s.trafficLoadLocked(rt)
	today = map[string]trafficCounters{}
	total = map[string]trafficCounters{}
	dayKinds := st.Daily[trafficDayKey(trafficNow())]
	for _, kind := range trafficKinds {
		if c := dayKinds[kind]; c != nil {
			today[kind] = *c
		}
		if c := st.Total[kind]; c != nil {
			total[kind] = *c
		}
	}
	return today, total
}

func trafficFmtBytes(n int64) string {
	if n < 0 {
		n = 0
	}
	units := []string{"B", "KB", "MB", "GB", "TB", "PB"}
	v, u := float64(n), 0
	for v >= 1024 && u < len(units)-1 {
		v, u = v/1024, u+1
	}
	if u == 0 {
		return fmt.Sprintf("%d B", n)
	}
	return fmt.Sprintf("%.2f %s", v, units[u])
}

// Whole-site row: operator-filled true value only
// (TRAFFIC_MANUAL_TOTAL_BYTES + optional note), always labelled
// 后台填写. Public face never shows the variable name or filling
// instructions; unset/unusable is just 未填写 there. The note is
// public text; the console says so. Parse matches the backend
// save path (ParseUint 64) and saturates above MaxInt64, so
// every saved value displays.
func (s *runtimeState) trafficManualLine() string { return s.trafficManualLineFor(false) }
func (s *runtimeState) trafficManualLinePublic() string {
	return s.trafficManualLineFor(true)
}

func (s *runtimeState) trafficManualLineFor(public bool) string {
	raw := strings.TrimSpace(s.getEnv("TRAFFIC_MANUAL_TOTAL_BYTES", ""))
	note := strings.TrimSpace(s.getEnv("TRAFFIC_MANUAL_NOTE", ""))
	notePart := ""
	if note != "" {
		label := "；备注（公开可见）："
		if public {
			label = "；备注："
		}
		notePart = label + html.EscapeString(note)
	}
	u, err := strconv.ParseUint(raw, 10, 64)
	if raw == "" || err != nil {
		if public {
			return "全站汇总·后台填写：未填写" + notePart
		}
		if raw == "" {
			return "全站汇总·后台填写：未填写（在后台变量 TRAFFIC_MANUAL_TOTAL_BYTES 填写真值后显示）" + notePart
		}
		return "全站汇总·后台填写：填写值无法识别（请填纯数字字节数），当前不显示汇总数" + notePart
	}
	n := int64(math.MaxInt64)
	if u <= math.MaxInt64 {
		n = int64(u)
	}
	return fmt.Sprintf("全站汇总·后台填写：%s（%d 字节）", trafficFmtBytes(n), n) + notePart
}

// --- interface cross-check (console only) --------------------
// /proc/net/dev covers the whole namespace (all processes,
// headers, retransmissions), so it reads higher than the
// ledger. Shown as growth since process start; loopback
// excluded (local legs would double-count). The difference is
// residual, labelled, never apportioned.

var trafficNetDevPath = "/proc/net/dev" // var: test fixture

var (
	trafficIfaceBaseIn  int64
	trafficIfaceBaseOut int64
	trafficIfaceBaseOK  bool
)

func init() {
	trafficIfaceBaseIn, trafficIfaceBaseOut, trafficIfaceBaseOK = trafficReadNetDev()
}

func trafficReadNetDev() (in, out int64, ok bool) {
	raw, err := os.ReadFile(trafficNetDevPath)
	if err != nil {
		return 0, 0, false
	}
	for _, line := range strings.Split(string(raw), "\n") {
		name, rest, found := strings.Cut(line, ":")
		if !found || strings.TrimSpace(name) == "lo" {
			continue
		}
		fields := strings.Fields(rest)
		if len(fields) < 9 {
			continue
		}
		rx, err1 := strconv.ParseInt(fields[0], 10, 64)
		tx, err2 := strconv.ParseInt(fields[8], 10, 64)
		if err1 != nil || err2 != nil || rx < 0 || tx < 0 {
			continue
		}
		in, out, ok = in+rx, out+tx, true
	}
	return in, out, ok
}

func trafficIfaceLine() string {
	if !trafficIfaceBaseOK {
		return "网卡对照（/proc/net/dev）：进程启动时读不到网卡计数，无法给出增量"
	}
	in, out, ok := trafficReadNetDev()
	if !ok {
		return "网卡对照（/proc/net/dev）：现在读不到网卡计数，无法给出增量"
	}
	dIn, dOut, note := in-trafficIfaceBaseIn, out-trafficIfaceBaseOut, ""
	if dIn < 0 || dOut < 0 { // counter reset: that direction shows current
		if dIn < 0 {
			dIn = in
		}
		if dOut < 0 {
			dOut = out
		}
		note = "（网卡计数中途重置过，重置方向显示当前值）"
	}
	return fmt.Sprintf("网卡对照（/proc/net/dev，不含回环）：本进程启动以来进 %s · 出 %s%s；"+
		"网卡数含同机其他进程与协议开销，时段与分类累计不同（分类含重启前）；"+
		"两者之差为残差，只明标为残差，不摊派到任何分类",
		trafficFmtBytes(dIn), trafficFmtBytes(dOut), note)
}

// Console card (inside the gate): all five kinds today+total,
// in/out separate, node connection counts, category sum
// labelled non-interface, operator-filled whole-site row,
// interface cross-check with residual labelled.
func (s *runtimeState) trafficCardHTML() string {
	today, total := s.trafficSnapshot()
	var b strings.Builder
	b.WriteString(`<div class="card"><strong>流量统计</strong> ` +
		`<span class="muted">本站真实自动统计：应用层实际进出字节（不含协议头与重传），按日保留 90 天，重启不丢；` +
		`今日按` + html.EscapeString(trafficDayZoneLabel()) + `分日。` +
		`口径：各分类计数点不同——站点按与访客往来的 HTTP 字节计；` +
		`媒体进为从源站取回、出为发给播放端，只计正文（body）字节，同一内容进出各计一次（双腿）；` +
		`节点 TCP/UDP/WS 只计与客户端往来的一腿（进为客户端发来、出为发回客户端），与目标往来的一腿不计。` +
		`在线状态（presence）、UDP 游戏报文、隧道加密腿、本进程自身对外流量不在账内。` +
		`连接数定义不同：TCP 按接入计（含未鉴权的），WS 按接入计（含失败握手的），UDP 按新对端（peer）计，不可直接相加比较。</span>`)
	var sumToday, sumTotal trafficCounters
	for i, kind := range trafficKinds {
		t, tot := today[kind], total[kind]
		sumToday.In, sumToday.Out = sumToday.In+t.In, sumToday.Out+t.Out
		sumTotal.In, sumTotal.Out = sumTotal.In+tot.In, sumTotal.Out+tot.Out
		// Kinds that record no connections omit the segment
		// until a count exists (a shown 0 would read measured).
		conn := func(c trafficCounters) string {
			if !trafficHasConns[i] && c.Conns == 0 {
				return ""
			}
			return fmt.Sprintf(" · 连接 %d 次", c.Conns)
		}
		fmt.Fprintf(&b, `<p class="note">%s：今日进 %s · 出 %s%s；累计进 %s · 出 %s%s</p>`,
			trafficLabels[i],
			trafficFmtBytes(t.In), trafficFmtBytes(t.Out), conn(t),
			trafficFmtBytes(tot.In), trafficFmtBytes(tot.Out), conn(tot))
	}
	fmt.Fprintf(&b, `<p class="note">本站合计（各分类之和，非网卡总量）：今日进 %s · 出 %s；累计进 %s · 出 %s；`+
		`与网卡对照的差为残差（协议头、重传、同机其他进程、未计的腿与时段不同），不摊派到任何分类</p>`,
		trafficFmtBytes(sumToday.In), trafficFmtBytes(sumToday.Out),
		trafficFmtBytes(sumTotal.In), trafficFmtBytes(sumTotal.Out))
	b.WriteString(`<p class="note">` + s.trafficManualLine() + `</p>`)
	b.WriteString(`<p class="note">全站汇总的备注为公开可见文字（本站流量区同步显示），请勿填写私密内容；全站汇总只填独立来源真值并在备注写明来源与时窗，时窗不对齐时不与自动统计相减。</p>`)
	b.WriteString(`<p class="note">` + html.EscapeString(trafficIfaceLine()) + `</p></div>`)
	return b.String()
}

// Public block: double row only — automatic site+media
// (today+total, in/out separate) and operator-filled whole-
// site row. Node kinds, category sum, interface, residual,
// connection counts and backend names never appear here.
func (s *runtimeState) trafficPublicHTML() string {
	today, total := s.trafficSnapshot()
	var b strings.Builder
	b.WriteString(`<div class="card"><strong>本站流量</strong> ` +
		`<span class="muted">本站服务与媒体的真实流量统计，今日按` + html.EscapeString(trafficDayZoneLabel()) + `分日。` +
		`各分类计数点不同：本站服务按与访客往来的字节计；` +
		`媒体进为从源站取回、出为发给播放端，只计正文（body）字节，同一内容进出各计一次。</span>`)
	for _, row := range []struct{ kind, label string }{{"site", "本站服务"}, {"media", "媒体"}} {
		t, tot := today[row.kind], total[row.kind]
		fmt.Fprintf(&b, `<p class="note">%s：今日进 %s · 出 %s；累计进 %s · 出 %s</p>`,
			row.label,
			trafficFmtBytes(t.In), trafficFmtBytes(t.Out),
			trafficFmtBytes(tot.In), trafficFmtBytes(tot.Out))
	}
	b.WriteString(`<p class="note">` + s.trafficManualLinePublic() + `</p></div>`)
	return b.String()
}
