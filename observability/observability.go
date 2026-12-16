// Package observability is the group-18 construction unit for the simple
// refactor: one closed dead-reason vocabulary, one status source of truth,
// panel wording derived only from that status, connector-line classification
// at the point closest to the fact, and a sanitized in-gate ring buffer so
// connector logs are neither swallowed nor leaked outside the gate.
//
// Integration contract (see report.md): the host/supervisor owns a Store,
// writes every transition through it, and panel/subscription/TG/log all read
// Snapshot() + LiveNow(). Nobody re-derives tunnel state from config, env,
// mode fields, or credential pairs.
package observability

import (
	"fmt"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// Reason is the closed dead-reason vocabulary. Adding a word requires
// updating this table, PanelText, and the tests together — that friction is
// intentional, it is what keeps four vocabularies from growing back.
type Reason string

const (
	ReasonNone            Reason = ""
	ReasonOff             Reason = "off"              // user decision, not a fault
	ReasonDownload        Reason = "download"         // connector module not fetched
	ReasonLoad            Reason = "load"             // dlopen/map failed (incl. noexec)
	ReasonArch            Reason = "arch"             // terminal: wrong architecture
	ReasonLibc            Reason = "libc"             // terminal: libc mismatch
	ReasonCPU             Reason = "cpu"              // terminal: CPU features missing
	ReasonEdgeUnreachable Reason = "edge-unreachable" // edge :7844 not reachable
	ReasonEdgeRejected    Reason = "edge-rejected"    // edge refused registration
	ReasonIngressMismatch Reason = "ingress-mismatch" // registered, origin mismatch
	ReasonQuickAPI        Reason = "quick-api"        // quick-tunnel registration API
	ReasonDNS             Reason = "dns"              // name resolution failed
	ReasonStopped         Reason = "stopped"          // was running, now is not
	ReasonWarming         Reason = "warming"          // transition only, never terminal
	ReasonUnknown         Reason = "unknown"          // genuinely unknown; detail carries last line
)

var allReasons = map[Reason]bool{
	ReasonNone: true, ReasonOff: true, ReasonDownload: true, ReasonLoad: true,
	ReasonArch: true, ReasonLibc: true, ReasonCPU: true,
	ReasonEdgeUnreachable: true, ReasonEdgeRejected: true,
	ReasonIngressMismatch: true, ReasonQuickAPI: true, ReasonDNS: true,
	ReasonStopped: true, ReasonWarming: true, ReasonUnknown: true,
}

// Valid reports whether r is in the closed set.
func (r Reason) Valid() bool { return allReasons[r] }

// Terminal reports whether retrying can never help on this host.
func (r Reason) Terminal() bool {
	return r == ReasonArch || r == ReasonLibc || r == ReasonCPU
}

// SuppressPublish is the single publish rule that replaces the old
// hard-failure word list: anything except "no reason" and the warming
// transition suppresses the tunnel node. A list can be forgotten; a rule
// cannot drift out of sync with the vocabulary.
func (r Reason) SuppressPublish() bool {
	return r != ReasonNone && r != ReasonWarming
}

// NormalizeLegacy maps words from the retired vocabularies (LINK_FAIL /
// cf_state) onto the closed set, once, at the boundary. Half-pair words
// (nodomain/notoken/nopair) no longer occur under the simple rule — a half
// pair means quick — so they normalize to no-reason and must not suppress
// publishing. Generic buckets (start/refused/manifest) fold into the stage
// that actually failed; the caller keeps the stage in Detail.
func NormalizeLegacy(word string) Reason {
	switch Reason(strings.ToLower(strings.TrimSpace(word))) {
	case "nodomain", "notoken", "nopair", "idle", "connecting", "up":
		return ReasonNone
	case "manifest":
		return ReasonDownload
	case "refused":
		return ReasonEdgeRejected
	case "start", "noanswer", "stopping":
		return ReasonStopped
	case "noexec":
		return ReasonLoad
	default:
		r := Reason(strings.ToLower(strings.TrimSpace(word)))
		if r.Valid() {
			return r
		}
		return ReasonUnknown
	}
}

// Mode is derived in exactly one place (the tunnel decision); observability
// only carries it for display.
type Mode string

const (
	ModeOff   Mode = "off"
	ModeQuick Mode = "quick"
	ModeFixed Mode = "fixed"
)

// Phase is the lifecycle phase. DegradedQuick is a phase, not a reason: the
// tunnel is live, but not the way the user configured it.
type Phase string

const (
	PhaseOff           Phase = "off"
	PhaseStarting      Phase = "starting"
	PhaseUp            Phase = "up"
	PhaseDegradedQuick Phase = "degraded-quick"
	PhaseRetrying      Phase = "retrying"
	PhaseFailed        Phase = "failed"
)

// Status is the single source of truth. Panel, subscription publishing, TG
// notification and log lines all render from a Snapshot of this struct.
type Status struct {
	Want    bool      // the one switch: does the user want a tunnel
	Mode    Mode      // quick | fixed | off, derived once by the decision
	Phase   Phase     //
	Reason  Reason    // closed set; empty when up/off-without-fault
	Detail  string    // one sanitized sentence; never contains secrets/hosts
	Since   time.Time // start of current phase (warming age, countdowns)
	Host    string    // published host only; empty until registration is real
	NextTry time.Time // next retry/fallback; zero = no retry scheduled
	// NotifyETASeconds, when >0, tells the panel a TG card will be re-sent
	// within that window, so "no TG yet" is not mistaken for failure.
	NotifyETASeconds int
}

// LiveNow is the one publish/display predicate. Phase up (or degraded-quick)
// AND a real published host. Config hostnames never count.
func (s Status) LiveNow() bool {
	return (s.Phase == PhaseUp || s.Phase == PhaseDegradedQuick) &&
		s.Host != "" && !s.Reason.SuppressPublish()
}

// Store owns the current Status. Writers go through Update; readers take a
// Snapshot. There is no second copy to disagree with.
type Store struct {
	mu sync.RWMutex
	st Status
}

func NewStore(initial Status) *Store {
	if initial.Since.IsZero() {
		initial.Since = time.Now()
	}
	return &Store{st: sanitizeStatus(initial)}
}

func (s *Store) Snapshot() Status {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.st
}

// Update applies fn to a copy, sanitizes, validates the reason against the
// closed set (invalid words become unknown rather than leaking a fifth
// vocabulary into the panel), and stamps Since when the phase changes.
func (s *Store) Update(now time.Time, fn func(*Status)) Status {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := s.st
	fn(&next)
	if next.Phase != s.st.Phase || next.Reason != s.st.Reason {
		next.Since = now
	}
	s.st = sanitizeStatus(next)
	return s.st
}

func sanitizeStatus(st Status) Status {
	if !st.Reason.Valid() {
		st.Reason = ReasonUnknown
	}
	st.Detail = Sanitize(st.Detail)
	// A host is only ever shown when live; clearing it elsewhere makes the
	// "status card shows a dead entry point" bug structurally impossible.
	if st.Phase != PhaseUp && st.Phase != PhaseDegradedQuick {
		st.Host = ""
	}
	return st
}

// WarmingLimit is how long "starting" may last before it must escalate to a
// concrete reason or a fallback. Infinite warming is the bug this kills.
const WarmingLimit = 120 * time.Second

// ProbeResult mirrors cf_probe: 1 = edge reachable, 0 = unreachable,
// 2 = DNS failure, anything else = no information.
type ProbeResult int

const (
	ProbeReachable   ProbeResult = 1
	ProbeUnreachable ProbeResult = 0
	ProbeDNS         ProbeResult = 2
	ProbeNone        ProbeResult = -1
)

// EscalateWarming converts an over-age warming status into a concrete
// retrying status. It never invents a cause: probe evidence names
// edge/dns, otherwise the last classified connector reason is kept, and if
// there is none the honest word is unknown. Returns (status, escalated).
func EscalateWarming(st Status, now time.Time, probe ProbeResult, lastClassified Reason) (Status, bool) {
	if st.Phase != PhaseStarting || now.Sub(st.Since) < WarmingLimit {
		return st, false
	}
	st.Phase = PhaseRetrying
	switch probe {
	case ProbeUnreachable:
		st.Reason = ReasonEdgeUnreachable
	case ProbeDNS:
		st.Reason = ReasonDNS
	default:
		if lastClassified.Valid() && lastClassified != ReasonNone && lastClassified != ReasonWarming {
			st.Reason = lastClassified
		} else {
			st.Reason = ReasonUnknown
		}
	}
	st.Host = ""
	return sanitizeStatus(st), true
}

// ParseLastErr consumes the connector's cf_lasterr export in "code|detail"
// form. This is the wiring the 502 hunt found missing: the export existed,
// the host never called it. Unknown codes degrade to unknown, detail is
// sanitized, and a bare legacy word is normalized.
func ParseLastErr(raw string) (Reason, string) {
	code, detail, _ := strings.Cut(raw, "|")
	r := NormalizeLegacy(code)
	if strings.TrimSpace(code) == "" {
		r = ReasonNone
	}
	return r, Sanitize(detail)
}

// --- Connector line classification (drain side) ---

// EventKind is what a connector output line means to the state machine.
type EventKind int

const (
	EventNone EventKind = iota
	EventRegistered
	EventQuickDomain
	EventDisconnected
	EventError
)

// Classification is the result of classifying one connector line. Detail is
// already sanitized and safe for panel/log.
type Classification struct {
	Kind   EventKind
	Reason Reason // set when Kind == EventError or EventDisconnected
	Detail string
}

type errPattern struct {
	re     *regexp.Regexp
	reason Reason
}

var errPatterns = []errPattern{
	{regexp.MustCompile(`(?i)(ingress|origin).*(mismatch|not found|502|bad gateway)|failed to connect to origin`), ReasonIngressMismatch},
	{regexp.MustCompile(`(?i)(unauthorized|forbidden|invalid token|authentication failed|registration (was )?rejected|tunnel credentials)`), ReasonEdgeRejected},
	{regexp.MustCompile(`(?i)(trycloudflare|quick tunnel).*(429|rate.?limit|too many|failed to (create|request))|api\.cloudflare.*(429|5\d\d)`), ReasonQuickAPI},
	{regexp.MustCompile(`(?i)(no such host|name resolution|dns.*(fail|error)|server misbehaving)`), ReasonDNS},
	{regexp.MustCompile(`(?i)(dial tcp.*(timeout|refused|unreachable)|connection refused|i/o timeout|network is unreachable|7844)`), ReasonEdgeUnreachable},
	{regexp.MustCompile(`(?i)(connection (terminated|closed|lost)|disconnected|unregistered)`), ReasonStopped},
}

var (
	reRegistered = regexp.MustCompile(`(?i)registered tunnel connection`)
	reQuick      = regexp.MustCompile(`(?i)trycloudflare\.com`)
)

// ClassifyLine names the reason at the point closest to the fact — inside
// the connector drain — and nowhere downstream rewrites it into a generic
// bucket. Unmatched lines are EventNone: they still go to the ring buffer
// (not swallowed), they just don't move the state machine.
func ClassifyLine(line string) Classification {
	switch {
	case reRegistered.MatchString(line):
		return Classification{Kind: EventRegistered, Detail: "registered"}
	case reQuick.MatchString(line):
		// Host itself is extracted by the existing domain path, never
		// copied into Detail (detail must stay host-free).
		return Classification{Kind: EventQuickDomain, Detail: "quick domain assigned"}
	}
	for _, p := range errPatterns {
		if p.re.MatchString(line) {
			kind := EventError
			if p.reason == ReasonStopped {
				kind = EventDisconnected
			}
			return Classification{Kind: kind, Reason: p.reason, Detail: Sanitize(line)}
		}
	}
	return Classification{Kind: EventNone, Detail: Sanitize(line)}
}

// --- Sanitization: logs must not print secrets ---

var (
	reURLHost   = regexp.MustCompile(`(?i)\b[a-z][a-z0-9+.-]*://[^\s/'"]+`)
	reDomain    = regexp.MustCompile(`(?i)\b(?:[a-z0-9-]+\.)+(?:com|net|org|io|dev|app|xyz|top|cn|me|info|cloud|workers\.dev|trycloudflare\.com)\b`)
	reKVSecret  = regexp.MustCompile(`(?i)\b(token|secret|password|passwd|auth|credential|api[_-]?key|uuid|private[_-]?key)\b(\s*[:=]\s*|\s+)(\S+)`)
	reBearer    = regexp.MustCompile(`(?i)\bbearer\s+\S+`)
	reUUID      = regexp.MustCompile(`(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b`)
	reLongToken = regexp.MustCompile(`\b[A-Za-z0-9+/=_-]{40,}\b`)
	reIPv4      = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?\b`)
)

const maxLineBytes = 512

// Sanitize makes a string safe for panel detail, ring buffer and logs:
// URLs/domains/IPs become placeholders, secret-shaped values are redacted,
// and the result is truncated on a rune boundary. It is applied on write,
// not on display, so no consumer can forget.
func Sanitize(s string) string {
	s = reURLHost.ReplaceAllString(s, "<url>")
	s = reBearer.ReplaceAllString(s, "Bearer <redacted>")
	s = reKVSecret.ReplaceAllString(s, "$1=<redacted>")
	s = reUUID.ReplaceAllString(s, "<redacted>")
	s = reDomain.ReplaceAllString(s, "<host>")
	s = reIPv4.ReplaceAllString(s, "<ip>")
	s = reLongToken.ReplaceAllString(s, "<redacted>")
	s = strings.Map(func(r rune) rune {
		if r == '\n' || r == '\r' || r == '\t' {
			return ' '
		}
		return r
	}, s)
	s = strings.TrimSpace(s)
	if len(s) > maxLineBytes {
		s = s[:maxLineBytes]
		for !utf8.ValidString(s) {
			s = s[:len(s)-1]
		}
	}
	return s
}

// --- Ring buffer: connector logs are kept, in-gate only ---

const RingCapacity = 200 // 200 x 512B ≈ 100KB, affordable at 128MB

// Ring is a fixed-size, non-blocking, sanitized line buffer. Add never
// blocks the drain goroutine and never stores a raw line.
type Ring struct {
	mu    sync.Mutex
	lines []string
	next  int
	full  bool
}

func NewRing() *Ring { return &Ring{lines: make([]string, RingCapacity)} }

func (r *Ring) Add(line string) {
	clean := Sanitize(line)
	if clean == "" {
		return
	}
	r.mu.Lock()
	r.lines[r.next] = clean
	r.next = (r.next + 1) % RingCapacity
	if r.next == 0 {
		r.full = true
	}
	r.mu.Unlock()
}

// Lines returns the most recent n lines, oldest first.
func (r *Ring) Lines(n int) []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	total := r.next
	if r.full {
		total = RingCapacity
	}
	if n <= 0 || n > total {
		n = total
	}
	out := make([]string, 0, n)
	start := (r.next - n + RingCapacity) % RingCapacity
	for i := 0; i < n; i++ {
		out = append(out, r.lines[(start+i)%RingCapacity])
	}
	return out
}

// --- Panel wording: renders Status only, derives nothing ---

// PanelText is the in-gate plain-language line. The reason code stays in
// parentheses so a user can paste it back for a definitive diagnosis.
func PanelText(st Status, now time.Time) string {
	modeWord := map[Mode]string{ModeQuick: "临时隧道", ModeFixed: "固定隧道", ModeOff: "隧道"}[st.Mode]
	switch st.Phase {
	case PhaseOff:
		if st.Reason == ReasonOff {
			return "已关闭（开关关或 OFFLINE 硬关）"
		}
		return "已关闭"
	case PhaseStarting:
		age := int(now.Sub(st.Since).Seconds())
		if age < 0 {
			age = 0
		}
		return fmt.Sprintf("启动中 · %s（已 %ds，超 %ds 自动降级/重试）(warming)", modeWord, age, int(WarmingLimit.Seconds()))
	case PhaseUp:
		if st.Mode == ModeQuick {
			return fmt.Sprintf("运行中 · 临时隧道（%s，重启会变）", st.Host)
		}
		return fmt.Sprintf("运行中 · 固定隧道（%s）", st.Host)
	case PhaseDegradedQuick:
		return fmt.Sprintf("固定隧道注册失败，已降级临时隧道运行（%s；下次重启再试固定）(%s)", st.Host, codeOr(st.Reason, ReasonEdgeRejected))
	case PhaseFailed:
		return fmt.Sprintf("本机跑不了隧道模块，直连节点不受影响 (%s)", codeOr(st.Reason, ReasonUnknown))
	case PhaseRetrying:
		return retryText(st, now)
	default:
		return fmt.Sprintf("状态未知 (%s)", codeOr(st.Reason, ReasonUnknown))
	}
}

func retryText(st Status, now time.Time) string {
	what := map[Reason]string{
		ReasonEdgeUnreachable: "连不上边缘 7844",
		ReasonEdgeRejected:    "边缘拒绝注册（token 失效或绑定不对）",
		ReasonIngressMismatch: "已注册但源站对不上，请核对固定隧道 ingress 指向本机端口",
		ReasonQuickAPI:        "临时隧道注册接口不通或被限流",
		ReasonDNS:             "域名解析失败",
		ReasonDownload:        "隧道模块还没下载到",
		ReasonLoad:            "隧道模块加载失败",
		ReasonStopped:         "隧道连接已断开",
		ReasonUnknown:         "隧道启动失败，原因见连接器日志",
	}[st.Reason]
	if what == "" {
		what = "隧道暂不可用"
	}
	s := what
	if !st.NextTry.IsZero() {
		if d := int(st.NextTry.Sub(now).Seconds()); d > 0 {
			s += fmt.Sprintf("，%ds 后重试", d)
		} else {
			s += "，正在重试"
		}
	}
	if st.NotifyETASeconds > 0 {
		s += fmt.Sprintf("；通知将在 %ds 内补发", st.NotifyETASeconds)
	}
	return fmt.Sprintf("%s (%s)", s, codeOr(st.Reason, ReasonUnknown))
}

func codeOr(r, fallback Reason) Reason {
	if r == ReasonNone {
		return fallback
	}
	return r
}

// --- Log lines: stage + code, never a generic bucket, never a secret ---

// LogLine formats one host-console-safe line. Stage and reason code are
// mandatory parts of the format so a failure can never be logged as a
// bare "network error" again.
func LogLine(stage string, reason Reason, msg string, nextTry time.Time, now time.Time) string {
	line := fmt.Sprintf("%s: %s (%s)", Sanitize(stage), Sanitize(msg), codeOr(reason, ReasonUnknown))
	if !nextTry.IsZero() {
		if d := int(nextTry.Sub(now).Seconds()); d > 0 {
			line += fmt.Sprintf(" retry in %ds", d)
		}
	}
	return line
}

// PublishLine is logged on every published-node-set change so user node
// count, panel state and log reconcile from the same snapshot.
func PublishLine(published []string, suppressed Reason) string {
	if suppressed.SuppressPublish() {
		return fmt.Sprintf("nodes published: %d (%s; ws suppressed: %s)",
			len(published), strings.Join(published, ","), suppressed)
	}
	return fmt.Sprintf("nodes published: %d (%s)", len(published), strings.Join(published, ","))
}

// SaveOutcome keeps the three save states separate. A save must never
// report success while swallowing an apply failure or a queue.
type SaveOutcome struct {
	Saved   bool   // persisted to disk
	Applied bool   // engine actually switched
	Queued  bool   // rebuild queued, not yet applied
	Err     string // sanitized apply error, if any
}

func (o SaveOutcome) PanelText() string {
	switch {
	case o.Err != "":
		return "已保存，但应用失败：" + Sanitize(o.Err)
	case o.Queued:
		return "已保存，正在应用（排队中）"
	case o.Saved && o.Applied:
		return "已保存并已应用"
	case o.Saved:
		return "已保存"
	default:
		return "保存失败"
	}
}

// EngineLine anchors "did the new engine really arrive" in the log with
// version and source; CI green is not evidence the asset updated.
func EngineLine(version, source string) string {
	return fmt.Sprintf("engine loaded: version=%s source=%s", Sanitize(version), Sanitize(source))
}
