// Package publishstate is group07's single publish snapshot.
//
// One Compute() decides what is published; subscription, TG card,
// console rows and copy buttons only render that snapshot. Nobody
// re-judges. The configured fixed hostname is an input for mismatch
// checking only and is structurally absent from PublishState, so
// after a fixed->quick fallback no renderer can read the dead name.
package publishstate

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"sort"
	"strings"
	"sync"
	"time"
)

type NodeKind string

const (
	Reality NodeKind = "reality"
	HY2     NodeKind = "hy2"
	VMess   NodeKind = "vmess"
)

var order = []NodeKind{Reality, HY2, VMess}

// RelayEvent is the connector's only report channel (single writer).
// Host is a live, registered name; it never comes from config/environ
// arbitration. Mode is "quick" or "fixed".
type RelayEvent struct {
	State string // registering | live | failed | off
	Host  string
	Mode  string
	Err   string // original wording, shown verbatim in console/TG
}

// Inputs is everything Compute may look at, gathered once by caller.
type Inputs struct {
	WantTCP, WantUDP, WantWS bool // manual off already applied; absent=on
	TunnelOn                 bool
	BoundTCP, BoundUDP       bool
	BoundWS                  bool // in-ws inbound bound (lazy bind done)
	CertOK                   bool
	Relay                    RelayEvent
	// ConfiguredFixedHost: user intent only. Used solely to reject a
	// fixed live event naming a different host. Never published.
	ConfiguredFixedHost string
	// Rendered node URIs (caller owns secrets/ports). VMess URI must
	// embed the live relay host or it is withheld (stale-render guard).
	URI map[NodeKind]string
}

type NodeState struct {
	Kind      NodeKind
	Want      bool
	Live      bool
	Published bool
	Reason    string // console wording when not published
	URI       string // only when Published
}

// PublishState is immutable once computed. Version is a content hash:
// same published set => same version, across restarts.
type PublishState struct {
	Version   string
	Seq       uint64 // store-local monotonic counter, not in hash
	RelayHost string // live host only; "" unless live
	RelayMode string // quick | fixed | ""
	Nodes     []NodeState
}

func (p PublishState) PublishedURIs() []string {
	var out []string
	for _, n := range p.Nodes {
		if n.Published {
			out = append(out, n.URI)
		}
	}
	return out
}

func Compute(in Inputs) PublishState {
	liveHost, mode := "", ""
	if in.TunnelOn && in.Relay.State == "live" {
		h := strings.ToLower(strings.TrimSpace(in.Relay.Host))
		// Fixed live event must name the configured host; a mismatch
		// is a connector error, not a publishable name.
		if in.Relay.Mode == "fixed" && in.ConfiguredFixedHost != "" &&
			h != strings.ToLower(strings.TrimSpace(in.ConfiguredFixedHost)) {
			h = ""
		}
		if h != "" {
			liveHost, mode = h, in.Relay.Mode
		}
	}
	nodes := make([]NodeState, 0, 3)
	for _, k := range order {
		n := NodeState{Kind: k}
		switch k {
		case Reality:
			n.Want, n.Live = in.WantTCP, in.BoundTCP
			n.Reason = reason(!in.WantTCP, "手动停用", !in.BoundTCP, "引擎未起")
		case HY2:
			n.Want, n.Live = in.WantUDP, in.BoundUDP && in.CertOK
			n.Reason = reason(!in.WantUDP, "手动停用", !in.CertOK, "证书不可用", !in.BoundUDP, "绑定失败")
		case VMess:
			n.Want = in.WantWS
			n.Live = liveHost != "" && in.BoundWS
			switch {
			case !in.WantWS:
				n.Reason = "手动停用"
			case !in.TunnelOn || in.Relay.State == "off":
				n.Reason = "隧道已关"
			case in.Relay.State == "failed":
				n.Reason = "连接器失败: " + in.Relay.Err
			case liveHost == "":
				n.Reason = "等隧道注册"
			case !in.BoundWS:
				n.Reason = "等隧道注册"
			}
		}
		if n.Want && n.Live {
			uri := in.URI[k]
			// Stale-render guard: a VMess URI rendered against an old
			// (e.g. dead fixed) host must not ride this snapshot.
			if k == VMess && !strings.Contains(uri, liveHost) {
				n.Reason = "等隧道注册"
			} else if uri != "" {
				n.Published, n.URI, n.Reason = true, uri, ""
			} else {
				n.Reason = "引擎未起"
			}
		}
		nodes = append(nodes, n)
	}
	p := PublishState{RelayHost: liveHost, RelayMode: mode, Nodes: nodes}
	p.Version = p.hash()
	return p
}

func reason(pairs ...interface{}) string {
	for i := 0; i+1 < len(pairs); i += 2 {
		if pairs[i].(bool) {
			return pairs[i+1].(string)
		}
	}
	return ""
}

func (p PublishState) hash() string {
	parts := []string{p.RelayHost, p.RelayMode}
	for _, n := range p.Nodes {
		parts = append(parts, string(n.Kind), n.URI, n.Reason)
	}
	sum := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return hex.EncodeToString(sum[:8])
}

// --- Renderers: same snapshot in, no re-judging ---

func (p PublishState) Subscription() string {
	return base64.StdEncoding.EncodeToString(
		[]byte(strings.Join(p.PublishedURIs(), "\n")))
}

func (p PublishState) ConsoleRows() []string {
	rows := make([]string, 0, len(p.Nodes))
	for _, n := range p.Nodes {
		if n.Published {
			rows = append(rows, string(n.Kind)+": 已公布 "+n.URI)
		} else {
			rows = append(rows, string(n.Kind)+": 未公布 ("+n.Reason+")")
		}
	}
	return rows
}

// TGCard renders exactly the published set plus honest pending reasons,
// so a warming first card carries the 2 direct nodes and says the
// tunnel will be re-sent when it registers (no warm-grace withholding).
func (p PublishState) TGCard() string {
	var b strings.Builder
	b.WriteString("节点 v=" + p.Version + "\n")
	for _, n := range p.Nodes {
		if n.Published {
			b.WriteString(n.URI + "\n")
		} else {
			b.WriteString(string(n.Kind) + ": " + n.Reason + "\n")
		}
	}
	b.WriteString("订阅: " + p.Subscription())
	return b.String()
}

// --- Store: single holder, version-change = TG trigger ---

type Store struct {
	mu  sync.RWMutex
	cur PublishState
	seq uint64
}

func (s *Store) Update(in Inputs) (PublishState, bool) {
	next := Compute(in)
	s.mu.Lock()
	defer s.mu.Unlock()
	if next.Version == s.cur.Version && s.seq > 0 {
		return s.cur, false
	}
	s.seq++
	next.Seq = s.seq
	s.cur = next
	return next, true
}

func (s *Store) Get() PublishState {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.cur
}

// TGDecision is the whole TG publish judgement: send iff version
// differs from last sent, after a short stability window. A late
// tunnel registration adds a node (completeness upgrade) and bypasses
// the rename-merge window; a pure hostname rename within 10 minutes
// of the last card waits, so restarts don't spam. Sending-layer
// discipline (egress gate, failure debt, honeypot debounce) stays
// outside this function and is unchanged.
func TGDecision(cur, lastSent PublishState, changedAt, lastSentAt, now time.Time) (send bool, why string) {
	if cur.Version == lastSent.Version {
		return false, "same-version"
	}
	if now.Sub(changedAt) < 10*time.Second {
		return false, "stabilising"
	}
	if !lastSentAt.IsZero() && now.Sub(lastSentAt) < 10*time.Minute &&
		len(cur.PublishedURIs()) <= len(lastSent.PublishedURIs()) {
		return false, "rename-merge-window"
	}
	return true, "version-changed"
}

// SortedKinds exists for deterministic test/debug output.
func SortedKinds() []string {
	var out []string
	for _, k := range order {
		out = append(out, string(k))
	}
	sort.Strings(out)
	return out
}
