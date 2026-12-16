package publishstate

import (
	"encoding/base64"
	"strings"
	"testing"
	"time"
)

func base() Inputs {
	return Inputs{
		WantTCP: true, WantUDP: true, WantWS: true, TunnelOn: true,
		BoundTCP: true, BoundUDP: true, BoundWS: true, CertOK: true,
		Relay: RelayEvent{State: "live", Host: "abc.trycloudflare.com", Mode: "quick"},
		URI: map[NodeKind]string{
			Reality: "vless://u@1.2.3.4:443#main",
			HY2:     "hysteria2://u@1.2.3.4:443#backup",
			VMess:   "vmess://eyJob3N0IjoiYWJjLnRyeWNsb3VkZmxhcmUuY29tIn0= abc.trycloudflare.com",
		},
	}
}

func published(p PublishState) []NodeKind {
	var out []NodeKind
	for _, n := range p.Nodes {
		if n.Published {
			out = append(out, n.Kind)
		}
	}
	return out
}

func TestTable(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*Inputs)
		want   string // published kinds joined
		reason string // substring expected somewhere in rows
	}{
		{"default three", func(*Inputs) {}, "reality,hy2,vmess", ""},
		{"manual off tcp persists as input", func(i *Inputs) { i.WantTCP = false }, "hy2,vmess", "手动停用"},
		{"manual off ws, tunnel still on", func(i *Inputs) { i.WantWS = false }, "reality,hy2", "手动停用"},
		{"tunnel off", func(i *Inputs) { i.TunnelOn = false }, "reality,hy2", "隧道已关"},
		{"warming quick no host yet", func(i *Inputs) {
			i.Relay = RelayEvent{State: "registering", Mode: "quick"}
		}, "reality,hy2", "等隧道注册"},
		{"warming fixed not published", func(i *Inputs) {
			i.ConfiguredFixedHost = "fixed.example.com"
			i.Relay = RelayEvent{State: "registering", Mode: "fixed"}
		}, "reality,hy2", "等隧道注册"},
		{"fixed live matching", func(i *Inputs) {
			i.ConfiguredFixedHost = "fixed.example.com"
			i.Relay = RelayEvent{State: "live", Host: "fixed.example.com", Mode: "fixed"}
			i.URI[VMess] = "vmess://x fixed.example.com"
		}, "reality,hy2,vmess", ""},
		{"fixed live mismatch withheld", func(i *Inputs) {
			i.ConfiguredFixedHost = "fixed.example.com"
			i.Relay = RelayEvent{State: "live", Host: "other.example.com", Mode: "fixed"}
		}, "reality,hy2", "等隧道注册"},
		{"connector failed verbatim", func(i *Inputs) {
			i.Relay = RelayEvent{State: "failed", Err: "edge unreachable 7844"}
		}, "reality,hy2", "连接器失败: edge unreachable 7844"},
		{"cert bad", func(i *Inputs) { i.CertOK = false }, "reality,vmess", "证书不可用"},
		{"engine not bound", func(i *Inputs) { i.BoundTCP = false }, "hy2,vmess", "引擎未起"},
		{"in-ws not bound yet", func(i *Inputs) { i.BoundWS = false }, "reality,hy2", "等隧道注册"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			in := base()
			c.mutate(&in)
			p := Compute(in)
			var kinds []string
			for _, k := range published(p) {
				kinds = append(kinds, string(k))
			}
			if got := strings.Join(kinds, ","); got != c.want {
				t.Fatalf("published=%s want %s rows=%v", got, c.want, p.ConsoleRows())
			}
			if c.reason != "" && !strings.Contains(strings.Join(p.ConsoleRows(), "\n"), c.reason) {
				t.Fatalf("reason %q not in %v", c.reason, p.ConsoleRows())
			}
			// Same-source: subscription decodes to exactly published URIs,
			// TG card carries same version and same URIs.
			dec, _ := base64.StdEncoding.DecodeString(p.Subscription())
			if string(dec) != strings.Join(p.PublishedURIs(), "\n") {
				t.Fatalf("subscription diverges from snapshot")
			}
			card := p.TGCard()
			if !strings.Contains(card, "v="+p.Version) {
				t.Fatalf("TG card missing version")
			}
			for _, u := range p.PublishedURIs() {
				if !strings.Contains(card, u) {
					t.Fatalf("TG card missing %s", u)
				}
			}
		})
	}
}

// The tunnel-still regression: fixed fails, fallback registers quick,
// but a stale VMess URI / configured name must never reach any surface.
func TestFallbackNeverPublishesDeadFixedName(t *testing.T) {
	in := base()
	in.ConfiguredFixedHost = "dead-fixed.example.com"
	// Connector fell back: live quick host.
	in.Relay = RelayEvent{State: "live", Host: "new.trycloudflare.com", Mode: "quick"}
	// Caller still holds a stale URI rendered against the dead name.
	in.URI[VMess] = "vmess://x dead-fixed.example.com"
	p := Compute(in)
	if p.RelayHost != "new.trycloudflare.com" {
		t.Fatalf("relayHost=%q", p.RelayHost)
	}
	for _, surface := range []string{p.Subscription(), p.TGCard(), strings.Join(p.ConsoleRows(), "\n")} {
		dec, _ := base64.StdEncoding.DecodeString(surface)
		if strings.Contains(surface, "dead-fixed") || strings.Contains(string(dec), "dead-fixed") {
			t.Fatalf("dead fixed name leaked: %s", surface)
		}
	}
	if len(published(p)) != 2 {
		t.Fatalf("stale vmess must be withheld, got %v", p.ConsoleRows())
	}
	// Re-rendered against live host -> published, still no dead name.
	in.URI[VMess] = "vmess://x new.trycloudflare.com"
	p = Compute(in)
	if len(published(p)) != 3 || strings.Contains(p.TGCard(), "dead-fixed") {
		t.Fatalf("after re-render: %v", p.ConsoleRows())
	}
}

func TestVersionStableAndStore(t *testing.T) {
	a, b := Compute(base()), Compute(base())
	if a.Version != b.Version {
		t.Fatal("same content must hash same version (restart debounce)")
	}
	var s Store
	_, changed := s.Update(base())
	if !changed {
		t.Fatal("first update must change")
	}
	if _, changed := s.Update(base()); changed {
		t.Fatal("identical update must not change version/seq")
	}
	in := base()
	in.Relay = RelayEvent{State: "registering", Mode: "quick"}
	if _, changed := s.Update(in); !changed {
		t.Fatal("losing tunnel must change version")
	}
}

// Late registration: first card = 2 direct + honest pending; when the
// tunnel lands minutes later, version change triggers resend even
// inside the rename-merge window (completeness upgrade).
func TestLateRegistrationResends(t *testing.T) {
	now := time.Now()
	in := base()
	in.Relay = RelayEvent{State: "registering", Mode: "quick"}
	first := Compute(in)
	if !strings.Contains(first.TGCard(), "等隧道注册") || len(first.PublishedURIs()) != 2 {
		t.Fatalf("first card: %s", first.TGCard())
	}
	late := Compute(base())
	send, why := TGDecision(late, first, now.Add(-time.Minute), now.Add(-2*time.Minute), now)
	if !send {
		t.Fatalf("late tunnel must resend, why=%s", why)
	}
	// Same version: never resend (incl. after restart, hash stable).
	if send, _ := TGDecision(late, late, now.Add(-time.Hour), now.Add(-time.Hour), now); send {
		t.Fatal("same version resent")
	}
	// Pure rename inside 10m: merge-wait.
	in2 := base()
	in2.Relay.Host = "zzz.trycloudflare.com"
	in2.URI[VMess] = "vmess://x zzz.trycloudflare.com"
	renamed := Compute(in2)
	if send, why := TGDecision(renamed, late, now.Add(-time.Minute), now.Add(-2*time.Minute), now); send || why != "rename-merge-window" {
		t.Fatalf("rename should wait: %v %s", send, why)
	}
	// Stabilising window.
	if send, _ := TGDecision(late, first, now, now.Add(-time.Hour), now); send {
		t.Fatal("sent before stabilising")
	}
}
