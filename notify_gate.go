package main

// Notification adapter: the only wiring between runtimeState and
// the notifygate package (group 12). All decisions -- snapshot-hash
// dedup, merge window for a late tunnel, honeypot debounce, global
// bucket, test/CI isolation -- live in the gate; this file only
// reports facts (current published snapshot, honeypot disposition)
// and provides the real sender. Nobody else may call
// sendTelegramText directly.

import (
	"encoding/base64"
	"os"
	"strconv"
	"strings"
	"time"

	"runtime_core/notifygate"
)

// notifyGate lazily builds the single gate for this instance.
func (s *runtimeState) notifyGate() *notifygate.Gate {
	s.notifyGateMu.Lock()
	defer s.notifyGateMu.Unlock()
	if s.notifyGateInst != nil {
		return s.notifyGateInst
	}
	// Isolation inputs: NOTIFY_ON plus generic CI/test markers from
	// the real environment. Explicit configuration means the
	// operator set a chat/token/name through environment or sealed
	// settings (lookupEnv excludes compiled-in defaults, which is
	// exactly the zero-config case that must stay limited).
	env := map[string]string{}
	for _, k := range []string{
		"NOTIFY_ON", "NOTIFY_TEST", "NOTIFY_DRY_RUN",
		"CI", "GITHUB_ACTIONS", "GITLAB_CI", "BUILDKITE", "CIRCLECI",
		"TF_BUILD", "JENKINS_URL", "TEAMCITY_VERSION", "DRONE",
	} {
		if v, ok := s.lookupEnv(k); ok {
			env[k] = v
		} else if v := os.Getenv(k); v != "" {
			env[k] = v
		}
	}
	explicit := false
	for _, k := range []string{"NOTIFY_CHAT", "NOTIFY_TOKEN", "NOTIFY_NAME"} {
		if v, ok := s.lookupEnv(k); ok && strings.TrimSpace(v) != "" {
			explicit = true
		}
	}
	mode := notifygate.DecideMode(env, explicit)
	g := notifygate.New(
		notifygate.Config{
			Mode: mode,
			// sendTelegramText already retries 3x with backoff;
			// the gate must not multiply that into 9 attempts.
			MaxAttempts: 1,
		},
		s.sendTelegramText,
		notifygate.FuncStore{
			Load: func() string { return s.getEnv("NOTIFY_SENT_HASH", "") },
			Save: func(hash string) error {
				return s.persistAdminSettings(map[string]string{
					"NOTIFY_SENT_HASH": hash,
				})
			},
		},
		notifygate.WithLogf(func(format string, args ...any) {
			logf("INFO", format, args...)
		}),
	)
	s.notifyGateInst = g
	logf("INFO", "notify gate mode=%s", mode)
	return g
}

// notifyIdentity is the two-level identity: operator name or
// hostname; host is the same published address the nodes use, never
// a second fallback chain. No deployment form/mode on cards.
func (s *runtimeState) notifyGateIdentity() notifygate.Identity {
	name := notifygate.CleanLabel(s.getEnv("NOTIFY_NAME", ""))
	if name == "" {
		if h, err := os.Hostname(); err == nil {
			name = notifygate.CleanLabel(h)
		}
	}
	host := s.manualNodeHost()
	s.mu.RLock()
	if host == "" {
		host = strings.TrimSpace(s.serverIP)
	}
	port := s.port
	s.mu.RUnlock()
	if mp := s.manualNodePort(); mp > 0 {
		port = mp
	}
	if host != "" && port >= 1 && port <= 65535 {
		if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
			host = "[" + host + "]"
		}
		host += ":" + strconv.Itoa(port)
	}
	return notifygate.Identity{Name: name, Host: host}
}

// currentNotifySnapshot reads the single published state: the same
// subscription content the endpoint serves, decoded to node lines.
func (s *runtimeState) currentNotifySnapshot() notifygate.Snapshot {
	sub := s.refreshSubscription()
	var nodes []string
	if raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(sub)); err == nil {
		for _, line := range strings.Split(string(raw), "\n") {
			if line = strings.TrimSpace(line); line != "" {
				nodes = append(nodes, line)
			}
		}
	}
	s.mu.RLock()
	disabled := s.disableArgo
	up := s.tunnelUp
	domain := strings.TrimSpace(s.argoDomain)
	s.mu.RUnlock()
	expected := !disabled
	if f := s.currentForm(); f.role == rolePanelOnly || f.role == rolePanelHook {
		expected = false // panel-only never waits for a VMess node
	}
	return notifygate.Snapshot{
		SubscriptionURL: s.subscriptionURL(),
		Nodes:           nodes,
		TunnelExpected:  expected,
		TunnelReady:     up && domain != "",
		Note:            s.reachNotifyNote(sub),
		Identity:        s.notifyGateIdentity(),
	}
}

// reportNotifySnapshot is the single snapshot trigger. Callers:
// startup loop, relay-host adoption (late tunnel), console save.
// Hash dedup in the gate makes extra calls free. Always call from a
// goroutine: the gate serialises sends and a send can take seconds.
func (s *runtimeState) reportNotifySnapshot(reason string) {
	if !s.tgNotifyEnabled() {
		return
	}
	res := s.notifyGate().NotifySnapshot(reason, s.currentNotifySnapshot())
	if res.Action == notifygate.ActionSent {
		s.mu.Lock()
		s.tgSent = true
		s.mu.Unlock()
	}
}

// notifyGateLoop replaces the old poll-until-ready sender: report
// the snapshot periodically while boot/late-tunnel is plausible
// (hash dedup keeps it silent), and Tick the gate so merge-window
// expiry, retries and honeypot summaries fire on time. After the
// boot window only Tick runs; later changes arrive via the explicit
// triggers (relay adoption, console save).
func (s *runtimeState) notifyGateLoop() {
	bootDeadline := time.Now().Add(30 * time.Minute)
	for {
		interval := 30 * time.Second
		if time.Now().Before(bootDeadline) {
			s.reportNotifySnapshot("boot-window")
			interval = 5 * time.Second
		}
		s.notifyGate().Tick()
		if d, ok := s.notifyGate().PendingDeadline(); ok {
			if until := time.Until(d); until > 0 && until < interval {
				interval = until
			}
		}
		select {
		case <-s.stopChan():
			return
		case <-time.After(interval):
		}
	}
}
