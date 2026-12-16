package main

import "testing"

// The relay slot holds a name. An address in it is the failure that made every
// relayed entry unusable while the service looked healthy, so the rejection
// cases below are the point of the function, not an afterthought.
func TestNormalizeRelayHost(t *testing.T) {
	cases := map[string]string{
		"abc.trycloudflare.com":          "abc.trycloudflare.com",
		"https://abc.trycloudflare.com":  "abc.trycloudflare.com",
		"abc.trycloudflare.com/":         "abc.trycloudflare.com",
		"abc.trycloudflare.com/path?x=1": "abc.trycloudflare.com",
		"ABC.example.com.":               "abc.example.com", // fix7 B lowercase
		"  example.com  ":                "example.com",

		// Addresses and things that are not names.
		"":                          "",
		"1.2.3.4":                   "",
		"https://1.2.3.4/":          "",
		"203.0.113.9:443":           "",
		"abc.trycloudflare.com:443": "",
		"2001:db8::1":               "",
		"[2001:db8::1]":             "",
		"localhost":                 "",
		"bad name.example.com":      "",
		"user@example.com":          "",
	}
	for raw, want := range cases {
		if got := normalizeRelayHost(raw); got != want {
			t.Errorf("normalizeRelayHost(%q) = %q, want %q", raw, got, want)
		}
	}
}

// A hostname that arrives after boot must replace a stale one, not only fill an
// empty slot: that was the rule that stranded the real address behind a value
// written at startup.
func TestAdoptRelayHostReplacesStaleValue(t *testing.T) {
	t.Setenv("PUBLIC_HOST", "fresh.trycloudflare.com")
	s := &runtimeState{}
	s.mu.Lock()
	s.argoDomain = "stale.example.com"
	s.mu.Unlock()

	s.adoptRelayHost()

	s.mu.RLock()
	got, up := s.argoDomain, s.tunnelUp
	s.mu.RUnlock()
	if got != "fresh.trycloudflare.com" {
		t.Fatalf("argoDomain = %q, want the fresh hostname", got)
	}
	if !up {
		t.Fatal("tunnelUp = false, want true after a hostname arrived")
	}
}

// An address written into the slot is ignored: no relayed entry is better than
// one that cannot complete its handshake.
func TestAdoptRelayHostRejectsAddress(t *testing.T) {
	t.Setenv("PUBLIC_HOST", "203.0.113.9")
	t.Setenv("ARGO_DOMAIN", "")
	s := &runtimeState{}

	s.adoptRelayHost()

	s.mu.RLock()
	got, up := s.argoDomain, s.tunnelUp
	s.mu.RUnlock()
	if got != "" || up {
		t.Fatalf("adopted argoDomain=%q tunnelUp=%v from an address", got, up)
	}
}

// A correct ARGO_DOMAIN must win over a wrong PUBLIC_HOST, because the alias
// lookup alone would return the first non-empty name.
func TestRelayHostFallsThroughToAlias(t *testing.T) {
	t.Setenv("PUBLIC_HOST", "203.0.113.9")
	t.Setenv("ARGO_DOMAIN", "real.trycloudflare.com")
	s := &runtimeState{}
	if got := s.relayHost(); got != "real.trycloudflare.com" {
		t.Fatalf("relayHost = %q, want the alias value", got)
	}
}

// The tunnelled handshake is recognised by the upgrade pair, not by the path
// alone (an ordinary probe must keep getting the site's answer).
func TestIsRelayUpgrade(t *testing.T) {
	s := &runtimeState{argoInboundLive: true}
	ws := func(method, path, upgrade string) *requestHead {
		return &requestHead{
			method:  method,
			path:    path,
			headers: map[string]string{"upgrade": upgrade},
		}
	}

	if !s.isRelayUpgrade(ws("GET", "/ws", "WebSocket")) {
		t.Error("a WebSocket upgrade on /ws was not recognised")
	}
	if s.isRelayUpgrade(ws("GET", "/", "websocket")) {
		t.Error("an upgrade on the site root must not be proxied")
	}
	if s.isRelayUpgrade(ws("GET", "/ws", "h2c")) {
		t.Error("a non-WebSocket upgrade must not be proxied")
	}
	if s.isRelayUpgrade(ws("POST", "/ws", "websocket")) {
		t.Error("only GET is a WebSocket handshake")
	}

	s.disableArgo = true
	if s.isRelayUpgrade(ws("GET", "/ws", "websocket")) {
		t.Error("a deployment with the relay disabled must not proxy /ws")
	}
}
