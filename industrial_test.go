package main

import (
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestSubTokenRotationGrace(t *testing.T) {
	s := &runtimeState{}
	t.Setenv("ACCESS_TOKEN", "new-token")
	t.Setenv("ACCESS_TOKEN_PREV", "old-token")
	t.Setenv("ACCESS_TOKEN_PREV_UNTIL", strconv.FormatInt(time.Now().Unix()+3600, 10))
	if !s.subTokenAccepted("new-token") || !s.subTokenAccepted("old-token") {
		t.Fatal("current and grace tokens must be accepted")
	}
	if s.subTokenAccepted("wrong") {
		t.Fatal("wrong token accepted")
	}
	t.Setenv("ACCESS_TOKEN_PREV_UNTIL", strconv.FormatInt(time.Now().Unix()-10, 10))
	if s.subTokenAccepted("old-token") {
		t.Fatal("expired grace token accepted")
	}
}

func TestHoneypotNeverAccepted(t *testing.T) {
	// baseDir in a temp dir: the honeypot hit rotates credentials
	// and persists settings; without it the sealed file lands in
	// the repo root and breaks the next full run.
	s := &runtimeState{baseDir: tempDirRetry(t)}
	t.Setenv("ACCESS_TOKEN", "real-token")
	t.Setenv("HONEYPOT_TOKEN", "decoy-token")
	if s.subTokenAccepted("decoy-token") {
		t.Fatal("honeypot token must never be accepted")
	}
	_ = os.Getenv
}

func TestZeroizeBytes(t *testing.T) {
	b := []byte("secret")
	zeroizeBytes(b)
	for _, c := range b {
		if c != 0 {
			t.Fatal("buffer not zeroized")
		}
	}
}

func TestHoneypotAutoRotate(t *testing.T) {
	s := &runtimeState{baseDir: tempDirRetry(t)}
	t.Setenv("ACCESS_TOKEN", "old-token")
	t.Setenv("HONEYPOT_TOKEN", "decoy-token")
	if s.subTokenAccepted("decoy-token") {
		t.Fatal("honeypot token must never be accepted")
	}
	// Rotated values win over the panel environment.
	newTok := s.getEnv("ACCESS_TOKEN", "")
	if newTok == "" || newTok == "old-token" {
		t.Fatalf("token not rotated: %q", newTok)
	}
	if !s.subTokenAccepted(newTok) {
		t.Fatal("new token must be accepted")
	}
	if !s.subTokenAccepted("old-token") {
		t.Fatal("old token must work inside grace (no re-import)")
	}
	if hp := s.getEnv("HONEYPOT_TOKEN", ""); hp == "" || hp == "decoy-token" {
		t.Fatalf("honeypot not rotated: %q", hp)
	}
	until, _ := strconv.ParseInt(s.getEnv("ACCESS_TOKEN_PREV_UNTIL", ""), 10, 64)
	if until < time.Now().Unix()+23*3600 {
		t.Fatalf("grace too short: %d", until)
	}
	// Debounce: a second hit moments later must not rotate again.
	if !s.rotateOnHoneypot(time.Now()) || s.getEnv("ACCESS_TOKEN", "") != newTok {
		t.Fatal("debounce failed: rotated twice")
	}
}

func TestHoneypotCardPlainUTC8(t *testing.T) {
	s := &runtimeState{port: 443, serverIP: "203.0.113.7"}
	t.Setenv("NOTIFY_NAME", "服务器A")
	t.Setenv("DRIFTLINE_ENGINE_MODE", "plugin")
	// 15:46 UTC == 23:46 UTC+8.
	now := time.Date(2026, 12, 13, 15, 46, 0, 0, time.UTC)
	card := s.honeypotCardAt(now, true)
	for _, want := range []string{"安全告警：诱饵凭据被使用", "📍 服务器A · thin", "🌐 203.0.113.7:443 · 2026-12-13 23:46:00 +08:00", "已换新令牌"} {
		if !strings.Contains(card, want) {
			t.Fatalf("card %q missing %q", card, want)
		}
	}
}
