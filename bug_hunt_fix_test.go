package main

// bug-hunt-100 P0 回归钉死（2026-12-15）：死锁、媒体 add/长流、
// 心跳抢口、热开隧道 form 重算。CI 秘密门禁在
// tools/check_workflow_secrets.py，bot tick 在启动器、LOW_MEM 与
// 隧道重启竞态在 tunnelwrap 各有钉死。

import (
	"bufio"
	"bytes"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// P0-2: .bak 恢复路径在 s==app 时不得自死锁（持写锁打日志回读抢锁）。
func TestBugHuntSettingsRestoreNoDeadlock(t *testing.T) {
	base := tempDirRetry(t)
	sealed, err := sealEnv([]byte("NOTIFY_NAME=keep-me\n"))
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(base, "driftline-settings.dat")
	if err := os.WriteFile(path+".bak", sealed, 0600); err != nil {
		t.Fatal(err)
	}
	// Main missing, backup good: the exact restore-and-warn path.
	s := &runtimeState{envOverrides: map[string]string{}}
	s.baseDir = base
	old := app
	app = s
	defer func() { app = old }()
	done := make(chan struct{})
	go func() {
		s.loadProfileAndEnvFile("")
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("loadProfileAndEnvFile deadlocked on backup restore")
	}
	if got := s.envOverrides["NOTIFY_NAME"]; got != "keep-me" {
		t.Fatalf("NOTIFY_NAME = %q, want restored", got)
	}
}

// P0-3a: /media/add 请求体必须被存下来（此前丢弃，CSRF 永远 403）。
func TestBugHuntMediaAddBodyStored(t *testing.T) {
	form := "csrf=abc&url=https%3A%2F%2Fexample.com%2Fx.mp4"
	req := &requestHead{method: "POST", path: "/media/add",
		headers: map[string]string{
			"content-length": strconv.Itoa(len(form))}}
	body, err := readCoverBody(bufio.NewReader(strings.NewReader(form)),
		bufio.NewWriter(io.Discard), req)
	if err != nil {
		t.Fatal(err)
	}
	if string(body.data) != form {
		t.Fatalf("media add body = %q, want stored form", body.data)
	}
	// Chunked spelling stores too.
	chunked := strconv.FormatInt(int64(len(form)), 16) + "\r\n" +
		form + "\r\n0\r\n\r\n"
	req2 := &requestHead{method: "POST", path: "/media/add",
		headers: map[string]string{"transfer-encoding": "chunked"}}
	body2, err := readCoverBody(bufio.NewReader(strings.NewReader(chunked)),
		bufio.NewWriter(io.Discard), req2)
	if err != nil {
		t.Fatal(err)
	}
	if string(body2.data) != form {
		t.Fatalf("chunked media add body = %q", body2.data)
	}
}

// P0-3b: 长流逐块续写死线；截断（超帽）报 incomplete 让调用方关连接。
func TestBugHuntMediaStreamDeadlineAndCut(t *testing.T) {
	s := &runtimeState{}
	extends := 0
	req := &requestHead{method: "GET", keepAlive: true,
		headers:     map[string]string{},
		extendWrite: func() { extends++ }}
	payload := bytes.Repeat([]byte("x"), 200<<10)
	resp := &http.Response{StatusCode: 200,
		Header:        http.Header{"Content-Type": []string{"video/mp4"}},
		ContentLength: int64(len(payload)),
		Body:          io.NopCloser(bytes.NewReader(payload))}
	var out bytes.Buffer
	_, written, complete := s.mediaStreamUpstream(
		bufio.NewWriter(&out), req, resp, 0)
	if !complete || written != int64(len(payload)) {
		t.Fatalf("complete=%v written=%d", complete, written)
	}
	if extends < 3 {
		t.Fatalf("extendWrite called %d times, want per-chunk", extends)
	}
	resp2 := &http.Response{StatusCode: 200,
		Header:        http.Header{"Content-Type": []string{"video/mp4"}},
		ContentLength: int64(len(payload)),
		Body:          io.NopCloser(bytes.NewReader(payload))}
	_, _, complete = s.mediaStreamUpstream(
		bufio.NewWriter(io.Discard), req, resp2, 1024)
	if complete {
		t.Fatal("over-cap stream reported complete (keep-alive desync)")
	}
}

// P0-5: HY2 重建 pending/未 settle 时心跳不许抢口；settle 后降级才听。
func TestBugHuntHeartbeatWaitsForSettle(t *testing.T) {
	s := &runtimeState{envOverrides: map[string]string{}}
	s.hy2Port = 10385
	r := s.reach()
	r.mu.Lock()
	r.form = reachForm{runUDP: true}
	r.formInit = true
	r.engineBuilt = true
	r.engineForm = reachForm{runUDP: false} // rebuild not landed yet
	r.liveUDP = false
	r.mu.Unlock()
	// Provisional HY2 reservation: heartbeat must not steal.
	prov := s.buildUDPPlan(true, true)
	if s.udpHeartbeatWanted() {
		t.Fatal("heartbeat wanted while HY2 rebuild pending (port steal)")
	}
	r.mu.Lock()
	r.engineForm = reachForm{runUDP: true} // settled, HY2 degraded
	r.rebuildPending = true
	r.mu.Unlock()
	s.settleUDPPlan(prov, false)
	if s.udpHeartbeatWanted() {
		t.Fatal("heartbeat wanted while rebuildPending")
	}
	r.mu.Lock()
	r.rebuildPending = false
	r.mu.Unlock()
	if !s.udpHeartbeatWanted() {
		t.Fatal("heartbeat not wanted after settled HY2 degradation")
	}
	r.mu.Lock()
	r.liveUDP = true
	r.mu.Unlock()
	if s.udpHeartbeatWanted() {
		t.Fatal("heartbeat wanted while HY2 live")
	}
}

// P0-6: 控制台热开隧道后 form 立刻重算（wantConnector/runWS）。
func TestBugHuntHotTunnelRecomputesForm(t *testing.T) {
	s := reachTestState(t)
	// Boot form with tunnel off.
	s.mu.Lock()
	s.envOverrides["TUNNEL_ENABLE"] = "0"
	s.envOverrides["RELAY_CONSOLE"] = "1"
	s.mu.Unlock()
	before := s.applyForm(false)
	if before.wantConnector {
		t.Fatal("premise: connector wanted while tunnel off")
	}
	form := browserForm(s, "secret")
	form["TUNNEL_ENABLE"] = []string{"1"}
	if _, err := s.adminSave("secret", form); err != nil {
		t.Fatal(err)
	}
	after := s.currentForm()
	if !after.wantConnector || !after.runWS {
		t.Fatalf("form not recomputed after hot tunnel-on: %+v", after)
	}
}

// P1: 蜜罐先行——无 ACCESS_TOKEN、或蜜罐与真 token 同值时，
// 诱饵都不得被接受（否则报警被吞）。
func TestBugHuntHoneypotFirst(t *testing.T) {
	t.Setenv("HONEYPOT_TOKEN", "decoy-x")
	t.Setenv("ACCESS_TOKEN", "")
	s := &runtimeState{envOverrides: map[string]string{}}
	if s.subTokenAccepted("decoy-x") {
		t.Fatal("decoy accepted with no ACCESS_TOKEN")
	}
	// A honeypot hit auto-rotates the decoy, so reset for the
	// equal-value case with a fresh state.
	t.Setenv("HONEYPOT_TOKEN", "decoy-x")
	t.Setenv("ACCESS_TOKEN", "decoy-x")
	s = &runtimeState{envOverrides: map[string]string{}}
	if s.subTokenAccepted("decoy-x") {
		t.Fatal("decoy accepted when equal to ACCESS_TOKEN")
	}
	t.Setenv("HONEYPOT_TOKEN", "decoy-x")
	t.Setenv("ACCESS_TOKEN", "real-x")
	s = &runtimeState{envOverrides: map[string]string{}}
	if !s.subTokenAccepted("real-x") {
		t.Fatal("real token rejected")
	}
}

// P1: TG 首发门——订阅里真有 vmess 才算齐（base64 与明文都认）。
func TestBugHuntSubHasVMess(t *testing.T) {
	if subHasVMess("vless://a\n") {
		t.Fatal("direct-only sub claimed vmess")
	}
	if !subHasVMess("vmess://abc\n") {
		t.Fatal("plain vmess missed")
	}
	enc := "dm1lc3M6Ly9hYmM=" // vmess://abc
	if !subHasVMess(enc) {
		t.Fatal("base64 vmess missed")
	}
}

// P1: 媒体并发上限原子计数，超限拒绝、释放后可再入。
func TestBugHuntMediaAcquireCap(t *testing.T) {
	s := &runtimeState{envOverrides: map[string]string{}}
	n := 0
	for s.mediaAcquire() {
		n++
		if n > 64 {
			t.Fatal("acquire never capped")
		}
	}
	if n == 0 {
		t.Fatal("acquire cap is zero")
	}
	s.mediaRelease()
	if !s.mediaAcquire() {
		t.Fatal("acquire after release refused")
	}
}
