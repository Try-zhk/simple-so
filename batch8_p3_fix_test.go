package main

// 复查二轮原 P3 五项（第八批）：
//  1 connector_supervisor actionFailed attempt-- 无条件 +
//    Mode/Proto 不回滚；
//  2 .prev 搬家被堵 tmp finally 清理（第七批清扫外源头）；
//  3 mediaAuthKind 重复 cookie 逐个试；
//  4 relayWantKey 无界读改 open LimitReader 4KiB fstat；
//  5 .prev 无 legacy 时缓存链接不认领。

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// P3-1: a fallback step whose signal never landed must not
// hand back an attempt rung (it never incremented attempt),
// and the panel shape rolls back to the trial still in
// effect. On/Restart failures do roll attempt back; a
// spurious actionFailed with nothing in flight is a no-op.
func TestBatch8P3ActionFailedRollback(t *testing.T) {
	// Proto step: fixed/quic, attempt already earned.
	var sup connectorSupervisor
	d := connectorDesired{Want: true, Pair: true, Proto: "quic", ConfigKey: "a"}
	sup.reconcile(supT0, d, warming())
	sup.attempt = 2
	if a := sup.reconcile(supT0.Add(90*time.Second), d, warming()); a != connectorActionProtoFallbackRestart {
		t.Fatalf("90s action=%v want proto fallback", a)
	}
	sup.actionFailed(supT0.Add(90 * time.Second))
	if sup.attempt != 2 {
		t.Fatalf("proto-step failure attempt=%d want 2 (no rung handed back)", sup.attempt)
	}
	if st := sup.snapshot(); st.Trial != 1 || st.Mode != "fixed" || st.Proto != "quic" || st.ProtoFellBack || st.FellBack {
		t.Fatalf("after proto-step failure status=%+v want trial1 fixed/quic clean", st)
	}
	// Retry re-issues the same step after the 1m retry clock.
	if a := sup.reconcile(supT0.Add(90*time.Second+2*time.Minute), d, warming()); a != connectorActionProtoFallbackRestart {
		t.Fatalf("retry action=%v want proto fallback again", a)
	}
	// Quick step after proto: shape rolls back to fixed/http2.
	d.Proto = "http2" // self-published transport read back
	sup.reconcile(supT0.Add(100*time.Second), d, warming())
	sup.attempt = 3
	if a := sup.reconcile(supT0.Add(90*time.Second+2*time.Minute+90*time.Second), d, warming()); a != connectorActionFallbackRestart {
		t.Fatalf("trial2 90s action=%v want quick fallback", a)
	}
	sup.actionFailed(supT0.Add(5 * time.Minute))
	if sup.attempt != 3 {
		t.Fatalf("quick-step failure attempt=%d want 3", sup.attempt)
	}
	if st := sup.snapshot(); st.Trial != 2 || st.Mode != "fixed" || st.Proto != "http2" || !st.ProtoFellBack || st.FellBack {
		t.Fatalf("after quick-step failure status=%+v want trial2 fixed/http2 protoFellBack", st)
	}

	// Direct quick step from quick/quic: shape back to quic.
	var sup2 connectorSupervisor
	d2 := connectorDesired{Want: true, Proto: "quic"}
	sup2.reconcile(supT0, d2, warming())
	sup2.attempt = 1
	if a := sup2.reconcile(supT0.Add(90*time.Second), d2, warming()); a != connectorActionFallbackRestart {
		t.Fatalf("quick/quic 90s action=%v want fallback", a)
	}
	sup2.actionFailed(supT0.Add(90 * time.Second))
	if sup2.attempt != 1 {
		t.Fatalf("direct fallback failure attempt=%d want 1", sup2.attempt)
	}
	if st := sup2.snapshot(); st.Trial != 1 || st.Mode != "quick" || st.Proto != "quic" || st.FellBack {
		t.Fatalf("after direct fallback failure status=%+v want trial1 quick/quic", st)
	}

	// On failure: attempt rolls back, retry after 1m.
	var sup3 connectorSupervisor
	d3 := connectorDesired{Want: true, Pair: true}
	if a := sup3.reconcile(supT0, d3, connectorObserved{Reason: "off"}); a != connectorActionOn {
		t.Fatalf("off action=%v want on", a)
	}
	if sup3.attempt != 1 {
		t.Fatalf("on attempt=%d want 1", sup3.attempt)
	}
	sup3.actionFailed(supT0)
	if sup3.attempt != 0 {
		t.Fatalf("on failure attempt=%d want 0", sup3.attempt)
	}
	if a := sup3.reconcile(supT0.Add(2*time.Minute), d3, connectorObserved{Reason: "off"}); a != connectorActionOn {
		t.Fatalf("on retry action=%v want on", a)
	}

	// Restart failure (probe-gated): attempt rolls back.
	var sup4 connectorSupervisor
	d4 := connectorDesired{Want: true, Proto: "http2"}
	sup4.reconcile(supT0, d4, warming())
	if a := sup4.reconcile(supT0.Add(90*time.Second), d4, warming()); a != connectorActionProbe {
		t.Fatalf("90s action=%v want probe", a)
	}
	if a := sup4.recordProbe(supT0.Add(90*time.Second), 1); a != connectorActionRestart {
		t.Fatalf("probe follow=%v want restart", a)
	}
	if sup4.attempt != 1 {
		t.Fatalf("restart attempt=%d want 1", sup4.attempt)
	}
	sup4.actionFailed(supT0.Add(90 * time.Second))
	if sup4.attempt != 0 {
		t.Fatalf("restart failure attempt=%d want 0", sup4.attempt)
	}

	// Nothing in flight: no attempt/nextTry disturbance.
	var sup5 connectorSupervisor
	sup5.reconcile(supT0, d4, warming())
	sup5.attempt = 2
	nextTry := sup5.nextTry
	sup5.actionFailed(supT0.Add(time.Minute))
	if sup5.attempt != 2 || !sup5.nextTry.Equal(nextTry) {
		t.Fatalf("spurious actionFailed attempt=%d nextTry=%v want untouched", sup5.attempt, sup5.nextTry)
	}
}

// P3-3: duplicate cookies are tried one by one -- admin
// (invalid / ordinary-door first, secret behind it) and
// entry (stale first, fresh behind it), in both the ";"
// and the merged-header ", " shapes.
func TestBatch8P3MediaAuthDuplicateCookies(t *testing.T) {
	s := bugfix2EMediaState(t)
	exp := time.Now().Add(time.Hour).Unix()
	sig := s.mediaEntrySign(exp)
	entry := fmt.Sprintf("driftline_media=%s.%d", sig, exp)
	defer adminState.dropAllSessions()
	adminID, _ := adminState.newSession("admin")
	secretID, _ := adminState.newSession("secret")
	cases := []struct {
		cookie string
		want   int
	}{
		{"driftline_media=bad.1; " + entry, 1},
		{"driftline_media=bad.1, " + entry, 1},
		{entry + "; driftline_media=bad.1", 1},
		{"driftline_admin=deadbeef; driftline_admin=" + secretID, 2},
		{"driftline_admin=" + adminID + "; driftline_admin=" + secretID, 2},
		{"driftline_admin=" + adminID + ", driftline_admin=" + secretID, 2},
		// Ordinary-door session alone is not the operator.
		{"driftline_admin=" + adminID, 0},
		{"driftline_admin=" + adminID + "; " + entry, 1},
		{"driftline_media=bad.1", 0},
		{"", 0},
	}
	for _, tc := range cases {
		req := &requestHead{headers: map[string]string{"cookie": tc.cookie}}
		if got := s.mediaAuthKind(req); got != tc.want {
			t.Errorf("mediaAuthKind(%q)=%d want %d", tc.cookie, got, tc.want)
		}
	}
}

// P3-4: relayWantKey reads at most 4KiB from a regular
// file (fstat), refuses oversize/FIFO/dir without blocking,
// and still keys on content+mtime for the normal signal.
func TestBatch8P3RelayWantKeyBounded(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, relayWantName)
	write := func(body string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("on gen1\n")
	action, key := relayWantKey(path)
	if action != "on" || !strings.HasPrefix(key, "on gen1|") {
		t.Fatalf("normal action=%q key=%q", action, key)
	}
	// Exactly 4KiB still parses.
	write("on " + strings.Repeat("g", 4096-4) + "\n")
	if action, _ := relayWantKey(path); action != "on" {
		t.Fatalf("4KiB action=%q want on", action)
	}
	// Oversize refuses instead of ballooning the key.
	write("on " + strings.Repeat("g", 8192) + "\n")
	if action, key := relayWantKey(path); action != "" || key != "" {
		t.Fatalf("oversize action=%q keylen=%d want refused", action, len(key))
	}
	// FIFO must not block the watcher open.
	fifo := filepath.Join(dir, "fifo.want")
	if err := syscall.Mkfifo(fifo, 0600); err != nil {
		t.Fatal(err)
	}
	if action, key := relayWantKey(fifo); action != "" || key != "" {
		t.Fatalf("fifo action=%q key=%q want refused", action, key)
	}
	// Directory refuses; symlink to a regular signal still works.
	if action, _ := relayWantKey(dir); action != "" {
		t.Fatalf("dir action=%q want refused", action)
	}
	write("off gen2\n")
	link := filepath.Join(dir, "link.want")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if action, _ := relayWantKey(link); action != "off" {
		t.Fatalf("symlink action=%q want off", action)
	}
}

// P3-2/P3-5: thin launchers (python+node) -- a cache
// symlink with no legacy .prev is never claimed, and a
// blocked .prev migration (cache slot occupied by a
// directory) leaves no tmp residue behind.
func TestBatch8P3PrevLinkAndBlockedTmp(t *testing.T) {
	repo, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := exec.LookPath("python3"); err == nil {
		script := filepath.Join(t.TempDir(), "harness.py")
		if err := os.WriteFile(script, []byte(batch8PrevPyHarness), 0o644); err != nil {
			t.Fatal(err)
		}
		out, err := exec.Command("python3", script, repo).CombinedOutput()
		if err != nil {
			t.Fatalf("python harness failed: %v\n%s", err, out)
		}
		t.Logf("\n%s", out)
	} else {
		t.Log("python3 not available, python half skipped")
	}
	if _, err := exec.LookPath("node"); err == nil {
		script := filepath.Join(t.TempDir(), "harness.js")
		if err := os.WriteFile(script, []byte(batch8PrevNodeHarness), 0o644); err != nil {
			t.Fatal(err)
		}
		out, err := exec.Command("node", script, repo).CombinedOutput()
		if err != nil {
			t.Fatalf("node harness failed: %v\n%s", err, out)
		}
		t.Logf("\n%s", out)
	} else {
		t.Log("node not available, node half skipped")
	}
}

const batch8PrevPyHarness = `
import hashlib, importlib.util, os, platform, shutil, sys, tempfile, time
repo = sys.argv[1]
fails = []
def check(name, cond):
    print(("PASS " if cond else "FAIL ") + name, flush=True)
    if not cond: fails.append(name)
def load():
    d = tempfile.mkdtemp(); state = tempfile.mkdtemp()
    shutil.copy(repo + "/launcher/python/thin/app.py", d + "/app.py")
    for k in list(os.environ):
        if k.endswith("_PORT") or k in ("PORT", "PROT", "LOW_MEM", "DRIFTLINE_UPDATE"):
            del os.environ[k]
    os.environ["APP_BASE_DIR"] = state
    spec = importlib.util.spec_from_file_location("m" + str(time.time_ns()), d + "/app.py")
    m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
    return m, d, state
def elf(machine, fill=b"x"):
    h = bytearray(b"\x7fELF\x02\x01\x01" + b"\0" * 9)
    h += b"\x03\x00" + machine.to_bytes(2, "little")
    return bytes(h) + fill * 5000
MACH = 183 if platform.machine().lower() in ("aarch64", "arm64") else 62
ARCH = "arm" if MACH == 183 else "x86"
name = "engine-%s.so" % ARCH
old = elf(MACH, b"1")
h_old = hashlib.sha256(old).hexdigest()
def put(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    open(path, "wb").write(data)

# P3-5: cache symlink, no legacy -> never claimed
m, d, st = load()
put(os.path.join(d, "real.so"), old)
os.makedirs(os.path.dirname(m._ENGINE_CACHE), exist_ok=True)
os.symlink(os.path.join(d, "real.so"), m._ENGINE_CACHE)
check("cache-symlink-no-legacy-not-claimed",
      m._prev_file_hash() == ""
      and m._prev_candidate(name, {}) == ("", "")
      and os.path.islink(m._ENGINE_CACHE))

# P3-2: migration blocked by a directory at the cache slot:
# legacy stays the fallback and no tmp residue is left
m, d, st = load()
put(m.ENGINE + ".prev", old)
os.makedirs(m._ENGINE_CACHE)
cand = m._prev_candidate(name, {})
leftovers = [n for n in os.listdir(os.path.dirname(m._ENGINE_CACHE))
             if ".tmp-" in n]
check("migrate-blocked-no-tmp-leak",
      cand == (m.ENGINE + ".prev", h_old)
      and os.path.exists(m.ENGINE + ".prev")
      and not leftovers)
print("FAILS", fails)
sys.exit(1 if fails else 0)
`

const batch8PrevNodeHarness = `
'use strict';
const fs = require('fs'), os = require('os'), path = require('path');
const crypto = require('crypto');
const repo = process.argv[2];
const MACH = process.arch === 'arm64' ? 183 : 62;
const ARCH = MACH === 183 ? 'arm' : 'x86';
const name = 'engine-' + ARCH + '.so';
function elf(machine, fill) {
  const h = Buffer.alloc(20);
  h.write('\x7fELF\x02\x01\x01', 0, 'latin1');
  h[16] = 3; h.writeUInt16LE(machine, 18);
  return Buffer.concat([h, Buffer.alloc(5000, fill)]);
}
const oldE = elf(MACH, '1');
const hOld = crypto.createHash('sha256').update(oldE).digest('hex');
const appDir = fs.mkdtempSync(path.join(os.tmpdir(), 'b8-app-'));
const stateDir = fs.mkdtempSync(path.join(os.tmpdir(), 'b8-state-'));
let src = fs.readFileSync(repo + '/launcher/node/thin/index.js', 'utf-8');
src = src.replace(/\nmain\(\);\s*$/, '\n');
src += '\nmodule.exports = { prevCandidate, prevFileHash, ENGINE, ENGINE_CACHE };\n';
fs.writeFileSync(path.join(appDir, 'index.js'), src);
process.env.APP_BASE_DIR = stateDir;
delete process.env.DRIFTLINE_UPDATE;
const I = require(path.join(appDir, 'index.js'));
function put(p, data) {
  fs.mkdirSync(path.dirname(p), { recursive: true });
  fs.writeFileSync(p, data);
}
let fails = 0;
function check(label, cond) {
  console.log((cond ? 'PASS ' : 'FAIL ') + label);
  if (!cond) fails++;
}
// P3-5: cache symlink, no legacy -> never claimed
put(path.join(appDir, 'real.so'), oldE);
fs.mkdirSync(path.dirname(I.ENGINE_CACHE), { recursive: true });
fs.symlinkSync(path.join(appDir, 'real.so'), I.ENGINE_CACHE);
const cand1 = I.prevCandidate(name, {});
check('cache-symlink-no-legacy-not-claimed',
  I.prevFileHash() === '' && cand1[0] === '' && cand1[1] === '' &&
  fs.lstatSync(I.ENGINE_CACHE).isSymbolicLink());
// P3-2: migration blocked by a directory at the cache slot
fs.unlinkSync(I.ENGINE_CACHE);
fs.mkdirSync(I.ENGINE_CACHE, { recursive: true });
put(I.ENGINE + '.prev', oldE);
const cand2 = I.prevCandidate(name, {});
const leftovers = fs.readdirSync(path.dirname(I.ENGINE_CACHE))
  .filter((n) => n.includes('.tmp-'));
check('migrate-blocked-no-tmp-leak',
  cand2[0] === I.ENGINE + '.prev' && cand2[1] === hOld &&
  fs.existsSync(I.ENGINE + '.prev') && leftovers.length === 0);
console.log('FAILS ' + fails);
process.exit(fails ? 1 : 0);
`
