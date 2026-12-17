package main

// Regression tests for bug-fix7 group D (launchers / classic /
// .prev / boot chain): provisional .prev record must survive
// remember-manifest with a stale snapshot, record-loss .prev
// must still run, probe port set must match the engine table
// with status identity, gallery disk must converge with the
// served bytes and a constant total, score parsing must be
// bounded and shape-tolerant, classic header knobs must be
// domain-validated, classic watch must not revive a closed
// tunnel or publish a stale temporary domain, and node
// classic adopt must not hang on FIFO / move a directory.

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

const bugfix7FakeEngine = `
#define _GNU_SOURCE
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <netinet/in.h>
static void refresh_clean(void){
  const char *p = getenv("DRIFTLINE_ENGINE_PATH");
  if(!p) return;
  char tmp[4096]; snprintf(tmp,sizeof tmp,"%s.tmp.%ld",p,(long)getpid());
  FILE *f=fopen(tmp,"wb"); if(!f) return;
  fputs("CLEAN",f); fclose(f); rename(tmp,p);
}
static int count_boot(void){
  const char *d = getenv("APP_BASE_DIR"); char path[4096];
  snprintf(path,sizeof path,"%s/bootcount",d?d:".");
  int n=0; FILE *f=fopen(path,"r");
  if(f){ if(fscanf(f,"%d",&n)!=1) n=0; fclose(f); }
  f=fopen(path,"w"); if(f){ fprintf(f,"%d",n+1); fclose(f); }
  return n;
}
static void *serve(void *arg){
  const char *ps = getenv("APP_PORT");
  if(!ps) ps = getenv("SERVER_PORT");
  int port = ps ? atoi(ps) : 3000;
  int s=socket(AF_INET,SOCK_STREAM,0); int one=1;
  setsockopt(s,SOL_SOCKET,SO_REUSEADDR,&one,sizeof one);
  struct sockaddr_in a={0}; a.sin_family=AF_INET;
  a.sin_port=htons(port); a.sin_addr.s_addr=htonl(INADDR_ANY);
  if(bind(s,(struct sockaddr*)&a,sizeof a)!=0) return NULL;
  listen(s,16);
  for(;;){ int c=accept(s,NULL,NULL); if(c<0) continue;
    char buf[1024]; recv(c,buf,sizeof buf,0);
    const char *r="HTTP/1.0 200 OK\r\nContent-Length: 31\r\n\r\n"
      "{\"game\":\"driftline\",\"engine\":1}";
    send(c,r,strlen(r),0); close(c); }
  return NULL;
}
char *driftline_engine_boot(const char *profile){
  (void)profile;
  int n = count_boot();
  const char *mode = getenv("FAKE_MODE");
  refresh_clean();
  if(mode && strcmp(mode,"transient")==0 && n==0)
    return "transient fail";
  pthread_t t; pthread_create(&t,NULL,serve,NULL);
  pthread_detach(t); usleep(200000);
  return NULL;
}
int driftline_engine_status(void){ return 0; }
`

func bugfix7BuildFake(t *testing.T, root string) []byte {
	t.Helper()
	cc := ""
	for _, cand := range []string{"cc", "gcc", "clang"} {
		if p, err := exec.LookPath(cand); err == nil {
			cc = p
			break
		}
	}
	if cc == "" {
		t.Skip("no C compiler for fake engine")
	}
	cSrc := filepath.Join(root, "fake.c")
	if err := os.WriteFile(cSrc, []byte(bugfix7FakeEngine), 0o644); err != nil {
		t.Fatal(err)
	}
	so := filepath.Join(root, "good.so")
	if out, err := exec.Command(cc, "-shared", "-fPIC", cSrc,
		"-o", so, "-lpthread").CombinedOutput(); err != nil {
		t.Skipf("fake engine build failed: %v %s", err, out)
	}
	b, err := os.ReadFile(so)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func bugfix7WaitEngine(port, secs int) bool {
	deadline := time.Now().Add(time.Duration(secs) * time.Second)
	for time.Now().Before(deadline) {
		resp, err := (&http.Client{Timeout: 3 * time.Second}).Get(
			fmt.Sprintf("http://127.0.0.1:%d/api/status", port))
		if err == nil {
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if resp.StatusCode == 200 &&
				strings.Contains(string(body), `"engine":1`) {
				return true
			}
		}
		time.Sleep(300 * time.Millisecond)
	}
	return false
}

// P1: first install, transient boot failure, process killed
// before live; the provisional engine-cache record must not be
// flushed by remember-manifest, so an UPDATE=0 restart (on
// APP_PORT only) runs the verified cache. Heying's signed
// index cannot be forged here: seed clean ENGINE + true
// .prev with NO cache record and prove UPDATE=0 still runs
// the unrecorded .prev candidate.
func TestBugfix7ThinPrevSurvivesTransientFailure(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not available")
	}
	thinSrc, err := os.ReadFile("launcher/python/thin/app.py")
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	appDir := filepath.Join(root, "app")
	if err := os.MkdirAll(appDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(appDir, "app.py"),
		thinSrc, 0o644); err != nil {
		t.Fatal(err)
	}
	good := bugfix7BuildFake(t, root)
	port := bugfix6FreePort(t)
	heying := strings.Contains(string(thinSrc), "edge-kit-heying")
	arch := "x86"
	if runtime.GOARCH == "arm64" {
		arch = "arm"
	}
	lastLog := ""
	run := func(extra ...string) *exec.Cmd {
		env := []string{}
		for _, kv := range os.Environ() {
			if strings.HasPrefix(kv, "SERVER_PORT=") ||
				strings.HasPrefix(kv, "PORT=") {
				continue
			}
			env = append(env, kv)
		}
		env = append(env,
			fmt.Sprintf("APP_PORT=%d", port),
			"APP_BASE_DIR="+appDir)
		env = append(env, extra...)
		cmd := exec.Command("python3", filepath.Join(appDir, "app.py"))
		cmd.Dir = appDir
		cmd.Env = env
		lastLog = filepath.Join(root,
			fmt.Sprintf("run-%d.log", time.Now().UnixNano()))
		lf, _ := os.Create(lastLog)
		cmd.Stdout = lf
		cmd.Stderr = lf
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		return cmd
	}
	stop := func(cmd *exec.Cmd) {
		_ = cmd.Process.Signal(os.Interrupt)
		done := make(chan error, 1)
		go func() { done <- cmd.Wait() }()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			_ = cmd.Process.Kill()
			<-done
		}
	}
	dump := func() string {
		b, _ := os.ReadFile(lastLog)
		if len(b) > 3000 {
			b = b[len(b)-3000:]
		}
		return string(b)
	}
	if heying {
		_ = os.WriteFile(filepath.Join(appDir, "driftline-engine.so"),
			[]byte("CLEAN"), 0o644)
		_ = os.WriteFile(
			filepath.Join(appDir, "driftline-engine.so.prev"),
			good, 0o644)
		cmd := run("DRIFTLINE_UPDATE=0")
		defer stop(cmd)
		if !bugfix7WaitEngine(port, 30) {
			t.Fatalf("heying UPDATE=0 did not run unrecorded .prev; log:\n%s", dump())
		}
		return
	}
	goodHash := sha256.Sum256(good)
	goodHex := hex.EncodeToString(goodHash[:])
	mux := http.NewServeMux()
	mux.HandleFunc("/assets.json", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `{"assets":[{"name":"engine-`+arch+
			`.so","sha256":"%s"}]}`, goodHex)
	})
	mux.HandleFunc("/lib/engine-"+arch+".so",
		func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write(good)
		})
	supply := httptest.NewServer(mux)
	cmd := run("DRIFTLINE_UPDATE_URL="+supply.URL+"/lib",
		"FAKE_MODE=transient")
	// Transient first boot fails; give it time to record the
	// provisional engine cache, then kill before any live boot.
	time.Sleep(8 * time.Second)
	stop(cmd)
	supply.Close()
	prev, err := os.ReadFile(filepath.Join(appDir,
		".local", "state", "driftline-cache.db"))
	if err != nil {
		t.Fatalf("engine cache missing after transient failure: %v\n%s", err, dump())
	}
	if sha256.Sum256(prev) != goodHash {
		t.Fatal("engine cache does not hold the verified engine")
	}
	if _, err := os.Stat(filepath.Join(appDir,
		"driftline-engine.so.prev")); !os.IsNotExist(err) {
		t.Fatal("legacy .prev left in deployment root")
	}
	cmd = run("DRIFTLINE_UPDATE=0")
	defer stop(cmd)
	if !bugfix7WaitEngine(port, 30) {
		t.Fatalf("UPDATE=0 after transient failure did not run engine cache; log:\n%s", dump())
	}
}

const bugfix7PyHarness = `
import hashlib, importlib.util, json, os, shutil, socket, sys, tempfile, threading, time
repo = sys.argv[1]
fails = []
def check(name, cond):
    print(("PASS " if cond else "FAIL ") + name)
    if not cond: fails.append(name)
def load(form, env=None):
    d = tempfile.mkdtemp()
    shutil.copy(f"{repo}/launcher/python/{form}/app.py", d + "/app.py")
    for k in list(os.environ):
        if k.endswith("_PORT") or k in ("PORT", "PROT", "LOW_MEM"):
            del os.environ[k]
    os.environ["APP_BASE_DIR"] = d
    if env: os.environ.update(env)
    spec = importlib.util.spec_from_file_location(
        "m" + form + str(time.time_ns()), d + "/app.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m, d
m, d = load("thin")
p = os.path.join(d, "s.json")
open(p, "w").write('[{"name":"a","score":5,"at":1}]')
check("bare-array-scores", m._read_scores(p)[0]["name"] == "a")
open(p, "w").write("null")
try:
    m._read_scores(p); check("null-scores-shape", False)
except ValueError:
    check("null-scores-shape", True)
open(p, "w").write('{"scores":[' + ",".join(
    '{"name":"x","score":1}' for _ in range(20000)) + "]}")
try:
    m._read_scores(p); check("oversize-scores", False)
except ValueError:
    check("oversize-scores", True)
check("lone-surrogate", m._sanitize_name("\ud800x") == "x")
fifo = os.path.join(d, "fifo"); os.mkfifo(fifo)
try:
    m._read_scores(fifo); check("fifo-scores", False)
except OSError:
    check("fifo-scores", True)
for env, want in [({"APP_PORT": "18099"}, 18099),
                  ({"PORT": "+18097"}, 18097),
                  ({"ALLOCATION_PORT": "18096"}, 18096)]:
    mm, _ = load("thin", env)
    check("port-table-%s" % want, mm.PORT == want)
import platform as _pf
_mach = (183 if _pf.machine().lower() in ("aarch64", "arm64") else 62).to_bytes(2, "little")
eng = b"\x7fELF\x02\x01\x01" + b"\0" * 9 + b"\x03\0" + _mach + b"x" * 5000
h = hashlib.sha256(eng).hexdigest(); name = "engine-x86.so"
m3, d3 = load("thin"); open(m3.ENGINE, "wb").write(eng)
m3._provisional_prev(name, h, m3._hold_engine_fd(m3.ENGINE))
if hasattr(m3, "_remember_manifest"):
    m3._remember_manifest({name: h}, {})
    check("remember-keeps-prev-record",
          m3._cached_manifest().get("_prev_engine") == name + ":" + h)
m5, d5 = load("thin")
open(m5.ENGINE, "wb").write(b"CLEAN")
open(m5.ENGINE + ".prev", "wb").write(eng)
check("record-loss-update-off", m5._update_off_path() == m5._ENGINE_CACHE)
check("legacy-prev-migrated", not os.path.exists(m5.ENGINE + ".prev")
      and hashlib.sha256(open(m5._ENGINE_CACHE, "rb").read()).hexdigest() == h)
new = b"\x7fELF\x02\x01\x01" + b"\0" * 9 + b"\x03\0" + _mach + b"y" * 5000
nh = hashlib.sha256(new).hexdigest()
open(m5.ENGINE, "wb").write(new)
m5._provisional_prev(name, nh, m5._hold_engine_fd(m5.ENGINE))
check("provisional-preserves-unknown-prev",
      hashlib.sha256(open(m5._ENGINE_CACHE, "rb").read()).hexdigest() == h)
m6, d6 = load("thin")
os.makedirs(os.path.join(d6, "assets", "gallery"), exist_ok=True)
dest = os.path.join(d6, "assets", "gallery", "arena-dawn.png")
open(dest, "wb").write(b"stale")
data = m6._gallery_png(m6.GALLERY_ITEMS[0])
check("gallery-refresh-stale", open(dest, "rb").read() == data)
check("gallery-total-cold", "345463 bytes in total" in m6._gallery_page(1))
check("gallery-total-true",
      sum(len(m6._draw_gallery_png(it)) for it in m6.GALLERY_ITEMS) == 345463)
spec = importlib.util.spec_from_file_location(
    "classic" + str(time.time_ns()), f"{repo}/launcher/python/classic/app.py")
c = importlib.util.module_from_spec(spec); spec.loader.exec_module(c)
for nm, v, want in [("GOMEMLIMIT", "1", None),
                    ("GOMEMLIMIT", "30MB", str(30 << 20)),
                    ("GOGC", "0", None), ("GOGC", "-5", None),
                    ("GOMAXPROCS", "999999", "1024"),
                    ("CONN_LIMIT", "999999999", "4096")]:
    check("knob-%s-%s" % (nm, v), c._knob_value(nm, v) == want)
check("host-lower", c._valid_relay_host("Example.COM.") == "example.com")
check("host-double-dot", c._valid_relay_host("example.com..") == "")
print("FAILS", fails)
sys.exit(1 if fails else 0)
`

func TestBugfix7LauncherUnitHarness(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not available")
	}
	repo, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	script := filepath.Join(t.TempDir(), "harness.py")
	if err := os.WriteFile(script, []byte(bugfix7PyHarness), 0o644); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command("python3", script, repo).CombinedOutput()
	if err != nil {
		t.Fatalf("python harness failed: %v\n%s", err, out)
	}
	t.Logf("\n%s", out)
}

const bugfix7NodeClassicHarness = `
const fs = require('fs'), os = require('os'), path = require('path');
const { execSync } = require('child_process');
const repo = process.argv[2];
const d = fs.mkdtempSync(path.join(os.tmpdir(), 'classic-node-'));
fs.copyFileSync(repo + '/launcher/node/classic/index.js', d + '/index.js');
process.chdir(d); process.env.APP_BASE_DIR = d;
const I = require(d + '/index.js')._internals;
const dest = path.join(d, I.diskName('cache-x86.bin'));
execSync('mkfifo ' + JSON.stringify(dest));
const adopted = I.adopt('cache-x86.bin');
if (adopted !== dest || fs.existsSync(dest)) {
  console.log('FAIL adopt-fifo', adopted); process.exit(1);
}
console.log('PASS adopt-fifo');
const legacy = path.join(d, 'entry-0001.bin');
fs.mkdirSync(legacy); fs.writeFileSync(path.join(legacy, 'x'), 'y');
I.adopt('cache-x86.bin');
if (fs.existsSync(dest) && fs.statSync(dest).isDirectory()) {
  console.log('FAIL adopt-old-dir'); process.exit(1);
}
console.log('PASS adopt-old-dir');
delete process.env.SERVER_PORT; delete process.env.PORT;
process.env.APP_PORT = '18251';
if (I.port() !== 18251) { console.log('FAIL port'); process.exit(1); }
console.log('PASS port-table');
`

func TestBugfix7NodeClassicAdopt(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("node not available")
	}
	repo, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	script := filepath.Join(t.TempDir(), "harness.js")
	if err := os.WriteFile(script,
		[]byte(bugfix7NodeClassicHarness), 0o644); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command("node", script, repo).CombinedOutput()
	if err != nil {
		t.Fatalf("node harness failed: %v\n%s", err, out)
	}
	t.Logf("\n%s", out)
}

// Source pins for the node faces the behavior harnesses do
// not drive end to end (no koffi in CI): prev candidate,
// identity probe, gallery constant/refresh, knob domain,
// temp-domain clearing, late-boot retry.
func TestBugfix7LauncherDisciplinePins(t *testing.T) {
	files := map[string][]string{
		"launcher/node/thin/index.js": {
			"prevCandidate", "prevFileHash", "adoptLegacyPrev",
			"driftline-cache.db", "346657",
			`"game"`, "late engine boot failed",
			"ALLOCATION_PORT",
		},
		"launcher/node/offline/index.js": {
			"346657", "late boot retries",
			"ALLOCATION_PORT",
		},
		"launcher/node/classic/index.js": {
			"knobValue", "clearTempHostEnv", "isFileSync",
			"assetsManifestGen",
		},
		"launcher/python/thin/app.py": {
			"_prev_candidate", "_prev_file_hash", "_adopt_legacy_prev",
			"driftline-cache.db", "345463",
			"late engine boot failed", "ALLOCATION_PORT",
		},
		"launcher/python/offline/app.py": {
			"345463", "late boot retries", "ALLOCATION_PORT",
		},
		"launcher/python/classic/app.py": {
			"_knob_value", "_clear_temp_host_env",
		},
	}
	for rel, markers := range files {
		body, err := os.ReadFile(rel)
		if err != nil {
			t.Fatalf("%s: %v", rel, err)
		}
		for _, marker := range markers {
			if !strings.Contains(string(body), marker) {
				t.Errorf("%s missing discipline marker %q", rel, marker)
			}
		}
	}
}
