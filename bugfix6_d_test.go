package main

// Regression tests for bug-fix6 group D (launchers + retirement):
// retirement must not write through symlinks to operator files,
// and the thin launcher must survive the real clean-replacement
// form: after a successful boot the disk ENGINE is the ordinary
// engine file, so the verified previous engine (the engine
// cache, .local/state/driftline-cache.db) is what supply-down /
// UPDATE=0 restarts run. The Python thin path is
// exercised end to end with a fake engine that refreshes the
// disk ENGINE to clean bytes and binds the port, exactly the
// production shape; node/classic/gallery discipline is pinned
// by source shape here and by the group's behavior harness.

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net"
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

func TestBugfix6RetireSymlinkGuards(t *testing.T) {
	dir := t.TempDir()
	outside := t.TempDir()
	victim := filepath.Join(outside, "operator.py")
	if err := os.WriteFile(victim, []byte("# operator file\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "app.py")
	if err := os.Symlink(victim, link); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	retireLauncher(link)
	body, err := os.ReadFile(victim)
	if err != nil || string(body) != "# operator file\n" {
		t.Fatalf("retirement wrote through outside symlink: %q %v", body, err)
	}
	// Same-directory symlink: the deployment's own file under
	// another name retires through the link.
	real := filepath.Join(dir, "real_app.py")
	if err := os.WriteFile(real, []byte("# launcher\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	link2 := filepath.Join(dir, "app2.py")
	if err := os.Symlink(real, link2); err != nil {
		t.Fatal(err)
	}
	retireLauncher(link2)
	body, err = os.ReadFile(real)
	if err != nil || !isRetiredScript(string(body)) {
		t.Fatalf("same-dir symlink target not retired: %v", err)
	}
	// Manifest symlink is never written through.
	manVictim := filepath.Join(outside, "requirements.txt")
	if err := os.WriteFile(manVictim, []byte("operator deps\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	manLink := filepath.Join(dir, "requirements.txt")
	if err := os.Symlink(manVictim, manLink); err != nil {
		t.Fatal(err)
	}
	writeManifestIfChanged(manLink, "retired manifest\n")
	body, err = os.ReadFile(manVictim)
	if err != nil || string(body) != "operator deps\n" {
		t.Fatalf("manifest write followed symlink: %q %v", body, err)
	}
}

const bugfix6FakeEngine = `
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
  fputs("CLEAN-ENGINE-BYTES",f); fclose(f); rename(tmp,p);
}
static void *serve(void *arg){
  int port = atoi(getenv("SERVER_PORT") ? getenv("SERVER_PORT") : "3000");
  int s=socket(AF_INET,SOCK_STREAM,0); int one=1;
  setsockopt(s,SOL_SOCKET,SO_REUSEADDR,&one,sizeof one);
  struct sockaddr_in a={0}; a.sin_family=AF_INET; a.sin_port=htons(port);
  a.sin_addr.s_addr=htonl(INADDR_ANY);
  if(bind(s,(struct sockaddr*)&a,sizeof a)!=0) return NULL;
  listen(s,16);
  for(;;){ int c=accept(s,NULL,NULL); if(c<0) continue;
    char buf[1024]; recv(c,buf,sizeof buf,0);
    const char *r="HTTP/1.0 200 OK\r\nContent-Length: 31\r\n\r\n{\"game\":\"driftline\",\"engine\":1}";
    send(c,r,strlen(r),0); close(c); }
  return NULL;
}
char *driftline_engine_boot(const char *profile){
  (void)profile;
  refresh_clean();
  pthread_t t; pthread_create(&t,NULL,serve,NULL); pthread_detach(t);
  usleep(200000);
  return NULL;
}
int driftline_engine_status(void){ return 0; }
`

func bugfix6FreePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	return port
}

func bugfix6WaitEngine(t *testing.T, port int, secs int) bool {
	t.Helper()
	deadline := time.Now().Add(time.Duration(secs) * time.Second)
	for time.Now().Before(deadline) {
		resp, err := (&http.Client{Timeout: 3 * time.Second}).Get(fmt.Sprintf(
			"http://127.0.0.1:%d/api/status", port))
		if err == nil {
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if resp.StatusCode == 200 &&
				strings.Contains(string(body), `"engine"`) {
				return true
			}
		}
		time.Sleep(300 * time.Millisecond)
	}
	return false
}

// Real clean-replacement form: boot refreshes disk ENGINE to
// clean bytes; .prev must hold the true verified engine and an
// UPDATE=0 restart must run it instead of fake-succeeding on
// the clean file.
func TestBugfix6ThinCleanReplacementPrev(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not available")
	}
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
	cSrc := filepath.Join(root, "fake.c")
	if err := os.WriteFile(cSrc, []byte(bugfix6FakeEngine), 0o644); err != nil {
		t.Fatal(err)
	}
	goodSo := filepath.Join(root, "good.so")
	if out, err := exec.Command(cc, "-shared", "-fPIC", cSrc,
		"-o", goodSo, "-lpthread").CombinedOutput(); err != nil {
		t.Skipf("fake engine build failed: %v %s", err, out)
	}
	goodBytes, err := os.ReadFile(goodSo)
	if err != nil {
		t.Fatal(err)
	}
	goodHash := sha256.Sum256(goodBytes)
	goodHex := hex.EncodeToString(goodHash[:])
	port := bugfix6FreePort(t)
	heying := strings.Contains(string(thinSrc), "edge-kit-heying")
	arch := "x86"
	if runtime.GOARCH == "arm64" {
		arch = "arm"
	}

	lastLog := ""
	dumpLog := func() string {
		b, _ := os.ReadFile(lastLog)
		if len(b) > 4000 {
			b = b[len(b)-4000:]
		}
		return string(b)
	}
	run := func(supplyURL string, updateOff bool) *exec.Cmd {
		env := append(os.Environ(),
			fmt.Sprintf("SERVER_PORT=%d", port),
			"APP_BASE_DIR="+appDir,
			"DRIFTLINE_UPDATE_URL="+supplyURL)
		if updateOff {
			env = append(env, "DRIFTLINE_UPDATE=0")
		}
		cmd := exec.Command("python3", filepath.Join(appDir, "app.py"))
		cmd.Dir = appDir
		cmd.Env = env
		lastLog = filepath.Join(root,
			fmt.Sprintf("run-%d.log", time.Now().UnixNano()))
		logFile, _ := os.Create(lastLog)
		cmd.Stdout = logFile
		cmd.Stderr = logFile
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

	if heying {
		// Signed index cannot be forged here: seed the exact
		// post-boot disk form (clean ENGINE + true .prev +
		// index-cache) and prove UPDATE=0 runs .prev.
		stateDir := filepath.Join(appDir, ".local", "state")
		if err := os.MkdirAll(stateDir, 0o755); err != nil {
			t.Fatal(err)
		}
		_ = os.WriteFile(filepath.Join(appDir, "driftline-engine.so"),
			[]byte("CLEAN-ENGINE-BYTES"), 0o644)
		_ = os.WriteFile(filepath.Join(appDir, "driftline-engine.so.prev"),
			goodBytes, 0o644)
		cache := fmt.Sprintf(`{"rollback_counter":1,`+
			`"index_sha256":"%s","assets":{"engine-k7-`+arch+`.so":"%s"},`+
			`"prev_assets":{"engine-k7-`+arch+`.so":"%s"},"revoked":false}`,
			strings.Repeat("0", 64), goodHex, goodHex)
		_ = os.WriteFile(filepath.Join(stateDir, "index-cache.json"),
			[]byte(cache), 0o644)
		cmd := run("http://127.0.0.1:1/lib", true)
		defer stop(cmd)
		if !bugfix6WaitEngine(t, port, 60) {
			t.Fatalf("heying UPDATE=0 did not run verified .prev; launcher log:\n%s", dumpLog())
		}
		return
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/assets.json", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `{"assets":[{"name":"engine-`+arch+`.so","sha256":"%s"}]}`,
			goodHex)
	})
	mux.HandleFunc("/lib/engine-"+arch+".so",
		func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write(goodBytes)
		})
	supply := httptest.NewServer(mux)
	cmd := run(supply.URL+"/lib", false)
	if !bugfix6WaitEngine(t, port, 60) {
		stop(cmd)
		supply.Close()
		t.Fatalf("v1 good engine did not boot via supply; launcher log:\n%s", dumpLog())
	}
	time.Sleep(500 * time.Millisecond)
	disk, _ := os.ReadFile(filepath.Join(appDir, "driftline-engine.so"))
	if string(disk) != "CLEAN-ENGINE-BYTES" {
		stop(cmd)
		supply.Close()
		t.Fatalf("disk ENGINE not refreshed to clean bytes: %q", disk[:min(30, len(disk))])
	}
	prevBytes, err := os.ReadFile(filepath.Join(appDir,
		".local", "state", "driftline-cache.db"))
	if err != nil {
		stop(cmd)
		supply.Close()
		t.Fatalf("engine cache missing after successful boot: %v", err)
	}
	prevHash := sha256.Sum256(prevBytes)
	if hex.EncodeToString(prevHash[:]) != goodHex {
		stop(cmd)
		supply.Close()
		t.Fatal("engine cache does not hold the true verified engine")
	}
	if _, err := os.Stat(filepath.Join(appDir,
		"driftline-engine.so.prev")); !os.IsNotExist(err) {
		stop(cmd)
		supply.Close()
		t.Fatal("legacy .prev left in deployment root after boot")
	}
	stop(cmd)
	supply.Close()
	// UPDATE=0 with clean ENGINE on disk must run the engine
	// cache, not fake-succeed on the clean file.
	cmd = run("http://127.0.0.1:1/lib", true)
	defer stop(cmd)
	if !bugfix6WaitEngine(t, port, 60) {
		t.Fatalf("UPDATE=0 did not run verified engine cache over clean ENGINE; launcher log:\n%s", dumpLog())
	}
}

// Source-shape pins for the disciplines the behavior harness
// covers per form: verified-prev persistence, UPDATE=0 honesty,
// boot-pending no-jitter, backoff cap, gallery no-overwrite,
// classic unique .part and unverified declaration.
func TestBugfix6LauncherDisciplinePins(t *testing.T) {
	files := map[string][]string{
		"launcher/python/thin/app.py": {
			".prev", "driftline-cache.db", "no verified",
			"boot_pending", "cap = 300", "lexists",
		},
		"launcher/node/thin/index.js": {
			".prev", "driftline-cache.db", "no verified",
			"boot_pending", "300000", "lstatSync",
		},
		"launcher/python/offline/app.py": {
			"not answering", "lexists",
		},
		"launcher/node/offline/index.js": {
			"not answering", "lstatSync",
		},
		"launcher/python/classic/app.py": {
			"continuing unverified", ".part-%d-%s",
			"_KNOB_PATTERNS",
		},
		"launcher/node/classic/index.js": {
			"continuing unverified", "KNOB_PATTERNS",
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
