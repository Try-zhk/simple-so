// Harden verification tests (staging only, adv-harden/).
//
// These tests exercise the merged tree's existing hardening as a black box
// from the outside (/proc, core files, disk) instead of trusting comments:
//   - stealthBoot: RLIMIT_CORE=0, dumpable ordinary (KSRT_DUMPABLE=0 rolls back)
//   - scrubEnv (Go) / gd_scrub_env (C loader): environ block zeroing
//   - scrubArgv: /proc/self/cmdline blanking
//   - publishSubscriptionFile: .tmp/session.tmp 180s expiry (short TTL here)
//   - crash children: a hardened process that dies by signal leaves no core
//
// Children re-exec the test binary with -test.run ^TestHardenChild$ so the
// destructive calls (RLIMIT_CORE=0, dumpable=0, environ wipe, argv wipe)
// never run in the parent test process.
package main

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

const hardenSecret = "HARDEN-SECRET-VALUE-7f3a9"

func hardenReadProc(path string) string {
	b, _ := os.ReadFile(path)
	return string(b)
}

func hardenDumpable() string {
	// This sandbox's kernel does not print a Dumpable: line in
	// /proc/self/status at all (verified by hand), so read it with
	// prctl(PR_GET_DUMPABLE) instead -- the authoritative value.
	r, _, _ := syscall.Syscall(syscall.SYS_PRCTL, 3 /* PR_GET_DUMPABLE */, 0, 0)
	return fmt.Sprintf("%d", r)
}

func hardenRlimitCore() (uint64, uint64) {
	var rl syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_CORE, &rl); err != nil {
		return 999999, 999999
	}
	return rl.Cur, rl.Max
}

// TestHardenChild is the re-exec entry point. It never runs as a normal test:
// the parent only invokes it via -test.run ^TestHardenChild$ with
// HARDEN_CHILD_MODE set.
func TestHardenChild(t *testing.T) {
	mode := os.Getenv("HARDEN_CHILD_MODE")
	if mode == "" {
		t.Skip("not a child invocation")
	}
	// Secrets arrive via the exec-time environment, like a panel would set them.
	cur, max := hardenRlimitCore()
	fmt.Printf("CHILD mode=%s dumpable=%s rlimit_core_cur=%d rlimit_core_max=%d coredump_filter=%s\n",
		mode, hardenDumpable(), cur, max, strings.TrimSpace(hardenReadProc("/proc/self/coredump_filter")))
	envBefore := hardenReadProc("/proc/self/environ")
	fmt.Printf("CHILD environ_before_has_secret=%v\n", strings.Contains(envBefore, hardenSecret))
	fmt.Printf("CHILD cmdline_before=%q\n", hardenReadProc("/proc/self/cmdline"))

	switch mode {
	case "boot-only":
		// stealthBoot() alone: snapshot + drop_core_dumps (+argv only if HARDEN=1).
		stealthBoot()
		fmt.Printf("CHILD after_boot dumpable=%s rlimit_core_cur=%d\n", hardenDumpable(), mustRlimitCur())
		fmt.Printf("CHILD after_boot environ_has_secret=%v\n", strings.Contains(hardenReadProc("/proc/self/environ"), hardenSecret))
		// The /proc/self/environ read above goes blind for a non-root
		// process once dumpable=0: the kernel denies even self access
		// (open fails EACCES -- the ptrace check; root bypasses it), so
		// hardenReadProc returns "" and the line reads false whether the
		// secret was scrubbed or not. Read the block through libc
		// instead: wipe_prefix zeroes the value in place, so getenv sees
		// the scrub and the skip alike, root or not.
		secretVal, secretOK := envFromLibc("TUNNEL_SECRET")
		fmt.Printf("CHILD after_boot libc_secret=%v\n", secretOK && secretVal == hardenSecret)
		fmt.Printf("CHILD after_boot getEnv_secret=%v osGetenv_secret=%v\n",
			app.getEnv("TUNNEL_SECRET", "") == hardenSecret, os.Getenv("TUNNEL_SECRET") == hardenSecret)
		fmt.Printf("CHILD after_boot cmdline=%q\n", hardenReadProc("/proc/self/cmdline"))
	case "scrub":
		// What the loader does: rt0 (stealthBoot) returns, then gd_scrub_env.
		// Go-side equivalent is scrubEnv(); call it explicitly because
		// stealthBoot() itself never calls it.
		stealthBoot()
		scrubEnv()
		envAfter := hardenReadProc("/proc/self/environ")
		fmt.Printf("CHILD after_scrub environ_has_secret=%v\n", strings.Contains(envAfter, hardenSecret))
		secretVal, secretOK := envFromLibc("TUNNEL_SECRET")
		fmt.Printf("CHILD after_scrub libc_secret=%v\n", secretOK && secretVal == hardenSecret)
		fmt.Printf("CHILD after_scrub getEnv_secret=%v osGetenv_secret=%v\n",
			app.getEnv("TUNNEL_SECRET", "") == hardenSecret, os.Getenv("TUNNEL_SECRET") == hardenSecret)
		fmt.Printf("CHILD after_scrub cmdline=%q\n", hardenReadProc("/proc/self/cmdline"))
	case "scrub-names":
		// S-new2 (blue round 5): every name in sensitivePrefixes must be
		// gone from /proc/self/environ after stealthBoot -- not just the
		// three tokens the earlier probes set. The parent sets each name
		// to a distinct BLUE5-MARK-<name> value, so a missing line means
		// the name was never set, not that it was scrubbed. The service
		// must still resolve the scrubbed values from its snapshot.
		stealthBoot()
		envAfter := hardenReadProc("/proc/self/environ")
		for _, name := range sensitivePrefixes {
			marker := "BLUE5-MARK-" + name
			fmt.Printf("CHILD scrub-names %s present=%v name_present=%v\n", name,
				strings.Contains(envAfter, marker),
				strings.Contains(envAfter, name+"="))
		}
		// Same /proc blindness as boot-only (see there): check the block
		// through libc too, so a non-root run actually verifies the scrub
		// instead of reading an empty file and calling it clean.
		for _, name := range sensitivePrefixes {
			marker := "BLUE5-MARK-" + name
			v, ok := envFromLibc(name)
			fmt.Printf("CHILD scrub-names-libc %s present=%v\n", name, ok && v == marker)
		}
		fmt.Printf("CHILD scrub-names getEnv UUID=%v NOTIFY_CHAT=%v UDP_MASK_KEY=%v\n",
			app.getEnv("UUID", "") == "BLUE5-MARK-UUID",
			app.getEnv("NOTIFY_CHAT", "") == "BLUE5-MARK-NOTIFY_CHAT",
			app.getEnv("UDP_MASK_KEY", "") == "BLUE5-MARK-UDP_MASK_KEY")
	case "argv-only":
		// scrubArgv without stealthBoot: dumpable is still 1 here, so this
		// isolates whether the dumpable=0 ordering is what blocks a
		// non-root user (vs. /proc/self/mem being unavailable entirely).
		scrubArgv()
		fmt.Printf("CHILD argv_only dumpable=%s cmdline=%q\n", hardenDumpable(), hardenReadProc("/proc/self/cmdline"))
	case "argv":
		stealthBoot()
		fmt.Printf("CHILD after_boot dumpable=%s cmdline=%q\n", hardenDumpable(), hardenReadProc("/proc/self/cmdline"))
	case "crash-hardened":
		stealthBoot()
		fmt.Printf("CHILD hardened dumpable=%s rlimit_core_cur=%d -- about to SIGABRT\n", hardenDumpable(), mustRlimitCur())
		_ = syscall.Kill(syscall.Getpid(), syscall.SIGABRT)
		time.Sleep(2 * time.Second)
		fmt.Printf("CHILD still alive after SIGABRT (unexpected)\n")
	case "crash-control":
		// Undo any hardening: infinite core limit, dumpable back to 1.
		_ = syscall.Setrlimit(syscall.RLIMIT_CORE, &syscall.Rlimit{Cur: ^uint64(0), Max: ^uint64(0)})
		_, _, _ = syscall.Syscall(syscall.SYS_PRCTL, 4 /* PR_SET_DUMPABLE */, 1, 0) //nolint
		cur2, _ := hardenRlimitCore()
		fmt.Printf("CHILD control dumpable=%s rlimit_core_cur=%d -- about to SIGABRT\n", hardenDumpable(), cur2)
		_ = syscall.Kill(syscall.Getpid(), syscall.SIGABRT)
		time.Sleep(2 * time.Second)
		fmt.Printf("CHILD still alive after SIGABRT (unexpected)\n")
	default:
		fmt.Printf("CHILD unknown mode %q\n", mode)
	}
}

func mustRlimitCur() uint64 {
	c, _ := hardenRlimitCore()
	return c
}

func hardenRunChild(t *testing.T, mode string, extraArgs []string, extraEnv []string, asNobody bool, workDir string) (string, int) {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	args := []string{"-test.run", "^TestHardenChild$", "-test.count=1", "-test.v"}
	args = append(args, extraArgs...)
	var cmd *exec.Cmd
	if asNobody {
		// The go-build tree is root-only; copy the binary somewhere a
		// non-root user can traverse and execute (/tmp is 1777).
		nobodyBin := "/tmp/harden-nobody.test"
		raw, err := os.ReadFile(self)
		if err != nil {
			t.Fatalf("read test binary: %v", err)
		}
		if err := os.WriteFile(nobodyBin, raw, 0o755); err != nil {
			t.Fatalf("stage test binary for nobody: %v", err)
		}
		// WriteFile's mode is masked by the process umask (0750 here),
		// which leaves "other" without execute -- chmod explicitly.
		if err := os.Chmod(nobodyBin, 0o755); err != nil {
			t.Fatalf("chmod test binary for nobody: %v", err)
		}
		runArgs := append([]string{"-u", "nobody", "--", nobodyBin}, args...)
		cmd = exec.Command("runuser", runArgs...)
	} else {
		cmd = exec.Command(self, args...)
	}
	cmd.Env = append(os.Environ(),
		"HARDEN_CHILD_MODE="+mode,
		"TUNNEL_SECRET="+hardenSecret,
		"ACCESS_TOKEN="+hardenSecret,
		"NOTIFY_TOKEN="+hardenSecret,
	)
	cmd.Env = append(cmd.Env, extraEnv...)
	if workDir != "" {
		cmd.Dir = workDir
	}
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	err = cmd.Run()
	code := 0
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			code = ee.ExitCode()
			if ws, ok := ee.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
				code = 128 + int(ws.Signal())
			}
		} else {
			code = -1
		}
	}
	return out.String(), code
}

func TestHardenStealthBootDropsCoreKeepsDumpable(t *testing.T) {
	out, _ := hardenRunChild(t, "boot-only", nil, []string{"KSRT_HARDEN=0"}, false, "")
	t.Logf("child output:\n%s", out)
	if !strings.Contains(out, "after_boot dumpable=1") {
		t.Errorf("stealthBoot must leave dumpable at its ordinary value:\n%s", out)
	}
	if !strings.Contains(out, "rlimit_core_cur=0") {
		t.Errorf("stealthBoot did not set RLIMIT_CORE cur=0:\n%s", out)
	}
}

func TestHardenBootScrubsEnvByDefault(t *testing.T) {
	// Harden round 1: the environ scrub is default-on. No KSRT_HARDEN is
	// set here, and the secret must still be gone from /proc/self/environ
	// after stealthBoot, while the service keeps resolving it from the
	// snapshot -- and argv must stay untouched (argv blanking is still
	// opt-in; the script name is generic and carries no secret).
	out, _ := hardenRunChild(t, "boot-only", nil, nil, false, "")
	t.Logf("child output:\n%s", out)
	if !strings.Contains(out, "after_boot environ_has_secret=false") {
		t.Errorf("expected secrets scrubbed from /proc/self/environ by default:\n%s", out)
	}
	// The libc line is the real probe: the /proc line above reads false
	// for a non-root child even without any scrub (see TestHardenChild),
	// so on its own it cannot tell "scrubbed" from "unreadable".
	if !strings.Contains(out, "after_boot libc_secret=false") {
		t.Errorf("expected the libc environ block to be scrubbed by default:\n%s", out)
	}
	if !strings.Contains(out, "after_boot getEnv_secret=true") {
		t.Errorf("expected getEnv to still resolve the secret after default scrub:\n%s", out)
	}
	if !strings.Contains(out, "after_boot cmdline=") {
		t.Errorf("missing cmdline line:\n%s", out)
	}
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "CHILD after_boot cmdline=") && !strings.Contains(line, "test.run") {
			t.Errorf("argv must NOT be scrubbed without KSRT_HARDEN=1: %s", line)
		}
	}
}

func TestHardenStealth0SkipsScrub(t *testing.T) {
	// KSRT_STEALTH=0 is the fail-safe: no hiding at all, service untouched.
	out, _ := hardenRunChild(t, "boot-only", nil, []string{"KSRT_STEALTH=0"}, false, "")
	t.Logf("child output:\n%s", out)
	// Do NOT assert on after_boot environ_has_secret here. Once dumpable=0
	// a non-root process cannot open its own /proc/self/environ (EACCES --
	// the kernel's ptrace check; root bypasses it, which is why this passed
	// in the sandbox and failed in CI), so the /proc line reads false
	// whether the secret survived or not. The libc line reads the block
	// itself and is the real probe for "scrub skipped".
	if !strings.Contains(out, "after_boot libc_secret=true") {
		t.Errorf("expected secrets to survive with KSRT_STEALTH=0:\n%s", out)
	}
	if !strings.Contains(out, "after_boot dumpable=1") {
		t.Errorf("expected ordinary dumpable with KSRT_STEALTH=0:\n%s", out)
	}
	if !strings.Contains(out, "rlimit_core_cur=0") {
		t.Errorf("expected core-drop fail-safe to still apply with KSRT_STEALTH=0:\n%s", out)
	}
}

func TestHardenScrubEnvWipesBlockKeepsService(t *testing.T) {
	out, _ := hardenRunChild(t, "scrub", nil, []string{"KSRT_HARDEN=1"}, false, "")
	t.Logf("child output:\n%s", out)
	if !strings.Contains(out, "after_scrub environ_has_secret=false") {
		t.Errorf("scrubEnv did not remove the secret from /proc/self/environ:\n%s", out)
	}
	// The libc line is the real probe here too: the /proc line reads false
	// for a non-root child even without any scrub (see TestHardenChild).
	if !strings.Contains(out, "after_scrub libc_secret=false") {
		t.Errorf("scrubEnv did not remove the secret from the libc environ block:\n%s", out)
	}
	if !strings.Contains(out, "after_scrub getEnv_secret=true") {
		t.Errorf("service must still resolve the secret from its snapshot after scrub:\n%s", out)
	}
}

func TestHardenScrubArgvRoot(t *testing.T) {
	out, _ := hardenRunChild(t, "argv", []string{"ARGSECRET1", "ARGSECRET2"}, []string{"KSRT_HARDEN=1"}, false, "")
	t.Logf("child output:\n%s", out)
	// After scrub, cmdline must contain only argv[0] (no -test flags, no secrets).
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "CHILD after_boot cmdline=") {
			if strings.Contains(line, "ARGSECRET") || strings.Contains(line, "test.run") {
				t.Errorf("argv not scrubbed (root): %s", line)
			}
			if !strings.Contains(line, "harden.test") && !strings.Contains(line, "main.test") {
				t.Logf("cmdline after scrub: %s (argv0 shape differs, check manually)", line)
			}
		}
	}
}

func TestHardenScrubArgvNobody(t *testing.T) {
	// Order fix (harden round 1): scrubArgv now runs after RLIMIT_CORE=0
	// but BEFORE PR_SET_DUMPABLE=0, so a non-root process can still open
	// /proc/self/mem. Both must hold at once: cmdline blanked AND
	// dumpable=0 afterwards.
	//
	// What "non-root" means here depends on who runs the test: the child
	// must run as a non-root user. When the parent is root, drop to nobody
	// with runuser; when the parent is already non-root (CI runners), the
	// child is non-root as-is and runuser cannot switch users (it needs
	// root), so run it directly -- the property under test is the same.
	asNobody := os.Geteuid() == 0
	if asNobody {
		if _, err := exec.LookPath("runuser"); err != nil {
			t.Skip("no runuser binary, cannot test non-root argv scrub")
		}
	}
	who := "direct"
	if asNobody {
		who = "nobody"
	}
	out, code := hardenRunChild(t, "argv", []string{"ARGSECRET1", "ARGSECRET2"}, []string{"KSRT_HARDEN=1"}, asNobody, "")
	t.Logf("child output (%s, exit %d):\n%s", who, code, out)
	blanked := false
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, "after_boot") && strings.Contains(line, "cmdline=") {
			t.Logf("nobody cmdline after scrub attempt: %s", line)
			if !strings.Contains(line, "ARGSECRET") && !strings.Contains(line, "test.run") {
				blanked = true
			}
		}
	}
	if !blanked {
		t.Errorf("argv NOT scrubbed for non-root user even after order fix:\n%s", out)
	}
	if !strings.Contains(out, "after_boot dumpable=1") {
		t.Errorf("dumpable must end at the ordinary value:\n%s", out)
	}
}

func TestHardenCrashLeavesNoCore(t *testing.T) {
	dir := tempDirRetry(t)
	hardDir := filepath.Join(dir, "hardened")
	ctrlDir := filepath.Join(dir, "control")
	_ = os.MkdirAll(hardDir, 0o755)
	_ = os.MkdirAll(ctrlDir, 0o755)
	// Control first: proves this sandbox CAN produce a core file at all.
	outC, codeC := hardenRunChild(t, "crash-control", nil, nil, false, ctrlDir)
	t.Logf("control child (exit %d):\n%s", codeC, outC)
	ctrlCores, _ := filepath.Glob(filepath.Join(ctrlDir, "core*"))
	t.Logf("control core files: %v", ctrlCores)
	outH, codeH := hardenRunChild(t, "crash-hardened", nil, []string{"KSRT_HARDEN=1"}, false, hardDir)
	t.Logf("hardened child (exit %d):\n%s", codeH, outH)
	hardCores, _ := filepath.Glob(filepath.Join(hardDir, "core*"))
	if len(ctrlCores) == 0 {
		t.Logf("NOTE: control produced no core file either (core_pattern=%q) -- hardened no-core result is weak evidence, not proof",
			strings.TrimSpace(hardenReadProc("/proc/sys/kernel/core_pattern")))
	} else if len(hardCores) != 0 {
		t.Errorf("hardened child still left core file(s): %v", hardCores)
	}
}

func TestHardenDumpableRollbackSwitch(t *testing.T) {
	out, _ := hardenRunChild(t, "boot-only", nil,
		[]string{"KSRT_DUMPABLE=0"}, false, "")
	t.Logf("child output:\n%s", out)
	if !strings.Contains(out, "after_boot dumpable=0") {
		t.Errorf("KSRT_DUMPABLE=0 must restore dumpable=0:\n%s", out)
	}
	if !strings.Contains(out, "rlimit_core_cur=0") {
		t.Errorf("RLIMIT_CORE must stay 0 with the rollback switch:\n%s", out)
	}
}

func TestHardenEnvironNamesGone(t *testing.T) {
	// The rewrite removes sensitive NAMES from the block, not just
	// values: an empty TUNNEL_SECRET= is still a confession.
	var extra []string
	for _, n := range sensitivePrefixes {
		extra = append(extra, n+"=BLUE5-MARK-"+n)
	}
	extra = append(extra, "TUNNEL_ENABLE=1", "LOW_MEM=1", "PORT=18080")
	out, _ := hardenRunChild(t, "scrub-names", nil, extra, false, "")
	t.Logf("child output:\n%s", out)
	for _, n := range sensitivePrefixes {
		if !strings.Contains(out, "scrub-names "+n+" present=false name_present=false") {
			t.Errorf("%s name/value survived the environ rewrite:\n%s", n, out)
		}
		if !strings.Contains(out, "scrub-names-libc "+n+" present=false") {
			t.Errorf("%s survived in the libc environ array:\n%s", n, out)
		}
	}
	if !strings.Contains(out, "getEnv UUID=true NOTIFY_CHAT=true UDP_MASK_KEY=true") {
		t.Errorf("snapshot must still resolve scrubbed values:\n%s", out)
	}
}

func TestHardenSubFileExpires(t *testing.T) {
	dir := tempDirRetry(t)
	s := &runtimeState{}
	s.subFilePath = filepath.Join(dir, ".tmp", "session.tmp")
	s.subFileTTL = 2 * time.Second
	s.publishSubscriptionFile("aGVsbG8td29ybGQ=")
	p := s.subFilePath
	if _, err := os.Stat(p); err != nil {
		t.Fatalf("session file not created: %v", err)
	}
	// Content must be sealed, not the plaintext subscription.
	raw, _ := os.ReadFile(p)
	if bytes.Contains(raw, []byte("hello-world")) {
		t.Errorf("session file contains plaintext subscription")
	}
	time.Sleep(3500 * time.Millisecond)
	if _, err := os.Stat(p); !os.IsNotExist(err) {
		t.Errorf("session file still present after TTL: %v", err)
	}
	if _, err := os.Stat(filepath.Dir(p)); !os.IsNotExist(err) {
		t.Errorf(".tmp dir still present after TTL expiry")
	}
}
