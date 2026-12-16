//go:build linux

package main

import (
	"fmt"
	"os"
	"sync"
	"testing"
	"time"
)

// F12 repro/regression: a writer that does NOT take libcEnvMu
// (bare os.Setenv -- exactly what t.Setenv and any library /
// other-runtime writer does) churning fresh keys reallocs and
// frees the libc environ array while envFromLibc walks it in
// getenv. Before the fix this segfaulted inside _Cfunc_read_env
// (applyFormOutcomeHeal -> refreshSubscription -> currentForm ->
// allocInfo -> getEnv -> environValueOf -> envFromLibcPresent)
// when a heal goroutine read the environ while another test's
// t.Setenv churned it. A crash fails the whole test binary,
// which is the assertion.
func TestEnvLibcReadVsUnlockedWriterF12(t *testing.T) {
	for i := 0; i < 300; i++ {
		if err := envSet(fmt.Sprintf("F12_PANEL_VAR_%03d", i), "some-value-here"); err != nil {
			t.Fatal(err)
		}
	}
	defer func() {
		for i := 0; i < 300; i++ {
			_ = envUnset(fmt.Sprintf("F12_PANEL_VAR_%03d", i))
		}
	}()

	stop := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				_, _ = envFromLibc("NODE_HOST")
				_, _, _ = envFromLibcPresent("LINK_FAIL")
				_ = environValueOf("PUBLIC_HOST")
			}
		}()
	}
	for id := 0; id < 2; id++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for n := 0; ; n++ {
				select {
				case <-stop:
					return
				default:
				}
				// Bare os.Setenv/os.Unsetenv: no libcEnvMu,
				// the t.Setenv / external-writer shape.
				_ = os.Setenv(fmt.Sprintf("F12_FRESH_%d_%d", id, n), "off")
				if n%128 == 127 {
					for j := n - 127; j <= n; j++ {
						_ = os.Unsetenv(fmt.Sprintf("F12_FRESH_%d_%d", id, j))
					}
				}
			}
		}(id)
	}
	time.Sleep(3 * time.Second)
	close(stop)
	wg.Wait()

	// The safe-copy reader must still see every shape the old
	// getenv walk saw: a libc-only late write (the launcher
	// shape), present-but-empty, and absent.
	setenvLibcOnly("F12_LIBC_ONLY", "late-write")
	if v, ok, present := envFromLibcPresent("F12_LIBC_ONLY"); !ok || !present || v != "late-write" {
		t.Fatalf("libc-only value: %q ok=%v present=%v", v, ok, present)
	}
	setenvLibcOnly("F12_LIBC_ONLY", "")
	if _, ok, present := envFromLibcPresent("F12_LIBC_ONLY"); ok || !present {
		t.Fatalf("present-but-empty: ok=%v present=%v", ok, present)
	}
	if err := envUnset("F12_LIBC_ONLY"); err != nil {
		t.Fatal(err)
	}
	if _, ok, present := envFromLibcPresent("F12_LIBC_ONLY"); ok || present {
		t.Fatalf("absent: ok=%v present=%v", ok, present)
	}
	if _, ok, present := envFromLibcPresent("F12_NEVER_SET_XYZ"); ok || present {
		t.Fatalf("never set: ok=%v present=%v", ok, present)
	}
}
