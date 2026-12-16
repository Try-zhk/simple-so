//go:build linux

package main

import (
	"fmt"
	"sync"
	"testing"
	"time"
)

// R102 regression: envFromLibc (unlocked glibc getenv) racing a
// concurrent setenv of a fresh key (environ array realloc + free of
// the old array) segfaulted the boot goroutine. Readers here take
// the NODE_HOST shape (absent key, full environ walk) while writers
// churn fresh keys through envSet/envUnset -- the same pair rt0
// spawns back to back (detectPublicIP vs netPluginManager's
// setLinkFail). Before libcEnvMu this shape crashed a standalone
// repro in ~3s; with the lock it must simply survive. A crash here
// fails the whole test binary, which is the assertion.
func TestEnvLibcConcurrentReadWrite(t *testing.T) {
	// A panel-sized environ: the array is big enough that growing
	// it reallocs to a new chunk instead of extending in place.
	for i := 0; i < 300; i++ {
		if err := envSet(fmt.Sprintf("R102_PANEL_VAR_%03d", i), "some-value-here"); err != nil {
			t.Fatal(err)
		}
	}
	defer func() {
		for i := 0; i < 300; i++ {
			_ = envUnset(fmt.Sprintf("R102_PANEL_VAR_%03d", i))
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
				_ = envSet(fmt.Sprintf("R102_FRESH_%d_%d", id, n), "off")
				if n%128 == 127 {
					for j := n - 127; j <= n; j++ {
						_ = envUnset(fmt.Sprintf("R102_FRESH_%d_%d", id, j))
					}
				}
			}
		}(id)
	}
	time.Sleep(3 * time.Second)
	close(stop)
	wg.Wait()

	// The helpers must still be visible through the libc view.
	if err := envSet("R102_VISIBLE", "yes"); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = envUnset("R102_VISIBLE") }()
	if v, ok := envFromLibc("R102_VISIBLE"); !ok || v != "yes" {
		t.Fatalf("envFromLibc after envSet: %q %v, want yes true", v, ok)
	}
}
