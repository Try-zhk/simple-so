//go:build linux

package main

import (
	"fmt"
	"os"
	"sync"
	"testing"
	"time"
)

// F12 regression, tunnel-module half: getenvLive/getenvAny used
// to walk the libc environ with plain getenv, which takes no
// lock, while writers outside this module (the core module's
// envSet, the launcher, t.Setenv) realloc/free that array --
// the same segfault the core hit in read_env. Readers here race
// bare os.Setenv/os.Unsetenv churn of fresh keys; a crash fails
// the whole test binary, which is the assertion.
func TestGetenvLiveVsUnlockedWriterF12(t *testing.T) {
	for i := 0; i < 300; i++ {
		if err := envSet(fmt.Sprintf("F12_PANEL_VAR_%03d", i), "some-value-here"); err != nil {
			t.Fatal(err)
		}
	}
	defer func() {
		for i := 0; i < 300; i++ {
			_ = os.Unsetenv(fmt.Sprintf("F12_PANEL_VAR_%03d", i))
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
				_ = getenvLive("PUBLIC_HOST")
				_ = getenvAny("TUNNEL_SECRET")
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

	// Present-but-empty must still shadow the Go snapshot in
	// getenvAny (the console-clear shape), and a live value
	// must come back whole.
	if err := envSet("F12_LIVE", "  host.example  "); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Unsetenv("F12_LIVE") }()
	if got := getenvLive("F12_LIVE"); got != "  host.example  " {
		t.Fatalf("getenvLive = %q, want untrimmed live value", got)
	}
	if got := getenvAny("F12_LIVE"); got != "host.example" {
		t.Fatalf("getenvAny = %q, want trimmed live value", got)
	}
	if err := envSet("F12_LIVE", ""); err != nil {
		t.Fatal(err)
	}
	if got := getenvAny("F12_LIVE"); got != "" {
		t.Fatalf("getenvAny present-but-empty = %q, want empty", got)
	}
}
