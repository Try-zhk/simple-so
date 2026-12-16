package main

import (
	"sync"
	"testing"

	"github.com/cloudflare/cloudflared/cmd/cloudflared/cliutil"
)

// NEW-3: the second cf_start in one process used to panic inside
// metrics.RegisterBuildInfo -- prometheus.MustRegister rejects a second
// registration of the same build_info collector (exit 134, SIGABRT;
// reproduced by work/fix-pass/m3/harness_repro.py: call #1 -> 0, call #2
// panics at metrics/metrics.go:232).
//
// The guarded registration must survive being called twice in a row, and
// GetBuildInfo must still answer correctly on the second start without a
// re-registration: GetBuildInfo is a pure struct constructor
// (cliutil/build_info.go:22) that never reads the gauge.
func TestRegisterBuildInfoTwiceDoesNotPanic(t *testing.T) {
	registerBuildInfoOnce()
	registerBuildInfoOnce()

	info := cliutil.GetBuildInfo("embedded", "embedded")
	if info == nil {
		t.Fatal("GetBuildInfo returned nil after the second registration")
	}
	if info.BuildType != "embedded" || info.CloudflaredVersion != "embedded" {
		t.Fatalf("GetBuildInfo after second start = %+v, want embedded/embedded", info)
	}
}

func TestRegisterBuildInfoConcurrent(t *testing.T) {
	// Two starts racing each other must still register exactly once.
	// sync.Once is the guard; a plain boolean would race here.
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			registerBuildInfoOnce()
		}()
	}
	wg.Wait()

	info := cliutil.GetBuildInfo("embedded", "embedded")
	if info == nil || info.BuildType != "embedded" {
		t.Fatalf("GetBuildInfo after concurrent registration = %+v", info)
	}
}
