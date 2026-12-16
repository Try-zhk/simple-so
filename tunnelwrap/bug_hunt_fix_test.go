package main

import (
	"testing"
	"time"
)

// P0-7: thin launchers never set LOW_MEM; cgroup ceiling must
// trigger the low-memory profile on its own, explicit off wins.
func TestLowMemDecision(t *testing.T) {
	cases := []struct {
		raw   string
		limit int64
		want  bool
	}{
		{"", 128 << 20, true},
		{"", 160 << 20, true},
		{"", 512 << 20, false},
		{"", 0, false},
		{"1", 0, true},
		{"128", 0, true},
		{"0", 128 << 20, false},
		{"off", 128 << 20, false},
		{"yes", 512 << 20, true},
	}
	for _, c := range cases {
		if got := lowMemDecision(c.raw, c.limit); got != c.want {
			t.Errorf("lowMemDecision(%q,%d)=%v want %v",
				c.raw, c.limit, got, c.want)
		}
	}
}

// P0-8: cf_stop bumps the generation so a late exit path from the
// old connector is inert against a newer start.
func TestStopBumpsGeneration(t *testing.T) {
	// done never closes here; keep cf_stop's bounded wait short.
	oldWait := cfStopWait
	cfStopWait = 10 * time.Millisecond
	defer func() { cfStopWait = oldWait }()
	mu.Lock()
	gen = 7
	running = true
	started = true
	quit = make(chan struct{})
	done = make(chan struct{})
	mu.Unlock()
	if rc := cf_stop(); rc != 2 {
		// rc2: connector still exiting past the bounded wait
		// (fix5 F: callers must not treat it as stopped).
		t.Fatalf("cf_stop rc=%d, want 2 (still exiting)", rc)
	}
	if got := currentGen(); got != 8 {
		t.Fatalf("gen after stop = %d, want 8 (old exit inert)", got)
	}
	mu.Lock()
	runningNow, startedNow := running, started
	mu.Unlock()
	if runningNow || startedNow {
		t.Fatal("stop left running/started set")
	}
}
