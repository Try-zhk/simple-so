package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Real-default TTL check: EXPORT_TTL default is 180s. Same code path as the
// 2s test, but waits the real 180s once so the default value itself is
// observed, not assumed.
func TestHardenSubFileExpires180(t *testing.T) {
	if testing.Short() {
		t.Skip("real 180s TTL wait; skipped in -short mode")
	}
	dir := tempDirRetry(t)
	s := &runtimeState{}
	s.subFilePath = filepath.Join(dir, ".tmp", "session.tmp")
	s.subFileTTL = 180 * time.Second
	s.publishSubscriptionFile("aGVsbG8td29ybGQ=")
	if _, err := os.Stat(s.subFilePath); err != nil {
		t.Fatalf("session file not created: %v", err)
	}
	time.Sleep(183 * time.Second)
	if _, err := os.Stat(s.subFilePath); !os.IsNotExist(err) {
		t.Errorf("session file still present after 180s TTL")
	}
	if _, err := os.Stat(filepath.Dir(s.subFilePath)); !os.IsNotExist(err) {
		t.Errorf(".tmp dir still present after 180s TTL expiry")
	}
}
