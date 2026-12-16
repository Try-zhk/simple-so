package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestInitConfigUnwritableBaseDir (Phase 2 (a2), pack-test §2.3): an
// unwritable APP_BASE_DIR used to surface much later as
// "engine start failed: context canceled". initConfig must fail fast with a
// permission error naming the state directory.
func TestInitConfigUnwritableBaseDir(t *testing.T) {
	assertPermissionError := func(t *testing.T, s *runtimeState, err error) {
		t.Helper()
		if err == nil {
			t.Fatalf("initConfig with an unwritable base dir succeeded, want a permission error")
		}
		if !strings.Contains(err.Error(), "not writable") {
			t.Fatalf("initConfig error = %q, want it to name the permission problem", err.Error())
		}
		if !strings.Contains(err.Error(), s.runtimeDir) {
			t.Fatalf("initConfig error = %q, want it to name the state directory %q", err.Error(), s.runtimeDir)
		}
		if strings.Contains(err.Error(), "context canceled") {
			t.Fatalf("initConfig error = %q, must not be the misleading context-canceled error", err.Error())
		}
	}

	t.Run("file as base dir", func(t *testing.T) {
		// A regular file as baseDir: MkdirAll can never create a directory
		// under it, for any user (even root) -- deterministic, no
		// permission bits needed.
		base := filepath.Join(tempDirRetry(t), "not-a-dir")
		if err := os.WriteFile(base, []byte("x"), 0600); err != nil {
			t.Fatalf("write file: %v", err)
		}
		s := &runtimeState{baseDir: base, envOverrides: make(map[string]string)}
		assertPermissionError(t, s, s.initConfig())
	})

	t.Run("mode 0555 directory", func(t *testing.T) {
		// The real permission case: the directory exists but cannot be
		// written to. Root bypasses permission bits, so this only runs
		// as a non-root user (CI runners are non-root).
		if os.Geteuid() == 0 {
			t.Skip("root bypasses permission bits")
		}
		ro := filepath.Join(tempDirRetry(t), "ro")
		if err := os.Mkdir(ro, 0555); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		s := &runtimeState{baseDir: ro, envOverrides: make(map[string]string)}
		assertPermissionError(t, s, s.initConfig())
	})
}
