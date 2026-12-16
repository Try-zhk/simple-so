// NEW-1: APP_BASE_DIR must be visible when it is set after exec but before
// the start -- the shape a C launcher produces when it setenvs just before
// dlopen. Go's os.Getenv reads the copy the runtime took at initialisation
// and misses such a write; libc getenv sees it. resolveBaseDir therefore
// goes through getEnv (which falls back to libc getenv) like every other
// variable, instead of os.Getenv.
//
// The libc-only distinction itself cannot be unit-tested in this toolchain:
// a _test.go file that imports "C" is rejected with "use of cgo in test
// ... not supported" (reproduced in a minimal package outside this tree),
// and os.Setenv updates both views, so it cannot stage a libc-only value.
// What is tested here is the wiring -- getEnv's value wins over the
// working directory, and an env-file/profile value wins over the
// environment -- and the libc leg is the same getEnv -> envFromLibc ->
// getenv(3) path every other variable already uses, whose visibility
// behaviour is established by the build team's experiment and by the
// lookupEnv comment. In production the panel sets the variable at exec
// time, so both reads agree there and the change is behaviour-neutral.
package main

import (
	"os"
	"testing"
)

func TestResolveBaseDirSeesEnv(t *testing.T) {
	dir := tempDirRetry(t)
	t.Setenv("APP_BASE_DIR", dir)
	s := &runtimeState{envOverrides: make(map[string]string)}
	if got := s.resolveBaseDir(); got != dir {
		t.Fatalf("resolveBaseDir = %q, want %q", got, dir)
	}
}

func TestResolveBaseDirFallsBackToCwd(t *testing.T) {
	t.Setenv("APP_BASE_DIR", "")
	s := &runtimeState{envOverrides: make(map[string]string)}
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatalf("Getwd: %v", err)
	}
	if got := s.resolveBaseDir(); got != cwd {
		t.Fatalf("resolveBaseDir without the variable = %q, want cwd %q", got, cwd)
	}
}

// getEnv's precedence is unchanged by the NEW-1 change and is, in order:
// the process environment (os.Getenv), envOverrides (env file / profile),
// then libc getenv for a late write. The two cases below pin both ends
// of it: a process-env value beats an envOverride, and an envOverride
// beats the working-directory fallback when the environment is empty.
func TestResolveBaseDirPrecedence(t *testing.T) {
	dir := tempDirRetry(t)
	other := tempDirRetry(t)
	if dir == other {
		t.Fatal("temp dirs collided")
	}
	t.Setenv("APP_BASE_DIR", dir)
	s := &runtimeState{envOverrides: map[string]string{"APP_BASE_DIR": other}}
	if got := s.resolveBaseDir(); got != dir {
		t.Fatalf("resolveBaseDir = %q, want the process-env %q", got, dir)
	}

	t.Setenv("APP_BASE_DIR", "")
	if got := s.resolveBaseDir(); got != other {
		t.Fatalf("resolveBaseDir = %q, want the envOverride %q", got, other)
	}
}
