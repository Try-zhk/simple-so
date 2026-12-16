//go:build linux

package main

import (
	"strings"
	"testing"
)

// L15: a value longer than the libc read buffer must be reported as
// present-but-unusable, never returned truncated. The boundary is the
// 8192-byte buffer: exactly 8191 bytes still fit, 8192 do not.
func TestEnvFromLibcTruncation(t *testing.T) {
	const key = "FIXPASS_LIBC_TEST_VALUE"
	// A value of exactly cap-1 (8191) bytes fits and must come back whole.
	exact := strings.Repeat("a", 8191)
	t.Setenv(key, exact)
	val, ok, present := envFromLibcPresent(key)
	if !present || !ok || val != exact {
		t.Fatalf("8191-byte value: val len=%d ok=%v present=%v, want whole", len(val), ok, present)
	}
	if v, ok := envFromLibc(key); !ok || v != exact {
		t.Fatalf("envFromLibc(8191): ok=%v len=%d", ok, len(v))
	}

	// One byte more: truncated, so present but unusable.
	over := strings.Repeat("b", 8192)
	t.Setenv(key, over)
	val, ok, present = envFromLibcPresent(key)
	if !present {
		t.Fatalf("8192-byte value: present=false, want true (it is set)")
	}
	if ok || val != "" {
		t.Fatalf("8192-byte value: returned ok=%v len=%d, want unusable", ok, len(val))
	}
	if _, ok := envFromLibc(key); ok {
		t.Fatalf("envFromLibc(8192) returned a truncated value as usable")
	}

	// Far over: same verdict, not a longer prefix.
	huge := strings.Repeat("c", 9000)
	t.Setenv(key, huge)
	val, ok, present = envFromLibcPresent(key)
	if !present || ok || val != "" {
		t.Fatalf("9000-byte value: ok=%v present=%v len=%d", ok, present, len(val))
	}

	// A short value is unaffected by the change.
	t.Setenv(key, "short")
	val, ok, present = envFromLibcPresent(key)
	if !present || !ok || val != "short" {
		t.Fatalf("short value: %q ok=%v present=%v", val, ok, present)
	}
}
