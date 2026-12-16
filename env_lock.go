package main

import (
	"os"
	"sync"
)

// libcEnvMu serialises every access to the libc environ array.
//
// glibc getenv(3) takes no lock (verified in the 2.39 disassembly: it
// loads __environ once and walks the array dereferencing each entry),
// while setenv/unsetenv realloc the array, shift it, and free entry
// strings. A getenv walking the array while another goroutine adds a
// fresh variable therefore dereferences the freed old array -- whose
// first qword is now the tcache safe-linking mangled fd (chunk>>12) --
// and segfaults on a small wild address. That is the R102 boot crash:
// rt0 spawned netPluginManager and the detectPublicIP goroutine back
// to back; the manager's setLinkFail("off") os.Setenv (a fresh
// LINK_FAIL, so the array reallocs and the old one is freed) landed
// while detectPublicIP was inside envFromLibc("NODE_HOST").
//
// Go's own os.Getenv/os.Setenv pair is safe (the runtime env lock
// covers its copy), but envFromLibc deliberately bypasses that copy
// to see launcher late writes, so it needs a lock of its own -- and
// every writer must take the write side, or the lock is decoration.
// Writers in this module: envSet/envUnset below (all os.Setenv /
// os.Unsetenv call sites), the scrub's C unsetenv/wipe_prefix loops
// in stealth_linux.go, and setenvLibcOnly (test support).
//
// What this lock cannot cover: writers outside this module -- the
// launcher's late os.environ/process.env writes, the tunnel
// module's os.Setenv (a separate Go runtime in the same process, so
// no shared mutex), any library, and t.Setenv in tests. That hole
// segfaulted the applyForm heal goroutine in F12 (a refresh
// goroutine reading the environ while another test's t.Setenv
// churned fresh keys), so the reader no longer relies on this
// lock for safety: read_env safe-copies the environ with
// process_vm_readv and validates the snapshot, discarding torn
// copies instead of dereferencing freed memory (env_libc_linux.go).
// This lock still matters for the scrub's in-place wipe_prefix
// walk in stealth_linux.go, which writes through entry pointers
// and so cannot safe-copy; that runs at boot, before the service
// goroutines start, and this lock at least excludes in-module
// writers from it.
var libcEnvMu sync.RWMutex

// envSet is os.Setenv under the libc environ write lock. Use it for
// every environment write in this module; a bare os.Setenv reopens
// the R102 race against envFromLibc readers.
func envSet(key, value string) error {
	libcEnvMu.Lock()
	defer libcEnvMu.Unlock()
	if err := os.Setenv(key, value); err != nil {
		return err
	}
	noteEnvCleared(key, false)
	return nil
}

// envUnset is os.Unsetenv under the libc environ write lock.
func envUnset(key string) error {
	libcEnvMu.Lock()
	defer libcEnvMu.Unlock()
	if err := os.Unsetenv(key); err != nil {
		return err
	}
	// Record the deliberate clear so the boot snapshot cannot
	// resurrect the exec-time value from /proc/self/environ.
	noteEnvCleared(key, true)
	return nil
}
