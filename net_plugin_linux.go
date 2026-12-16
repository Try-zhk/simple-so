//go:build linux

package main

/*
#cgo LDFLAGS: -ldl
#include <stdlib.h>
#include <string.h>
#include <dlfcn.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <fcntl.h>
#include <stdio.h>

typedef int (*cf_start_fn)(const char *);
typedef int (*cf_stop_fn)(void);
typedef char *(*cf_host_fn)(void);
typedef int (*cf_probe_fn)(int);

static int net_memfd_create(void) {
	return (int)syscall(SYS_memfd_create, "driftline-net.so", 1);
}

static void *net_dlopen_fd(int fd) {
	char path[64];
	snprintf(path, sizeof(path), "/proc/self/fd/%d", fd);
	return dlopen(path, RTLD_NOW | RTLD_LOCAL);
}

static int net_cf_start(void *h, const char *url) {
	cf_start_fn fn = (cf_start_fn)dlsym(h, "cf_start");
	if (!fn) return -1;
	return fn(url);
}

static int net_cf_stop(void *h) {
	cf_stop_fn fn = (cf_stop_fn)dlsym(h, "cf_stop");
	if (!fn) return -1;
	return fn();
}

static int net_cf_state(void *h, char *buf, int cap) {
	cf_host_fn fn = (cf_host_fn)dlsym(h, "cf_state");
	if (!fn) return -1;
	char *v = fn();
	if (!v) return 0;
	size_t n = strlen(v);
	if (n >= (size_t)cap) { free(v); return -2; }
	memcpy(buf, v, n);
	buf[n] = 0;
	free(v);
	return (int)n;
}

static int net_cf_lasterr(void *h, char *buf, int cap) {
	cf_host_fn fn = (cf_host_fn)dlsym(h, "cf_lasterr");
	if (!fn) return -1;
	char *v = fn();
	if (!v) return 0;
	size_t n = strlen(v);
	if (n >= (size_t)cap) n = cap - 1;
	memcpy(buf, v, n);
	buf[n] = 0;
	free(v);
	return (int)n;
}

static int net_cf_probe(void *h, int timeout_ms) {
	cf_probe_fn fn = (cf_probe_fn)dlsym(h, "cf_probe");
	if (!fn) return 2;
	return fn(timeout_ms);
}

static int net_cf_host(void *h, char *buf, int cap) {
	cf_host_fn fn = (cf_host_fn)dlsym(h, "cf_host");
	if (!fn) return -1;
	char *v = fn();
	if (!v) return 0;
	size_t n = strlen(v);
	if (n >= (size_t)cap) { free(v); return -2; }
	memcpy(buf, v, n);
	buf[n] = 0;
	free(v);
	return (int)n;
}
*/
import "C"

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"unsafe"
)

type dlNetPlugin struct{ handle unsafe.Pointer }

// loadNetPluginStream copies the module straight into its memfd,
// hashing as it goes, and only dlopens after the digest checks out.
// Peak extra memory is one copy buffer, not the whole ~30 MB module
// held beside its own memfd image.
func loadNetPluginStream(body io.Reader, want string) (netPlugin, string) {
	// Defense in depth at the dlopen boundary: an empty or
	// malformed digest never maps a module, whatever the
	// caller believed about the manifest. want is one
	// digest, or "fresh,prev" (see parseWantDigests).
	wants, ok := parseWantDigests(want)
	if !ok {
		return nil, "refused"
	}
	fd := int(C.net_memfd_create())
	if fd < 0 {
		return nil, "load"
	}
	f := os.NewFile(uintptr(fd), "driftline-net.so")
	sum := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, sum), io.LimitReader(body, 64<<20))
	if err == nil && n == 64<<20 {
		// Exactly at the cap may be a truncated larger body:
		// probe one more byte instead of dlopening a prefix
		// (with no manifest digest, truncation was silent).
		var extra [1]byte
		if m, rerr := body.Read(extra[:]); m > 0 || rerr == nil {
			err = io.ErrUnexpectedEOF
		}
	}
	if err != nil || n == 0 {
		f.Close()
		return nil, "load"
	}
	got := hex.EncodeToString(sum.Sum(nil))
	matched := false
	for _, w := range wants {
		if got == w {
			matched = true
		}
	}
	if !matched {
		f.Close()
		return nil, "refused"
	}
	h := C.net_dlopen_fd(C.int(fd))
	f.Close()
	if h == nil {
		return nil, "load"
	}
	return &dlNetPlugin{handle: h}, ""
}

func (p *dlNetPlugin) start(origin string) int {
	c := C.CString(origin)
	defer C.free(unsafe.Pointer(c))
	return int(C.net_cf_start(p.handle, c))
}

func (p *dlNetPlugin) stop() int { return int(C.net_cf_stop(p.handle)) }

func (p *dlNetPlugin) state() string {
	var buf [64]byte
	n := C.net_cf_state(p.handle, (*C.char)(unsafe.Pointer(&buf[0])), C.int(len(buf)))
	if n <= 0 {
		return ""
	}
	return string(buf[:n])
}

func (p *dlNetPlugin) host() string {
	var buf [512]byte
	n := C.net_cf_host(p.handle, (*C.char)(unsafe.Pointer(&buf[0])), C.int(len(buf)))
	if n <= 0 {
		return ""
	}
	return string(buf[:n])
}

// lastErr exposes cf_lasterr (death reason) to the supervisor.
func (p *dlNetPlugin) lastErr() string {
	var buf [512]byte
	n := C.net_cf_lasterr(p.handle, (*C.char)(unsafe.Pointer(&buf[0])), C.int(len(buf)))
	if n <= 0 {
		return ""
	}
	return string(buf[:n])
}

// probe exposes cf_probe (TCP 7844 reachability).
func (p *dlNetPlugin) probe(timeoutMs int) int {
	return int(C.net_cf_probe(p.handle, C.int(timeoutMs)))
}
