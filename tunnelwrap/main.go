package main

/*
#define _GNU_SOURCE
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <errno.h>
#include <sys/uio.h>
#include <unistd.h>

extern char **environ;

// Declared explicitly: cgo's preamble lands after system headers
// that may already have fixed the feature-test macros, leaving
// process_vm_readv implicitly declared (int return, truncating
// the ssize_t count).
extern ssize_t process_vm_readv(pid_t pid,
	const struct iovec *local_iov, unsigned long liovcnt,
	const struct iovec *remote_iov, unsigned long riovcnt,
	unsigned long flags);

// read_env: safe-copy environ reader, identical to the core
// module's (env_libc_linux.go, F12). glibc getenv takes no lock
// while setenv/unsetenv realloc/free the environ array, and the
// writers that matter here -- the core module (a separate Go
// runtime, its libcEnvMu is not ours), the launcher, any library
// -- take no lock this module can share, so a plain getenv walk
// can dereference the freed array and segfault. read_env never
// dereferences the array or an entry: it copies them with
// process_vm_readv on its own process and validates the snapshot
// (array and entry pointers unchanged), retrying torn copies.
// Falls back to getenv only if the syscall is blocked
// (EPERM/ENOSYS). Returns value length, 0 absent, -1 present but
// empty, -2 value longer than the buffer. Keep in sync with core.
static int read_env_getenv(const char *name, char *buf, int cap) {
	const char *v = getenv(name);
	int n;

	if (cap > 0) {
		buf[0] = '\0';
	}
	if (v == NULL) {
		return 0;
	}
	if (v[0] == '\0') {
		return -1;
	}
	for (n = 0; v[n] != '\0' && n < cap - 1; n++) {
		buf[n] = v[n];
	}
	buf[n] = '\0';
	if (v[n] != '\0') {
		return -2;
	}
	return n;
}

// copy_remote copies n bytes from src in this process without
// dereferencing src. Returns the byte count, or -1 with errno set.
static ssize_t copy_remote(void *dst, const void *src, size_t n) {
	struct iovec local;
	struct iovec remote;
	ssize_t got;
	int tries;

	local.iov_base = dst;
	local.iov_len = n;
	remote.iov_base = (void *)src;
	remote.iov_len = n;
	for (tries = 0; tries < 4; tries++) {
		got = process_vm_readv(getpid(), &local, 1, &remote, 1, 0);
		if (got >= 0 || errno != EINTR) {
			return got;
		}
	}
	return got;
}

static int copy_unavailable(void) {
	return errno == EPERM || errno == ENOSYS;
}

static int read_env(const char *name, char *buf, int cap) {
	size_t klen = strlen(name);
	long pagesize;
	int attempt;

	if (cap > 0) {
		buf[0] = '\0';
	}
	if (klen == 0 || cap <= 0 || strchr(name, '=') != NULL) {
		return 0;
	}
	pagesize = sysconf(_SC_PAGESIZE);
	if (pagesize <= 0) {
		pagesize = 4096;
	}

	for (attempt = 0; attempt < 8; attempt++) {
		char **envp = environ;
		char **arr = NULL;
		char **arr2 = NULL;
		char *heads = NULL;
		char *entry = NULL;
		struct iovec *local = NULL;
		struct iovec *remote = NULL;
		size_t *rlens = NULL;
		size_t acap = 512;
		size_t count = 0;
		size_t hlen = klen + 1;
		long match = -1;
		int result = 0;
		int state = 0; // 0 ok, 1 retry, 2 fallback to getenv

		if (envp == NULL) {
			return 0;
		}

		// Snapshot the pointer array, growing until its NULL
		// terminator is inside the copy. A short copy that
		// still contains the terminator is fine: the array
		// itself is mapped, so a fault can only start past
		// its end.
		for (;;) {
			ssize_t got;
			size_t nptr, i;
			int found = 0;

			arr = (char **)malloc(acap * sizeof(char *));
			if (arr == NULL) {
				return read_env_getenv(name, buf, cap);
			}
			got = copy_remote(arr, envp, acap * sizeof(char *));
			if (got < 0) {
				state = copy_unavailable() ? 2 : 1;
				break;
			}
			nptr = (size_t)got / sizeof(char *);
			for (i = 0; i < nptr; i++) {
				if (arr[i] == NULL) {
					count = i;
					found = 1;
					break;
				}
			}
			if (found) {
				break;
			}
			free(arr);
			arr = NULL;
			if ((size_t)got < acap * sizeof(char *) ||
			    acap >= 16384) {
				state = 1; // fault before terminator, or absurd
				break;
			}
			acap *= 2;
			envp = environ;
			if (envp == NULL) {
				return 0;
			}
		}

		// Batch-copy each entry's head (name plus '=').
		if (state == 0 && count > 0) {
			size_t i, off;

			heads = (char *)malloc(count * hlen);
			local = (struct iovec *)malloc(count * sizeof(*local));
			remote = (struct iovec *)malloc(count * sizeof(*remote));
			rlens = (size_t *)malloc(count * sizeof(*rlens));
			if (heads == NULL || local == NULL ||
			    remote == NULL || rlens == NULL) {
				free(arr); free(heads); free(local);
				free(remote); free(rlens);
				return read_env_getenv(name, buf, cap);
			}
			memset(heads, 0, count * hlen);
			for (i = 0; i < count; i++) {
				size_t room = (size_t)pagesize -
					((uintptr_t)arr[i] &
					 (uintptr_t)(pagesize - 1));
				rlens[i] = hlen < room ? hlen : room;
				local[i].iov_base = heads + i * hlen;
				local[i].iov_len = rlens[i];
				remote[i].iov_base = arr[i];
				remote[i].iov_len = rlens[i];
			}
			for (off = 0; off < count && state == 0; ) {
				size_t chunk = count - off;
				size_t expect = 0, j;
				ssize_t got;
				int tries;

				if (chunk > 512) {
					chunk = 512;
				}
				for (j = 0; j < chunk; j++) {
					expect += rlens[off + j];
				}
				got = -1;
				for (tries = 0; tries < 4; tries++) {
					got = process_vm_readv(getpid(),
						local + off, (int)chunk,
						remote + off, (int)chunk, 0);
					if (got >= 0 || errno != EINTR) {
						break;
					}
				}
				if (got < 0) {
					state = copy_unavailable() ? 2 : 1;
				} else if ((size_t)got < expect) {
					// An entry pointer was wild or
					// freed mid-copy: discard.
					state = 1;
				}
				off += chunk;
			}
		}

		// First exact name match wins, as with getenv.
		if (state == 0) {
			size_t i;

			for (i = 0; i < count; i++) {
				char *head = heads + i * hlen;

				if (rlens[i] == hlen) {
					if (memcmp(head, name, klen) == 0 &&
					    head[klen] == '=') {
						match = (long)i;
						break;
					}
					continue;
				}
				// Head truncated at a page boundary.
				// Only a prefix match needs the rest.
				if (memcmp(head, name, rlens[i]) != 0) {
					continue;
				}
				entry = (char *)malloc(hlen);
				if (entry == NULL) {
					free(arr); free(heads); free(local);
					free(remote); free(rlens);
					return read_env_getenv(name, buf, cap);
				}
				{
					ssize_t got = copy_remote(entry, arr[i], hlen);
					if (got < (ssize_t)hlen) {
						state = (got < 0 && copy_unavailable()) ? 2 : 1;
						break;
					}
				}
				if (memcmp(entry, name, klen) == 0 &&
				    entry[klen] == '=') {
					match = (long)i;
					break;
				}
				free(entry);
				entry = NULL;
			}
		}

		// Copy the matched entry far enough to tell a value
		// that fits from one that does not: cap value bytes
		// with no NUL among them means length >= cap.
		if (state == 0 && match >= 0) {
			size_t want = klen + 1 + (size_t)cap;
			ssize_t got;

			free(entry);
			entry = (char *)malloc(want);
			if (entry == NULL) {
				free(arr); free(heads); free(local);
				free(remote); free(rlens);
				return read_env_getenv(name, buf, cap);
			}
			got = copy_remote(entry, arr[match], want);
			if (got < 0) {
				state = copy_unavailable() ? 2 : 1;
			} else if ((size_t)got < klen + 1 ||
				   memcmp(entry, name, klen) != 0 ||
				   entry[klen] != '=') {
				state = 1;
			} else {
				char *value = entry + klen + 1;
				size_t avail = (size_t)got - (klen + 1);
				size_t scan = avail < (size_t)cap ?
					avail : (size_t)cap;
				char *nul = (char *)memchr(value, '\0', scan);

				if (nul != NULL) {
					size_t len = (size_t)(nul - value);
					if (len == 0) {
						result = -1;
					} else {
						memcpy(buf, value, len);
						buf[len] = '\0';
						result = (int)len;
					}
				} else if (avail >= (size_t)cap) {
					result = -2;
				} else {
					// Fault before the value's NUL:
					// the entry moved under us.
					state = 1;
				}
			}
		}

		// Validate: same array, same entry pointers. Any
		// writer that landed during the snapshot -- fresh
		// key (array realloc), existing key (entry pointer
		// swap), unset (shift) -- changes one of these.
		if (state == 0) {
			ssize_t got;

			arr2 = (char **)malloc((count + 1) * sizeof(char *));
			if (arr2 == NULL) {
				free(arr); free(heads); free(local);
				free(remote); free(rlens); free(entry);
				return read_env_getenv(name, buf, cap);
			}
			got = copy_remote(arr2, envp,
					  (count + 1) * sizeof(char *));
			if (got < 0 && copy_unavailable()) {
				state = 2;
			} else if (environ != envp ||
				   got != (ssize_t)((count + 1) *
						    sizeof(char *)) ||
				   memcmp(arr, arr2,
					  (count + 1) * sizeof(char *)) != 0) {
				state = 1;
			}
		}

		free(arr); free(arr2); free(heads); free(local);
		free(remote); free(rlens); free(entry);
		if (state == 0) {
			return result;
		}
		if (state == 2) {
			return read_env_getenv(name, buf, cap);
		}
		if (cap > 0) {
			buf[0] = '\0';
		}
	}
	// Writers churned through every attempt: report absent
	// rather than a torn value. The next poll re-reads.
	return 0;
}
*/
import "C"

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"log"
	"math"
	"net"
	"os"
	"regexp"
	"runtime"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unsafe"

	"github.com/urfave/cli/v2"
	"golang.org/x/sys/unix"

	"github.com/cloudflare/cloudflared/cmd/cloudflared/cliutil"
	"github.com/cloudflare/cloudflared/cmd/cloudflared/tunnel"
	"github.com/cloudflare/cloudflared/metrics"
)

// The companion module: the tunnel client, loaded into the host process.
//
// It is one half of a two-module runtime. The core module owns the proxy
// listeners and the subscription; this one owns the connector. Neither starts
// the other: the launcher maps both and calls these entry points, which is why
// the core can keep carrying the direct entries when this module is missing,
// refused, or unable to reach an edge.
//
// Contract with the core (all through the process environment, which the core
// re-reads on refresh):
//
//	PUBLIC_HOST / ARGO_DOMAIN  the relay hostname this module publishes
//	TUNNEL_SECRET / ARGO_AUTH / TUNNEL_TOKEN  the token, when the
//	                           tunnel is a named one (that alias order:
//	                           the core's canonical order, see tunnelToken)
//	TUNNEL_MODE                quick | fixed | off (see resolveTunnelStart)
//	CDN_PROTOCOL / ARGO_PROTOCOL  http2 (default), quic, or auto
//
// The origin URL is passed in by the launcher (cf_start): it is the public
// listener of the core, which recognises the WebSocket upgrade and hands it to
// the loopback vmess inbound. That indirection is deliberate -- the core owns
// which port the inbound landed on, and the host does not have to learn it.

// init runs when the module is mapped, before anything in it gets a chance
// to write. Three things matter here:
//
//   - the standard log package captured the REAL stderr at package init,
//     before start() swaps os.Stderr to the capture pipe. Anything in this
//     module that writes through it (quic-go's buffer-size complaint, for
//     one, which prints a github.com/quic-go URL -- a loud fingerprint)
//     would reach the panel console. Pointing the logger at discard closes
//     that hole for good.
//   - the client is a guest in a metered process: half the default GC target
//     keeps the heap tight without thrashing. On a 128 MB panel it is one of
//     TWO Go runtimes sharing the process with the host interpreter and both
//     memfd images, so tuneLowMemRuntime additionally caps this runtime's
//     heap and parallelism (see there).
//   - a deployment configured with the old proxy knob expects the connector to
//     honour it. The core used to translate it for a child process; there is no
//     child any more, so the translation happens once, here.
func init() {
	log.SetOutput(io.Discard)
	tuneLowMemRuntime()
	applyUpstreamProxy()
}

// lowMemRequested reports whether the launcher put this deployment in the
// 128 MB profile. Read through getenvLive: the launcher writes LOW_MEM into
// the live environ before mapping this module, and the libc view is the one
// that is guaranteed to see it.
func lowMemRequested() bool {
	return lowMemDecisionTier(getenvLive("LOW_MEM"),
		getenvLive("RESOURCE_TIER"), cgroupMemoryLimit())
}

// lowMemDecisionTier adds the RESOURCE_TIER spelling (strict=128 MB
// profile, roomy=off) under an explicit LOW_MEM, mirroring the core:
// a console-set tier must size this runtime too, not just the core's.
func lowMemDecisionTier(raw, tier string, limit int64) bool {
	if strings.TrimSpace(raw) == "" {
		switch strings.ToLower(strings.TrimSpace(tier)) {
		case "strict", "128":
			return true
		case "roomy", "full":
			return false
		}
	}
	return lowMemDecision(raw, limit)
}

// lowMemDecision mirrors the core's rule: explicit LOW_MEM wins,
// otherwise a cgroup ceiling at or under 160 MiB is the 128 MB
// profile. Thin launchers never set LOW_MEM (only classic does),
// so env-only detection left this second runtime unbounded with
// host-sized GOMAXPROCS on exactly the panels that need the cap
// (bug-hunt P0-7).
func lowMemDecision(raw string, limit int64) bool {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "1", "true", "on", "yes", "y":
		return true
	case "0", "false", "off", "no", "n":
		return false
	}
	if n, err := strconv.Atoi(strings.TrimSpace(raw)); err == nil && n > 0 {
		return true
	}
	return limit > 0 && limit <= 160<<20
}

// cgroupMemoryLimit returns the smallest finite memory ceiling on
// this process's cgroup chain (v2 memory.max, v1
// memory.limit_in_bytes), or 0 when unlimited/unreadable.
func cgroupMemoryLimit() int64 {
	var best int64
	consider := func(path string) {
		raw, err := os.ReadFile(path)
		if err != nil {
			return
		}
		text := strings.TrimSpace(string(raw))
		if text == "" || text == "max" {
			return
		}
		if n, err := strconv.ParseInt(text, 10, 64); err == nil &&
			n > 0 && n < 1<<62 && (best == 0 || n < best) {
			best = n
		}
	}
	consider("/sys/fs/cgroup/memory.max")
	consider("/sys/fs/cgroup/memory/memory.limit_in_bytes")
	if raw, err := os.ReadFile("/proc/self/cgroup"); err == nil {
		for _, line := range strings.Split(string(raw), "\n") {
			parts := strings.SplitN(line, ":", 3)
			if len(parts) != 3 {
				continue
			}
			rel := strings.Trim(parts[2], "/")
			if rel == "" {
				continue
			}
			dirs := []string{rel}
			for strings.Contains(dirs[len(dirs)-1], "/") {
				dirs = append(dirs,
					dirs[len(dirs)-1][:strings.LastIndex(dirs[len(dirs)-1], "/")])
			}
			for _, d := range dirs {
				if parts[1] == "" {
					consider("/sys/fs/cgroup/" + d + "/memory.max")
				}
				if strings.Contains(parts[1], "memory") {
					consider("/sys/fs/cgroup/memory/" + d +
						"/memory.limit_in_bytes")
				}
			}
		}
	}
	return best
}

// tuneLowMemRuntime sizes this runtime for a 128 MB panel.
//
// The core module tunes its own runtime (heap fraction, GOGC, connection
// ceiling), but the two modules are separate Go runtimes in one process:
// each has its own heap, GC workers and per-P caches, and GOMEMLIMIT in one
// says nothing about the other. Before this, the tunnel side had only
// GOGC=40 -- an unbounded heap target and GOMAXPROCS sized from the host's
// core count -- so on a 128 MB / 1-core panel the connector alone could
// grow into the core's share or thrash the single core with a thread pool
// built for the host. The soft limit scales with the cgroup tier
// (tunnelMemLimit): 20 MiB at the 128-160 MiB tier is what is left
// for the connector after the core's heap target, the host
// interpreter and the two memfd images, and a fixed 20 MiB on a
// sub-96 MiB panel would itself be a fifth of the whole budget.
// GOMAXPROCS=1 matches the CPU quota such panels hand out.
//
// Explicit operator settings win: a GOMEMLIMIT or GOMAXPROCS already in the
// environment is left alone (the Go runtime has already read them by the
// time init runs, and overriding them here would silently undo the
// operator's sizing). GOGC stays at the long-standing 40 in both profiles.
// tunnelMemLimit scales the connector heap soft limit with the
// same tiers the core uses (lowMemTier: floor 96 MiB, hard
// 128 MiB, ceiling 160 MiB). Below the floor the core heap
// fraction drops to 0.28 and connections halve; the connector
// share drops with it instead of staying at the 128 MiB tier's
// 20 MiB. Above the ceiling the profile is explicit-only, and
// every cap stays at the top low-memory tier -- core heap
// (lowMemHeapCap), 48 connections, 2 Ps here -- so the
// connector heap caps at the same tier's 20 MiB instead of
// scaling with the panel (the old limit/8-to-32 MiB rule was
// the档内不一致 hunt6 flagged). An unreadable limit keeps the
// 128 MiB tier value, which is the profile the operator asked
// for. Small-tier arithmetic with the core floor
// (lowMemMinHeapTarget 20.06 MiB): 48 MiB panel = 20.06 core +
// 12 tunnel soft limits; 64 MiB the same 32.06; 71 MiB the
// same, where the core previously got no limit at all.
func tunnelMemLimit(limit int64) int64 {
	switch {
	case limit <= 0:
		return 20 << 20
	case limit < 96<<20:
		return 12 << 20
	case limit < 128<<20:
		return 16 << 20
	default:
		return 20 << 20
	}
}

// tunnelTransitionCap sizes this runtime on the 161-255MiB
// automatic tier (hunt7 team07 P2-4): one MiB past the
// 160MiB low-memory ceiling the connector used to shed
// every cap at once -- unbounded heap, host-sized
// GOMAXPROCS -- while the core was still on its tight
// 0.40/0.45 bands. The transition cap scales to the
// 256MiB band, where the core's 0.72 heap leaves real
// headroom. An explicit LOW_MEM/RESOURCE_TIER decision
// (either way) is the operator's and is not overridden;
// garbage LOW_MEM blocks the tier (core口径) but is not an
// explicit decision, so the automatic cap still applies.
func tunnelTransitionCap(raw, tier string, limit int64) (memLimit int64, procs int, ok bool) {
	if limit <= 160<<20 || limit >= 256<<20 {
		return 0, 0, false
	}
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "1", "true", "on", "yes", "y", "0", "false", "off", "no", "n":
		return 0, 0, false
	case "":
		switch strings.ToLower(strings.TrimSpace(tier)) {
		case "strict", "128", "roomy", "full":
			return 0, 0, false
		}
	default:
		if n, err := strconv.Atoi(strings.TrimSpace(raw)); err == nil && n > 0 {
			return 0, 0, false
		}
	}
	if limit < 192<<20 {
		return 24 << 20, 2, true
	}
	return 32 << 20, 2, true
}

// --- runtime knob provenance (hunt8 team07 P2-2/P3-5) ---
//
// A knob in the live environ is not proof this runtime was
// sized by it. A panel (exec-time) value was read by the Go
// runtime at dlopen; a classic file-header value was setenv'd
// by the launcher after exec and exists only in the libc
// block -- the runtime never saw it. The old tune skipped
// every cap when the environ was merely non-empty, so a
// header GOMEMLIMIT=30MiB left this heap completely uncapped
// (not 30, not the tier), a header GOGC=50 lost even the
// standing 40, and a header value the core rejects
// (512KiB, GOGC=0) still suppressed the tunnel cap.
// decideKnob separates the three shapes per knob, mirroring
// the core parsers in lowmem.go (separate module, same rules):
//
//	knobTier   no value, or a value the core rules reject:
//	           apply the tier/default cap, never skip it.
//	knobApply  a valid value the runtime has not applied
//	           (libc-only, or capped below the raw spelling):
//	           apply the parsed value here.
//	knobLeave  a valid exec-time value, already applied by
//	           the runtime at dlopen: leave it alone.
//
// A garbage exec-time GOMEMLIMIT never reaches here: the
// launcher rewrites the exec-time environ string in place
// to a runtime-safe spelling before mapping (hunt9 team07
// P2-1: libc unsetenv alone left the exec block the Go
// runtime actually reads untouched, and dlopen still
// fatalled). The live value keeps the operator's intent
// (normalised, or the rejected spelling for the tier/clear
// branches below); garbage GOGC/GOMAXPROCS exec values are
// likewise rewritten, so they land in knobTier here.
const (
	knobTier = iota
	knobApply
	knobLeave
)

// execEnvironLookupTunnel reads one name from the kernel's
// exec-time environ block, like the core's execEnvironLookup.
// readable=false is not evidence of absence; decideKnob then
// applies a valid live value itself, which is harmless when
// the runtime already applied the same value.
func execEnvironLookupTunnel(key string) (value string, readable bool) {
	raw, err := os.ReadFile("/proc/self/environ")
	if err != nil {
		return "", false
	}
	for _, entry := range strings.Split(string(raw), "\x00") {
		k, v, found := strings.Cut(entry, "=")
		if found && k == key {
			return strings.TrimSpace(v), true
		}
	}
	return "", true
}

// knob parsers return (value, valid, exact): exact=false
// when the value was capped below the raw spelling, so an
// exec-time value still needs the cap applied by hand.
func parseTunnelMemLimit(raw string) (int64, bool, bool) {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "off" {
		return -1, true, true
	}
	if s == "" {
		return 0, false, false
	}
	mult := float64(1)
	for _, sm := range []struct {
		suffix string
		mult   float64
	}{
		{"tib", 1 << 40}, {"tb", 1 << 40},
		{"gib", 1 << 30}, {"gb", 1 << 30},
		{"mib", 1 << 20}, {"mb", 1 << 20},
		{"kib", 1 << 10}, {"kb", 1 << 10},
		{"b", 1},
	} {
		if strings.HasSuffix(s, sm.suffix) {
			mult = sm.mult
			s = strings.TrimSpace(strings.TrimSuffix(s, sm.suffix))
			break
		}
	}
	n, err := strconv.ParseFloat(s, 64)
	if err != nil || math.IsNaN(n) || math.IsInf(n, 0) || n <= 0 {
		return 0, false, false
	}
	bytes := n * mult
	if bytes < 1<<20 || bytes > float64(int64(1)<<62) {
		return 0, false, false
	}
	return int64(bytes), true, true
}

func parseTunnelGCPercent(raw string) (int64, bool, bool) {
	s := strings.TrimSpace(raw)
	if strings.EqualFold(s, "off") {
		return -1, true, true
	}
	n, err := strconv.Atoi(s)
	if err != nil || n <= 0 || n > 100000 {
		return 0, false, false
	}
	return int64(n), true, true
}

func parseTunnelMaxProcs(raw string) (int64, bool, bool) {
	n, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || n <= 0 {
		return 0, false, false
	}
	if n > 1024 {
		return 1024, true, false
	}
	return int64(n), true, true
}

func decideKnob(live, execVal string, execReadable bool,
	parse func(string) (int64, bool, bool)) (int, int64) {
	if strings.TrimSpace(live) == "" {
		return knobTier, 0
	}
	v, ok, exact := parse(live)
	if !ok {
		return knobTier, 0
	}
	if execReadable && exact &&
		strings.TrimSpace(execVal) == strings.TrimSpace(live) {
		return knobLeave, v
	}
	return knobApply, v
}

func tuneLowMemRuntime() {
	limit := cgroupMemoryLimit()
	// Tier caps for this boot, when a tier applies at all.
	var memTier int64
	procsTier := 0
	hasTier := false
	if lowMemRequested() {
		memTier, procsTier, hasTier = tunnelMemLimit(limit), 1, true
	} else if memLimit, procs, ok := tunnelTransitionCap(
		getenvLive("LOW_MEM"), getenvLive("RESOURCE_TIER"), limit); ok {
		memTier, procsTier, hasTier = memLimit, procs, true
	}
	decide := func(key string,
		parse func(string) (int64, bool, bool)) (int, int64, string) {
		live := getenvLive(key)
		execVal, readable := execEnvironLookupTunnel(key)
		action, v := decideKnob(live, execVal, readable, parse)
		return action, v, live
	}
	// GOGC: standing default 40 in every profile; a valid
	// libc-only value applies, garbage falls back to 40
	// instead of the runtime default 100.
	if action, v, _ := decide("GOGC", parseTunnelGCPercent); action == knobApply {
		debug.SetGCPercent(int(v))
	} else if action == knobTier {
		debug.SetGCPercent(40)
	}
	if action, v, live := decide("GOMEMLIMIT", parseTunnelMemLimit); action == knobApply {
		if v < 0 { // off
			debug.SetMemoryLimit(1 << 62)
		} else {
			debug.SetMemoryLimit(v)
		}
	} else if action == knobTier && hasTier {
		debug.SetMemoryLimit(memTier)
	} else if action == knobTier && strings.TrimSpace(live) != "" {
		// Rejected explicit value on a roomy boot: clear
		// whatever the runtime applied from the exec
		// spelling (e.g. 512KiB) instead of keeping a
		// soft limit the core refused on its side.
		debug.SetMemoryLimit(1 << 62)
	}
	if action, v, _ := decide("GOMAXPROCS", parseTunnelMaxProcs); action == knobApply {
		runtime.GOMAXPROCS(int(v))
	} else if action == knobTier && hasTier {
		runtime.GOMAXPROCS(procsTier)
	}
}

var (
	mu      sync.Mutex
	running bool
	// started is true once start() has been called and not yet stopped, even if
	// the connector has since died. It is what lets cf_state tell "never asked"
	// apart from "asked and it went away".
	started bool
	// refuseReason is the dedicated diagnosis of the last
	// start() configuration refusal (resolveTunnelStart:
	// nodomain/notoken/nopair/off), latched so cf_state and
	// cf_lasterr can tell it apart from a download/load/start
	// failure after cf_start returns 1 -- including after the
	// caller's cleanup cf_stop, which must not erase the
	// diagnosis it is cleaning up after. Cleared by the next
	// start() that passes resolution.
	refuseReason string
	quit         chan struct{}
	// gen identifies the current start. A stopped connector exits
	// asynchronously; its exit path (running=false, lastErr,
	// hostname capture) must never clobber a newer start that
	// already replaced it (bug-hunt P0-8). done is closed when the
	// current generation's app.Run returns, so a restart can wait
	// for the old connector to actually leave instead of running
	// two connectors at once.
	gen  int
	done chan struct{}
	// stopPendingDone/stopPendingGen track a cf_stop whose
	// connector had not exited when the bounded inline wait
	// gave up, so state() can say "stopping" instead of the
	// dishonest "idle" while the old connector is still
	// leaving (and still holds the redirected stdio).
	// stopRestoreArmedGen dedupes the async restore goroutine
	// across repeated waits for the same generation.
	stopPendingDone     chan struct{}
	stopPendingGen      int
	stopRestoreArmedGen int
	// startSeq counts start() entries; startInFlight is the
	// seq currently inside start() (waiting out a previous
	// exit / the cross-copy singleton / claiming), and
	// stopLatchSeq is the in-flight seq an external cf_stop
	// has asked to abort. Before the latch, a cf_stop during
	// start's prev-exit wait saw nothing running, returned
	// "already", and the start then resurrected the
	// connector behind the stop (hunt7 team06 P2-2, cf
	// layer). startFingerprint/startBeganAt identify the
	// running connector's configuration for adopt-vs-
	// restart in start().
	startSeq         int
	startInFlight    int
	stopLatchSeq     int
	startFingerprint string
	startBeganAt     time.Time
	// buildInfoOnce guards the build_info gauge registration: see
	// registerBuildInfoOnce.
	buildInfoOnce sync.Once

	// Lock order: mu before hostMu, never the reverse. observe()
	// holds both while applying an event so a stop/death racing the
	// drain cannot resurrect a hostname after it cleared one.
	hostMu   sync.Mutex
	hostname string
	// connected is derived from connMask/connGeneric: the connector
	// holds several edge connections (connIndex 0..n), and one of
	// them terminating is routine -- only the last one going away
	// takes the link down. A preset fixed hostname alone is not
	// "up": publishing it before any connection registers
	// advertises a dead node.
	connected   bool
	connMask    uint64
	connGeneric bool
	// linkDown latches a known disconnect (last connection gone, or
	// the connector died/stopped) until a registration is seen
	// again. It defeats the hostSince fallback below: a hostname
	// that was up and then dropped must stop being publishable at
	// once, not stay advertised because it is older than 45s.
	linkDown bool
	// captureFailed is set when the stdio redirect failed, so no
	// registration line can ever be observed. Only then does the
	// hostSince fallback publish a preset hostname unregistered;
	// with capture working, an unregistered hostname is a dead
	// node and stays unpublished however long it sits there.
	captureFailed bool
	hostSince     time.Time
	// errMu/lastErr hold the last connector error, so the host can learn why
	// the tunnel died without parsing logs. See app.ExitErrHandler in start().
	errMu   sync.Mutex
	lastErr string
)

// hostPattern matches the quick-tunnel URL cloudflared prints at startup:
//
//	"Your quick Tunnel has been created! Visit it at https://x.trycloudflare.com"
var hostPattern = regexp.MustCompile(`https://[A-Za-z0-9-]+\.trycloudflare\.com`)

// libcEnvMu serialises this module's own libc environ writes
// against its reads: glibc getenv takes no lock while
// setenv/unsetenv realloc and free the environ array, so an
// unlocked getenv racing a write segfaults on the freed array
// (core R102/F12). This lock only covers writers inside this
// module -- the core module is a separate Go runtime and the
// launcher writes from Python/Node, neither can share it -- so
// the reader (read_env, above) safe-copies and validates its
// snapshot instead of dereferencing the array.
var libcEnvMu sync.RWMutex

func envSet(key, value string) error {
	libcEnvMu.Lock()
	defer libcEnvMu.Unlock()
	return os.Setenv(key, value)
}

// getenvLive reads a variable through the live libc environ (read_env),
// which sees values added
// with setenv after process start. Go's os.Getenv reads the environ snapshot
// taken when the runtime started, so it is blind to anything the launcher
// set with os.environ after exec -- which is exactly how secrets from the
// startup file arrive (apply_defaults). Without this, a named tunnel
// configured in the file silently falls back to a quick tunnel: the launcher
// sees TUNNEL_SECRET (it reads the live environ) and asks for a named
// tunnel, but this module reads "" and runs --url instead.
// cgo is already linked (this is a c-shared module), so this costs one call.
func getenvLive(name string) string {
	v, _ := getenvLivePresent(name)
	return v
}

// getenvLivePresent is getenvLive plus whether the name exists
// in the libc environ at all (present-but-empty included).
func getenvLivePresent(name string) (string, bool) {
	if name == "" {
		return "", false
	}
	cname := C.CString(name)
	defer C.free(unsafe.Pointer(cname))
	// RLock excludes this module's own writers; read_env's
	// safe-copy snapshot covers writers outside it (F12).
	libcEnvMu.RLock()
	var buf [16384]C.char
	n := C.read_env(cname, &buf[0], C.int(len(buf)))
	libcEnvMu.RUnlock()
	if n > 0 {
		return C.GoString(&buf[0]), true
	}
	// -1 present-but-empty, -2 present but longer than the
	// buffer (unusable, never truncated), 0 absent.
	return "", n != 0
}

// getenvAny returns the value for name from the live libc environ
// when the name is present there at all (even empty, which is how a
// console save clears a token/host), else Go's snapshot. Live-first
// is what lets a backend edit of the tunnel token/hostname take
// effect on the next cf_start without restarting the process: the
// snapshot still holds whatever was there when this module loaded.
func getenvAny(name string) string {
	if live, present := getenvLivePresent(name); present {
		return strings.TrimSpace(live)
	}
	return strings.TrimSpace(os.Getenv(name))
}

// firstEnv returns the first non-empty value among names.
//
// The neutral name is tried before the spelling it replaced, which keeps an
// older deployment working without documentation repeating both.
func firstEnv(names ...string) string {
	for _, name := range names {
		if v := getenvAny(name); v != "" {
			return v
		}
	}
	return ""
}

// tunnelToken resolves the named-tunnel token in the core's
// canonical alias order TUNNEL_SECRET > ARGO_AUTH > TUNNEL_TOKEN
// (core.go alias table). The old TUNNEL_TOKEN-first order was a
// live bug, not a spelling preference: start() itself publishes
// the token it used into TUNNEL_TOKEN for the connector, so after
// a panel save wrote a NEW token to TUNNEL_SECRET while the stale
// TUNNEL_TOKEN from the previous run still sat in the environ,
// the next start read the OLD token back and the fixed tunnel
// never came up (G2). TUNNEL_TOKEN stays as the last-resort
// legacy spelling for deployments that only ever set it.
func tunnelToken() string {
	return firstEnv("TUNNEL_SECRET", "ARGO_AUTH", "TUNNEL_TOKEN")
}
func tunnelDomain() string { return firstEnv("PUBLIC_HOST", "ARGO_DOMAIN") }

// normalizeRelayHost mirrors the core's normalizeRelayHost
// (link.go) exactly: strip scheme/path/query/fragment,
// lowercase, strip trailing dots, then label-syntax
// validation (no empty/overlong/hyphen-edged labels, no
// underscore/wildcard/unicode, no IP literal, no localhost,
// no all-numeric address shape). The two modules read the
// same PUBLIC_HOST/ARGO_DOMAIN environ, so they must judge
// it by the same rule: the old suffix-only check here let
// https://old.trycloudflare.com/ and
// old.trycloudflare.com.. through as a "fixed" domain (the
// temp suffix no longer ended the raw string), and let
// illegal spellings (a..b, _x.example.com, an IP) run fixed
// and publish a hostname no client can handshake with,
// while the core had already judged the same value
// temp/invalid and expected quick.
func normalizeRelayHost(raw string) string {
	v := strings.TrimSpace(raw)
	if v == "" {
		return ""
	}
	if i := strings.Index(v, "://"); i >= 0 {
		v = strings.TrimSpace(v[i+3:])
	}
	if i := strings.IndexAny(v, "/?#"); i >= 0 {
		v = strings.TrimSpace(v[:i])
	}
	v = strings.ToLower(strings.TrimRight(v, "."))
	if v == "" || len(v) > 253 {
		return ""
	}
	if strings.ContainsAny(v, " \t\r\n\\@,;:") {
		return ""
	}
	if net.ParseIP(strings.Trim(v, "[]")) != nil {
		return ""
	}
	if strings.EqualFold(v, "localhost") {
		return ""
	}
	allNumeric := true
	for _, label := range strings.Split(v, ".") {
		if label == "" || len(label) > 63 ||
			label[0] == '-' || label[len(label)-1] == '-' {
			return ""
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if c >= '0' && c <= '9' {
				continue
			}
			allNumeric = false
			if c >= 'a' && c <= 'z' || c == '-' {
				continue
			}
			return ""
		}
	}
	if allNumeric {
		return ""
	}
	return v
}

// isTempRelayHost judges an already-normalised hostname,
// same as the core's: a temporary quick-tunnel name is
// registration output, never half of a fixed pair.
func isTempRelayHost(host string) bool {
	return strings.HasSuffix(host, ".trycloudflare.com")
}

// resolveTunnelStart: simple logic (2026-12-16 user ruling).
// The tunnel switch (caller) decides whether a tunnel runs;
// TUNNEL_MODE is ignored. A complete credential pair
// (token + non-temporary domain) runs fixed; anything else
// (half pair, no pair, stock quick/fixed/off) runs quick.
// It never refuses: refusal words nodomain/notoken/nopair/off
// are legacy vocabulary only, for stale LINK_FAIL diagnosis.
func resolveTunnelStart(mode, token, domain string) (string, string, string) {
	// Simple logic (2026-12-16 user ruling): the tunnel switch
	// decides whether a tunnel runs; a complete credential pair
	// (token+domain) means fixed, anything else means quick
	// temporary tunnel. TUNNEL_MODE quick/fixed no longer
	// overrides the pair, and a half pair degrades to quick
	// instead of refusing to start. The switch (caller) alone
	// decides whether start is asked at all.
	_ = mode
	// Judge the domain by the core's normalisation, and run
	// (and publish) the normalised spelling: an invalid or
	// temporary name in any spelling is no pair half, so it
	// degrades to quick like a half pair.
	if host := normalizeRelayHost(domain); token != "" && host != "" && !isTempRelayHost(host) {
		return token, host, ""
	}
	return "", "", ""
}

// tunnelProtocol is the transport the connector should use.
//
// http2 is the default for a reason: most containers and free PaaS block
// outbound UDP 7844, and `auto` spends every start waiting for a QUIC handshake
// that cannot complete before falling back. The value is validated here so a
// typo degrades to the default instead of making the client reject its argv.
func tunnelProtocol() string {
	switch p := strings.ToLower(firstEnv("CDN_PROTOCOL", "ARGO_PROTOCOL")); p {
	case "quic", "http2", "auto":
		return p
	}
	return "http2"
}

// appliedUpstreamProxy is the value applyUpstreamProxy last
// published into the standard proxy variables, so a later
// cf_start can refresh its own publish when the console
// changes UPSTREAM_PROXY (hunt9 team06 P3-7: init-only
// translation + an adopt fingerprint without the proxy
// swallowed the change until process restart). A variable
// the operator set themselves is never overwritten: only
// empty slots and our own previous publish are updated.
var appliedUpstreamProxy string

// applyUpstreamProxy translates the one documented knob into the three standard
// variables the connector reads. Anything already set wins.
func applyUpstreamProxy() {
	proxy := firstEnv("UPSTREAM_PROXY", "TUNNEL_PROXY")
	if proxy == "" {
		return
	}
	for _, key := range []string{
		"HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY",
		"https_proxy", "http_proxy", "all_proxy",
	} {
		if cur := getenvAny(key); cur == "" ||
			(appliedUpstreamProxy != "" && cur == appliedUpstreamProxy) {
			_ = envSet(key, proxy)
		}
	}
	appliedUpstreamProxy = proxy
}

// registerBuildInfoOnce registers the build_info gauge with Prometheus
// exactly once per process.
//
// Upstream cloudflared calls metrics.RegisterBuildInfo once, in main()
// (cmd/cloudflared/main.go:54). Here start() is the per-restart analogue of
// main(): it runs on every cf_start, and RegisterBuildInfo is
// prometheus.NewGaugeVec + prometheus.MustRegister (metrics/metrics.go:223),
// so a second call in the same process panics on the duplicate collector
// (exit 134, SIGABRT) and takes the whole host down. cf_stop() cannot undo
// it -- closing the quit channel does not touch the Prometheus registry --
// so the guard has to be here, not in the stop path.
//
// Why sync.Once, not the other two shapes considered:
//
//   - init(): would also register once, but it registers at dlopen even when
//     the tunnel is never started, and it moves a step out of start()'s flow
//     for no benefit -- nothing else in start() depends on the gauge being
//     registered earlier. Lazy registration keeps a never-started module
//     side-effect free.
//   - check-then-register: Prometheus exposes no "is this collector already
//     registered" query, so any check would be a second piece of state
//     shadowing the registry -- that is sync.Once with extra steps and an
//     extra race.
//
// A second start still gets a correct BuildInfo without re-registering:
// cliutil.GetBuildInfo is a pure struct constructor
// (cliutil/build_info.go:22) that never reads the gauge, and tunnel.Init is
// two global assignments (tunnel/cmd.go:280), so repeating it is safe.
func registerBuildInfoOnce() {
	buildInfoOnce.Do(func() {
		metrics.RegisterBuildInfo("embedded", "unknown", "embedded")
	})
}

// start runs the tunnel client inside the calling process.
//
// Simple logic (resolveTunnelStart): TUNNEL_MODE is ignored;
// a complete credential pair decides fixed, anything else
// (half pair included) degrades to quick:
//
//	fixed  a named tunnel. The connector runs `tunnel run` with TUNNEL_TOKEN in
//	       the environment and never prints a hostname; the operator's public
//	       hostname is the one to publish, so it is taken from the environment.
//	quick  an account-less tunnel. `--url` names the origin locally and the
//	       connector prints the assigned hostname, which drain() captures.
//
// The quick-tunnel hostname is captured from the client's own output, so the
// host process can poll cf_host() instead of parsing logs itself.
// startPrevWait bounds how long start() waits for a previous
// connector generation to finish exiting. A var for tests.
var startPrevWait = 60 * time.Second

// refuseStart records a configuration refusal and makes sure
// no connector keeps running under a configuration that no
// longer permits it. Simple logic no longer produces config
// refusals from resolveTunnelStart; kept for stale callers.
// cf_stop also latches any in-flight start, so a concurrent
// start that resolved the old configuration aborts instead of
// resurrecting the connector. The reason is latched for
// cf_state and mirrored into cf_lasterr (set after the stop,
// so a dying connector's exit error cannot overwrite the
// diagnosis), distinguishing it from download/load failures.
func refuseStart(reason string) int {
	mu.Lock()
	refuseReason = reason
	mu.Unlock()
	_ = cf_stop()
	errMu.Lock()
	lastErr = reason
	errMu.Unlock()
	return 1
}

func start(localURL string) int {
	proto := tunnelProtocol()
	// TUNNEL_MODE is passed through but ignored by
	// resolveTunnelStart: the caller's switch decision plus
	// the credential pair alone decide fixed vs quick.
	token, domain, refuse := resolveTunnelStart(
		getenvAny("TUNNEL_MODE"), tunnelToken(), tunnelDomain())
	if refuse != "" {
		return refuseStart(refuse)
	}
	mu.Lock()
	refuseReason = ""
	mu.Unlock()

	// Configuration fingerprint for adopt-vs-restart below.
	// The token is hashed, never stored raw.
	// Fingerprint domain: a published quick-tunnel hostname
	// in PUBLIC_HOST is this connector's own output, not
	// configuration -- fingerprinting it made the next
	// same-config cf_start miss adopt and churn a fresh
	// hostname (hunt8 team06 P3-1). Normalise it away (and
	// case/trailing dot, which are not configuration either).
	domainFP := strings.ToLower(strings.TrimSuffix(domain, "."))
	if token == "" && strings.HasSuffix(domainFP, ".trycloudflare.com") {
		domainFP = ""
	}
	// The fingerprint covers every input a restart must
	// pick up: token/domain/proto/url plus the upstream
	// proxy and the low-memory decision. Without the last
	// two, a console change to either was adopted away and
	// the cached copy kept the init-time caps/proxy until
	// process restart (hunt9 team06 P3-7).
	proxyFP := firstEnv("UPSTREAM_PROXY", "TUNNEL_PROXY")
	lowMemFP := getenvLive("LOW_MEM") + "/" + getenvLive("RESOURCE_TIER")
	fpSum := sha256.Sum256([]byte(token + "\x00" + domainFP + "\x00" + proto + "\x00" + localURL +
		"\x00" + proxyFP + "\x00" + lowMemFP))
	fingerprint := hex.EncodeToString(fpSum[:])
	// Refresh this runtime's caps/proxy for the current
	// decision on every start, not only at dlopen init:
	// the cached-copy form reuses this runtime across
	// console changes.
	tuneLowMemRuntime()
	applyUpstreamProxy()

	mu.Lock()
	startSeq++
	mySeq := startSeq
	startInFlight = mySeq
	mu.Unlock()
	defer func() {
		mu.Lock()
		if startInFlight == mySeq {
			startInFlight = 0
		}
		mu.Unlock()
	}()
	stopLatched := func() bool {
		mu.Lock()
		defer mu.Unlock()
		return stopLatchSeq >= mySeq
	}

	// Restart while the previous connector is still exiting:
	// wait (bounded) for it to leave rather than double-running.
	// Graceful connector shutdown can take well past the old
	// 15s bound, and the caller treated the refusal as a hard
	// start failure with no retry -- one slow exit killed the
	// tunnel until a manual toggle. Wait in slices up to
	// startPrevWait; the host side additionally retries. The
	// wait is interruptible by the cf_stop latch: a stop that
	// lands here aborts this start instead of being lost.
	//
	// A start that finds a connector already running (thin
	// out-of-order work, hunt7 team06 P2-1: the newer
	// restart's work ran first and its cf_start was refused
	// because the old connector had not been stopped yet)
	// adopts it when the configuration is identical and it
	// is up or still connecting, and restarts it in place
	// when the configuration changed or it is wedged
	// (running >=45s, never registered). Refusing (the old
	// rc=1) left the tunnel down until the 20s retry.
	deadline := time.Now().Add(startPrevWait)
	var lastPrevDone chan struct{}
	var lastPrevGen int
	var myGen int
	var quitCh chan struct{}
	var myDone chan struct{}
	for {
		if stopLatched() {
			// A latched start that was waiting out a slow
			// previous exit must not orphan that exit's
			// stdio redirect / singleton (hunt8 team06
			// P2-1): arm the gen-tagged async restore.
			if lastPrevDone != nil {
				armAsyncRestore(lastPrevDone, lastPrevGen)
			}
			return 1
		}
		mu.Lock()
		if running {
			same := fingerprint == startFingerprint
			age := time.Since(startBeganAt)
			mu.Unlock()
			if same && (hostReady() != "" || age < 45*time.Second) {
				if stopLatched() {
					return 1
				}
				return 0 // adopt the running connector
			}
			// Changed configuration or wedged: restart in
			// place. The internal stop must not latch this
			// very start, hence cfStopBeginMode(false).
			cfStopBeginMode(false)
			continue
		}
		prevDone := done
		lastPrevDone = prevDone
		if prevDone == nil {
			// Claim atomically with the prev-exit check.
			running = true
			started = true
			gen++
			myGen = gen
			quit = make(chan struct{})
			quitCh = quit
			done = make(chan struct{})
			myDone = done
			startFingerprint = fingerprint
			startBeganAt = time.Now()
			mu.Unlock()
			break
		}
		mu.Unlock()
		// The exiting connector's stdio generation is the
		// restore tag: gen has already bumped past it
		// when a stop began the exit.
		stdioMu.Lock()
		lastPrevGen = g_stdioGen
		stdioMu.Unlock()
		remain := time.Until(deadline)
		if remain <= 0 {
			// Restart-in-place timeout (hunt8 team06
			// P2-1): the internal stop bumped gen without
			// arming a restore, so the old connector's
			// late exit orphaned the stdio redirect and
			// the cross-copy singleton for good -- cf_stop
			// could not clear either, and every later copy
			// timed out on the singleton. Arm the same
			// gen-tagged async restore cf_stop uses.
			armAsyncRestore(prevDone, lastPrevGen)
			return 1
		}
		slice := remain
		if slice > 100*time.Millisecond {
			slice = 100 * time.Millisecond
		}
		select {
		case <-prevDone:
			mu.Lock()
			if done == prevDone {
				done = nil
			}
			mu.Unlock()
		case <-time.After(slice):
		}
	}

	// Cross-copy singleton (hunt7 team06 P1-1): classic
	// loads a fresh copy of this module per restart, so the
	// prev-exit wait above cannot see the previous copy's
	// connector still exiting -- two connectors ran at
	// once, the new copy saved the old capture pipe as its
	// "real" stdout, and the old copy's async restore then
	// stomped the new redirect. The flock is held from
	// claim until stdio restore; a new copy's start waits
	// (bounded, latch-interruptible) for the old copy to
	// finish leaving. Roll the claim back on abort/timeout
	// so cf_stop waiters and state stay honest.
	errMu.Lock()
	lastErr = ""
	errMu.Unlock()
	// Rollback keeps started=true: a start was asked for and
	// did not land, which is "stopped", not the "idle" of
	// never-asked (hunt8 team06 P3-4) -- watchdog callers
	// keying off idle misread a singleton timeout as a
	// tunnel nobody wanted.
	if !acquireConnectorSingleton(myGen, deadline, stopLatched) {
		mu.Lock()
		if gen == myGen {
			running = false
			quit = nil
			if done == myDone {
				done = nil
			}
		}
		mu.Unlock()
		close(myDone)
		return 1
	}
	if stopLatched() {
		releaseConnectorSingleton(myGen)
		mu.Lock()
		if gen == myGen {
			running = false
			quit = nil
			if done == myDone {
				done = nil
			}
		}
		mu.Unlock()
		close(myDone)
		return 1
	}

	hostMu.Lock()
	hostname = ""
	connected = false
	connMask = 0
	connGeneric = false
	linkDown = false
	captureFailed = false
	hostSince = time.Time{}
	if token != "" {
		// A named tunnel has no printed address; the operator configured one.
		hostname = domain
		hostSince = time.Now()
	}
	hostMu.Unlock()

	_ = envSet("QUIC_GO_DISABLE_ECN", "1")
	registerBuildInfoOnce()

	info := cliutil.GetBuildInfo("embedded", "embedded")

	// Capture the client's output before its logger picks a writer.
	//
	// Reassigning os.Stdout/os.Stderr is not enough, and that is the bug this
	// replaces: those are *variables in the os package*, not the file
	// descriptors. quic-go's buffer-size warning writes to fd 2 with a plain
	// write(2, ...) from library code that never held os.Stderr -- so it sailed
	// straight past the pipe and onto the panel console, naming a github.com
	// project and a UDP buffer size.
	//
	// unix.Dup2 changes the descriptor itself, which is the only thing that
	// reaches a writer holding a raw fd number. The old descriptors are kept so
	// a failed start can put them back.
	stdioMu.Lock()
	// A connector that died on its own leaves the redirect in
	// place (its drain still forwards the game's console lines).
	// Installing a second redirect over it would save the old pipe
	// as the "real" stdout: game lines would loop into the dead
	// pipe, the old drain and saved descriptors would leak, and
	// the console would go permanently silent. Restore first.
	restoreStdioLocked()
	restore, captureOK := redirectStdioToPipeFull(myGen)
	if restore != nil {
		g_restoreStdio = restore
		g_stdioGen = myGen
	}
	stdioMu.Unlock()
	if restore == nil || !captureOK {
		// Partial redirect counts as capture failure when
		// fd 2 -- the registration channel -- was not
		// redirected: no registration line can be observed,
		// so the fixed-hostname fallback must arm, and the
		// connector's own output is reaching the console.
		hostMu.Lock()
		captureFailed = true
		hostMu.Unlock()
	}

	app := &cli.App{Name: "cf", HideHelp: true}
	app.Commands = tunnel.Commands()
	// The client runs in-process: its errors must come back as values, never
	// as an exit. urfave/cli's default ExitErrHandler calls os.Exit(1) when
	// the command returns an ExitCoder (or a MultiError), and a dead client
	// takes the whole host down with it -- the launcher's degradation
	// (failure="start", keep the core) never runs. Record the error instead;
	// cf_state() already reports "stopped" and the host polls it, and
	// cf_lasterr() carries the reason.
	app.ExitErrHandler = func(_ *cli.Context, err error) {
		mu.Lock()
		current := gen == myGen
		mu.Unlock()
		if !current {
			return
		}
		errMu.Lock()
		lastErr = err.Error()
		errMu.Unlock()
	}
	tunnel.Init(info, quitCh)

	// argv carries the mode and the origin, never the token: /proc/<pid>/cmdline
	// is world-readable, /proc/<pid>/environ is not. The token reaches the
	// client through TUNNEL_TOKEN (the fixed branch).
	args := []string{"cf", "tunnel", "--metrics", "127.0.0.1:0", "--autoupdate-freq", "240000h", "--no-prechecks", "--protocol", proto}
	if token != "" {
		_ = envSet("TUNNEL_TOKEN", token)
		args = append(args, "run")
	} else {
		args = append(args, "--url", localURL)
	}

	// Same boot-burst argument as the core: connector init allocates,
	// then the idle heap lingers. Return it once, after warmup.
	go func() {
		select {
		case <-quitCh:
		case <-time.After(15 * time.Second):
			debug.FreeOSMemory()
		}
	}()

	// Final latch re-check before launch (hunt9 team06
	// P3-6): a cf_stop that landed after the singleton
	// check -- during redirect/tunnel.Init -- closed quit
	// and bumped gen; launching anyway reported success for
	// a connector already told to die. Roll back instead;
	// connectorExited's gen-tagged cleanup is mirrored
	// here because the goroutine never runs.
	if stopLatched() {
		closeQuit(quitCh)
		mu.Lock()
		current := gen == myGen
		if current {
			running = false
			quit = nil
			if done == myDone {
				done = nil
			}
		}
		mu.Unlock()
		restoreStdioIfGen(myGen)
		releaseConnectorSingleton(myGen)
		close(myDone)
		return 1
	}
	go func() {
		defer close(myDone)
		runConnectorApp(app, args, quitCh)
		connectorExited(myGen)
	}()

	return 0
}

// runConnectorApp runs the connector client. A var so tests
// can drive start/stop/adopt/restart without a real edge
// connection or stdio-capturing client output.
var runConnectorApp = func(app *cli.App, args []string, quitCh chan struct{}) {
	_ = app.Run(args)
}

// connectorExited records a connector generation's exit:
// running cleared, hostname dropped, and stdio restored.
// Restoring here -- not only in cf_stop -- is what saves a
// classic deployment whose launcher never calls cf_stop
// after a self-death: fd 1/2 stayed redirected into the
// capture pipe, the host console went silent, and the next
// start risked the pipe-into-pipe leak. Generation-tagged,
// so a newer start that already took the descriptors over
// is never restored over.
func connectorExited(myGen int) {
	// The client is gone: an edge that dropped the last
	// channel, a bad argument, or a host that killed it.
	// Report that honestly instead of leaving "running"
	// set, which would make cf_state claim a live tunnel
	// that no longer exists.
	mu.Lock()
	current := gen == myGen
	if current {
		running = false
	}
	mu.Unlock()
	if current {
		// Clear hostname and connection state with the
		// death, same as cf_stop: cf_host must not keep
		// handing out a dead name for a later watcher to
		// resurrect, and state() tells stopped from idle
		// via started, not via a retained hostname.
		clearHostState()
	}
	// Restore/release are generation-tagged and safe for a
	// superseded generation too: after a restart-in-place
	// timeout the gen has already bumped, and gating these
	// on current orphaned the redirect and the singleton
	// permanently (hunt8 team06 P2-1). A newer start that
	// took the descriptors/lock over re-tagged both, so
	// the old gen's restore/release are no-ops there.
	restoreStdioIfGen(myGen)
	releaseConnectorSingleton(myGen)
}

// --- cross-copy connector singleton -----------------------------------
//
// Classic loads a fresh copy of this module on every restart
// (new memfd, new dlopen path), so per-copy globals cannot
// see the previous copy's connector still exiting: two
// connectors ran at once and the stdio redirects nested
// (hunt7 team06 P1-1). The flock below is the process-wide
// rendezvous copies share: held from start claim until
// stdio restore, on the deployment directory itself (no
// new file, an innocuous directory fd). A new copy's start
// waits bounded for the old copy to finish leaving instead
// of double-running. The runtime leak per loaded copy
// itself is the launcher's to fix by caching the handle;
// this closes the double-connector/stdio-stomp window even
// when it does not. Any flock failure degrades to the old
// behaviour rather than refusing the tunnel: survival
// first, and an exotic filesystem must not kill the node.
var (
	singletonMu     sync.Mutex
	singletonFd     = -1
	singletonGen    int
	singletonHeld   bool
	singletonBroken bool
	// singletonDir is a var for tests; empty means
	// APP_BASE_DIR or the working directory.
	singletonDir string
)

// noteSingletonDegraded surfaces a singleton degradation in
// cf_lasterr: the old shape latched singletonBroken forever
// with no log or state anywhere, so the double-connector
// behaviour it exists to prevent silently regressed
// (hunt8 team06 P3-8). Degrading still beats refusing the
// tunnel (survival first); being invisible does not.
func noteSingletonDegraded(err error) {
	errMu.Lock()
	lastErr = "connector singleton unavailable: " + err.Error()
	errMu.Unlock()
}

func connectorSingletonFd() (int, bool) {
	singletonMu.Lock()
	defer singletonMu.Unlock()
	if singletonFd >= 0 {
		return singletonFd, true
	}
	dir := singletonDir
	if dir == "" {
		dir = getenvAny("APP_BASE_DIR")
	}
	if dir == "" {
		dir = "."
	}
	fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		// Not latched: the directory may appear later
		// (state dir created after first start), and a
		// permanent degrade for a transient open
		// failure is exactly the silent regression
		// above. Retry on the next start.
		singletonBroken = true
		noteSingletonDegraded(err)
		return -1, false
	}
	singletonBroken = false
	singletonFd = fd
	return fd, true
}

// acquireConnectorSingleton waits (bounded by deadline,
// interruptible by the stop latch) for the cross-copy lock.
// Same-copy re-entry flocks the same fd, which succeeds at
// once and re-tags the generation; the previous
// generation's async release is gen-checked and cannot
// drop the new hold.
func acquireConnectorSingleton(myGen int, deadline time.Time, stopLatched func() bool) bool {
	fd, ok := connectorSingletonFd()
	if !ok {
		return true // degraded: old behaviour, tunnel still starts
	}
	for {
		err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB)
		if err == nil {
			singletonMu.Lock()
			singletonHeld = true
			singletonGen = myGen
			singletonMu.Unlock()
			return true
		}
		if err != unix.EWOULDBLOCK && err != unix.EAGAIN {
			noteSingletonDegraded(err)
			return true // degraded, see above
		}
		if stopLatched() || time.Now().After(deadline) {
			return false
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// releaseConnectorSingleton drops the lock only for the
// generation that holds it, so a slow old exit cannot
// unlock a newer start (same rule as restoreStdioIfGen).
func releaseConnectorSingleton(gen int) {
	singletonMu.Lock()
	defer singletonMu.Unlock()
	if !singletonHeld || singletonGen != gen || singletonFd < 0 {
		return
	}
	singletonHeld = false
	_ = unix.Flock(singletonFd, unix.LOCK_UN)
}

var (
	g_pipeR        *os.File
	g_restoreStdio func()
	// g_stdioGen is the generation that installed the current
	// redirect. A stop restores stdio asynchronously once the
	// connector actually exits; if a newer start has taken the
	// descriptors over by then, the old stop must not restore
	// over it.
	g_stdioGen int
	// stdioMu serialises redirect/restore so a stop racing a
	// restart cannot restore over the new pipe or leak the saved
	// descriptors.
	stdioMu sync.Mutex
)

// redirectStdioToPipe points fd 1 and fd 2 at a pipe we read from, and returns
// a function that puts the original descriptors back.
//
// The reader is drained forever by drain(): a pipe nobody reads fills after
// 64 KiB and then blocks the writer, which would freeze the client rather than
// merely log to it.
//
// A nil return means the redirect did not happen and the caller must assume
// output still goes wherever the host put it. That is a degraded state, not an
// error: losing the client would be worse than a noisy one.
// stdioCaptureOK: capture counts as working only when fd 2
// was redirected -- that is where registration lines arrive.
func stdioCaptureOK(keptFds []int) bool {
	for _, fd := range keptFds {
		if fd == 2 {
			return true
		}
	}
	return false
}

func redirectStdioToPipe(myGen int) func() {
	restore, _ := redirectStdioToPipeFull(myGen)
	return restore
}

// redirectStdioToPipeFull additionally reports whether fd 2
// (the connector's log/registration channel) was actually
// redirected. A one-sided redirect that captured only fd 1
// previously looked like full capture: captureFailed stayed
// false, the fixed-hostname fallback never armed, and
// connector output leaked to the console.
// ensureStdioFds opens /dev/null placeholders for any of
// fd 0/1/2 closed at exec (hunt8 team06 P3-6): otherwise
// os.Pipe lands on fd 1 or 2, Dup(1/2) copies the pipe's
// read end as the "saved console", and restore puts a pipe
// read end back as stdout -- console forwarding then fails
// forever. Panel hosts always provide stdio; this is the
// latent shape, closed cheaply.
func ensureStdioFds() {
	for _, fd := range []int{0, 1, 2} {
		if _, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0); err == nil {
			continue
		}
		flags := unix.O_WRONLY
		if fd == 0 {
			flags = unix.O_RDONLY
		}
		// Open returns the lowest free fd, which is the
		// missing stdio slot itself when slots are
		// filled in order.
		_, _ = unix.Open("/dev/null", flags, 0)
	}
}

func redirectStdioToPipeFull(myGen int) (func(), bool) {
	ensureStdioFds()
	r, w, err := os.Pipe()
	if err != nil {
		return nil, false
	}
	writeFd := int(w.Fd())

	type saved struct {
		fd  int
		dup int
	}
	var kept []saved
	for _, fd := range []int{1, 2} {
		dup, derr := unix.Dup(fd)
		if derr != nil {
			continue
		}
		// CLOEXEC on the saved copies: a child exec'd later
		// (probe, helper) must not inherit the real console
		// fd or pin the capture pipe open (team06 P3-2).
		_, _ = unix.FcntlInt(uintptr(dup), unix.F_SETFD, unix.FD_CLOEXEC)
		if serr := unix.Dup2(writeFd, fd); serr != nil {
			_ = unix.Close(dup)
			continue
		}
		kept = append(kept, saved{fd: fd, dup: dup})
	}

	// Give up cleanly when nothing could be redirected. Closing w here and
	// returning nil would leave 1 and 2 untouched (fine) but also start a
	// drain() with no writer, and the caller would think it was covered.
	if len(kept) == 0 {
		_ = w.Close()
		_ = r.Close()
		return nil, false
	}
	keptFds := make([]int, 0, len(kept))
	for _, sv := range kept {
		keptFds = append(keptFds, sv.fd)
	}
	captureOK := stdioCaptureOK(keptFds)

	// The saved stdout descriptor is where drain() forwards the game
	// server's own console lines; stderr's saved copy is never written
	// to. Registered before the drain starts so no early line is lost.
	consoleMu.Lock()
	consoleFd = -1
	consoleGen = myGen
	for _, sv := range kept {
		if sv.fd == 1 {
			consoleFd = sv.dup
		}
	}
	consoleMu.Unlock()

	g_pipeR = r
	go drain(r, myGen)

	// Both descriptors now hold their own copy of the write end, so our handle
	// is redundant. Closing it is what lets drain() see EOF if the client
	// closes both -- which also means a leak of this fd would pin the pipe open
	// forever, so it is closed on every path.
	_ = w.Close()

	return func() {
		// Stop forwarding before the saved descriptors are closed, so
		// drain() can never write to a closed or reused descriptor.
		consoleMu.Lock()
		consoleFd = -1
		consoleGen = 0
		consoleMu.Unlock()
		for _, s := range kept {
			_ = unix.Dup2(s.dup, s.fd)
			_ = unix.Close(s.dup)
		}
	}, captureOK
}

// --- console forwarding -----------------------------------------------------
//
// Redirecting fd 1 into the capture pipe silences the connector, but it
// also silences the host process: the game server's own console lines
// (its canonical startup sequence, bounded access and score lines, and
// a status count every five minutes) go into the same pipe, and a game
// server that prints nothing at all is its own anomaly. drain()
// therefore forwards exactly those lines -- and only those -- to the
// saved original stdout descriptor. The shape is whitelisted in full:
// timestamp, "driftline", and one of the exact canonical message forms
// (allowlisted method/path/status on access lines, bounded numbers,
// sizes and hash prefixes elsewhere), so nothing the connector prints,
// and no unknown route, token or identity any other writer might put
// after the word driftline, can reach the console through this path.
// Forwarding is bounded three ways: the line cap in drain, the
// whitelist's own length (256, in forwardDriftlineLine), and a
// per-minute count above the game's own budgets -- startup once, 30
// access and 12 score lines a minute, a status line -- but far below
// a flood.
const consoleForwardPerMinute = 90

var driftlineLinePattern = regexp.MustCompile(
	`^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} driftline (?:` +
		// Startup sequence, in order.
		`presence worker listening on 127\.0\.0\.1:\d{1,5}` +
		`|presence socket ready` +
		`|session worker ready` +
		`|udp telemetry listening on \d{1,5}` +
		`|asset pack still missing (?:driftline-assets-[12]\.pack|entry-000[12]\.bin) after 5 retries; the game runs without the cached pack` +
		`|game files verified, \d{1,2} files, \d{1,12} bytes total` +
		`|leaderboard sync off` +
		`|leaderboard sync disabled \(SYNC_HOST not set\)` +
		`|leaderboard sync enabled for [A-Za-z0-9][A-Za-z0-9._:-]{0,63}` +
		`|listening on http://0\.0\.0\.0:\d{1,5} \(tcp\+udp\), capacity 32` +
		// Access: client address, allowlisted method, known path, status.
		`|(?:` + driftlineIPv4Pattern + `|` + driftlineIPv6Pattern + `) ` +
		`(?:GET|HEAD|POST|OPTIONS) ` +
		`(?:/|/leaderboard|/about|/media|/spectate|/gallery|/api/spectate|` +
		`/api/status|/api/rooms|/api/leaderboard|` +
		`/api/assets|/api/score|/api/presence|/health|/healthz|/ping|` +
		`/favicon\.ico|/robots\.txt|/ws) ` +
		`(?:101|200|201|400|404|405|413|414|426|429|500|503)` +
		// Score, suppressed summary, status.
		`|score submitted score=\d{1,7}` +
		`|score store write failed` +
		`|\(\d{1,6} similar log lines suppressed\)` +
		`|status players_online=\d{1,3} capacity=\d{1,3} uptime_s=\d{1,10} scores=\d{1,6})$`)

// driftlineIPv4Pattern matches one dotted quad with each octet in
// range, so a forged 999.1.1.1 access line does not forward.
const driftlineIPv4Pattern = `(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)` +
	`(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}`

// driftlineIPv6Pattern matches the address forms a Go or Python server
// prints for a v6 peer: full and ::-compressed groups (at most eight),
// a bare ::, and the v4-embedded tail. Zone ids never appear: the
// game strips them before logging.
const driftlineIPv6Pattern = `(?:` +
	`(?:[0-9A-Fa-f]{1,4}:){7}[0-9A-Fa-f]{1,4}` +
	`|(?:[0-9A-Fa-f]{1,4}:){1,7}:` +
	`|(?:[0-9A-Fa-f]{1,4}:){1,6}:[0-9A-Fa-f]{1,4}` +
	`|(?:[0-9A-Fa-f]{1,4}:){1,5}(?::[0-9A-Fa-f]{1,4}){1,2}` +
	`|(?:[0-9A-Fa-f]{1,4}:){1,4}(?::[0-9A-Fa-f]{1,4}){1,3}` +
	`|(?:[0-9A-Fa-f]{1,4}:){1,3}(?::[0-9A-Fa-f]{1,4}){1,4}` +
	`|(?:[0-9A-Fa-f]{1,4}:){1,2}(?::[0-9A-Fa-f]{1,4}){1,5}` +
	`|[0-9A-Fa-f]{1,4}:(?::[0-9A-Fa-f]{1,4}){1,6}` +
	`|:(?:(?::[0-9A-Fa-f]{1,4}){1,7}|:)` +
	`|(?:[0-9A-Fa-f]{1,4}:){1,6}` + driftlineIPv4Pattern +
	`|(?:[0-9A-Fa-f]{1,4}:){1,4}:` + driftlineIPv4Pattern +
	`|::ffff(?::0{1,4})?:` + driftlineIPv4Pattern +
	`|::` + driftlineIPv4Pattern +
	`)`

var (
	// consoleMu serialises forwarding against redirect/restore, so a
	// line is never written to a descriptor that is being closed or
	// has already been reused for something else.
	consoleMu sync.Mutex
	consoleFd = -1 // saved original stdout, while fd 1 is the pipe
	// consoleGen is the connector generation that saved
	// consoleFd; a stale drain must not forward its buffered
	// lines into a newer generation's console (hunt9
	// team06 P3-8).
	consoleGen    int
	consoleWindow time.Time
	consoleCount  int
)

// forwardDriftlineLine writes line to the saved console descriptor
// when it is exactly a game console line and a console is saved.
// Anything else is discarded, which is the fate of every connector
// log line. Errors are ignored: a console that cannot be written is
// not a reason to stall the drain and fill the pipe.
func forwardDriftlineLine(line string) {
	forwardDriftlineLineGen(line, 0)
}

// forwardDriftlineLineGen is forwardDriftlineLine scoped to
// the drain's generation: gen 0 is the unscoped test shape;
// a real drain forwards only while its generation still owns
// the saved console descriptor.
func forwardDriftlineLineGen(line string, gen int) {
	if len(line) > 256 || !driftlineLinePattern.MatchString(line) {
		return
	}
	consoleMu.Lock()
	defer consoleMu.Unlock()
	if consoleFd < 0 || (gen != 0 && consoleGen != gen) {
		return
	}
	now := time.Now()
	if now.Sub(consoleWindow) > time.Minute {
		consoleWindow, consoleCount = now, 0
	}
	if consoleCount >= consoleForwardPerMinute {
		return
	}
	// Count only lines that actually reached the console:
	// counting attempts let a full pipe burn the whole
	// minute's quota on dropped lines, silencing the
	// console for a minute after it drained (hunt8
	// team06 P3-5).
	if writeConsoleLine(consoleFd, []byte(line+"\n")) {
		consoleCount++
	}
}

// writeConsoleLine forwards one line without ever blocking
// (hunt7 team06 P2-3): the old loop wrote blocking under
// consoleMu, so a full panel console pipe wedged drain,
// filled the capture pipe, froze the connector, and made
// cf_stop's restore wait unboundedly on consoleMu.
// Forwarding is best-effort by design -- a line that cannot
// go out now is dropped. O_NONBLOCK is not an option: the
// saved fd shares its file status flags with the host's
// real stdout, and flipping it would hand the host EAGAIN
// on its own writes. Poll-then-single-write instead: a
// line is <=257 bytes, under PIPE_BUF, so a POLLOUT pipe
// takes it whole without blocking; a partial write drops
// the rest rather than looping.
func writeConsoleLine(fd int, out []byte) bool {
	// Poll before every write, including the remainder of
	// a partial write (tty/signal shapes): each write is
	// still preceded by a POLLOUT proof, so none can
	// block, and a torn line is completed when the
	// console is writable instead of dropped mid-line
	// (hunt8 team06 P3-5). A non-writable remainder drops.
	for len(out) > 0 {
		pfd := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLOUT}}
		n, err := unix.Poll(pfd, 0)
		if err != nil || n == 0 || pfd[0].Revents&unix.POLLOUT == 0 {
			return false
		}
		written, err := unix.Write(fd, out)
		if err != nil || written <= 0 {
			return false
		}
		out = out[written:]
	}
	return true
}

// Connector log lines this module reacts to, in the pinned client's
// own wording (connection/observer.go, connection/http2.go,
// supervisor/supervisor.go). A quick tunnel that reconnects prints a
// NEW hostname; a dropped edge connection prints one of the
// disconnect lines and later a fresh registration. Watching only
// until the first hostname+registration -- the old behaviour --
// stranded the subscription on the dead name forever and never
// noticed the disconnect at all.
var (
	registeredPattern = regexp.MustCompile(`Registered tunnel connection`)
	disconnectPattern = regexp.MustCompile(
		`Unregistered tunnel connection|Lost connection with the edge|Connection terminated`)
	connIndexPattern = regexp.MustCompile(`connIndex=(\d+)`)
)

// observeMarkers are the literal fragments that make a chunk worth
// probing. Everything else (the game's own console lines, the rest
// of the connector's chatter) only updates the tail overlap.
var observeMarkers = []string{
	"trycloudflare.com",
	"Registered tunnel connection",
	"Unregistered tunnel connection",
	"Lost connection with the edge",
	"Connection terminated",
	"connIndex=",
}

// needsProbe reports whether tail+data could contain a complete
// event: a marker in the new data, a marker split across the chunk
// boundary (the tail ends with a proper prefix of one), or an
// unterminated event line already sitting in the tail whose rest
// may have just arrived.
func needsProbe(tail, data []byte) bool {
	for _, m := range observeMarkers {
		if bytes.Contains(data, []byte(m)) {
			return true
		}
		if idx := bytes.LastIndex(tail, []byte(m)); idx >= 0 &&
			bytes.IndexByte(tail[idx:], '\n') < 0 {
			return true
		}
		// k from 1: a split leaving only 1-3 marker bytes
		// in the tail used to miss the probe when the rest
		// of the line arrived in one chunk (hunt7 team06
		// P3-1). A false probe costs one regex scan.
		for k := 1; k < len(m) && k <= len(tail); k++ {
			if bytes.HasSuffix(tail, []byte(m[:k])) {
				return true
			}
		}
	}
	// A quick-tunnel URL split before its marker: the tail holds an
	// unterminated https:// fragment.
	if idx := bytes.LastIndex(tail, []byte("https://")); idx >= 0 &&
		bytes.IndexByte(tail[idx:], '\n') < 0 {
		return true
	}
	return false
}

type connectorEvent struct {
	pos   int
	kind  int // 0 hostname, 1 registered, 2 disconnected
	index int // connIndex, -1 when the line carries none
	host  string
}

// observeConnectorOutput applies every complete event in probe, in
// the order it was printed. Events are only applied once their line
// is terminated (or force is set at EOF): a marker split across
// reads is replayed whole from the tail overlap next chunk, and
// replaying a complete line is idempotent because events apply in
// printed order and the connection set is a mask, not a counter.
// A stale generation, or one that already stopped/died, applies
// nothing -- buffered output must not resurrect a cleared hostname.
func observeConnectorOutput(probe []byte, myGen int, force bool) {
	var events []connectorEvent
	for _, loc := range hostPattern.FindAllIndex(probe, -1) {
		if loc[1] == len(probe) && !force {
			continue // hostname may still be arriving
		}
		events = append(events, connectorEvent{pos: loc[0], kind: 0,
			index: -1,
			host:  strings.TrimPrefix(string(probe[loc[0]:loc[1]]), "https://")})
	}
	collect := func(pattern *regexp.Regexp, kind int) {
		for _, loc := range pattern.FindAllIndex(probe, -1) {
			end := bytes.IndexByte(probe[loc[0]:], '\n')
			if end < 0 && !force {
				continue // line still arriving; tail replay covers it
			}
			segment := probe[loc[0]:]
			if end >= 0 {
				segment = probe[loc[0] : loc[0]+end]
			}
			index := -1
			if m := connIndexPattern.FindSubmatch(segment); m != nil {
				if n, err := strconv.Atoi(string(m[1])); err == nil {
					index = n
				}
			}
			events = append(events, connectorEvent{
				pos: loc[0], kind: kind, index: index})
		}
	}
	collect(registeredPattern, 1)
	collect(disconnectPattern, 2)
	if len(events) == 0 {
		return
	}
	sort.Slice(events, func(i, j int) bool { return events[i].pos < events[j].pos })

	mu.Lock()
	defer mu.Unlock()
	if gen != myGen || !running {
		return
	}
	hostMu.Lock()
	defer hostMu.Unlock()
	for _, ev := range events {
		switch ev.kind {
		case 0:
			// A changed hostname replaces the old one, not just
			// an empty slot: that is the reconnect case, and
			// keeping the first name strands every client.
			if hostname != ev.host {
				hostname = ev.host
				hostSince = time.Now()
			}
		case 1:
			if ev.index >= 0 && ev.index < 64 {
				connMask |= 1 << uint(ev.index)
			} else {
				connGeneric = true
			}
			connected = true
			linkDown = false
		case 2:
			if ev.index >= 0 && ev.index < 64 {
				connMask &^= 1 << uint(ev.index)
			} else {
				// Unknown index: only the generic slot can be
				// attributed to it. Clearing known connections
				// here would latch the link down with no later
				// registration line to raise it again.
				connGeneric = false
			}
			if connMask == 0 && !connGeneric {
				connected = false
				linkDown = true
			}
		}
	}
}

// drain reads the captured output forever, recording hostname and
// connection changes, forwarding the game's own console lines (see
// above) and discarding everything else. It has to keep reading: a
// full pipe would stall the client. The client's own logs never
// reach the panel console.
//
// Lines are assembled under a cap rather than with a scanner: a writer
// that emits a megabyte without a newline must not end the drain (a
// scanner stops on an over-long token, the pipe then fills, and the
// client freezes). Over-cap lines are discarded up to their newline;
// event observation runs on chunks with a tail overlap, so it works
// however the connector's output is split across reads.
func drain(pipeR *os.File, myGen int) {
	const lineCap = 4096
	// Tail overlap for event probing: 256B lost a
	// registration whose connIndex= sat further than that
	// from the marker on one long line (hunt8 team06
	// P3-7). 8KiB covers any plausible connector line;
	// replaying complete lines is idempotent.
	const tailCap = 8192
	chunk := make([]byte, 32<<10)
	var line []byte
	overflow := false
	var tail []byte
	var probe []byte
	for {
		n, err := pipeR.Read(chunk)
		if n > 0 {
			data := chunk[:n]
			if needsProbe(tail, data) {
				probe = append(probe[:0], tail...)
				probe = append(probe, data...)
				observeConnectorOutput(probe, myGen, false)
				if len(probe) > tailCap {
					tail = append(tail[:0], probe[len(probe)-tailCap:]...)
				} else {
					tail = append(tail[:0], probe...)
				}
			} else if len(data) >= tailCap {
				tail = append(tail[:0], data[len(data)-tailCap:]...)
			} else {
				tail = append(tail, data...)
				if len(tail) > tailCap {
					tail = append(tail[:0], tail[len(tail)-tailCap:]...)
				}
			}
			for len(data) > 0 {
				seg := data
				if idx := bytes.IndexByte(data, '\n'); idx >= 0 {
					seg, data = data[:idx], data[idx+1:]
					if !overflow && len(line)+len(seg) <= lineCap {
						line = append(line, seg...)
						forwardDriftlineLineGen(strings.TrimRight(string(line), "\r"), myGen)
					}
					line, overflow = line[:0], false
					continue
				}
				data = nil
				if overflow {
					continue
				}
				if len(line)+len(seg) > lineCap {
					overflow = true
					line = line[:0]
					continue
				}
				line = append(line, seg...)
			}
		}
		if err != nil {
			// EOF: apply any unterminated final event line once.
			if len(tail) > 0 {
				observeConnectorOutput(tail, myGen, true)
			}
			return
		}
	}
}

// restoreStdioLocked puts the host's descriptors back, once.
// Caller holds stdioMu.
func restoreStdioLocked() {
	restoredGen := g_stdioGen
	if g_restoreStdio != nil {
		g_restoreStdio()
		g_restoreStdio = nil
	}
	if g_pipeR != nil {
		_ = g_pipeR.Close()
		g_pipeR = nil
	}
	g_stdioGen = 0
	// Stdio is back with the host: the next copy may start.
	// Gen-checked, so restoring a leftover redirect inside
	// a newer start (which already re-tagged the lock)
	// cannot drop the new hold.
	if restoredGen != 0 {
		releaseConnectorSingleton(restoredGen)
	}
}

// restoreStdioIfGen restores only if gen still owns the redirect:
// a newer start may have taken the descriptors over while an old
// connector was still exiting.
func restoreStdioIfGen(gen int) {
	stdioMu.Lock()
	defer stdioMu.Unlock()
	if g_stdioGen == gen {
		restoreStdioLocked()
	}
}

func currentGen() int {
	mu.Lock()
	defer mu.Unlock()
	return gen
}

//export cf_start
func cf_start(cURL *C.char) C.int {
	if cURL == nil {
		return 2
	}
	return C.int(start(C.GoString(cURL)))
}

// closeQuit closes the shutdown channel at most once.
//
// cloudflared's own signal handling may have closed it already (the channel is
// shared: tunnel.Init watches it, and a SIGTERM that reaches both handlers ends
// with two closes). A second close panics, and a panic on the shutdown path
// takes the whole host down over bookkeeping -- so the duplicate is swallowed
// rather than allowed to become the last thing the process does.
func closeQuit(ch chan struct{}) {
	defer func() { _ = recover() }()
	close(ch)
}

// clearHostState drops the publishable hostname and every
// connection slot, latching linkDown until a registration is
// seen again. Shared by cf_stop and the connector-death path so
// the two cannot drift apart.
func clearHostState() {
	hostMu.Lock()
	hostname = ""
	connected = false
	connMask = 0
	connGeneric = false
	linkDown = true
	hostSince = time.Time{}
	hostMu.Unlock()
}

// cfStopWait bounds how long cf_stop waits inline for the
// connector to exit before handing the stdio restore to a
// goroutine and reporting the stop as still pending (rc 2,
// state "stopping"). One second, not five: callers have held
// relay locks across cf_stop (core off path, classic
// relay_lock), and a graceful connector exit that needs longer
// than this is exactly the case the pending state exists for --
// start() still waits on the same done channel before
// double-running, and drain keeps forwarding the game's lines
// meanwhile. A var so tests can shrink it.
var cfStopWait = 1 * time.Second

// cfStopBegin is the non-blocking half of cf_stop: latch the
// stopped state, clear the publishable hostname, close the
// quit channel. It never waits for the connector to exit, so
// it is safe under a caller's lock; cfStopWaitFor is the
// bounded, interruptible-by-timeout half to run unlocked.
// already=true means nothing was running or started (a repeat
// stop, possibly while an earlier stop is still pending --
// state() keeps saying "stopping" for that one).
func cfStopBegin() (doneCh chan struct{}, oldGen int, wasRunning, already bool) {
	return cfStopBeginMode(true)
}

// cfStopBeginMode with latch=true is the external cf_stop:
// it also latches any in-flight start() so the start aborts
// instead of resurrecting the connector after this stop
// (hunt7 team06 P2-2 cf layer: stop during start's
// prev-exit wait returned "already" and was lost).
// latch=false is start()'s own restart-in-place stop,
// which must not latch itself.
func cfStopBeginMode(latch bool) (doneCh chan struct{}, oldGen int, wasRunning, already bool) {
	mu.Lock()
	if latch && startInFlight > 0 {
		stopLatchSeq = startInFlight
	}
	q := quit
	wasRunning = running
	oldGen = gen
	if q == nil && !wasRunning && !started {
		if latch && startInFlight > 0 {
			// Nothing running yet, but a start is in
			// flight and now latched: the stop is
			// accepted (not "already"), and the start
			// aborts at its next latch check.
			mu.Unlock()
			clearHostState()
			return nil, oldGen, false, false
		}
		// Repeat/never-started stop: do not bump gen, or a
		// still-pending earlier stop would stop reading as
		// "stopping" (its pending record keys off gen-1).
		pendingDone := done
		mu.Unlock()
		clearHostState()
		// Residual redirect from a superseded generation
		// (restart timeout / latch abort) has a stdio gen
		// this branch's oldGen no longer matches, so the
		// gen-tagged restore left the orphan in place
		// forever (hunt8 team06 P2-1/P3-4). Restore the
		// residue when nothing is still exiting; arm the
		// async restore when a previous connector is.
		if pendingDone != nil && !chanClosed(pendingDone) {
			stdioMu.Lock()
			residualGen := g_stdioGen
			stdioMu.Unlock()
			if residualGen != 0 {
				armAsyncRestore(pendingDone, residualGen)
			}
		} else {
			restoreResidualStdio()
		}
		releaseConnectorSingleton(oldGen)
		return nil, oldGen, false, true
	}
	quit = nil
	running = false
	if latch {
		started = false
	}
	// Internal restart-in-place stop keeps started: the
	// connector was asked for and a replacement is coming;
	// clearing it made a restart timeout report "idle"
	// (never asked) instead of "stopped" (hunt8 team06
	// P3-4).
	gen++
	doneCh = done
	if wasRunning && doneCh != nil {
		stopPendingDone = doneCh
		stopPendingGen = oldGen
	}
	mu.Unlock()

	// Clear the publishable hostname with the stop: leaving it set
	// let a later watcher read the old name back out of cf_host and
	// resurrect a node whose connector was deliberately stopped.
	clearHostState()

	if q == nil && !wasRunning {
		restoreStdioIfGen(oldGen)
		releaseConnectorSingleton(oldGen)
		return nil, oldGen, false, true
	}
	// Order is load-bearing: closeQuit first, then wait for the
	// connector to actually exit, then restore stdio. Restoring
	// before the exit put its shutdown logging on the real
	// console.
	if q != nil {
		closeQuit(q)
	}
	return doneCh, oldGen, wasRunning, false
}

func clearStopPending(doneCh chan struct{}, oldGen int) {
	mu.Lock()
	if stopPendingDone == doneCh && stopPendingGen == oldGen {
		stopPendingDone = nil
	}
	mu.Unlock()
}

// cfStopWaitFor waits up to timeout for a begun stop to finish
// exiting. Returns 0 when the connector has left and stdio is
// restored, 2 when the wait timed out and the exit is still
// pending (restore armed on a generation-tagged goroutine, so
// a restart that takes the descriptors over is never restored
// over; start() also restores any leftover redirect before
// installing its own). The timeout is the caller's choice --
// 0 polls -- which is what makes the stop interruptible for
// lock-holding callers instead of a fixed inline stall.
func chanClosed(ch chan struct{}) bool {
	select {
	case <-ch:
		return true
	default:
		return false
	}
}

// armAsyncRestore arms the gen-tagged stdio/singleton
// restore for a connector generation still exiting,
// deduped per generation. Shared by cf_stop's slow-exit
// path, start's restart-in-place timeout, and the
// residual-redirect cleanup in cfStopBeginMode -- the
// shapes that used to orphan both (hunt8 team06 P2-1).
func armAsyncRestore(doneCh chan struct{}, gen int) {
	if doneCh == nil || gen == 0 {
		return
	}
	mu.Lock()
	arm := stopRestoreArmedGen != gen
	if arm {
		stopRestoreArmedGen = gen
	}
	mu.Unlock()
	if arm {
		go func() {
			<-doneCh
			clearStopPending(doneCh, gen)
			restoreStdioIfGen(gen)
			releaseConnectorSingleton(gen)
		}()
	}
}

// acquireConnectorSingletonProbe flocks the singleton
// without re-tagging an existing hold of this copy: the
// residual-restore path used to acquire with sentinel gen
// -1, which overwrote a live start's singletonGen and then
// released the flock under its running connector (hunt9
// team06 P2-1). probeHeld=true means this call took a fresh
// hold (tagged -1) and the caller must release it; an
// already-held lock keeps its generation untouched.
// ok=false means another copy holds the connector.
func acquireConnectorSingletonProbe() (ok, probeHeld bool) {
	fd, haveFd := connectorSingletonFd()
	if !haveFd {
		return true, false // degraded, as in acquire
	}
	singletonMu.Lock()
	already := singletonHeld
	singletonMu.Unlock()
	if already {
		// Our own hold (residual or live): same-fd flock
		// would succeed trivially and proves nothing about
		// this copy's connector; the caller's mu/stdioMu
		// re-check is the guard. Do not re-tag.
		return true, false
	}
	err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB)
	if err == nil {
		singletonMu.Lock()
		singletonHeld = true
		singletonGen = -1
		singletonMu.Unlock()
		return true, true
	}
	if err != unix.EWOULDBLOCK && err != unix.EAGAIN {
		noteSingletonDegraded(err)
		return true, false // degraded, see acquire
	}
	return false, false
}

// restoreResidualStdio restores a leftover redirect whose
// generation no longer matches the current gen, but only
// when no connector of this copy is running or starting
// and no other copy holds the singleton. The old shape
// proved only the cross-copy half (same-fd flock re-entry
// always succeeds) and restored unconditionally: a cf_stop
// already-tail racing a fresh cf_start restored the live
// connector's fd 1/2 to the real console, orphaned its
// registration capture, and unlocked the singleton under
// it (hunt9 team06 P2-1). Now the residual generation is
// captured first, and the restore happens under mu+stdioMu
// after re-checking that nothing claimed the descriptors
// meanwhile -- a start either claimed before the re-check
// (running/startInFlight/g_stdioGen moved: abort, leaving
// its redirect and singleton tag untouched) or claims
// after the restore (mu held across it).
func restoreResidualStdio() {
	mu.Lock()
	busy := running || startInFlight > 0
	mu.Unlock()
	if busy {
		return
	}
	stdioMu.Lock()
	residualGen := g_stdioGen
	hasResidual := g_restoreStdio != nil
	stdioMu.Unlock()
	if !hasResidual {
		return
	}
	ok, probeHeld := acquireConnectorSingletonProbe()
	if !ok {
		return // another copy owns the connector now
	}
	mu.Lock()
	stdioMu.Lock()
	if running || startInFlight > 0 || g_stdioGen != residualGen {
		stdioMu.Unlock()
		mu.Unlock()
		if probeHeld {
			releaseConnectorSingleton(-1)
		}
		return
	}
	restoreStdioLocked()
	stdioMu.Unlock()
	mu.Unlock()
	if probeHeld {
		releaseConnectorSingleton(-1)
	}
}

func cfStopWaitFor(doneCh chan struct{}, oldGen int, timeout time.Duration) int {
	if doneCh == nil {
		restoreResidualStdio()
		releaseConnectorSingleton(oldGen)
		return 0
	}
	select {
	case <-doneCh:
		clearStopPending(doneCh, oldGen)
		restoreStdioIfGen(oldGen)
		releaseConnectorSingleton(oldGen)
		return 0
	case <-time.After(timeout):
	}
	// Slow exit: restore ONLY when the connector actually
	// leaves. An unconditional timer restore put fd 1/2 back
	// while a still-running connector kept writing -- its
	// shutdown output landed on the real console.
	armAsyncRestore(doneCh, oldGen)
	return 2
}

//export cf_stop
func cf_stop() C.int {
	doneCh, oldGen, wasRunning, already := cfStopBegin()
	if already {
		return 1
	}
	if !wasRunning {
		// Self-dead connector: nothing to wait for, cf_stop is
		// the stdio-restore path.
		restoreStdioIfGen(oldGen)
		releaseConnectorSingleton(oldGen)
		return 0
	}
	return C.int(cfStopWaitFor(doneCh, oldGen, cfStopWait))
}

// stopPending reports whether a begun stop's connector is
// still exiting. The generation check keeps a stale record
// from a superseded stop (a newer start has since bumped gen
// past it) from claiming the current connector is stopping.
func stopPending() bool {
	mu.Lock()
	defer mu.Unlock()
	return stopPendingLocked()
}

// stopPendingLocked is stopPending for callers already
// holding mu (state()'s atomic snapshot).
func stopPendingLocked() bool {
	doneCh, pendingGen, curGen := stopPendingDone, stopPendingGen, gen
	if doneCh == nil || pendingGen+1 != curGen {
		return false
	}
	select {
	case <-doneCh:
		return false
	default:
		return true
	}
}

// hostReady is the publishable hostname: known AND registered.
// The 45s fallback survives only for a failed stdio redirect,
// where no registration line can be observed at all; with capture
// working it published a fixed hostname whose connector had never
// registered -- a dead node that looked alive. A known disconnect
// (linkDown) is never publishable either way.
func hostReady() string {
	// running is part of publishability, not just the cached
	// flags: a death/stop racing this read must not hand out the
	// name it is in the middle of clearing. Lock order is
	// mu -> hostMu, as in observeConnectorOutput.
	mu.Lock()
	defer mu.Unlock()
	hostMu.Lock()
	defer hostMu.Unlock()
	return hostReadyLocked()
}

// hostReadyLocked is hostReady for callers holding
// mu -> hostMu (state()'s atomic snapshot).
func hostReadyLocked() string {
	if !running {
		return ""
	}
	if hostname == "" || linkDown {
		return ""
	}
	if connected {
		return hostname
	}
	if captureFailed && !hostSince.IsZero() &&
		time.Since(hostSince) > 45*time.Second {
		return hostname
	}
	return ""
}

//export cf_host
func cf_host() *C.char {
	h := hostReady()
	if h == "" {
		return nil
	}
	return C.CString(h)
}

//export cf_lasterr
func cf_lasterr() *C.char {
	errMu.Lock()
	e := lastErr
	errMu.Unlock()
	if e == "" {
		return nil
	}
	return C.CString(e)
}

// --- reachability ---------------------------------------------------------
//
// The connector talks to the far end on one TCP port, and a host that filters it
// outbound cannot open a link however long it waits. That filter is the most
// common way a shared platform disables this feature, and it is invisible from
// the inside: the connector starts, reports nothing, and looks exactly like a
// slow edge.
//
// A plain TCP connect tells the two apart in seconds and looks like nothing in
// particular -- one handshake to an address the host has no relationship with,
// which is what any client does before it sends anything. Two targets, because
// one address being down is not a blocked port.
//
// This belongs here rather than in the host: it is a question about the
// connector's own network path, and the host should not have to know which port
// that is, or which addresses answer on it.

// A typed struct rather than a pair of interfaces: the test asserts the address
// parses, and an interface forces a type assertion to do it.
type probeTarget struct {
	addr string
	port int
}

var edgeProbes = []probeTarget{
	{"198.41.200.43", 7844},
	{"162.159.192.1", 7844},
}

// probe reports 1 when some edge accepts a connection, 0 when none does, and 2
// when it cannot tell (no DNS, so the answer is about the resolver, not the
// port).
func probe(timeout time.Duration) int {
	unknown := false
	for _, target := range edgeProbes {
		addr := net.JoinHostPort(target.addr, strconv.Itoa(target.port))
		conn, err := net.DialTimeout("tcp", addr, timeout)
		if err == nil {
			_ = conn.Close()
			return 1
		}
		var dnsErr *net.DNSError
		if errors.As(err, &dnsErr) {
			unknown = true
		}
	}
	if unknown {
		return 2
	}
	return 0
}

//export cf_probe
func cf_probe(timeoutMs C.int) C.int {
	ms := time.Duration(timeoutMs)
	if ms <= 0 {
		ms = 4000
	}
	return C.int(probe(ms * time.Millisecond))
}

// cf_state answers "why is there no relayed entry" in one word.
//
// The host sees a subscription with two entries and nothing else; the reasons
// behind that are several and only this module can tell them apart. Handing back
// a short word keeps the host out of the diagnosis and keeps the vocabulary in
// one place. Configuration refusals answer their dedicated reason
// (nodomain/notoken/nopair/off), not stopped/idle.
//
//export cf_state
func cf_state() *C.char {
	return C.CString(state())
}

// state is cf_state without the C string, so it can be tested.
func state() string {
	// One atomic snapshot under mu -> hostMu (team06 P3-4):
	// the old three separate reads could report
	// "connecting" for a connector that had just died,
	// between the running read and the hostname read. A
	// latched in-flight start also reads "stopping": a
	// stop has been accepted and the start is aborting.
	mu.Lock()
	hostMu.Lock()
	runningNow := running
	wasStarted := started
	refused := refuseReason
	h := hostReadyLocked()
	known := hostname != ""
	pending := stopPendingLocked() ||
		(!runningNow && startInFlight > 0 && stopLatchSeq >= startInFlight)
	hostMu.Unlock()
	mu.Unlock()

	switch {
	case !runningNow && pending:
		// cf_stop begun, connector still exiting: not idle,
		// not stopped-clean. Callers polling for a restart
		// window must not read this as "gone".
		return "stopping"
	case runningNow && h != "":
		return "up"
	case runningNow && known:
		return "connecting"
	case runningNow:
		return "noanswer"
	case refused != "":
		// The last start was refused on configuration
		// (nodomain/notoken/nopair/off): say which, instead
		// of the generic stopped/idle a download or load
		// failure also produces.
		return refused
	case wasStarted:
		// start() was called and the client is no longer running: it died, or
		// the edge rejected it. Distinct from "idle" (never asked) and from
		// "noanswer" (running but silent).
		return "stopped"
	default:
		return "idle"
	}
}

func main() {
	_ = unsafe.Pointer(nil)
}
