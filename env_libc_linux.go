//go:build linux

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

// read_env asks libc for one variable.
//
// That is the view a launcher's late write lands in -- not os.Getenv
// (the Go runtime copies the block at init) and not /proc/self/environ (the
// kernel fills that at exec and does not extend it afterwards).
//
// It must not simply call getenv(3). glibc getenv takes no lock (verified
// in the 2.39 disassembly: it loads __environ once and walks the array
// dereferencing each entry), while setenv/unsetenv -- which do take
// glibc's internal environ lock -- realloc the array, shift it, and free
// entry strings. A getenv walking the array while another thread adds a
// fresh variable dereferences the freed old array, whose first qword is
// now the tcache safe-linking mangled fd (chunk>>12), and segfaults on a
// small wild address (F12: _Cfunc_read_env in the applyForm heal
// goroutine, addr=0x12d0, while a bare os.Setenv/t.Setenv churned fresh
// keys; reproduced on demand). libcEnvMu (env_lock.go) only excludes
// writers inside this module: the launcher (Python os.environ / Node
// process.env), the tunnel module (a separate Go runtime), any library,
// and t.Setenv all write without it, so the reader itself has to survive
// an unlocked writer.
//
// So read_env never dereferences the environ array or an entry string.
// It copies them with process_vm_readv(2) on its own process, which
// reports EFAULT/short counts for unmapped or freed-and-unmapped ranges
// instead of faulting, then validates that the array pointer and every
// entry pointer are unchanged after the copy; any change (or a short
// copy) retries the snapshot. A torn snapshot is therefore discarded,
// never followed. Entry heads are copied in one batched call, each
// capped at its page boundary so a short entry string at the end of a
// page cannot fault the batch; a head truncated that way whose bytes
// still prefix-match the name is re-copied individually. Only the
// matched entry's value is copied in full. If the syscall is blocked
// (EPERM/ENOSYS, e.g. a seccomp profile), it falls back to the plain
// getenv walk, which libcEnvMu at least keeps safe against this
// module's own writers -- the pre-F12 behaviour, no worse. If writers
// churn so continuously that no snapshot validates in a few attempts,
// it reports the variable absent rather than guessing: callers fall
// through to the snapshot/settings layers and the next poll re-reads.
//
// Returns the length of the value, 0 when the variable is not set at all,
// -1 when it is set to the empty string, and -2 when the value does not fit
// in the buffer. The three cases are distinct: a scrub produces the empty
// one, and a caller must not treat it as "never had a value". The -2 case
// matters because a full buffer is ambiguous -- a value of exactly cap-1
// bytes also fills it -- and silently returning a truncated value would hand
// the caller a corrupted token or profile.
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
	"strings"
	"unsafe"
)

// envFromLibc returns key's value as libc currently sees it.
//
// An empty value is reported as absent: after a scrub the entry reads as a
// zero-length string, and returning it would shadow a real value that an
// earlier source still holds. Use envFromLibcPresent when the difference
// between "not set" and "set to empty" matters.
func envFromLibc(key string) (string, bool) {
	val, ok, present := envFromLibcPresent(key)
	if !present || !ok {
		return "", false
	}
	return val, true
}

// envFromLibcPresent reports whether the variable exists at all, and its value
// when the value is non-empty.
//
// The two are not the same thing: a launcher may set a variable to an empty
// string on purpose, and a scrub turns real values into empty ones. A caller
// that only wants "is there a usable value" asks envFromLibc. A value longer
// than the read buffer is also reported as present but unusable: the buffer
// would hold only a truncated prefix, and a truncated value is worse than
// none at all.
func envFromLibcPresent(key string) (string, bool, bool) {
	if key == "" {
		return "", false, false
	}
	ck := C.CString(key)
	defer C.free(unsafe.Pointer(ck))

	// RLock excludes this module's own writers (envSet/envUnset
	// take libcEnvMu.Lock, env_lock.go), which keeps the common
	// case retry-free. Writers outside the module take no lock
	// we can share, so read_env itself never dereferences the
	// environ array: it safe-copies and validates a snapshot
	// (see the C preamble, F12).
	libcEnvMu.RLock()
	var buf [8192]C.char
	n := C.read_env(ck, &buf[0], C.int(len(buf)))
	libcEnvMu.RUnlock()
	// n < 0 is the "defined, empty" case the helper reports separately.
	if n == -1 {
		return "", false, true
	}
	// n == -2 is the "defined, but longer than the buffer" case: the value
	// exists, but what is in buf is a truncated prefix, not the value, so
	// it is reported as unusable rather than returned.
	if n == -2 {
		return "", false, true
	}
	if n <= 0 {
		return "", false, false
	}
	val := strings.TrimSpace(C.GoString(&buf[0]))
	if val == "" || strings.IndexByte(val, 0) >= 0 {
		return "", false, true
	}
	return val, true, true
}

// envFromLibcTooLong reports whether key's libc value exists but is longer
// than the read buffer (the -2 case in read_env).
//
// envFromLibcPresent reports that case the same way as present-but-empty
// (both are ("", false, true) -- the L15 contract: an over-long value is
// present but unusable, never truncated), and snapshotEnv must tell them
// apart: an empty entry means "scrubbed or deliberately blank", so the
// remembered value is dropped; an over-long entry means the live value
// simply does not fit the buffer, so the remembered value stays (G2).
// The buffer size here must match envFromLibcPresent's, or the two would
// disagree about what "too long" means.
func envFromLibcTooLong(key string) bool {
	if key == "" {
		return false
	}
	ck := C.CString(key)
	defer C.free(unsafe.Pointer(ck))

	libcEnvMu.RLock()
	defer libcEnvMu.RUnlock()
	var buf [8192]C.char
	return C.read_env(ck, &buf[0], C.int(len(buf))) == -2
}

// setenvLibcOnly writes key=value through libc setenv(3) alone, without
// touching the Go runtime's copy of the environment -- the exact shape of
// a launcher's late write after dlopen. os.Setenv updates both views, so
// it cannot stage a value that exists only in libc.
//
// Test support only: a _test.go file cannot import "C" on this toolchain
// ("use of cgo in test ... not supported", reproduced in a minimal package
// and already noted in new1_test.go), so the call has to live in a
// non-test file. No production code calls it; a test that uses it must
// leave the two views in agreement again (t.Setenv's cleanup unsets the
// key from both), or later tests that read the same key through the
// snapshot will see a stale libc value shadowing them.
func setenvLibcOnly(key, value string) {
	if key == "" {
		return
	}
	ck := C.CString(key)
	defer C.free(unsafe.Pointer(ck))
	cv := C.CString(value)
	defer C.free(unsafe.Pointer(cv))
	libcEnvMu.Lock()
	C.setenv(ck, cv, 1)
	libcEnvMu.Unlock()
}
