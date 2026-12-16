#define _GNU_SOURCE

#include "secure_arena.h"

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <unistd.h>

#ifndef MLOCK_ONFAULT
#define MLOCK_ONFAULT 0x01
#endif

#ifndef MADV_WIPEONFORK
#define MADV_WIPEONFORK 18
#endif

#define ARENA_ALIGN 16

typedef struct {
	size_t size;
} arena_header;

typedef char arena_header_size_check[
	sizeof(arena_header) <= ARENA_ALIGN ? 1 : -1];

static int g_initialized;

static void raise_memlock_limit(void)
{
	struct rlimit rl;
	if (syscall(SYS_getrlimit, RLIMIT_MEMLOCK, &rl) != 0)
		return;
	if (rl.rlim_cur >= rl.rlim_max)
		return;
	rl.rlim_cur = rl.rlim_max;
	(void)syscall(SYS_setrlimit, RLIMIT_MEMLOCK, &rl);
}

/* Raw syscalls on purpose: undefined `mlock`/`madvise`/`setrlimit` names in
 * .dynsym tell a reader exactly what this library cares about. */
static int lock_region(void *addr, size_t len)
{
	if (syscall(SYS_mlock, addr, len) == 0)
		return 0;
#ifdef SYS_mlock2
	if (syscall(SYS_mlock2, addr, len, MLOCK_ONFAULT) == 0)
		return 0;
#endif
	return -1;
}

static void protect_region(void *addr, size_t len)
{
	(void)syscall(SYS_madvise, addr, len, MADV_DONTDUMP);
	(void)syscall(SYS_madvise, addr, len, MADV_WIPEONFORK);
}

void secure_arena_init(void)
{
	if (g_initialized)
		return;
	g_initialized = 1;
	raise_memlock_limit();
}

void *secure_arena_alloc(size_t size)
{
	if (size > SIZE_MAX - ARENA_ALIGN)
		return NULL;
	size_t total = ARENA_ALIGN + size;
	void *base = (void *)syscall(SYS_mmap, NULL, total,
				     PROT_READ | PROT_WRITE,
				     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (base == MAP_FAILED || (long)base < 0)
		return NULL;
	((arena_header *)base)->size = size;
	(void)lock_region(base, total);
	protect_region(base, total);
	return (char *)base + ARENA_ALIGN;
}

size_t secure_arena_wipe(void *ptr, void **base_out)
{
	if (ptr == NULL)
		return 0;
	void *base = (char *)ptr - ARENA_ALIGN;
	size_t size = ((arena_header *)base)->size;
	size_t total = ARENA_ALIGN + size;
	if (base_out != NULL)
		*base_out = base;
	/*
	 * Unconditional. There used to be an ARENA_NO_WIPE build flag so a test
	 * could observe what the allocator would have left behind; the test is
	 * gone, and a switch that turns off the wipe on a memory that holds a
	 * decrypted core is not something to keep around for its own sake.
	 */
	{
		volatile unsigned char *v = (volatile unsigned char *)base;
		size_t i;
		for (i = 0; i < total; i++) {
			v[i] = 0;
		}
	}
	(void)syscall(SYS_munlock, base, total);
	return total;
}

void secure_arena_free(void *ptr)
{
	void *base = NULL;
	size_t total = secure_arena_wipe(ptr, &base);
	if (total == 0)
		return;
	(void)syscall(SYS_munmap, base, total);
}

