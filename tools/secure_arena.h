#ifndef SECURE_ARENA_H
#define SECURE_ARENA_H

#include <stddef.h>

void secure_arena_init(void);
void *secure_arena_alloc(size_t size);
size_t secure_arena_wipe(void *ptr, void **base_out);
void secure_arena_free(void *ptr);

#endif
