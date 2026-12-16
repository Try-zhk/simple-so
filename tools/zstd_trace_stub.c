/*
 * zstd_trace_stub.c - neutralise libzstd's optional tracing hooks.
 *
 * The static libzstd built into the loader leaves a handful of weak trace
 * hooks unresolved on some distributions (notably the arm64 packages). Those
 * names then land in .dynstr as imports, which is a readable "this binary uses
 * zstd" marker. Defining them here satisfies the reference, and the version
 * script then keeps the names local, so they never reach the dynamic symbol
 * table. ZSTD_TRACE builds are off, so nothing ever calls them.
 */
#include <stddef.h>

typedef struct ZSTD_Trace_s ZSTD_Trace;

void ZSTD_trace_alloc(void *ctx, const ZSTD_Trace *trace)
{
	(void)ctx;
	(void)trace;
}

void ZSTD_trace_free(void *ctx, const ZSTD_Trace *trace)
{
	(void)ctx;
	(void)trace;
}

void ZSTD_trace_reset(void *ctx)
{
	(void)ctx;
}

void ZSTD_trace_decompress_begin(const ZSTD_Trace *trace)
{
	(void)trace;
}

void ZSTD_trace_decompress_end(const ZSTD_Trace *trace)
{
	(void)trace;
}
