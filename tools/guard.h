/*
 * guard.h - runtime environment checks for the stage-3 loader.
 *
 * The loader is a shared object: whoever runs it can also inspect it. These
 * checks are not a defence against a determined analyst with root; they raise
 * the cost of the cheap paths (an attached debugger, a preload shim, an
 * instrumented sandbox) and they keep the loader dormant and boring in those
 * environments instead of unpacking a payload for the observer.
 */
#ifndef GUARD_H
#define GUARD_H

#include <stddef.h>

enum {
	GD_TRACER = 0x01,      /* TracerPid != 0 in /proc/self/status */
	GD_PTRACE = 0x02,      /* PTRACE_TRACEME refused */
	GD_MAPS = 0x04,        /* debugger / instrumentation in maps */
	GD_ENV = 0x08,         /* LD_PRELOAD / LD_AUDIT / LD_DEBUG set */
	GD_HYPERVISOR = 0x10,  /* virtualised or containerised host */
	GD_LOWSPEC = 0x20,     /* 1 vCPU or < 1 GiB: CI / sandbox shape */
	GD_ENVIRON = 0x40,     /* instrumentation markers in environ */
};

/* Returns a bitmask of the conditions above. Never fails, never logs. */
int gd_probe(void);

/* 1 when it is safe to unpack, 0 when the loader should stay dormant.
 * Deliberately conservative: only debugger/instrumentation evidence vetoes a
 * run. Virtualisation alone does not, because the production hosts are VPS
 * guests themselves and a false veto would take the service down. */
int gd_gate(void);

/* Last mask computed by gd_gate(), for the diag entry point. */
int gd_flags(void);

/* Decodes an obfuscated string (GS_* id) into buf; returns buf. */
const char *gd_text(int id, char *buf, size_t n);

/* Overwrites the values of sensitive environment variables in the environ
 * block itself, so /proc/self/environ and core dumps stop carrying tokens. */
void gd_scrub_env(void);

/* Sets an innocuous thread name for /proc/self/comm and ps/top. */
void gd_name_thread(void);

#endif /* GUARD_H */
