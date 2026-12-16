/*
 * guard_logic.h - the pure decisions of the runtime gate.
 *
 * Split out so they can be compiled and executed on any host (including the
 * developer workstation) without /proc, sockets or a Linux ABI. That is what
 * makes the "empty LD_PRELOAD armed the decoy" bug testable outside CI.
 */
#ifndef GUARD_LOGIC_H
#define GUARD_LOGIC_H

/* 1 when this environment value is real evidence of a preload/instrumentation
 * hook. An EMPTY value is not evidence: getenv() returns a pointer to "" for
 * `LD_PRELOAD=` which Docker, systemd and panels export by default. */
int gl_env_knob_active(const char *value);

/* Gate bits (mirror of guard.h, duplicated here so this header stays
 * dependency-free). */
#define GL_TRACER 0x01
#define GL_PTRACE 0x02
#define GL_MAPS 0x04
#define GL_ENV 0x08
#define GL_HYPERVISOR 0x10
#define GL_LOWSPEC 0x20
#define GL_ENVIRON 0x40

/* 1 when the mask must veto the run (i.e. the loader serves the decoy). */
int gl_gate_veto(int mask);

#endif /* GUARD_LOGIC_H */
