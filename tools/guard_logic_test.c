/*
 * guard_logic_test.c - runs on any host: no /proc, no Linux ABI.
 *
 *   cc -O2 -I tools -o guard_logic_test tools/guard_logic_test.c \
 *      tools/guard_logic.c && ./guard_logic_test
 *
 * The first case is the regression that took the tunnel down on a real panel
 * host: `LD_PRELOAD=` (empty) is what Docker, systemd and panels export, and it
 * used to count as evidence of a preload shim.
 */
#include "guard_logic.h"

#include <stdio.h>
#include <string.h>

static int g_fail;

static void expect_int(const char *what, int got, int want)
{
	if (got != want) {
		printf("FAIL %-46s got=%d want=%d\n", what, got, want);
		g_fail = 1;
		return;
	}
	printf("ok   %-46s %d\n", what, got);
}

int main(void)
{
	/* --- environment knobs --------------------------------------------- */
	expect_int("LD_PRELOAD= (empty, panel/Docker default)", gl_env_knob_active(""), 0);
	expect_int("LD_PRELOAD untouched (NULL)", gl_env_knob_active(NULL), 0);
	expect_int("LD_PRELOAD=' ' (whitespace)", gl_env_knob_active(" \t\r\n"), 0);
	expect_int("LD_PRELOAD=libhook.so", gl_env_knob_active("/tmp/hook.so"), 1);
	expect_int("LD_AUDIT=libaudit.so", gl_env_knob_active("libaudit.so"), 1);

	/* --- veto policy ---------------------------------------------------- */
	expect_int("mask 0 (clean host)", gl_gate_veto(0), 0);
	expect_int("mask hypervisor only (VPS guest)", gl_gate_veto(GL_HYPERVISOR), 0);
	expect_int("mask low-spec only (1 vCPU)", gl_gate_veto(GL_LOWSPEC), 0);
	expect_int("mask hypervisor+low-spec", gl_gate_veto(GL_HYPERVISOR | GL_LOWSPEC), 0);
	expect_int("mask tracer", gl_gate_veto(GL_TRACER), 1);
	expect_int("mask maps-debugger", gl_gate_veto(GL_MAPS), 1);
	expect_int("mask ld-preload", gl_gate_veto(GL_ENV), 1);
	expect_int("mask environ-marker", gl_gate_veto(GL_ENVIRON), 1);
	expect_int("mask tracer + hypervisor", gl_gate_veto(GL_TRACER | GL_HYPERVISOR), 1);

	printf(g_fail ? "RESULT=FAIL\n" : "RESULT=OK\n");
	return g_fail ? 1 : 0;
}
