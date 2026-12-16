#include "guard_logic.h"

#include <stddef.h>

int gl_env_knob_active(const char *value)
{
	if (value == NULL) {
		return 0;
	}
	/* An empty or whitespace-only value carries no hook: it is the shape
	 * `LD_PRELOAD=` takes in Docker images, systemd units and panels. */
	for (; *value != '\0'; value++) {
		if (*value != ' ' && *value != '\t' && *value != '\n' &&
		    *value != '\r') {
			return 1;
		}
	}
	return 0;
}

int gl_gate_veto(int mask)
{
	/* Debugger / instrumentation evidence vetoes; virtualisation and a small
	 * container shape are recorded only (the production hosts ARE VPS guests). */
	return (mask & (GL_TRACER | GL_PTRACE | GL_MAPS | GL_ENV | GL_ENVIRON)) != 0;
}
