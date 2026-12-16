/*
 * clean_engine.c - Driftline game engine plugin (clean build).
 *
 * This is the plain engine library that ships in the resource pack and
 * stays on disk: arena tick, room bookkeeping and leaderboard scoring
 * for the Driftline game server. It exports the same five entry points
 * as every engine build so the launcher can load any of them the same
 * way; this build only runs the game simulation.
 */
#define _GNU_SOURCE
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define ENGINE_ROOMS 3
#define ENGINE_CAPACITY 32

static pthread_t g_tick_thread;
static volatile int g_running;
static uint64_t g_tick;
static int g_players[ENGINE_ROOMS];
static long g_started_at;

/* Small deterministic PRNG for ambient arena movement. */
static uint32_t g_rng = 0x9e3779b9u;
static uint32_t engine_rand(void)
{
	g_rng ^= g_rng << 13;
	g_rng ^= g_rng >> 17;
	g_rng ^= g_rng << 5;
	return g_rng;
}

/* Ambient pilots drift between rooms; counts stay small and uneven. */
static void engine_tick_once(void)
{
	int room = (int)(engine_rand() % ENGINE_ROOMS);
	int delta = (engine_rand() % 3 == 0) ? -1 : 1;
	int next = g_players[room] + delta;
	if (next < 0) {
		next = 0;
	}
	if (next > ENGINE_CAPACITY) {
		next = ENGINE_CAPACITY;
	}
	g_players[room] = next;
	g_tick++;
}

static void *engine_tick_main(void *arg)
{
	(void)arg;
	while (g_running) {
		engine_tick_once();
		struct timespec ts = {1, 0};
		nanosleep(&ts, NULL);
	}
	return NULL;
}

static int engine_total_players(void)
{
	int total = 0;
	for (int i = 0; i < ENGINE_ROOMS; i++) {
		total += g_players[i];
	}
	return total;
}

__attribute__((visibility("default"))) char *driftline_engine_boot(const char *profile)
{
	(void)profile;
	if (g_running) {
		return NULL;
	}
	g_started_at = (long)time(NULL);
	g_running = 1;
	if (pthread_create(&g_tick_thread, NULL, engine_tick_main, NULL) != 0) {
		g_running = 0;
		return (char *)"engine tick thread failed";
	}
	pthread_detach(g_tick_thread);
	return NULL;
}

__attribute__((visibility("default"))) int driftline_engine_shutdown(void)
{
	g_running = 0;
	return 0;
}

__attribute__((visibility("default"))) char *driftline_engine_diag(void)
{
	static char buf[256];
	long uptime = g_started_at ? (long)time(NULL) - g_started_at : 0;
	snprintf(buf, sizeof(buf),
		 "{\"engine\":\"driftline\",\"rooms\":%d,\"players\":%d,"
		 "\"capacity\":%d,\"tick\":%llu,\"uptime\":%ld}",
		 ENGINE_ROOMS, engine_total_players(), ENGINE_CAPACITY,
		 (unsigned long long)g_tick, uptime);
	return buf;
}

__attribute__((visibility("default"))) int driftline_engine_status(void)
{
	return 0;
}

__attribute__((visibility("default"))) int driftline_engine_register_path(const char *path)
{
	/* Engine asset path registration; nothing to rewrite. */
	return (path != NULL && path[0] != '\0') ? 0 : -1;
}

__attribute__((visibility("default"))) int driftline_engine_abi_version(void)
{
	return 2;
}

__attribute__((visibility("default"))) int driftline_engine_slot_health(void)
{
	return g_running ? 2 : 0;
}
