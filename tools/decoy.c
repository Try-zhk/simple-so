#define _GNU_SOURCE

#include "decoy.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#include "guard.h"
#include "guard_strings.h"

static int g_decoy_fd = -1;
static int g_decoy_started;
static int g_decoy_port;
static volatile int g_decoy_run;
static pthread_t g_decoy_thread;

static const char *txt(int id, char *buf, size_t n)
{
	return gd_text(id, buf, n);
}

int decoy_forced(void)
{
	char key[32];
	char want[16];
	if (txt(GS_ENV_MODE, key, sizeof(key))[0] == '\0') {
		return 0;
	}
	if (txt(GS_MODE_DECOY, want, sizeof(want))[0] == '\0') {
		return 0;
	}
	{
		const char *v = getenv(key);
		return v != NULL && strcmp(v, want) == 0;
	}
}

static int pick_port(void)
{
	/* Same priority as the core and the launchers: SERVER_PORT,
	 * P_SERVER_PORT, ALLOCATION_PORT, PORT, then APP/WEB. */
	static const int ids[] = {GS_ENV_PORT1, GS_ENV_PORT2, GS_ENV_PORT6,
				  GS_ENV_PORT5, GS_ENV_PORT3, GS_ENV_PORT4};
	unsigned i;

	for (i = 0; i < sizeof(ids) / sizeof(ids[0]); i++) {
		char key[32];
		const char *v;
		if (txt(ids[i], key, sizeof(key))[0] == '\0') {
			continue;
		}
		v = getenv(key);
		if (v == NULL || v[0] == '\0') {
			continue;
		}
		{
			long p = strtol(v, NULL, 10);
			if (p >= 1 && p <= 65535) {
				return (int)p;
			}
		}
	}
	return 3000;
}

static void http_date(char *out, size_t cap)
{
	static const char *days[] = {"Sun", "Mon", "Tue", "Wed",
				     "Thu", "Fri", "Sat"};
	static const char *mons[] = {"Jan", "Feb", "Mar", "Apr", "May", "Jun",
				     "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"};
	time_t now = time(NULL);
	struct tm tm;
	char fmt[64];

	if (gmtime_r(&now, &tm) == NULL) {
		out[0] = '\0';
		return;
	}
	txt(GS_DATE_FMT, fmt, sizeof(fmt));
	snprintf(out, cap, fmt, days[tm.tm_wday % 7], tm.tm_mday,
		 mons[tm.tm_mon % 12], tm.tm_year + 1900, tm.tm_hour, tm.tm_min,
		 tm.tm_sec);
}

static int write_all(int fd, const char *p, size_t n)
{
	while (n > 0) {
		ssize_t w = write(fd, p, n);
		if (w <= 0) {
			return -1;
		}
		p += (size_t)w;
		n -= (size_t)w;
	}
	return 0;
}

static void decoy_reply(int fd)
{
	char head[2048];
	char date[64];
	char fmts[512];
	char cache[64];
	char page[1024];
	char body404[256];
	char hdr[768];
	ssize_t n;
	int is_get;
	int is_head;
	int root;
	size_t plen;
	int hl;

	n = read(fd, head, sizeof(head) - 1);
	if (n <= 0) {
		return;
	}
	head[n] = '\0';

	http_date(date, sizeof(date));
	is_get = head[0] == 'G' && head[1] == 'E' && head[2] == 'T' && head[3] == ' ';
	is_head = head[0] == 'H' && head[1] == 'E' && head[2] == 'A' && head[3] == 'D';

	root = 0;
	if (is_get || is_head) {
		const char *path = head + 4;
		root = path[0] == '/' && (path[1] == ' ' || path[1] == '?');
	}

	if (root) {
		txt(GS_DECOY_PAGE, page, sizeof(page));
		plen = strlen(page);
		txt(GS_HTTP_OK, fmts, sizeof(fmts));
		txt(GS_ETAG_VAL, cache, sizeof(cache));
		hl = snprintf(hdr, sizeof(hdr), fmts, date, (int)plen, cache);
		if (hl > 0) {
			(void)write_all(fd, hdr, (size_t)hl);
		}
		if (is_get) {
			(void)write_all(fd, page, plen);
		}
		return;
	}

	txt(GS_HTML_404, body404, sizeof(body404));
	plen = strlen(body404);
	txt(GS_HTTP_404, fmts, sizeof(fmts));
	hl = snprintf(hdr, sizeof(hdr), fmts, date, (int)plen);
	if (hl > 0) {
		(void)write_all(fd, hdr, (size_t)hl);
	}
	(void)write_all(fd, body404, plen);
}

static void *decoy_worker(void *arg)
{
	(void)arg;
	while (g_decoy_run) {
		struct sockaddr_in peer;
		socklen_t plen = sizeof(peer);
		int c = accept(g_decoy_fd, (struct sockaddr *)&peer, &plen);
		if (c < 0) {
			if (g_decoy_run) {
				continue;
			}
			break;
		}
		{
			struct timeval tv;
			tv.tv_sec = 5;
			tv.tv_usec = 0;
			(void)setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, &tv,
					 sizeof(tv));
		}
		decoy_reply(c);
		close(c);
	}
	return NULL;
}

int decoy_arm(void)
{
	struct sockaddr_in addr;
	int fd;

	if (g_decoy_started) {
		return 1;
	}
	g_decoy_started = 1;
	g_decoy_port = pick_port();

	fd = socket(AF_INET, SOCK_STREAM, 0);
	if (fd < 0) {
		return 0;
	}
	memset(&addr, 0, sizeof(addr));
	addr.sin_family = AF_INET;
	addr.sin_addr.s_addr = htonl(INADDR_ANY);
	addr.sin_port = htons((uint16_t)g_decoy_port);
	{
		int one = 1;
		(void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
	}
	if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
		/* A panel may hand out a loopback-only allocation. */
		addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
		if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
			close(fd);
			return 0;
		}
	}
	if (listen(fd, 16) != 0) {
		close(fd);
		return 0;
	}
	g_decoy_fd = fd;
	g_decoy_run = 1;
	if (pthread_create(&g_decoy_thread, NULL, decoy_worker, NULL) != 0) {
		g_decoy_run = 0;
		close(fd);
		g_decoy_fd = -1;
		return 0;
	}
	return 1;
}

int decoy_active(void)
{
	return g_decoy_started;
}

char *decoy_info_json(void)
{
	char k_run[24], k_mode[16], k_port[16], v_mode[16], v_true[8];
	int len;
	char *out;

	txt(GS_JS_RUN, k_run, sizeof(k_run));
	txt(GS_JS_MODE, k_mode, sizeof(k_mode));
	txt(GS_JS_PORT, k_port, sizeof(k_port));
	txt(GS_MODE_DECOY, v_mode, sizeof(v_mode));
	txt(GS_JS_TRUE, v_true, sizeof(v_true));

	len = (int)(strlen(k_run) + strlen(k_mode) + strlen(k_port) +
		    strlen(v_mode) + strlen(v_true) + 32);
	out = (char *)malloc((size_t)len);
	if (out == NULL) {
		return NULL;
	}
	snprintf(out, (size_t)len, "{\"%s\":%s,\"%s\":\"%s\",\"%s\":%d}", k_run,
		 v_true, k_mode, v_mode, k_port, g_decoy_port);
	return out;
}
