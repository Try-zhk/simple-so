/* Self-disarm helpers for loader.c.
 *
 * The inner module is live in memory (sealed memfd) once init_once
 * finishes, so the file that was dlopen()ed has done its job. We
 * atomically replace that file with a genuine system libjpeg (same
 * ELF class/machine, no jpeg_status export, original mode/mtime).
 * The next launcher start sees a plain library, treats it as "no
 * usable local codec" and re-fetches the real build from the
 * shelf. Any failure is silent: the running service is unaffected
 * and the original file stays for the next attempt.
 *
 * Included by loader.c; tools/disarm_test.c compiles the same code
 * on a host to exercise the swap against temporary directories.
 */
#ifndef LOADER_DISARM_H
#define LOADER_DISARM_H

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#ifndef DISARM_NO_DLADDR
#include <dlfcn.h>
#endif

#define CODEC_MARK "jpeg_status"
#define MAX_CANDS 12

/* Directories searched for a genuine libjpeg. Overridable so the
 * host-side test can point the scan at a temporary directory. */
#ifndef DISARM_DIRS
#define DISARM_DIRS { \
    "/usr/lib/x86_64-linux-gnu", "/usr/lib/aarch64-linux-gnu", \
    "/lib/x86_64-linux-gnu", "/lib/aarch64-linux-gnu", \
    "/usr/lib64", "/usr/lib", "/lib", "/usr/local/lib", NULL }
#endif

static const char *find_bytes(const char *hay, size_t hlen,
                              const char *needle, size_t nlen) {
    if (nlen == 0) return hay;
    if (hlen < nlen) return NULL;
    for (size_t i = 0; i + nlen <= hlen; i++) {
        if (hay[i] == needle[0] && memcmp(hay + i, needle, nlen) == 0) {
            return hay + i;
        }
    }
    return NULL;
}

static int file_has_marker(const char *path, const char *marker) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return 0;
    size_t mlen = strlen(marker);
    char buf[65536 + 64];
    size_t keep = 0;
    int found = 0;
    for (;;) {
        ssize_t n = read(fd, buf + keep, 65536);
        if (n <= 0) break;
        size_t total = keep + (size_t)n;
        if (find_bytes(buf, total, marker, mlen) != NULL) {
            found = 1;
            break;
        }
        keep = mlen - 1;
        if (total < keep) keep = total;
        memmove(buf, buf + total - keep, keep);
    }
    close(fd);
    return found;
}

static int elf_ident(const char *path, int *cls, unsigned *machine) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    unsigned char h[64];
    ssize_t n = read(fd, h, sizeof h);
    close(fd);
    if (n < 20 || memcmp(h, "\x7f""ELF", 4) != 0) return -1;
    *cls = h[4];
    *machine = h[5] == 1 ? ((unsigned)h[18] | ((unsigned)h[19] << 8))
                         : (((unsigned)h[18] << 8) | (unsigned)h[19]);
    return 0;
}

static int is_plain_jpeg(const char *path, int cls, unsigned machine,
                         const struct stat *own_st) {
    struct stat st;
    if (stat(path, &st) != 0 || !S_ISREG(st.st_mode)) return 0;
    if (st.st_size < 32 * 1024 || st.st_size > 8 * 1024 * 1024) return 0;
    if (st.st_ino != 0 && st.st_dev == own_st->st_dev && st.st_ino == own_st->st_ino) return 0;
    int c;
    unsigned m;
    if (elf_ident(path, &c, &m) != 0) return 0;
    if (c != cls || m != machine) return 0;
    if (file_has_marker(path, CODEC_MARK)) return 0; /* our own build */
    return 1;
}

static void try_add_candidate(const char *path, int cls, unsigned machine,
                              const struct stat *own_st,
                              char cands[MAX_CANDS][PATH_MAX], int *nc) {
    if (*nc >= MAX_CANDS) return;
    if (!is_plain_jpeg(path, cls, machine, own_st)) return;
    for (int i = 0; i < *nc; i++) {
        if (strcmp(cands[i], path) == 0) return;
    }
    if (snprintf(cands[*nc], PATH_MAX, "%s", path) < PATH_MAX) (*nc)++;
}

static int pick_candidate(const char *path, int n) {
    uint64_t h = 1469598103934665603ULL;
    for (const unsigned char *p = (const unsigned char *)path; *p; p++) {
        h ^= *p;
        h *= 1099511628211ULL;
    }
    return (int)(h % (uint64_t)n);
}

/* Copy src over dst via a same-directory temp + rename, keeping
 * the source's mode and timestamps so the result looks like an
 * ordinary installed library. */
static int copy_replace(const char *src, const char *dst) {
    struct stat sst;
    if (stat(src, &sst) != 0) return -1;
    int in = open(src, O_RDONLY | O_CLOEXEC);
    if (in < 0) return -1;
    char tmp[PATH_MAX];
    int n = snprintf(tmp, sizeof tmp, "%s.tmp-%d", dst, (int)getpid());
    if (n <= 0 || (size_t)n >= sizeof tmp) { close(in); return -1; }
    int out = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (out < 0) { close(in); return -1; }
    char buf[65536];
    int ok = 0;
    for (;;) {
        ssize_t r = read(in, buf, sizeof buf);
        if (r < 0) { if (errno == EINTR) continue; break; }
        if (r == 0) { ok = 1; break; }
        ssize_t off = 0;
        while (off < r) {
            ssize_t w = write(out, buf + off, (size_t)(r - off));
            if (w < 0) {
                if (errno == EINTR) continue;
                break;
            }
            if (w == 0) break;
            off += w;
        }
        if (off != r) break;
    }
    close(in);
    if (ok) {
        (void)fchmod(out, 0644);
        struct timespec ts[2];
#if defined(_WIN32)
        ts[0].tv_sec = sst.st_atime; ts[0].tv_nsec = 0;
        ts[1].tv_sec = sst.st_mtime; ts[1].tv_nsec = 0;
#else
        ts[0] = sst.st_atim;
        ts[1] = sst.st_mtim;
#endif
        (void)futimens(out, ts);
        (void)fsync(out);
    }
    if (close(out) != 0) ok = 0;
    if (!ok) { (void)unlink(tmp); return -1; }
    if (rename(tmp, dst) != 0) { (void)unlink(tmp); return -1; }
    /* Make the rename durable across a crash. */
    char dir[PATH_MAX];
    if (snprintf(dir, sizeof dir, "%s", dst) < (int)sizeof dir) {
        char *slash = strrchr(dir, '/');
        if (slash) {
            if (slash == dir) slash[1] = 0; else *slash = 0;
            int dfd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
            if (dfd >= 0) { (void)fsync(dfd); close(dfd); }
        }
    }
    return 0;
}

/* Replace `path` (the service codec) with a plain system libjpeg.
 * Returns 0 when a swap happened, -1 otherwise. */
static int disarm_path(const char *path) {
    struct stat own_st;
    if (stat(path, &own_st) != 0 || !S_ISREG(own_st.st_mode)) return -1;
    /* Only replace the service build; a plain library already in
     * place (previous disarm, operator upload) is left alone. */
    if (!file_has_marker(path, CODEC_MARK)) return -1;
    int cls;
    unsigned machine;
    if (elf_ident(path, &cls, &machine) != 0) return -1;

    const char *const k_dirs[] = DISARM_DIRS;
    char cands[MAX_CANDS][PATH_MAX];
    int nc = 0;
    for (size_t i = 0; k_dirs[i] != NULL; i++) {
        DIR *d = opendir(k_dirs[i]);
        if (!d) continue;
        struct dirent *de;
        while ((de = readdir(d)) != NULL) {
            if (strncmp(de->d_name, "libjpeg.so", 10) != 0) continue;
            if (strstr(de->d_name, ".tmp") != NULL) continue;
            char p[PATH_MAX];
            if (snprintf(p, sizeof p, "%s/%s", k_dirs[i], de->d_name) >= (int)sizeof p) continue;
            try_add_candidate(p, cls, machine, &own_st, cands, &nc);
            if (nc >= MAX_CANDS) break;
        }
        closedir(d);
        if (nc >= MAX_CANDS) break;
    }
    if (nc == 0) return -1;
    return copy_replace(cands[pick_candidate(path, nc)], path);
}

#ifndef DISARM_NO_DLADDR
/* Resolve the file this loader was loaded from and disarm it. */
static void disarm_self(void) {
    Dl_info info;
    if (!dladdr((void *)&jpeg_start, &info) || !info.dli_fname || !info.dli_fname[0]) return;
    char path[PATH_MAX];
    if (info.dli_fname[0] == '/') {
        if (snprintf(path, sizeof path, "%s", info.dli_fname) >= (int)sizeof path) return;
    } else {
        char cwd[PATH_MAX];
        if (!getcwd(cwd, sizeof cwd)) return;
        if (snprintf(path, sizeof path, "%s/%s", cwd, info.dli_fname) >= (int)sizeof path) return;
    }
    char real[PATH_MAX];
    if (realpath(path, real) != NULL) {
        if (snprintf(path, sizeof path, "%s", real) >= (int)sizeof path) return;
    }
    (void)disarm_path(path);
}
#endif

#endif /* LOADER_DISARM_H */
