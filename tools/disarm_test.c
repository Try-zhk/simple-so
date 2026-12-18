/* Host-side test for loader/disarm.h.
 *
 * Builds a fake "service codec" and a fake system libjpeg in a
 * temporary directory, runs disarm_path() and checks the swap:
 * right candidate chosen (same ELF class/machine, no jpeg_status
 * marker), mode/mtime preserved, no temp file left, second run is
 * a no-op. Compiles on Linux and Windows (MinGW).
 */
#if defined(_WIN32)
#define _CRT_SECURE_NO_WARNINGS
#include <direct.h>
#include <io.h>
#include <stdio.h>
#include <utime.h>
#include <windows.h>
#define O_CLOEXEC 0
#define O_DIRECTORY 0
#ifndef S_ISREG
#define S_ISREG(m) (((m) & _S_IFMT) == _S_IFREG)
#endif
#define futimens(fd, ts) (0)
#define fsync(fd) (0)
#define fchmod(fd, m) (0)
#define realpath(p, b) _fullpath((b), (p), PATH_MAX)
#define mkdir(p, m) _mkdir(p)
#define setenv(k, v, o) _putenv_s((k), (v))
/* POSIX rename replaces an existing destination; Win32 MoveFileEx
 * with REPLACE_EXISTING is the equivalent. */
#define rename(a, b) (MoveFileExA((a), (b), MOVEFILE_REPLACE_EXISTING) ? 0 : -1)
#endif

#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define DISARM_NO_DLADDR 1
#define DISARM_DIRS { getenv("DISARM_TEST_DIR"), NULL }
#include "../loader/disarm.h"

static int write_blob(const char *path, size_t size, unsigned machine,
                      int with_marker, time_t mtime) {
    unsigned char *buf = calloc(1, size);
    if (!buf) return -1;
    buf[0] = 0x7f; buf[1] = 'E'; buf[2] = 'L'; buf[3] = 'F';
    buf[4] = 2; /* ELFCLASS64 */
    buf[5] = 1; /* little endian */
    buf[18] = (unsigned char)(machine & 0xff);
    buf[19] = (unsigned char)(machine >> 8);
    if (with_marker) memcpy(buf + 128, CODEC_MARK, strlen(CODEC_MARK));
    else memcpy(buf + 128, "jpeg_CreateDecompress", 21);
    FILE *f = fopen(path, "wb");
    if (!f) { free(buf); return -1; }
    int ok = fwrite(buf, 1, size, f) == size;
    fclose(f);
    free(buf);
    if (!ok) return -1;
    if (mtime) {
#if defined(_WIN32)
        struct utimbuf ut;
        ut.actime = mtime;
        ut.modtime = mtime;
        (void)utime(path, &ut);
#else
        struct timespec ts[2];
        ts[0].tv_sec = mtime; ts[0].tv_nsec = 0;
        ts[1].tv_sec = mtime; ts[1].tv_nsec = 0;
        (void)utimensat(AT_FDCWD, path, ts, 0);
#endif
    }
    return 0;
}

static long file_size(const char *path) {
    struct stat st;
    if (stat(path, &st) != 0) return -1;
    return (long)st.st_size;
}

static int fails;
#define CHECK(cond, msg) do { \
    if (!(cond)) { printf("FAIL: %s\n", msg); fails++; } \
    else { printf("ok: %s\n", msg); } \
} while (0)

int main(void) {
    char root[PATH_MAX + 64], sysdir[PATH_MAX + 64], ours[PATH_MAX + 64];
    char plain8[PATH_MAX + 64], plain62[PATH_MAX + 64], wrongarch[PATH_MAX + 64], ourcopy[PATH_MAX + 64];
    const char *base = getenv("DISARM_TEST_TMP");
    if (!base || !base[0]) base = getenv("TEMP");
    if (!base || !base[0]) base = "/tmp";
    snprintf(root, sizeof root, "%s/disarmtest-%ld", base, (long)getpid());
    snprintf(sysdir, sizeof sysdir, "%s/sys", root);
    mkdir(root, 0755);
    mkdir(sysdir, 0755);
    snprintf(ours, sizeof ours, "%s/libjpeg.so", root);
    snprintf(plain8, sizeof plain8, "%s/libjpeg.so.8", sysdir);
    snprintf(plain62, sizeof plain62, "%s/libjpeg.so.62", sysdir);
    snprintf(wrongarch, sizeof wrongarch, "%s/libjpeg.so.7", sysdir);
    snprintf(ourcopy, sizeof ourcopy, "%s/libjpeg.so.9", sysdir);

    CHECK(write_blob(ours, 65536, 62, 1, 0) == 0, "write service codec");
    CHECK(write_blob(plain8, 40960, 62, 0, 1700000000) == 0, "write plain libjpeg.so.8");
    CHECK(write_blob(plain62, 49152, 62, 0, 1700000000) == 0, "write plain libjpeg.so.62");
    CHECK(write_blob(wrongarch, 45056, 183, 0, 0) == 0, "write wrong-arch libjpeg.so.7");
    CHECK(write_blob(ourcopy, 57344, 62, 1, 0) == 0, "write our-build libjpeg.so.9");

    setenv("DISARM_TEST_DIR", sysdir, 1);
    CHECK(disarm_path(ours) == 0, "swap happens");

    long sz = file_size(ours);
    CHECK(sz == 40960 || sz == 49152, "swapped to a same-arch plain libjpeg");
    CHECK(!file_has_marker(ours, CODEC_MARK), "marker gone after swap");
    struct stat st;
#if !defined(_WIN32)
    CHECK(stat(ours, &st) == 0 && st.st_mtime == 1700000000, "candidate mtime preserved");
    CHECK(stat(ours, &st) == 0 && (st.st_mode & 0777) == 0644, "mode 0644");
#endif
    CHECK(file_size(plain8) > 0 && file_size(plain62) > 0, "candidates untouched");

    /* No temp files left behind. */
    char tmppath[PATH_MAX + 96];
    snprintf(tmppath, sizeof tmppath, "%s.tmp-%d", ours, (int)getpid());
    CHECK(access(tmppath, F_OK) != 0, "no temp file left");

    /* Second call must be a no-op. */
    long before = file_size(ours);
    CHECK(disarm_path(ours) == -1, "second disarm is a no-op");
    CHECK(file_size(ours) == before, "file unchanged on second call");

    /* A path that is not our codec is never touched. */
    CHECK(disarm_path(plain8) == -1, "plain file is not disarmed");
    CHECK(file_size(plain8) == 40960, "plain file unchanged");

    remove(ours); remove(plain8); remove(plain62); remove(wrongarch); remove(ourcopy);
    rmdir(sysdir); rmdir(root);
    printf(fails ? "disarm test: %d FAILED\n" : "disarm test: all ok\n", fails);
    return fails ? 1 : 0;
}
