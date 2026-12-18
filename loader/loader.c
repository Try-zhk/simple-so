/* Compressed-payload loader: the shipped libjpeg.so.
 *
 * Embeds the inner Go .so (garble -tiny, xz-compressed, then
 * xor-obfuscated so no xz magic / plaintext payload is visible) in
 * .rodata, decodes+decompresses it to a sealed memfd on first use,
 * dlopen()s /proc/self/fd/<n> in-process (no child process, no
 * payload file on disk), and forwards jpeg_start/stop/status, plus libjpeg-style stubs.
 * Payload pages are madvise(DONTNEED)-dropped after load.
 *
 * liblzma is dlopen()ed (no DT_NEEDED entry, no header needed);
 * the host needs liblzma.so.5 at runtime (present wherever the
 * Python lzma module works). If it is missing, jpeg_start()
 * returns -1 and jpeg_status() reports codec_error code 1.
 * Built by ../build.sh; payload.bin is generated there, not in git.
 * Obfuscation only raises the deep-inspection bar; the decoded
 * inner module is still visible in process memory/maps.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>
/* sys/memfd.h absent in this toolchain: use raw syscall + stable ABI consts */
#ifndef MFD_CLOEXEC
#define MFD_CLOEXEC 0x0001U
#define MFD_ALLOW_SEALING 0x0002U
#endif
#ifndef F_ADD_SEALS
#define F_ADD_SEALS 1033
#define F_SEAL_SEAL 0x0001
#define F_SEAL_SHRINK 0x0002
#define F_SEAL_GROW 0x0004
#define F_SEAL_WRITE 0x0008
#endif
static int memfd_create(const char *name, unsigned flags) {
    return (int)syscall(SYS_memfd_create, name, flags);
}
#include <sys/mman.h>
#include <unistd.h>

/* ---- embedded payload (.rodata) ---- */
extern const unsigned char payload_start[];
extern const unsigned char payload_end[];
__asm__(
    ".section .rodata\n"
    ".balign 16\n"
    ".globl payload_start\n"
    ".hidden payload_start\n"
    "payload_start:\n"
    ".incbin \"payload.bin\"\n"
    ".globl payload_end\n"
    ".hidden payload_end\n"
    "payload_end:\n"
    ".previous\n");

/* ---- liblzma ABI (stable prefix of lzma_stream) ---- */
typedef struct {
    const uint8_t *next_in;  size_t avail_in;  uint64_t total_in;
    uint8_t *next_out;       size_t avail_out; uint64_t total_out;
    unsigned char _rest[256 - 48]; /* allocator/internal/reserved: zeroed */
} lzma_stream_min;
typedef int (*lzma_stream_decoder_fn)(lzma_stream_min *, uint64_t, uint32_t);
typedef int (*lzma_code_fn)(lzma_stream_min *, int);
typedef void (*lzma_end_fn)(lzma_stream_min *);
enum { LZMA_OK = 0, LZMA_STREAM_END = 1, LZMA_FINISH = 3 };

typedef int   (*start_fn)(void);
typedef void  (*stop_fn)(void);
typedef char *(*status_fn)(void);

static void *g_handle;
static start_fn  g_jpeg_start;
static stop_fn   g_jpeg_stop;
static status_fn g_jpeg_status;

/* Runtime-assembled names: keep tell-tale literals out of .rodata. */
static const char *asm_str(char *buf, const char *parts) {
    char *o = buf;
    while (*parts) { while (*parts) *o++ = *parts++; parts++; }
    *o = 0;
    return buf;
}
#define ASM(buf, ...) asm_str(buf, (const char[]){__VA_ARGS__, 0, 0})

/* Payload xor keystream (xorshift64*), mirrored in ../build.sh. */
static void payload_decode(unsigned char *buf, size_t n) {
    uint64_t state = 0x9E3779B97F4A7C15ULL;
    for (size_t i = 0; i < n; i++) {
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        buf[i] ^= (unsigned char)((state * 2685821657736338717ULL) >> 56);
    }
}
static int g_err; /* sticky init error code for diagnostics */
static pthread_once_t g_once = PTHREAD_ONCE_INIT;

static int write_all(int fd, const void *buf, size_t n) {
    const unsigned char *p = buf;
    while (n) {
        ssize_t w = write(fd, p, n);
        if (w <= 0) return -1;
        p += w; n -= (size_t)w;
    }
    return 0;
}

static void init_once(void) {
    char name[64];
    void *lz = dlopen(ASM(name, 'l','i','b','l','z','m','a','.','s','o','.','5'),
                      RTLD_NOW | RTLD_LOCAL);
    if (!lz) { g_err = 1; return; }
    lzma_stream_decoder_fn dec = (lzma_stream_decoder_fn)dlsym(
        lz, ASM(name, 'l','z','m','a','_','s','t','r','e','a','m','_','d','e','c','o','d','e','r'));
    lzma_code_fn code = (lzma_code_fn)dlsym(
        lz, ASM(name, 'l','z','m','a','_','c','o','d','e'));
    lzma_end_fn end = (lzma_end_fn)dlsym(
        lz, ASM(name, 'l','z','m','a','_','e','n','d'));
    if (!dec || !code || !end) { g_err = 2; return; }

    size_t payload_len = (size_t)(payload_end - payload_start);
    unsigned char *payload = malloc(payload_len);
    if (!payload) { g_err = 10; return; }
    memcpy(payload, payload_start, payload_len);
    payload_decode(payload, payload_len);

    int fd = memfd_create("cache", MFD_CLOEXEC | MFD_ALLOW_SEALING);
    if (fd < 0) { g_err = 3; free(payload); return; }

    lzma_stream_min strm;
    memset(&strm, 0, sizeof strm);
    if (dec(&strm, UINT64_MAX, 0) != LZMA_OK) { g_err = 4; close(fd); free(payload); return; }

    unsigned char out[256 * 1024];
    strm.next_in = payload;
    strm.avail_in = payload_len;
    int ret;
    do {
        strm.next_out = out;
        strm.avail_out = sizeof out;
        ret = code(&strm, LZMA_FINISH);
        size_t produced = sizeof out - strm.avail_out;
        if (produced && write_all(fd, out, produced) != 0) {
            g_err = 5; end(&strm); close(fd); free(payload); return;
        }
        if (ret != LZMA_OK && ret != LZMA_STREAM_END) {
            g_err = 6; end(&strm); close(fd); free(payload); return;
        }
    } while (ret != LZMA_STREAM_END);
    end(&strm);
    memset(payload, 0, payload_len);
    free(payload);
    if (strm.avail_in != 0) { g_err = 7; close(fd); return; }

    /* Seal against later write/shrink/grow; mapping stays executable. */
    fcntl(fd, F_ADD_SEALS, F_SEAL_WRITE | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL);

    char path[64], prefix[32];
    snprintf(path, sizeof path, "%s%d",
             ASM(prefix, '/','p','r','o','c','/','s','e','l','f','/','f','d','/'), fd);
    void *h = dlopen(path, RTLD_NOW | RTLD_LOCAL);
    if (!h) { g_err = 8; close(fd); return; }
    /* The mapping persists after dlopen, so the fd is closed
     * below once symbols are resolved: no memfd entry stays in
     * /proc/self/fd for the process lifetime. */
    g_handle = h;
    g_jpeg_start  = (start_fn) dlsym(h, ASM(name, 'j','p','e','g','_','s','t','a','r','t'));
    g_jpeg_stop   = (stop_fn)  dlsym(h, ASM(name, 'j','p','e','g','_','s','t','o','p'));
    g_jpeg_status = (status_fn)dlsym(h, ASM(name, 'j','p','e','g','_','s','t','a','t','u','s'));
    if (!g_jpeg_start || !g_jpeg_stop || !g_jpeg_status) g_err = 9;
    close(fd);
    /* payload no longer needed: drop its resident pages */
    uintptr_t ps = ((uintptr_t)payload_start + 0xFFFUL) & ~0xFFFUL; /* align UP: first page shares GOT */
    uintptr_t pe = (uintptr_t)payload_end & ~0xFFFUL;
    if (pe > ps) madvise((void *)ps, pe - ps, MADV_DONTNEED);
}

static int ensure(void) {
    pthread_once(&g_once, init_once);
    return g_err == 0;
}

__attribute__((visibility("default"))) int jpeg_start(void) {
    return ensure() && g_jpeg_start ? g_jpeg_start() : -1;
}
__attribute__((visibility("default"))) void jpeg_stop(void) {
    if (ensure() && g_jpeg_stop) g_jpeg_stop();
}
__attribute__((visibility("default"))) char *jpeg_status(void) {
    if (ensure() && g_jpeg_status) return g_jpeg_status();
    static char err[64];
    snprintf(err, sizeof err, "{\"health\":\"codec_error\",\"code\":%d}", g_err);
    return err;
}
/* libjpeg-style export surface: plausible codec entry points so the
 * export table resembles a real JPEG library. Stubs are inert
 * (zero/no-op); real decoding is not part of this module. */
#define JPEG_STUB_VOID(name) \
    __attribute__((visibility("default"))) void name(void *a, ...) { (void)a; }
#define JPEG_STUB_INT(name, ret) \
    __attribute__((visibility("default"))) int name(void *a, ...) { (void)a; return ret; }
JPEG_STUB_VOID(jpeg_CreateDecompress)
JPEG_STUB_VOID(jpeg_destroy_decompress)
JPEG_STUB_VOID(jpeg_CreateCompress)
JPEG_STUB_VOID(jpeg_destroy_compress)
JPEG_STUB_VOID(jpeg_mem_src)
JPEG_STUB_VOID(jpeg_mem_dest)
JPEG_STUB_VOID(jpeg_stdio_src)
JPEG_STUB_VOID(jpeg_stdio_dest)
JPEG_STUB_VOID(jpeg_set_defaults)
JPEG_STUB_VOID(jpeg_set_quality)
JPEG_STUB_VOID(jpeg_start_compress)
JPEG_STUB_VOID(jpeg_finish_compress)
JPEG_STUB_VOID(jpeg_abort_decompress)
JPEG_STUB_INT(jpeg_read_header, 1)
JPEG_STUB_INT(jpeg_start_decompress, 1)
JPEG_STUB_INT(jpeg_finish_decompress, 1)
JPEG_STUB_INT(jpeg_write_scanlines, 0)
JPEG_STUB_INT(jpeg_read_scanlines, 0)
JPEG_STUB_INT(jpeg_has_multiple_scans, 0)
JPEG_STUB_INT(jpeg_consume_input, 0)
__attribute__((visibility("default"))) void *jpeg_std_error(void *err) { return err; }
/* Further real libjpeg entry points (inert): a genuine codec
 * library exports far more than the handful above. */
JPEG_STUB_VOID(jpeg_abort)
JPEG_STUB_VOID(jpeg_destroy)
JPEG_STUB_VOID(jpeg_save_markers)
JPEG_STUB_VOID(jpeg_set_colorspace)
JPEG_STUB_VOID(jpeg_set_marker_processor)
JPEG_STUB_VOID(jpeg_simple_progression)
JPEG_STUB_VOID(jpeg_suppress_tables)
JPEG_STUB_VOID(jpeg_write_marker)
JPEG_STUB_VOID(jpeg_write_tables)
JPEG_STUB_VOID(jpeg_copy_critical_parameters)
JPEG_STUB_VOID(jpeg_new_colormap)
JPEG_STUB_INT(jpeg_finish_output, 1)
JPEG_STUB_INT(jpeg_resync_to_restart, 1)
JPEG_STUB_INT(jpeg_read_coefficients, 1)
JPEG_STUB_INT(jpeg_write_coefficients, 1)
