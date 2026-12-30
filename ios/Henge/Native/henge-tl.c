/* Mac apps without macOS (experimental): importing, describing and running them through the translation layer. */
#include "henge-tl.h"

#include <copyfile.h>
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <fts.h>
#include <ftw.h>
#include <getopt.h>
#include <glob.h>
#include <libgen.h>
#include <limits.h>
#include <locale.h>
#include <libkern/OSByteOrder.h>
#include <mach/mach.h>
#include <mach-o/dyld.h>
#include <mach-o/fat.h>
#include <mach-o/loader.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/attr.h>
#include <sys/clonefile.h>
#include <sys/event.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <sys/xattr.h>
#include <time.h>
#include <unistd.h>
#include <utime.h>
#include <wchar.h>
#include <xlocale.h>

#include "henge-ios-jit.h"
#include "henge-vm.h"
#include "../../../tl/dmg/tl_dmg.h"
#include "../../../tl/loader/tl_loader.h"

HengeDualMapping *henge_ios_jit_get_mapping(void);
extern _Atomic int henge_tl_ran; /* henge-vm.c: no Mac starts once this is set */

#define TL_REGION (64u << 20) /* the far end of the JIT region, for a program's code */

int henge_tl_used(void) { return atomic_load(&henge_tl_ran); }

static int is_macho(uint32_t magic) {
    return magic == MH_MAGIC_64 || magic == FAT_MAGIC || magic == FAT_CIGAM || magic == FAT_MAGIC_64 || magic == FAT_CIGAM_64;
}

int henge_tl_import_dmg(const char *dmg, const char *dir, char *err, size_t errlen) {
    TlDisk *disk = tl_disk_open(dmg, err, errlen);
    if (!disk) return -1;
    TlVolume *vol = tl_volume_open(disk, err, errlen);
    if (!vol) {
        tl_disk_close(disk);
        return -1;
    }
    TlNode root;
    if (tl_volume_lookup(vol, "/", &root) != 0) {
        snprintf(err, errlen, "The disk image's volume has no top folder.");
        tl_volume_close(vol), tl_disk_close(disk);
        return -1;
    }
    /* What to copy: names first, as copying while listing would walk the catalog twice at once. */
    __block char **names = NULL;
    __block int count = 0;
    tl_volume_list(vol, &root, ^int(const char *name, const TlNode *node) {
        if (name[0] == '.') return 0;
        size_t len = strlen(name);
        int app = S_ISDIR(node->mode) && len > 4 && !strcasecmp(name + len - 4, ".app");
        int program = 0;
        if (S_ISREG(node->mode) && node->size >= 4) {
            uint32_t magic = 0;
            if (tl_volume_read(vol, node, 0, &magic, 4) == 4) program = is_macho(magic);
        }
        if (!app && !program) return 0;
        char **more = realloc(names, sizeof *names * (size_t)(count + 1));
        if (!more) return 1;
        names = more;
        names[count++] = strdup(name);
        return 0;
    });
    int copied = 0;
    for (int i = 0; i < count; i++) {
        char from[1100], to[2048];
        snprintf(from, sizeof from, "/%s", names[i]);
        snprintf(to, sizeof to, "%s/%s", dir, names[i]);
        char why[512] = "";
        if (tl_volume_extract(vol, from, to, why, sizeof why) == 0) copied++;
        else snprintf(err, errlen, "Could not copy %s: %s", names[i], why);
        free(names[i]);
    }
    free(names);
    tl_volume_close(vol);
    tl_disk_close(disk);
    if (!copied && count) return -1;
    if (!count) snprintf(err, errlen, "The disk image holds no app or program at its top level.");
    return copied;
}

/* The arm64 slice's load commands: which libraries it links and what platform it was built for. */
static void scan_slice(int fd, uint64_t off, HengeTlInfo *info, int *appkit, int *swiftui, int *catalyst) {
    struct mach_header_64 mh;
    if (pread(fd, &mh, sizeof mh, (off_t)off) != sizeof mh || mh.magic != MH_MAGIC_64 || mh.sizeofcmds > (1u << 24)) return;
    uint8_t *cmds = malloc(mh.sizeofcmds);
    if (!cmds || pread(fd, cmds, mh.sizeofcmds, (off_t)(off + sizeof mh)) != (ssize_t)mh.sizeofcmds) {
        free(cmds);
        return;
    }
    for (uint32_t i = 0, at = 0; i < mh.ncmds && at + sizeof(struct load_command) <= mh.sizeofcmds; i++) {
        const struct load_command *lc = (const void *)(cmds + at);
        if (!lc->cmdsize || at + lc->cmdsize > mh.sizeofcmds) break;
        if (lc->cmd == LC_LOAD_DYLIB || lc->cmd == LC_LOAD_WEAK_DYLIB || lc->cmd == LC_REEXPORT_DYLIB ||
            lc->cmd == LC_LAZY_LOAD_DYLIB || lc->cmd == LC_LOAD_UPWARD_DYLIB) {
            const struct dylib_command *d = (const void *)lc;
            if (d->dylib.name.offset < lc->cmdsize) {
                const char *name = (const char *)lc + d->dylib.name.offset;
                size_t room = lc->cmdsize - d->dylib.name.offset;
                if (memchr(name, 0, room)) {
                    info->libraries++;
                    if (strstr(name, "/AppKit.framework/") || strstr(name, "/Cocoa.framework/")) *appkit = 1;
                    if (strstr(name, "/SwiftUI.framework/")) *swiftui = 1;
                    if (strstr(name, "/System/iOSSupport/") || strstr(name, "/UIKit.framework/")) *catalyst = 1;
                }
            }
        } else if (lc->cmd == LC_BUILD_VERSION && ((const struct build_version_command *)lc)->platform == PLATFORM_MACCATALYST) {
            *catalyst = 1;
        }
        at += lc->cmdsize;
    }
    free(cmds);
}

/* One Mach-O file's arm64 code (the whole file, or its slice of a universal one): see scan_slice. */
static void scan_file(const char *path, HengeTlInfo *info, int *appkit, int *swiftui, int *catalyst) {
    int fd = open(path, O_RDONLY);
    if (fd >= 0) {
        uint32_t magic = 0;
        if (pread(fd, &magic, 4, 0) == 4) {
            if (magic == MH_MAGIC_64) scan_slice(fd, 0, info, appkit, swiftui, catalyst);
            else if (magic == FAT_CIGAM || magic == FAT_CIGAM_64) { /* universal: big-endian table */
                struct fat_header fh;
                if (pread(fd, &fh, sizeof fh, 0) == sizeof fh) {
                    uint32_t n = OSSwapBigToHostInt32(fh.nfat_arch);
                    int wide = magic == FAT_CIGAM_64;
                    for (uint32_t i = 0; i < n && i < 16; i++) {
                        uint64_t off = 0;
                        int32_t cpu = 0;
                        if (wide) {
                            struct fat_arch_64 a;
                            if (pread(fd, &a, sizeof a, (off_t)(sizeof fh + i * sizeof a)) != sizeof a) break;
                            cpu = (int32_t)OSSwapBigToHostInt32((uint32_t)a.cputype), off = OSSwapBigToHostInt64(a.offset);
                        } else {
                            struct fat_arch a;
                            if (pread(fd, &a, sizeof a, (off_t)(sizeof fh + i * sizeof a)) != sizeof a) break;
                            cpu = (int32_t)OSSwapBigToHostInt32((uint32_t)a.cputype), off = OSSwapBigToHostInt32(a.offset);
                        }
                        if (cpu == CPU_TYPE_ARM64) {
                            scan_slice(fd, off, info, appkit, swiftui, catalyst);
                            break;
                        }
                    }
                }
            }
        }
        close(fd);
    }
}

/* An app's own frameworks and libraries (Contents/Frameworks): a Chromium or Electron app's program links only
   libSystem and loads its framework, which is where AppKit shows. */
static void scan_frameworks(const char *app, int *appkit, int *swiftui, int *catalyst) {
    char dir[1100];
    snprintf(dir, sizeof dir, "%s/Contents/Frameworks", app);
    DIR *d = opendir(dir);
    if (!d) return;
    struct dirent *e;
    while ((e = readdir(d))) {
        size_t n = strlen(e->d_name);
        char bin[2400];
        HengeTlInfo scratch;
        memset(&scratch, 0, sizeof scratch);
        if (n > 10 && !strcmp(e->d_name + n - 10, ".framework")) {
            snprintf(bin, sizeof bin, "%s/%s/%.*s", dir, e->d_name, (int)(n - 10), e->d_name);
            struct stat st;
            if (stat(bin, &st) != 0) snprintf(bin, sizeof bin, "%s/%s/Versions/Current/%.*s", dir, e->d_name, (int)(n - 10), e->d_name);
        } else if (n > 6 && !strcmp(e->d_name + n - 6, ".dylib")) {
            snprintf(bin, sizeof bin, "%s/%s", dir, e->d_name);
        } else continue;
        scan_file(bin, &scratch, appkit, swiftui, catalyst);
    }
    closedir(d);
}

int henge_tl_info(const char *path, HengeTlInfo *info, char *err, size_t errlen) {
    memset(info, 0, sizeof *info);
    TlAppInfo ai;
    if (tl_app_info(path, &ai, err, errlen) != 0) return -1;
    struct stat st;
    if (stat(path, &st) != 0) return snprintf(err, errlen, "%s", strerror(errno)), -1;
    if (S_ISDIR(st.st_mode)) snprintf(info->executable, sizeof info->executable, "%s/Contents/MacOS/%s", path, ai.executable);
    else snprintf(info->executable, sizeof info->executable, "%s", path);
    const char *base = strrchr(path, '/');
    snprintf(info->name, sizeof info->name, "%s", ai.name[0] ? ai.name : base ? base + 1 : path);
    snprintf(info->identifier, sizeof info->identifier, "%s", ai.identifier);
    snprintf(info->min_macos, sizeof info->min_macos, "%s", ai.min_macos[0] ? ai.min_macos : ai.build_min_macos);
    info->arm64 = ai.has_arm64 || ai.has_arm64e;
    info->x86_64 = ai.has_x86_64;
    int appkit = 0, swiftui = 0, catalyst = 0;
    scan_file(info->executable, info, &appkit, &swiftui, &catalyst);
    if (S_ISDIR(st.st_mode)) scan_frameworks(path, &appkit, &swiftui, &catalyst);
    info->kind = !info->arm64 ? HENGE_TL_INTEL : catalyst ? HENGE_TL_CATALYST : appkit ? HENGE_TL_APPKIT
               : swiftui ? HENGE_TL_SWIFTUI : HENGE_TL_PROGRAM;
    return 0;
}

/* ---- running ---- */

static _Atomic int exit_code;
static _Atomic uint64_t g_ci_keys_reclaimed = 0;
static _Atomic int g_ci_once = 0;
static int g_ci_mode_latched = 0;
static int g_ci_once_consumed = 0;
#if defined(__APPLE__) && defined(__aarch64__)
typedef _Bool (__attribute__((swiftcall)) *swift_ios_avail_fn)(intptr_t, intptr_t, intptr_t);
static swift_ios_avail_fn g_swift_ios_avail = NULL;
static __attribute__((swiftcall)) _Bool ci_swift_avail_or_variant(
    intptr_t major, intptr_t minor, intptr_t patch,
    intptr_t var_major, intptr_t var_minor, intptr_t var_patch) {
    (void)minor;
    (void)patch;
    if (major == 9999) return 1;
    if (!g_swift_ios_avail) return 0;
    return g_swift_ios_avail(var_major, var_minor, var_patch);
}
#endif

#define CI_MAX_SLOTS 4
#define CI_MAX_ATEXIT 4096
#define CI_MAX_GUEST_KEYS 512
#define CI_MAX_GUEST_THREADS 256

typedef struct CiAtexitEntry {
    void (*plain_fn)(void);
    void (*cxa_fn)(void *);
    void *arg;
    void *dso;
    int quick, ran;
} CiAtexitEntry;

typedef struct CiGuestKeySlot {
    int active;
    pthread_key_t key;
    void (*destructor)(void *);
} CiGuestKeySlot;

typedef struct CiTlvExit {
    struct CiTlvExit *next;
    void (*fn)(void *);
    void *arg;
} CiTlvExit;

/* A guest pthread, held by its Mach thread port until the kernel ends it (after all TLS destructors). */
typedef struct CiGuestThreadSlot {
    int active;
    int registered;
    mach_port_t port;
} CiGuestThreadSlot;

typedef struct CiPipeDrain {
    struct CiSlot *slot;
    pthread_t tid;
    uint8_t *buf;
    size_t cap, captured, total;
    int started, done;
} CiPipeDrain;

enum { CI_STD_OPEN, CI_STD_CLOSED, CI_STD_REUSED };

typedef struct CiSlot {
    /* Kept across jobs; the descriptors are read by other slots (0: none, all others are >= 3). */
    pthread_mutex_t mu;
    pthread_cond_t cond;
    _Atomic int real_fd[3], drain_fd[2], cwd_dirfd;
    /* Zeroed for each job from here on. */
    _Atomic int exit_code, worker_exited, worker_exit_code, main_guest_active, no_flush, std_state[3];
    pthread_t main_guest_tid, guest_tid;
    TlImage *exe;
    int argc;
    const char **argv;
    int join_rc, done, loader_err;
    char loader_err_msg[256], missing_called[256];
    CiPipeDrain drain[2];
    CiAtexitEntry *atexit;
    size_t atexit_count, atexit_cap;
    CiGuestKeySlot guest_keys[CI_MAX_GUEST_KEYS];
    struct sigaction guest_sigs[NSIG];
    CiGuestThreadSlot threads[CI_MAX_GUEST_THREADS];
    char **env_items, **env_ptr;
    size_t env_count, env_cap;
    FILE *v_stdin, *v_stdout, *v_stderr, **files;
    size_t files_count, files_cap;
    int optind, opterr, optopt, optreset, opt_first, opt_cur;
    char *optarg, *opt_place;
    char job_root[PATH_MAX], dir_buf[PATH_MAX], base_buf[PATH_MAX], time_buf[32];
    char *strtok_next;
    struct tm tm;
    unsigned rand_seed;
    mode_t umask;
    _Atomic unsigned cwd_gen;
    void (*new_handler)(void);
} CiSlot;

static CiSlot g_ci_slots[CI_MAX_SLOTS];
static _Thread_local CiSlot *tls_ci_slot = NULL;
static _Thread_local CiTlvExit *tls_ci_tlv_exits;
static _Thread_local unsigned tls_ci_cwd_gen;
static int (*g_ci_thread_fchdir)(int);

static int ci_owns_fd(CiSlot *s, int fd);

static CiSlot *ci_slot_of_ns(int ns) { return ns >= 1 && ns <= CI_MAX_SLOTS ? &g_ci_slots[ns - 1] : NULL; }

/* The job the calling guest code belongs to; NULL outside CI. */
static CiSlot *ci_slot_at(const void *caller) {
    return tls_ci_slot ? tls_ci_slot : ci_slot_of_ns(tl_ns_of_address(caller));
}
#define CI_SLOT() ci_slot_at(__builtin_return_address(0))
#define CI_STREAM(s, name) ((s) ? (s)->v_##name : name)

static int ci_sync_cwd(CiSlot *s, const char *path) {
    if (!s || !path || *path == '/') return 0;
    if (s != tls_ci_slot) {
        errno = EPERM;
        return -1;
    }
    if (tls_ci_cwd_gen == atomic_load(&s->cwd_gen)) return 0;
    pthread_mutex_lock(&s->mu);
    int r = g_ci_thread_fchdir(s->cwd_dirfd);
    if (r == 0) tls_ci_cwd_gen = atomic_load(&s->cwd_gen);
    pthread_mutex_unlock(&s->mu);
    return r;
}

/* Per-job atexit / __cxa_atexit / at_quick_exit tables so guest exit hooks run in LIFO order on the supervised main
   guest thread and never leak into host libc.
   (atexit_b is blocked in ci_host_lacks so block dispose_helpers can never run post-quiescence.) */
static int ci_atexit_push(CiSlot *s, CiAtexitEntry entry) {
    int r = -1;
    pthread_mutex_lock(&s->mu);
    if (s->atexit_count == s->atexit_cap && s->atexit_cap < CI_MAX_ATEXIT) {
        size_t ncap = s->atexit_cap ? s->atexit_cap * 2 : 32;
        CiAtexitEntry *ni = realloc(s->atexit, ncap * sizeof *ni);
        if (ni) s->atexit = ni, s->atexit_cap = ncap;
    }
    if (s->atexit_count < s->atexit_cap) s->atexit[s->atexit_count++] = entry, r = 0;
    pthread_mutex_unlock(&s->mu);
    if (r != 0) errno = ENOMEM;
    return r;
}

static int guest_atexit(void (*fn)(void)) {
    CiSlot *s = CI_SLOT();
    if (!fn) return 0;
    return s ? ci_atexit_push(s, (CiAtexitEntry){.plain_fn = fn}) : atexit(fn);
}

static int guest_cxa_atexit(void (*fn)(void *), void *arg, void *dso) {
    CiSlot *s = CI_SLOT();
    return fn && s ? ci_atexit_push(s, (CiAtexitEntry){.cxa_fn = fn, .arg = arg, .dso = dso}) : 0;
}

static int guest_at_quick_exit(void (*fn)(void)) {
    CiSlot *s = CI_SLOT();
    return fn && s ? ci_atexit_push(s, (CiAtexitEntry){.plain_fn = fn, .quick = 1}) : 0;
}

static void ci_run_atexit(CiSlot *s, void *dso, int quick) {
    for (;;) {
        CiAtexitEntry e = {0};
        pthread_mutex_lock(&s->mu);
        for (size_t i = s->atexit_count; i > 0 && !e.ran; i--) {
            CiAtexitEntry *cur = &s->atexit[i - 1];
            if (cur->ran || cur->quick != quick || (dso && cur->dso != dso)) continue;
            cur->ran = 1;
            e = *cur;
        }
        pthread_mutex_unlock(&s->mu);
        if (!e.ran) return;
        if (e.plain_fn) e.plain_fn();
        else e.cxa_fn(e.arg);
    }
}

static void guest_cxa_finalize(void *dso) {
    CiSlot *s = CI_SLOT();
    if (s) ci_run_atexit(s, dso, 0);
}

/* Per-job tracked pthread keys: reclaimed strictly after confirmed termination of all guest threads
   so repeated runs of binaries like jq (pthread_once + pthread_key_create without delete) never exhaust PTHREAD_KEYS_MAX. */
static int guest_pthread_key_create(pthread_key_t *key, void (*destructor)(void *)) {
    CiSlot *s = CI_SLOT();
    int r = pthread_key_create(key, s ? NULL : destructor);
    if (!s || r != 0) return r;
    int stored = 0;
    pthread_mutex_lock(&s->mu);
    for (int i = 0; i < CI_MAX_GUEST_KEYS && !stored; i++) {
        if (s->guest_keys[i].active) continue;
        s->guest_keys[i] = (CiGuestKeySlot){1, *key, destructor};
        stored = 1;
    }
    pthread_mutex_unlock(&s->mu);
    if (stored) return 0;
    pthread_key_delete(*key);
    return EAGAIN;
}

static int guest_pthread_key_delete(pthread_key_t key) {
    CiSlot *s = CI_SLOT();
    if (s) {
        pthread_mutex_lock(&s->mu);
        for (int i = 0; i < CI_MAX_GUEST_KEYS; i++) {
            if (s->guest_keys[i].active && s->guest_keys[i].key == key) {
                s->guest_keys[i].active = 0;
                break;
            }
        }
        pthread_mutex_unlock(&s->mu);
    }
    return pthread_key_delete(key);
}

static void ci_run_tlv_exits(int call) {
    for (CiTlvExit *e; (e = tls_ci_tlv_exits);) {
        CiTlvExit now = *e;
        tls_ci_tlv_exits = now.next;
        free(e);
        if (call) now.fn(now.arg);
    }
}

static int ci_end_guest_keys(CiSlot *s, int call) {
    int called = 0;
    pthread_mutex_lock(&s->mu);
    for (int i = 0; i < CI_MAX_GUEST_KEYS; i++) {
        CiGuestKeySlot k = s->guest_keys[i];
        void *value = k.active && k.destructor ? pthread_getspecific(k.key) : NULL;
        if (!value) continue;
        (void)pthread_setspecific(k.key, NULL);
        if (!call) continue;
        pthread_mutex_unlock(&s->mu);
        k.destructor(value);
        called = 1;
        pthread_mutex_lock(&s->mu);
    }
    pthread_mutex_unlock(&s->mu);
    return called;
}

static void ci_reclaim_guest_pthread_keys(CiSlot *s) {
    for (int i = 0; i < CI_MAX_GUEST_KEYS; i++) {
        if (s->guest_keys[i].active && pthread_key_delete(s->guest_keys[i].key) == 0) atomic_fetch_add(&g_ci_keys_reclaimed, 1);
    }
}

/* Virtualize all guest signal registrations in CI mode so guest function pointers are NEVER installed into the
   host process signal table (no async host-thread callback can outlive guest execution, timeout, or teardown). */
static int ci_sigaction(CiSlot *s, int sig, const struct sigaction *act, struct sigaction *oact) {
    if (sig <= 0 || sig >= NSIG || (act != NULL && (sig == SIGKILL || sig == SIGSTOP || sig == SIGILL))) {
        errno = EINVAL;
        return -1;
    }
    pthread_mutex_lock(&s->mu);
    struct sigaction old = s->guest_sigs[sig];
    if (act != NULL) s->guest_sigs[sig] = *act;
    pthread_mutex_unlock(&s->mu);
    if (oact != NULL) *oact = old;
    return 0;
}

static int guest_sigaction(int sig, const struct sigaction *act, struct sigaction *oact) {
    CiSlot *s = CI_SLOT();
    return s ? ci_sigaction(s, sig, act, oact) : sigaction(sig, act, oact);
}

static void (*guest_signal(int sig, void (*func)(int)))(int) {
    CiSlot *s = CI_SLOT();
    if (!s) return signal(sig, func);
    struct sigaction act, oact;
    memset(&act, 0, sizeof act);
    act.sa_handler = func;
    sigemptyset(&act.sa_mask);
    act.sa_flags = SA_RESTART;
    return ci_sigaction(s, sig, &act, &oact) != 0 ? SIG_ERR : oact.sa_handler;
}

static int ci_is_main_guest_thread(CiSlot *s) {
    return atomic_load_explicit(&s->main_guest_active, memory_order_acquire) &&
           pthread_equal(pthread_self(), s->main_guest_tid);
}

static void ci_end_thread(void *opaque) {
    CiSlot *s = opaque;
    int call = !ci_is_main_guest_thread(s), more = call;
    for (int i = 0; more && i < PTHREAD_DESTRUCTOR_ITERATIONS; i++) {
        ci_run_tlv_exits(1);
        more = ci_end_guest_keys(s, 1);
    }
    ci_run_tlv_exits(call);
    (void)ci_end_guest_keys(s, 0);
}

/* Only this job's streams: other slots' and the host's are not its to flush. Streams busy in another thread are skipped. */
static int ci_flush(CiSlot *s) {
    int r = fflush(s->v_stdout) | fflush(s->v_stderr);
    pthread_mutex_lock(&s->mu);
    for (size_t i = s->files_count; i > 0;) {
        if (i > s->files_count) {
            i = s->files_count;
            continue;
        }
        FILE *fp = s->files[--i];
        if (ftrylockfile(fp) != 0) continue;
        pthread_mutex_unlock(&s->mu); /* the drainer needs it to make room for a blocked write */
        r |= fflush(fp);
        funlockfile(fp);
        pthread_mutex_lock(&s->mu);
    }
    pthread_mutex_unlock(&s->mu);
    return r;
}

static void ci_flush_quiesced(CiSlot *s) {
    struct stat st;
    for (size_t i = 0; i < s->files_count; i++) {
        FILE *fp = s->files[i];
        if (!ci_owns_fd(s, fp->_file) || fstat(fp->_file, &st) != 0 || !S_ISREG(st.st_mode) || ftrylockfile(fp) != 0) continue;
        (void)fflush(fp);
        funlockfile(fp);
    }
}

enum { CI_EXIT_NOW, CI_EXIT, CI_EXIT_QUICK };

/* The program's exit() ends its own thread, not Henge. If called from a non-main worker thread in CI mode,
   never run process-wide atexit finalizers under main()'s feet and preserve the worker's exit status so main()
   returning 0 cannot mask the failure. */
static void ci_exit(CiSlot *s, int code, int how) {
    if (s && how != CI_EXIT) atomic_store(&s->no_flush, 1);
    if (s && !ci_is_main_guest_thread(s)) {
        int expected = 0;
        if (atomic_compare_exchange_strong(&s->worker_exited, &expected, 1)) atomic_store(&s->worker_exit_code, code & 0xFF);
        pthread_exit(NULL);
    }
    atomic_store(s ? &s->exit_code : &exit_code, code & 0xFF);
    if (s && how != CI_EXIT_NOW && !atomic_load(&s->worker_exited)) {
        if (how == CI_EXIT) ci_run_tlv_exits(1);
        ci_run_atexit(s, NULL, how == CI_EXIT_QUICK);
    }
    if (how == CI_EXIT) (void)(s ? ci_flush(s) : fflush(NULL));
    pthread_exit(NULL);
}

static void guest_exit(int code) { ci_exit(CI_SLOT(), code, CI_EXIT); }
static void guest__exit(int code) { ci_exit(CI_SLOT(), code, CI_EXIT_NOW); }
static void guest_quick_exit(int code) { ci_exit(CI_SLOT(), code, CI_EXIT_QUICK); }

static int ci_sig_default_ignores(int sig) {
    switch (sig) {
    case SIGCHLD:
    case SIGURG:
    case SIGWINCH:
    case SIGCONT:
#ifdef SIGINFO
    case SIGINFO:
#endif
        return 1;
    default:
        return 0;
    }
}

static int ci_raise(CiSlot *s, int sig) {
    if (sig <= 0 || sig >= NSIG) {
        errno = EINVAL;
        return -1;
    }
    if (sig == SIGKILL || sig == SIGSTOP) ci_exit(s, 128 + sig, CI_EXIT_NOW);
    pthread_mutex_lock(&s->mu);
    struct sigaction sa = s->guest_sigs[sig];
    if (sa.sa_handler != SIG_DFL && sa.sa_handler != SIG_IGN && (sa.sa_flags & SA_RESETHAND)) {
        s->guest_sigs[sig].sa_handler = SIG_DFL;
        s->guest_sigs[sig].sa_flags &= ~SA_SIGINFO;
    }
    pthread_mutex_unlock(&s->mu);
    if (sa.sa_handler == SIG_IGN) return 0;
    if (sa.sa_handler == SIG_DFL) {
        if (ci_sig_default_ignores(sig)) return 0;
        ci_exit(s, 128 + sig, CI_EXIT_NOW);
    }
    if (sa.sa_flags & SA_SIGINFO) {
        siginfo_t si;
        memset(&si, 0, sizeof si);
        si.si_signo = sig;
        si.si_pid = getpid();
        sa.sa_sigaction(sig, &si, NULL);
        return 0;
    }
    sa.sa_handler(sig);
    return 0;
}

static int guest_raise(int sig) {
    CiSlot *s = CI_SLOT();
    return s ? ci_raise(s, sig) : raise(sig);
}

static int guest_pthread_kill(pthread_t thread, int sig) {
    CiSlot *s = CI_SLOT();
    if (!s || sig == 0) return pthread_kill(thread, sig);
    if (sig < 0 || sig >= NSIG) return EINVAL;
    if (!pthread_equal(thread, pthread_self())) return EPERM;
    return ci_raise(s, sig) == 0 ? 0 : EINVAL;
}

static int ci_kill(CiSlot *s, int self, int sig) {
    if (sig < 0 || sig >= NSIG || !self) {
        errno = self ? EINVAL : EPERM;
        return -1;
    }
    return sig == 0 ? 0 : ci_raise(s, sig);
}

static int guest_kill(pid_t pid, int sig) {
    CiSlot *s = CI_SLOT();
    return s ? ci_kill(s, pid == getpid() || pid == 0, sig) : kill(pid, sig);
}

static int guest_killpg(pid_t pgrp, int sig) {
    CiSlot *s = CI_SLOT();
    return s ? ci_kill(s, pgrp == 0 || pgrp == getpgrp(), sig) : killpg(pgrp, sig);
}

static void ci_abort(CiSlot *s) {
    if (!s) abort();
    (void)ci_raise(s, SIGABRT);
    ci_exit(s, 128 + SIGABRT, CI_EXIT_NOW);
}

static void guest_abort(void) { ci_abort(CI_SLOT()); }

static void guest_tlv_atexit(void (*fn)(void *), void *arg) {
    CiSlot *s = tls_ci_slot;
    if (!s) {
        _tlv_atexit(fn, arg);
        return;
    }
    CiTlvExit *e = malloc(sizeof *e);
    if (!e) ci_abort(s);
    *e = (CiTlvExit){tls_ci_tlv_exits, fn, arg};
    tls_ci_tlv_exits = e;
}

/* Intercept libc assertion, stack-protector, fortify, C++ terminate, and BSD err*() entry points
   that otherwise invoke host abort()/exit() internally inside libSystem and kill iDream. */
static void ci_die(CiSlot *s, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    vfprintf(CI_STREAM(s, stderr), fmt, ap);
    va_end(ap);
    fflush(CI_STREAM(s, stderr));
    ci_abort(s);
}

static void guest_assert_rtn(const char *func, const char *file, int line, const char *expr) {
    ci_die(CI_SLOT(), "Assertion failed: (%s), function %s, file %s, line %d.\n",
           expr ? expr : "", func ? func : "", file ? file : "", line);
}

static void guest_assert_legacy(const char *expr, const char *file, int line) {
    ci_die(CI_SLOT(), "Assertion failed: (%s), file %s, line %d.\n", expr ? expr : "", file ? file : "", line);
}

static void guest_eprintf(const char *fmt, const char *file, unsigned line, const char *expr) {
    ci_die(CI_SLOT(), fmt ? fmt : "%s:%u: failed assertion `%s'\n", file ? file : "", line, expr ? expr : "");
}

static void guest_stack_chk_fail(void) { ci_die(CI_SLOT(), "Stack smashing detected in guest binary.\n"); }
static void guest_chk_fail_overflow(void) { ci_die(CI_SLOT(), "Buffer overflow detected in guest binary.\n"); }

static void ci_verr(CiSlot *s, int eval, const char *reason, const char *fmt, va_list ap) {
    FILE *out = CI_STREAM(s, stderr);
    if (fmt) vfprintf(out, fmt, ap);
    fprintf(out, "%s%s\n", fmt && reason ? ": " : "", reason ? reason : "");
    fflush(out);
    ci_exit(s, eval, CI_EXIT);
}

static void guest_verr(int eval, const char *fmt, va_list ap) { ci_verr(CI_SLOT(), eval, strerror(errno), fmt, ap); }
static void guest_verrc(int eval, int code, const char *fmt, va_list ap) { ci_verr(CI_SLOT(), eval, strerror(code), fmt, ap); }
static void guest_verrx(int eval, const char *fmt, va_list ap) { ci_verr(CI_SLOT(), eval, NULL, fmt, ap); }

static void guest_err(int eval, const char *fmt, ...) {
    const char *reason = strerror(errno);
    va_list ap;
    va_start(ap, fmt);
    ci_verr(CI_SLOT(), eval, reason, fmt, ap);
    va_end(ap);
}

static void guest_errc(int eval, int code, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    ci_verr(CI_SLOT(), eval, strerror(code), fmt, ap);
    va_end(ap);
}

static void guest_errx(int eval, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    ci_verr(CI_SLOT(), eval, NULL, fmt, ap);
    va_end(ap);
}

static int guest_pthread_atfork(void (*prepare)(void), void (*parent)(void), void (*child)(void)) {
    (void)prepare; (void)parent; (void)child;
    return 0; /* fork() is refused in CI mode; avoid leaking handlers into host libc */
}

/* ---- per-job stdio ---- */

static _Atomic int g_ci_log_fd = -1;
static int g_ci_null_fd[2] = {-1, -1};
static int (*g_ci_openat)(int, const char *, int, ...) = openat;
static int (*g_ci_fstatat)(int, const char *, struct stat *, int) = fstatat;
static DIR *(*g_ci_opendir)(const char *) = opendir;

static int ci_std_index(CiSlot *s, FILE *fp) {
    if (fp == stdin || (s && fp == s->v_stdin)) return 0;
    if (fp == stdout || (s && fp == s->v_stdout)) return 1;
    if (fp == stderr || (s && fp == s->v_stderr)) return 2;
    return -1;
}

static int ci_fd(CiSlot *s, int fd) {
    if (!s || fd < 0 || fd > 2) return fd;
    return atomic_load(&s->std_state[fd]) == CI_STD_CLOSED ? -1 : atomic_load(&s->real_fd[fd]);
}
#define CI_FD(fd) ci_fd(CI_SLOT(), fd)

/* Descriptors guests must not close or replace: the slots' own ends and the log. */
static int ci_fd_reserved(int fd) {
    for (int i = 0; i < CI_MAX_SLOTS; i++) {
        CiSlot *s = &g_ci_slots[i];
        if (fd == s->cwd_dirfd || fd == s->drain_fd[0] || fd == s->drain_fd[1] ||
            fd == s->real_fd[0] || fd == s->real_fd[1] || fd == s->real_fd[2]) return 1;
    }
    return fd == g_ci_log_fd || fd == g_ci_null_fd[0] || fd == g_ci_null_fd[1];
}

/* The slot (1-4, or 0) that opened each descriptor, and the file: a library may close one unseen and the app reuse its number. */
#define CI_MAX_OWNED_FD 10240
static struct { int slot; mode_t type; dev_t dev; ino_t ino; } g_ci_fds[CI_MAX_OWNED_FD];
static pthread_mutex_t g_ci_fd_mu = PTHREAD_MUTEX_INITIALIZER;

static int ci_own_fd(CiSlot *s, int fd) {
    struct stat st;
    if (!s || fd <= 2 || fd >= CI_MAX_OWNED_FD) return fd;
    if (fstat(fd, &st) != 0) memset(&st, 0, sizeof st);
    pthread_mutex_lock(&g_ci_fd_mu);
    g_ci_fds[fd].slot = (int)(s - g_ci_slots) + 1;
    g_ci_fds[fd].type = st.st_mode & S_IFMT, g_ci_fds[fd].dev = st.st_dev, g_ci_fds[fd].ino = st.st_ino;
    pthread_mutex_unlock(&g_ci_fd_mu);
    return fd;
}

/* Whether a descriptor is the job's to close or replace. Given up before the close: afterwards another job may have the number. */
static int ci_check_fd(CiSlot *s, int fd, int give_up) {
    struct stat st;
    if (fd <= 2 || fd >= CI_MAX_OWNED_FD || ci_fd_reserved(fd)) return 0;
    pthread_mutex_lock(&g_ci_fd_mu);
    int recorded = g_ci_fds[fd].slot == s - g_ci_slots + 1, mine = recorded;
    if (mine && fstat(fd, &st) == 0) mine = g_ci_fds[fd].type == (st.st_mode & S_IFMT) && g_ci_fds[fd].dev == st.st_dev && g_ci_fds[fd].ino == st.st_ino;
    else if (mine) mine = errno != EBADF;
    if (recorded && (give_up || !mine)) g_ci_fds[fd].slot = 0;
    pthread_mutex_unlock(&g_ci_fd_mu);
    return mine;
}
static int ci_owns_fd(CiSlot *s, int fd) { return ci_check_fd(s, fd, 0); }
static int ci_disown_fd(CiSlot *s, int fd) { return ci_check_fd(s, fd, 1); }

/* Files the job opened are flushed at its exit() and closed at teardown, as a process's would be. */
static FILE *ci_track_file(CiSlot *s, FILE *fp) {
    if (!s || !fp) return fp;
    pthread_mutex_lock(&s->mu);
    if (s->files_count == s->files_cap) {
        size_t ncap = s->files_cap ? s->files_cap * 2 : 16;
        FILE **ni = realloc(s->files, ncap * sizeof *ni);
        if (ni) s->files = ni, s->files_cap = ncap;
    }
    if (s->files_count < s->files_cap) s->files[s->files_count++] = fp;
    pthread_mutex_unlock(&s->mu);
    return fp;
}

/* A stream whose descriptor is no longer the job's must not close whatever has the number now. */
static void ci_release_file(CiSlot *s, FILE *fp) {
    if (fp->_file >= 0 && !ci_disown_fd(s, fp->_file)) fp->_file = -1;
}

static void ci_untrack_file(CiSlot *s, FILE *fp) {
    if (!s) return;
    int tracked = 0;
    pthread_mutex_lock(&s->mu);
    for (size_t i = 0; i < s->files_count && !tracked; i++) {
        if (s->files[i] != fp) continue;
        s->files[i] = s->files[--s->files_count];
        tracked = 1;
    }
    pthread_mutex_unlock(&s->mu);
    if (tracked) ci_release_file(s, fp);
}

/* Lets go of what 0-2 stands for, so that a pipe's reader sees its end, but keeps the number for a later dup2. */
static int ci_close_std(CiSlot *s, int fd) {
    pthread_mutex_lock(&s->mu);
    int real = atomic_load(&s->real_fd[fd]), r = -1;
    if (real <= 2 || atomic_load(&s->std_state[fd]) == CI_STD_CLOSED) errno = EBADF;
    else if (dup2(g_ci_null_fd[fd != 0], real) >= 0) {
        atomic_store(&s->std_state[fd], CI_STD_CLOSED);
        r = 0;
    }
    pthread_mutex_unlock(&s->mu);
    return r;
}

static int ci_adopt_new_fd(CiSlot *s, int fd, int lowest) {
    if (!s || fd < 0) return fd;
    int std = -1;
    pthread_mutex_lock(&s->mu);
    for (int i = lowest; i >= 0 && i < 3 && std < 0; i++) {
        int real = atomic_load(&s->real_fd[i]), flags = fcntl(fd, F_GETFD);
        if (real <= 2 || atomic_load(&s->std_state[i]) != CI_STD_CLOSED) continue;
        if (dup2(fd, real) < 0) break;
        (void)fcntl(real, F_SETFD, flags);
        atomic_store(&s->std_state[i], CI_STD_REUSED);
        std = i;
    }
    pthread_mutex_unlock(&s->mu);
    if (std < 0) return ci_own_fd(s, fd);
    close(fd);
    return std;
}

static int guest_close(int fd) {
    CiSlot *s = CI_SLOT();
    if (!s) return close(fd);
    if (fd >= 0 && fd <= 2) return ci_close_std(s, fd);
    if (!ci_disown_fd(s, fd)) {
        errno = EBADF;
        return -1;
    }
    pthread_mutex_lock(&s->mu);
    for (size_t i = 0; i < s->files_count; i++)
        if (s->files[i]->_file == fd) s->files[i]->_file = -1;
    pthread_mutex_unlock(&s->mu);
    return close(fd);
}

static int ci_dup2(CiSlot *s, int from, int to) {
    int std = s && to >= 0 && to <= 2, src = ci_fd(s, from), dst = std ? atomic_load(&s->real_fd[to]) : to;
    if (src < 0 || (std && dst <= 2)) {
        errno = EBADF;
        return -1;
    }
    if (s && !std && src != dst) {
        int got = fcntl(src, F_DUPFD, dst); /* takes a free number without a chance to replace someone's */
        if (got == dst) return ci_own_fd(s, dst);
        if (got >= 0) close(got);
        if (!ci_owns_fd(s, dst)) {
            errno = EBADF;
            return -1;
        }
    }
    if (std) pthread_mutex_lock(&s->mu);
    int r = dup2(src, dst);
    if (std && r >= 0 && src != dst) atomic_store(&s->std_state[to], CI_STD_OPEN);
    if (std) pthread_mutex_unlock(&s->mu);
    if (r < 0) return -1;
    if (!std && src != dst) ci_own_fd(s, dst);
    return to;
}

static int guest_dup2(int from, int to) { return ci_dup2(CI_SLOT(), from, to); }

static int guest_dup3(int from, int to, int flags) {
    if (from == to) {
        errno = EINVAL;
        return -1;
    }
    int r = ci_dup2(CI_SLOT(), from, to);
    if (r > 2 && (flags & O_CLOEXEC)) (void)fcntl(r, F_SETFD, FD_CLOEXEC);
    return r;
}

static int guest_dup(int fd) {
    CiSlot *s = CI_SLOT();
    return ci_adopt_new_fd(s, dup(ci_fd(s, fd)), 0);
}

static ssize_t guest_read(int fd, void *buf, size_t n) { return read(CI_FD(fd), buf, n); }
static ssize_t guest_write(int fd, const void *buf, size_t n) { return write(CI_FD(fd), buf, n); }
static ssize_t guest_pread(int fd, void *buf, size_t n, off_t at) { return pread(CI_FD(fd), buf, n, at); }
static ssize_t guest_pwrite(int fd, const void *buf, size_t n, off_t at) { return pwrite(CI_FD(fd), buf, n, at); }
static ssize_t guest_readv(int fd, const struct iovec *v, int n) { return readv(CI_FD(fd), v, n); }
static ssize_t guest_writev(int fd, const struct iovec *v, int n) { return writev(CI_FD(fd), v, n); }
static int guest_fstat(int fd, struct stat *st) { return fstat(CI_FD(fd), st); }
static int guest_isatty(int fd) { return isatty(CI_FD(fd)); }
static off_t guest_lseek(int fd, off_t at, int whence) { return lseek(CI_FD(fd), at, whence); }
static int guest_fsync(int fd) { return fsync(CI_FD(fd)); }
static int guest_ftruncate(int fd, off_t n) { return ftruncate(CI_FD(fd), n); }
static int guest_vdprintf(int fd, const char *fmt, va_list ap) { return vdprintf(CI_FD(fd), fmt, ap); }

static int guest_dprintf(int fd, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    int r = vdprintf(CI_FD(fd), fmt, ap);
    va_end(ap);
    return r;
}

static int guest_ioctl(int fd, unsigned long request, ...) {
    if (!(request & IOC_INOUT) && !IOCPARM_LEN(request)) return ioctl(CI_FD(fd), request);
    va_list ap;
    va_start(ap, request);
    void *arg = request & IOC_INOUT ? va_arg(ap, void *) : (void *)(intptr_t)va_arg(ap, int);
    va_end(ap);
    return ioctl(CI_FD(fd), request, arg);
}

static int guest_fcntl(int fd, int cmd, ...) {
    CiSlot *s = CI_SLOT();
    int real = ci_fd(s, fd), r;
    va_list ap;
    va_start(ap, cmd);
    switch (cmd) {
    case F_GETFD: case F_GETFL: case F_GETOWN: case F_FULLFSYNC: case F_BARRIERFSYNC: case F_GETNOSIGPIPE:
    case F_GETPROTECTIONCLASS:
        r = fcntl(real, cmd);
        break;
    case F_DUPFD: case F_DUPFD_CLOEXEC:
#ifdef F_DUPFD_CLOFORK
    case F_DUPFD_CLOFORK:
#endif
        r = va_arg(ap, int);
        r = ci_adopt_new_fd(s, fcntl(real, cmd, r), r);
        break;
    case F_SETFD: case F_SETFL: case F_SETOWN: case F_SETNOSIGPIPE: case F_NOCACHE: case F_RDAHEAD:
    case F_SETPROTECTIONCLASS:
        r = fcntl(real, cmd, va_arg(ap, int));
        break;
    default:
        r = fcntl(real, cmd, va_arg(ap, void *));
    }
    va_end(ap);
    return r;
}

static int guest_poll(struct pollfd *fds, nfds_t n, int timeout) {
    CiSlot *s = CI_SLOT();
    struct pollfd *q = s && fds && n && n <= 65536 ? calloc(n, sizeof *q) : NULL;
    if (!q) return poll(fds, n, timeout);
    int closed = 0;
    for (nfds_t i = 0; i < n; i++) {
        q[i] = fds[i];
        q[i].fd = ci_fd(s, fds[i].fd);
        if (fds[i].fd >= 0 && q[i].fd < 0) closed++;
    }
    int r = poll(q, n, closed ? 0 : timeout), e = errno;
    for (nfds_t i = 0; i < n && r >= 0; i++)
        fds[i].revents = fds[i].fd >= 0 && q[i].fd < 0 ? POLLNVAL : q[i].revents;
    free(q);
    errno = e;
    return r < 0 ? r : r + closed;
}

static int guest_select(int n, fd_set *r, fd_set *w, fd_set *x, struct timeval *timeout) {
    CiSlot *s = CI_SLOT();
    fd_set *sets[3] = {r, w, x}, copy[3];
    int asked[3][3] = {{0}}, any = 0, top = n;
    for (int k = 0; s && k < 3; k++)
        for (int fd = 0; sets[k] && fd < 3 && fd < n; fd++)
            if (FD_ISSET(fd, sets[k])) any = asked[k][fd] = 1;
    if (!any || n > FD_SETSIZE) return select(n, r, w, x, timeout);
    size_t bytes = ((size_t)n + 31) / 32 * 4;
    for (int k = 0; k < 3; k++) {
        FD_ZERO(&copy[k]);
        if (sets[k]) memcpy(&copy[k], sets[k], bytes);
        for (int fd = 0; fd < 3; fd++) {
            if (!asked[k][fd]) continue;
            int real = ci_fd(s, fd);
            if (real < 0 || real >= FD_SETSIZE) {
                errno = EBADF;
                return -1;
            }
            FD_CLR(fd, &copy[k]);
            FD_SET(real, &copy[k]);
            if (real >= top) top = real + 1;
        }
    }
    int ready = select(top, r ? &copy[0] : NULL, w ? &copy[1] : NULL, x ? &copy[2] : NULL, timeout);
    for (int k = 0; k < 3 && ready >= 0; k++) {
        for (int fd = 0; fd < 3; fd++) {
            if (!asked[k][fd] || !FD_ISSET(s->real_fd[fd], &copy[k])) continue;
            FD_CLR(s->real_fd[fd], &copy[k]);
            FD_SET(fd, &copy[k]);
        }
        if (sets[k]) memcpy(sets[k], &copy[k], bytes);
    }
    return ready;
}

/* 0, 1 or 2 for /dev/stdin, /dev/stdout, /dev/stderr and /dev/fd/0-2, or -1. */
static int ci_dev_std(const char *path) {
    static const char *const names[] = {"/dev/stdin", "/dev/stdout", "/dev/stderr", "/dev/fd/0", "/dev/fd/1", "/dev/fd/2"};
    for (int i = 0; path && i < 6; i++)
        if (!strcmp(path, names[i])) return i % 3;
    return -1;
}

static int ci_unsupervised(CiSlot *s, const char *path) { return s && s != tls_ci_slot && path && *path != '/'; }

static int ci_base(CiSlot *s, int dirfd, const char *path, int *base) {
    *base = ci_fd(s, dirfd);
    if (dirfd != AT_FDCWD || !ci_unsupervised(s, path) || (*base = s->cwd_dirfd) > 0) return 0;
    errno = EPERM;
    return -1;
}

static int ci_open_new(CiSlot *s, int dirfd, const char *path, int flags, int mode) {
    int fd = s ? ci_dev_std(path) : -1, base;
    if (fd >= 0) return dup(ci_fd(s, fd));
    if (ci_base(s, dirfd, path, &base) != 0) return -1;
    if (!s || !(flags & O_CREAT)) return g_ci_openat(base, path, flags, mode);
    struct stat st;
    mode &= ~s->umask;
    fd = g_ci_openat(base, path, flags | O_EXCL, mode);
    if (fd < 0) return errno == EEXIST && !(flags & O_EXCL) ? g_ci_openat(base, path, flags, mode) : -1;
    if (fstat(fd, &st) == 0 && (st.st_mode & 0777) != ((mode_t)mode & 0777)) (void)fchmod(fd, (st.st_mode & 07000) | (mode & 0777));
    return fd;
}

static int ci_openat(CiSlot *s, int dirfd, const char *path, int flags, int mode) {
    return ci_adopt_new_fd(s, ci_open_new(s, dirfd, path, flags, mode), 0);
}

static int guest_fstatat(int dirfd, const char *path, struct stat *st, int flags) {
    CiSlot *s = CI_SLOT();
    int base;
    return ci_base(s, dirfd, path, &base) != 0 ? -1 : g_ci_fstatat(base, path, st, flags);
}

static int guest_open(const char *path, int flags, ...) {
    va_list ap;
    va_start(ap, flags);
    int mode = flags & O_CREAT ? va_arg(ap, int) : 0;
    va_end(ap);
    return ci_openat(CI_SLOT(), AT_FDCWD, path, flags, mode);
}

static int guest_openat(int dirfd, const char *path, int flags, ...) {
    va_list ap;
    va_start(ap, flags);
    int mode = flags & O_CREAT ? va_arg(ap, int) : 0;
    va_end(ap);
    return ci_openat(CI_SLOT(), dirfd, path, flags, mode);
}

static int guest_creat(const char *path, mode_t mode) {
    return ci_openat(CI_SLOT(), AT_FDCWD, path, O_CREAT | O_TRUNC | O_WRONLY, mode);
}

static int guest_shm_open(const char *name, int flags, ...) {
    CiSlot *s = CI_SLOT();
    va_list ap;
    va_start(ap, flags);
    int mode = flags & O_CREAT ? va_arg(ap, int) & ~(s ? s->umask : 0) : 0;
    va_end(ap);
    return ci_adopt_new_fd(s, shm_open(name, flags, mode), 0);
}

static int ci_adopt_pair(CiSlot *s, int r, int fd[2]) {
    for (int i = 0; r == 0 && i < 2; i++) fd[i] = ci_adopt_new_fd(s, fd[i], 0);
    return r;
}

static int guest_pipe(int fd[2]) { return ci_adopt_pair(CI_SLOT(), pipe(fd), fd); }

static int guest_pipe2(int fd[2], int flags) {
    int r = pipe(fd);
    for (int i = 0; r == 0 && i < 2; i++) {
        if (flags & O_CLOEXEC) (void)fcntl(fd[i], F_SETFD, FD_CLOEXEC);
        if (flags & O_NONBLOCK) (void)fcntl(fd[i], F_SETFL, fcntl(fd[i], F_GETFL) | O_NONBLOCK);
    }
    return ci_adopt_pair(CI_SLOT(), r, fd);
}

static int guest_socketpair(int domain, int type, int protocol, int fd[2]) {
    return ci_adopt_pair(CI_SLOT(), socketpair(domain, type, protocol, fd), fd);
}

static int guest_socket(int domain, int type, int protocol) { return ci_adopt_new_fd(CI_SLOT(), socket(domain, type, protocol), 0); }

static int guest_accept(int fd, struct sockaddr *addr, socklen_t *len) {
    CiSlot *s = CI_SLOT();
    return ci_adopt_new_fd(s, accept(ci_fd(s, fd), addr, len), 0);
}

static int guest_connect(int fd, const struct sockaddr *addr, socklen_t len) { return connect(CI_FD(fd), addr, len); }
static int guest_bind(int fd, const struct sockaddr *addr, socklen_t len) { return bind(CI_FD(fd), addr, len); }
static int guest_listen(int fd, int backlog) { return listen(CI_FD(fd), backlog); }
static int guest_shutdown(int fd, int how) { return shutdown(CI_FD(fd), how); }
static int guest_getsockname(int fd, struct sockaddr *addr, socklen_t *len) { return getsockname(CI_FD(fd), addr, len); }
static int guest_getpeername(int fd, struct sockaddr *addr, socklen_t *len) { return getpeername(CI_FD(fd), addr, len); }
static int guest_getsockopt(int fd, int level, int name, void *value, socklen_t *len) { return getsockopt(CI_FD(fd), level, name, value, len); }
static int guest_setsockopt(int fd, int level, int name, const void *value, socklen_t len) { return setsockopt(CI_FD(fd), level, name, value, len); }
static ssize_t guest_send(int fd, const void *buf, size_t n, int flags) { return send(CI_FD(fd), buf, n, flags); }
static ssize_t guest_sendto(int fd, const void *buf, size_t n, int flags, const struct sockaddr *to, socklen_t len) { return sendto(CI_FD(fd), buf, n, flags, to, len); }
static ssize_t guest_sendmsg(int fd, const struct msghdr *msg, int flags) { return sendmsg(CI_FD(fd), msg, flags); }
static ssize_t guest_recv(int fd, void *buf, size_t n, int flags) { return recv(CI_FD(fd), buf, n, flags); }
static ssize_t guest_recvfrom(int fd, void *buf, size_t n, int flags, struct sockaddr *from, socklen_t *len) { return recvfrom(CI_FD(fd), buf, n, flags, from, len); }
static ssize_t guest_recvmsg(int fd, struct msghdr *msg, int flags) { return recvmsg(CI_FD(fd), msg, flags); }

static int guest_kqueue(void) { return ci_adopt_new_fd(CI_SLOT(), kqueue(), 0); }

static DIR *ci_fdopendir(CiSlot *s, int fd) {
    DIR *d = fd >= 0 ? fdopendir(ci_own_fd(s, fd)) : NULL;
    if (d || fd < 0) return d;
    int e = errno;
    (void)ci_disown_fd(s, fd);
    close(fd);
    errno = e;
    return NULL;
}

static DIR *guest_opendir(const char *path) {
    CiSlot *s = CI_SLOT();
    if (ci_unsupervised(s, path)) return ci_fdopendir(s, ci_open_new(s, AT_FDCWD, path, O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0));
    DIR *d = g_ci_opendir(path);
    if (d) ci_own_fd(s, dirfd(d));
    return d;
}

static DIR *guest_fdopendir(int fd) {
    CiSlot *s = CI_SLOT();
    if (!s || ci_owns_fd(s, fd)) return fdopendir(fd);
    DIR *d = NULL;
    if (fd < 0 || fd > 2) errno = EBADF;
    else if ((d = ci_fdopendir(s, dup(ci_fd(s, fd))))) (void)ci_close_std(s, fd);
    return d;
}

static int guest_closedir(DIR *d) {
    CiSlot *s = CI_SLOT();
    if (d && (!s || ci_disown_fd(s, dirfd(d)))) return closedir(d);
    errno = EBADF;
    return -1;
}

/* What fopen would open, honoring the job's umask. */
static int ci_open_mode(CiSlot *s, const char *path, const char *mode) {
    int flags = *mode == 'r' ? 0 : *mode == 'w' ? O_CREAT | O_TRUNC : *mode == 'a' ? O_CREAT | O_APPEND : -1;
    if (flags < 0) {
        errno = EINVAL;
        return -1;
    }
    flags |= strchr(mode, '+') ? O_RDWR : *mode == 'r' ? O_RDONLY : O_WRONLY;
    if (strchr(mode, 'x')) flags |= O_EXCL;
    if (strchr(mode, 'e')) flags |= O_CLOEXEC;
    int fd = ci_own_fd(s, ci_open_new(s, AT_FDCWD, path, flags, 0666));
    if (fd >= 0 && *mode == 'a') (void)lseek(fd, 0, SEEK_END);
    return fd;
}

static FILE *ci_fdopen_owned(CiSlot *s, int fd, const char *mode) {
    FILE *fp = fd >= 0 ? fdopen(fd, mode) : NULL;
    if (!fp && fd >= 0) {
        int e = errno;
        if (s) (void)ci_disown_fd(s, fd);
        close(fd);
        errno = e;
    }
    return ci_track_file(s, fp);
}

static FILE *guest_fopen(const char *path, const char *mode) {
    CiSlot *s = CI_SLOT();
    return ci_fdopen_owned(s, ci_open_mode(s, path, mode), mode);
}

static FILE *guest_tmpfile(void) {
    CiSlot *s = CI_SLOT();
    FILE *fp = tmpfile();
    if (fp) ci_own_fd(s, fileno(fp));
    return ci_track_file(s, fp);
}

static FILE *guest_fdopen(int fd, const char *mode) {
    CiSlot *s = CI_SLOT();
    if (s && (fd < 0 || fd > 2 ? !ci_owns_fd(s, fd) : ci_fd(s, fd) < 0)) {
        errno = EBADF;
        return NULL;
    }
    if (!s || fd > 2) return ci_track_file(s, fdopen(fd, mode));
    if (atomic_load(&s->std_state[fd]) == CI_STD_REUSED) return ci_fdopen_owned(s, ci_own_fd(s, dup(ci_fd(s, fd))), mode);
    return fd == 0 ? s->v_stdin : fd == 1 ? s->v_stdout : s->v_stderr;
}

static int guest_fileno(FILE *fp) {
    int std = ci_std_index(CI_SLOT(), fp);
    return std >= 0 ? std : fileno(fp);
}

static int guest_fflush(FILE *fp) {
    CiSlot *s = CI_SLOT();
    return fp || !s ? fflush(fp) : ci_flush(s);
}

/* stdin, stdout and stderr keep their FILE: closing it would corrupt the host's streams, or a job's later output. */
static int guest_fclose(FILE *fp) {
    CiSlot *s = CI_SLOT();
    int std = ci_std_index(s, fp);
    if (std >= 0) {
        int r = fflush(fp);
        return s ? r | ci_close_std(s, std) : 0;
    }
    ci_untrack_file(s, fp);
    return fclose(fp);
}

static FILE *guest_freopen(const char *path, const char *mode, FILE *fp) {
    CiSlot *s = CI_SLOT();
    int std = ci_std_index(s, fp);
    if (std >= 0) {
        fflush(fp);
        if (!s) {
            if (!path) return fp;
            errno = EACCES;
            return NULL;
        }
        int fits = !strchr(mode, '+') && (*mode == 'r') == (std == 0), fd = -1, ok = fits, e = EINVAL;
        if (fits && !path) return fp;
        if (fits) {
            fd = ci_open_mode(s, path, mode), ok = fd >= 0 && ci_dup2(s, fd, std) >= 0, e = errno;
            if (fd >= 0 && ci_disown_fd(s, fd)) close(fd);
        }
        if (!ok) (void)ci_close_std(s, std);
        fpurge(fp);
        clearerr(fp);
        errno = e;
        return ok ? fp : NULL;
    }
    if (ci_sync_cwd(s, path) != 0) {
        int e = errno;
        if (fp) {
            ci_untrack_file(s, fp);
            fclose(fp);
        }
        errno = e;
        return NULL;
    }
    int creates = s && path && (*mode == 'w' || *mode == 'a'), only_new = creates && strchr(mode, 'x');
    int made = creates && !only_new ? ci_open_new(s, AT_FDCWD, path, O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, 0666) : -1;
    if (made >= 0) close(made);
    ci_untrack_file(s, fp);
    fp = freopen(path, mode, fp);
    if (fp) ci_own_fd(s, fileno(fp));
    if (fp && only_new) (void)fchmod(fileno(fp), 0666 & ~s->umask);
    return ci_track_file(s, fp);
}

static int guest_setvbuf(FILE *fp, char *buf, int mode, size_t size) {
    /* Never retain a pointer into guest stack/BSS inside a stream that outlives it. */
    if (ci_std_index(CI_SLOT(), fp) >= 0) return setvbuf(fp, NULL, mode, buf ? 0 : size);
    return setvbuf(fp, buf, mode, size);
}

static void guest_setbuffer(FILE *fp, char *buf, size_t size) {
    if (ci_std_index(CI_SLOT(), fp) >= 0) (void)setvbuf(fp, NULL, buf ? _IOFBF : _IONBF, 0);
    else setbuffer(fp, buf, (int)size);
}

static void guest_setbuf(FILE *fp, char *buf) {
    if (ci_std_index(CI_SLOT(), fp) >= 0) (void)setvbuf(fp, NULL, buf ? _IOFBF : _IONBF, 0);
    else setbuf(fp, buf);
}

static int guest_setlinebuf(FILE *fp) { return setvbuf(fp, NULL, _IOLBF, 0); }

static int guest_vprintf(const char *fmt, va_list ap) {
    CiSlot *s = CI_SLOT();
    return vfprintf(CI_STREAM(s, stdout), fmt, ap);
}

static int guest_printf(const char *fmt, ...) {
    CiSlot *s = CI_SLOT();
    va_list ap;
    va_start(ap, fmt);
    int r = vfprintf(CI_STREAM(s, stdout), fmt, ap);
    va_end(ap);
    return r;
}

static int guest_puts(const char *str) {
    CiSlot *s = CI_SLOT();
    FILE *out = CI_STREAM(s, stdout);
    flockfile(out);
    int r = fputs(str, out) == EOF || putc('\n', out) == EOF ? EOF : '\n';
    funlockfile(out);
    return r;
}

static int guest_putchar(int c) {
    CiSlot *s = CI_SLOT();
    return putc(c, CI_STREAM(s, stdout));
}

static int guest_getchar(void) {
    CiSlot *s = CI_SLOT();
    return getc(CI_STREAM(s, stdin));
}

static int guest_vscanf(const char *fmt, va_list ap) { CiSlot *s = CI_SLOT(); return vfscanf(CI_STREAM(s, stdin), fmt, ap); }
static int guest_vscanf_l(locale_t loc, const char *fmt, va_list ap) { CiSlot *s = CI_SLOT(); return vfscanf_l(CI_STREAM(s, stdin), loc, fmt, ap); }
static int guest_vwscanf(const wchar_t *fmt, va_list ap) { CiSlot *s = CI_SLOT(); return vfwscanf(CI_STREAM(s, stdin), fmt, ap); }
static int guest_vwscanf_l(locale_t loc, const wchar_t *fmt, va_list ap) { CiSlot *s = CI_SLOT(); return vfwscanf_l(CI_STREAM(s, stdin), loc, fmt, ap); }
static wint_t guest_getwchar(void) { CiSlot *s = CI_SLOT(); return getwc(CI_STREAM(s, stdin)); }

#define CI_SCANF(name, params, ...) \
    static int guest_##name params { \
        CiSlot *s = CI_SLOT(); \
        va_list ap; \
        va_start(ap, fmt); \
        int r = vf##name(CI_STREAM(s, stdin), __VA_ARGS__, ap); \
        va_end(ap); \
        return r; \
    }
CI_SCANF(scanf, (const char *fmt, ...), fmt)
CI_SCANF(scanf_l, (locale_t loc, const char *fmt, ...), loc, fmt)
CI_SCANF(wscanf, (const wchar_t *fmt, ...), fmt)
CI_SCANF(wscanf_l, (locale_t loc, const wchar_t *fmt, ...), loc, fmt)
#undef CI_SCANF

static char *guest_gets(char *buf) {
    CiSlot *s = CI_SLOT();
    FILE *in = CI_STREAM(s, stdin);
    char *p = buf;
    int c;
    flockfile(in);
    while ((c = getc_unlocked(in)) != EOF && c != '\n') *p++ = (char)c;
    int failed = c == EOF && (p == buf || ferror(in));
    funlockfile(in);
    if (failed) return NULL;
    *p = '\0';
    return buf;
}

static void guest_perror(const char *what) {
    CiSlot *s = CI_SLOT();
    const char *reason = strerror(errno);
    fprintf(CI_STREAM(s, stderr), "%s%s%s\n", what ? what : "", what && *what ? ": " : "", reason);
}

/* Host libraries working for a guest (Swift's print, C++'s cout and cin) use the host's own streams: their unbuffered
   reads and writes go to the calling thread's job. */
static int (*g_ci_host_write)(void *, const char *, int);
static int (*g_ci_host_read)(void *, char *, int);

static int ci_host_write(void *cookie, const char *buf, int n) {
    CiSlot *s = tls_ci_slot;
    if (!s) return g_ci_host_write(cookie, buf, n);
    return fwrite(buf, 1, (size_t)n, cookie == stderr->_cookie ? s->v_stderr : s->v_stdout) == (size_t)n ? n : -1;
}

static int ci_host_read(void *cookie, char *buf, int n) {
    CiSlot *s = tls_ci_slot;
    if (!s) return g_ci_host_read(cookie, buf, n);
    size_t got = fread(buf, 1, (size_t)n, s->v_stdin);
    return got ? (int)got : -1; /* not 0: end of file would stick to the shared stream */
}

static void ci_route_host_stdio(void) {
    (void)setvbuf(stdin, NULL, _IONBF, 0);
    (void)setvbuf(stdout, NULL, _IONBF, 0);
    g_ci_host_write = stdout->_write;
    g_ci_host_read = stdin->_read;
    stdout->_write = stderr->_write = ci_host_write;
    stdin->_read = ci_host_read;
}

/* ---- per-job getopt (the host's keeps its place in statics shared by every job) ---- */

static char *ci_env_find(CiSlot *s, const char *name, size_t len, size_t *at) {
    for (size_t i = 0; i < s->env_count; i++) {
        if (strncmp(s->env_items[i], name, len) != 0 || s->env_items[i][len] != '=') continue;
        if (at) *at = i;
        return s->env_items[i] + len + 1;
    }
    return NULL;
}

static int ci_opt_error(CiSlot *s, const char *prog, const char *opts, const char *what, const char *name, size_t len) {
    if (s->opterr && *opts != ':') fprintf(s->v_stderr, "%s: %s -- %.*s\n", prog, what, (int)len, name);
    return '?';
}

/* The long option argv[opt_cur] names, or -1 when it can only be short options; *used counts the elements taken. */
static int ci_opt_long(CiSlot *s, int argc, char *const *argv, const char *opts, const struct option *longs, int *index, int *used) {
    const char *arg = argv[s->opt_cur], *name = arg + 1 + (arg[1] == '-'), *value = strchr(name, '=');
    size_t len = value ? (size_t)(value - name) : strlen(name);
    int short_too = arg[1] != '-' && strchr(opts, arg[1]) != NULL, hit = -1, ambiguous = 0;
    for (int i = 0; longs[i].name; i++) {
        if (strncmp(longs[i].name, name, len) != 0) continue;
        if (strlen(longs[i].name) == len) {
            hit = i, ambiguous = 0;
            break;
        }
        if (short_too && len == 1) continue;
        if (hit < 0) hit = i;
        else if (longs[i].has_arg != longs[hit].has_arg || longs[i].flag != longs[hit].flag || longs[i].val != longs[hit].val) ambiguous = 1;
    }
    if (hit < 0 && short_too) return -1;
    s->optopt = 0;
    if (hit < 0) return ci_opt_error(s, argv[0], opts, "unrecognized option", name, len);
    if (ambiguous) return ci_opt_error(s, argv[0], opts, "ambiguous option", name, len);
    const struct option *o = &longs[hit];
    if (value && o->has_arg != no_argument) s->optarg = (char *)value + 1;
    else if (o->has_arg == required_argument && s->opt_cur + 1 < argc) s->optarg = argv[s->opt_cur + 1], *used = 2;
    else if (value || o->has_arg == required_argument) {
        s->optopt = o->flag ? 0 : o->val;
        ci_opt_error(s, argv[0], opts, value ? "option doesn't take an argument" : "option requires an argument", name, len);
        return *opts == ':' ? ':' : '?';
    }
    if (index) *index = hit;
    if (!o->flag) return o->val;
    *o->flag = o->val;
    return 0;
}

static int ci_getopt(CiSlot *s, int argc, char *const *argv, const char *opts, const struct option *longs, int *index, int long_only) {
    int in_order = longs && *opts == '-';
    int permute = longs && *opts != '+' && !in_order && !ci_env_find(s, "POSIXLY_CORRECT", 15, NULL);
    if (longs && (*opts == '+' || *opts == '-')) opts++;
    if (s->optreset || !s->optind) {
        if (!s->optind) s->optind = 1;
        s->optreset = 0;
        s->opt_place = NULL;
    }
    s->optarg = NULL;
    int used = 1, r = -1;
    if (!s->opt_place || !*s->opt_place) {
        int i = s->opt_first = s->optind;
        while (permute && i < argc && (argv[i][0] != '-' || !argv[i][1])) i++;
        if (i >= argc) return -1;
        s->opt_cur = i;
        if (argv[i][0] != '-' || !argv[i][1]) {
            if (!in_order) return -1;
            s->optarg = argv[i];
            s->optind = i + 1;
            return 1;
        }
        s->opt_place = argv[i] + 1;
        if (!strcmp(argv[i], "--")) s->opt_place = NULL;
        else if (longs && (argv[i][1] == '-' || long_only) &&
                 (r = ci_opt_long(s, argc, argv, opts, longs, index, &used)) != -1) s->opt_place = NULL;
    }
    if (s->opt_place) {
        const char *at = s->opt_place++, *o = *at == ':' ? NULL : strchr(opts, *at);
        r = s->optopt = (unsigned char)*at;
        if (!o) r = ci_opt_error(s, argv[0], opts, "illegal option", at, 1);
        else if (o[1] == ':') {
            if (*s->opt_place) s->optarg = s->opt_place;
            else if (o[2] != ':' && s->opt_cur + 1 < argc) s->optarg = argv[s->opt_cur + 1], used = 2;
            else if (o[2] != ':') {
                ci_opt_error(s, argv[0], opts, "option requires an argument", at, 1);
                r = *opts == ':' ? ':' : '?';
            }
            s->opt_place = NULL;
        }
        if (s->opt_place && *s->opt_place) {
            s->optind = s->opt_cur;
            return r;
        }
    }
    /* The elements just used move in front of the operands skipped on the way to them. */
    char **v = (char **)argv;
    for (s->optind = s->opt_first; used > 0; used--, s->optind++, s->opt_cur++) {
        char *moved = v[s->opt_cur];
        memmove(&v[s->optind + 1], &v[s->optind], (size_t)(s->opt_cur - s->optind) * sizeof *v);
        v[s->optind] = moved;
    }
    return r;
}

static int guest_getopt(int argc, char *const *argv, const char *opts) {
    CiSlot *s = CI_SLOT();
    return s ? ci_getopt(s, argc, argv, opts, NULL, NULL, 0) : getopt(argc, argv, opts);
}

static int guest_getopt_long(int argc, char *const *argv, const char *opts, const struct option *longs, int *index) {
    CiSlot *s = CI_SLOT();
    return s ? ci_getopt(s, argc, argv, opts, longs, index, 0) : getopt_long(argc, argv, opts, longs, index);
}

static int guest_getopt_long_only(int argc, char *const *argv, const char *opts, const struct option *longs, int *index) {
    CiSlot *s = CI_SLOT();
    return s ? ci_getopt(s, argc, argv, opts, longs, index, 1) : getopt_long_only(argc, argv, opts, longs, index);
}

/* ---- per-job environment, so CI jobs never mutate host environ (POSIX UB on multi-threaded iOS) ---- */

static int ci_env_set(CiSlot *s, const char *name, size_t len, const char *value, int overwrite) {
    if (!len || memchr(name, '=', len)) { errno = EINVAL; return -1; }
    char *entry = malloc(len + strlen(value) + 2);
    if (!entry) return -1;
    memcpy(entry, name, len);
    entry[len] = '=';
    strcpy(entry + len + 1, value);
    pthread_mutex_lock(&s->mu);
    size_t at = s->env_count;
    int found = ci_env_find(s, name, len, &at) != NULL, r = 0;
    if (!found && s->env_count + 1 >= s->env_cap) {
        size_t ncap = s->env_cap ? s->env_cap * 2 : 16;
        char **ni = realloc(s->env_items, ncap * sizeof *ni);
        if (ni) s->env_items = s->env_ptr = ni, s->env_cap = ncap;
        else r = -1;
    }
    if (r == 0 && (!found || overwrite)) {
        char *old = found ? s->env_items[at] : NULL;
        s->env_items[at] = entry;
        entry = old;
        if (!found) s->env_items[++s->env_count] = NULL;
    }
    pthread_mutex_unlock(&s->mu);
    free(entry);
    return r;
}

static int ci_env_put(CiSlot *s, const char *string) {
    const char *eq = strchr(string, '=');
    return ci_env_set(s, string, eq ? (size_t)(eq - string) : 0, eq ? eq + 1 : "", 1);
}

static char ***ci_environ_ptr(void) { return tls_ci_slot ? &tls_ci_slot->env_ptr : NULL; }

static char *guest_getenv(const char *name) {
    CiSlot *s = CI_SLOT();
    if (!name || !*name) return NULL;
    if (!s) return getenv(name);
    pthread_mutex_lock(&s->mu);
    char *value = ci_env_find(s, name, strlen(name), NULL);
    pthread_mutex_unlock(&s->mu);
    return value;
}

static int guest_setenv(const char *name, const char *value, int overwrite) {
    CiSlot *s = CI_SLOT();
    if (!s) return setenv(name, value, overwrite);
    return ci_env_set(s, name ? name : "", name ? strlen(name) : 0, value ? value : "", overwrite);
}

static int ci_unsetenv(CiSlot *s, const char *name) {
    if (!name || !*name || strchr(name, '=')) { errno = EINVAL; return -1; }
    size_t at;
    pthread_mutex_lock(&s->mu);
    if (ci_env_find(s, name, strlen(name), &at)) {
        free(s->env_items[at]);
        memmove(&s->env_items[at], &s->env_items[at + 1], (s->env_count - at) * sizeof *s->env_items);
        s->env_count--;
    }
    pthread_mutex_unlock(&s->mu);
    return 0;
}

static int guest_unsetenv(const char *name) {
    CiSlot *s = CI_SLOT();
    return s ? ci_unsetenv(s, name) : unsetenv(name);
}

static int guest_putenv(char *string) {
    CiSlot *s = CI_SLOT();
    if (!s) return putenv(string);
    return string && !strchr(string, '=') ? ci_unsetenv(s, string) : ci_env_put(s, string ? string : "");
}

/* ---- libc calls whose results or state would be shared by every job ---- */

static char *guest_strtok(char *str, const char *sep) {
    CiSlot *s = CI_SLOT();
    return s ? strtok_r(str, sep, &s->strtok_next) : strtok(str, sep);
}

static struct tm *guest_localtime(const time_t *t) {
    CiSlot *s = CI_SLOT();
    return s ? localtime_r(t, &s->tm) : localtime(t);
}

static struct tm *guest_gmtime(const time_t *t) {
    CiSlot *s = CI_SLOT();
    return s ? gmtime_r(t, &s->tm) : gmtime(t);
}

static char *guest_ctime(const time_t *t) {
    CiSlot *s = CI_SLOT();
    return s ? ctime_r(t, s->time_buf) : ctime(t);
}

static char *guest_dirname(char *path) {
    CiSlot *s = CI_SLOT();
    return s ? dirname_r(path, s->dir_buf) : dirname(path);
}

static char *guest_basename(char *path) {
    CiSlot *s = CI_SLOT();
    return s ? basename_r(path, s->base_buf) : basename(path);
}

static void guest_srand(unsigned seed) {
    CiSlot *s = CI_SLOT();
    if (s) s->rand_seed = seed;
    else srand(seed);
}

static int guest_rand(void) {
    CiSlot *s = CI_SLOT();
    return s ? rand_r(&s->rand_seed) : rand();
}

static char *guest_setlocale(int category, const char *locale) {
    if (CI_SLOT() && locale && *locale && strcmp(locale, "C") && strcmp(locale, "POSIX")) return NULL;
    return setlocale(category, CI_SLOT() ? NULL : locale);
}

/* ---- per-job working directory ---- */

static char g_ci_root[PATH_MAX];

static void ci_leave_thread(void *unused) {
    (void)unused;
    tls_ci_slot = NULL;
    tl_set_thread_cwd(-1);
    (void)g_ci_thread_fchdir(-1);
}

static int ci_cwd(CiSlot *s) { return s ? s->cwd_dirfd : AT_FDCWD; }
static int ci_at(CiSlot *s, int dirfd) { return dirfd == AT_FDCWD ? ci_cwd(s) : ci_fd(s, dirfd); }
#define CI_CWD() ci_cwd(CI_SLOT())
#define CI_AT(dirfd) ci_at(CI_SLOT(), dirfd)

static int ci_path_within(const char *path, const char *root) {
    size_t n = strlen(root);
    return n && !strncmp(path, root, n) && (!path[n] || path[n] == '/');
}

static int ci_chdir(CiSlot *s, int from, const char *path) {
    char real[PATH_MAX];
    int fd = openat(from, path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0) return -1;
    int ok = fcntl(fd, F_GETPATH, real) == 0 && (ci_path_within(real, g_ci_root) || ci_path_within(real, s->job_root));
    int e = ok ? s == tls_ci_slot ? 0 : EPERM : EACCES;
    if (!e) {
        pthread_mutex_lock(&s->mu);
        if (g_ci_thread_fchdir(fd) != 0) e = errno;
        else if (dup2(fd, s->cwd_dirfd) < 0) {
            e = errno;
            (void)g_ci_thread_fchdir(s->cwd_dirfd);
        } else {
            (void)fcntl(s->cwd_dirfd, F_SETFD, FD_CLOEXEC);
            tls_ci_cwd_gen = atomic_fetch_add(&s->cwd_gen, 1) + 1;
        }
        pthread_mutex_unlock(&s->mu);
    }
    close(fd);
    if (!e) return 0;
    errno = e;
    return -1;
}

static int guest_chdir(const char *path) {
    CiSlot *s = CI_SLOT();
    return s ? ci_chdir(s, s->cwd_dirfd, path) : chdir(path);
}

static int guest_fchdir(int fd) {
    CiSlot *s = CI_SLOT();
    return s ? ci_chdir(s, ci_fd(s, fd), ".") : fchdir(fd);
}

static char *guest_getcwd(char *buf, size_t size) {
    CiSlot *s = CI_SLOT();
    if (!s) return getcwd(buf, size);
    char now[PATH_MAX];
    if (fcntl(s->cwd_dirfd, F_GETPATH, now) != 0) return NULL;
    size_t need = strlen(now) + 1;
    int e = buf && !size ? EINVAL : size && size < need ? ERANGE : 0;
    if (!e && !buf && !(buf = malloc(size ? size : need))) e = ENOMEM;
    if (!e) memcpy(buf, now, need);
    if (!e) return buf;
    errno = e;
    return NULL;
}

static mode_t guest_umask(mode_t mask) {
    CiSlot *s = CI_SLOT();
    if (!s) return umask(mask);
    mode_t old = s->umask;
    s->umask = mask & 0777;
    return old;
}

static int guest_truncate(const char *path, off_t size) {
    int fd = openat(CI_CWD(), path, O_WRONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    int r = ftruncate(fd, size), e = errno;
    close(fd);
    errno = e;
    return r;
}

static int guest_unlink(const char *path) { return unlinkat(CI_CWD(), path, 0); }
static int guest_rmdir(const char *path) { return unlinkat(CI_CWD(), path, AT_REMOVEDIR); }
static int guest_rename(const char *from, const char *to) { return renameat(CI_CWD(), from, CI_CWD(), to); }
static ssize_t guest_readlink(const char *path, char *buf, size_t n) { return readlinkat(CI_CWD(), path, buf, n); }
static int guest_symlink(const char *to, const char *path) { return symlinkat(to, CI_CWD(), path); }
static int guest_link(const char *from, const char *to) { return linkat(CI_CWD(), from, CI_CWD(), to, AT_SYMLINK_FOLLOW); }
static int guest_chmod(const char *path, mode_t mode) { return fchmodat(CI_CWD(), path, mode, 0); }
static int guest_unlinkat(int d, const char *path, int flags) { return unlinkat(CI_AT(d), path, flags); }
static int guest_renameat(int d, const char *from, int e, const char *to) { return renameat(CI_AT(d), from, CI_AT(e), to); }
static ssize_t guest_readlinkat(int d, const char *path, char *buf, size_t n) { return readlinkat(CI_AT(d), path, buf, n); }
static int guest_symlinkat(const char *to, int d, const char *path) { return symlinkat(to, CI_AT(d), path); }
static int guest_linkat(int d, const char *from, int e, const char *to, int flags) { return linkat(CI_AT(d), from, CI_AT(e), to, flags); }
static int guest_fchmodat(int d, const char *path, mode_t mode, int flags) { return fchmodat(CI_AT(d), path, mode, flags); }
static int guest_faccessat(int d, const char *path, int mode, int flags) { return faccessat(CI_AT(d), path, mode, flags); }

/* fts walks by changing the process's directory unless told not to. */
static FTS *guest_fts_open(char *const *paths, int options, int (*compare)(const FTSENT **, const FTSENT **)) {
    CiSlot *s = CI_SLOT();
    for (char *const *p = paths; p && *p; p++)
        if (ci_sync_cwd(s, *p) != 0) return NULL;
    return fts_open(paths, options | (s ? FTS_NOCHDIR : 0), compare);
}

static int ci_exact_mode(CiSlot *s, int r, int d, const char *path, mode_t mode) {
    struct stat st;
    if (s && r == 0 && fstatat(d, path, &st, AT_SYMLINK_NOFOLLOW) == 0 && (st.st_mode & 0777) != (mode & 0777))
        (void)fchmodat(d, path, (st.st_mode & 07000) | (mode & 0777), AT_SYMLINK_NOFOLLOW);
    return r;
}

static int ci_mkdirat(CiSlot *s, int d, const char *path, mode_t mode) {
    mode &= ~(s ? s->umask : 0);
    return ci_exact_mode(s, mkdirat(d, path, mode), d, path, mode);
}

static int guest_mkdirat(int d, const char *path, mode_t mode) {
    CiSlot *s = CI_SLOT();
    return ci_mkdirat(s, ci_at(s, d), path, mode);
}

static int guest_mkdir(const char *path, mode_t mode) {
    CiSlot *s = CI_SLOT();
    return ci_mkdirat(s, ci_cwd(s), path, mode);
}

static int ci_mkfifo(CiSlot *s, const char *path, mode_t mode) {
    mode &= ~(s ? s->umask : 0);
    return ci_exact_mode(s, mkfifo(path, mode), AT_FDCWD, path, mode);
}

static int ci_mknod(CiSlot *s, const char *path, mode_t mode, dev_t dev) {
    mode &= ~(s ? s->umask : 0);
    return ci_exact_mode(s, mknod(path, mode, dev), AT_FDCWD, path, mode);
}

static const char *ci_relative(const char *a, const char *b) { return a && *a != '/' ? a : b; }

#define CI_IN(type, name, params, where, failed, call) \
    static type guest_##name params { \
        CiSlot *s = CI_SLOT(); \
        return ci_sync_cwd(s, where) != 0 ? failed : call; \
    }
#define CI_IN_CWD(type, name, params, failed, call) CI_IN(type, name, params, path, failed, call)
CI_IN_CWD(int, mkstemp, (char *path), -1, ci_adopt_new_fd(s, mkstemp(path), 0))
CI_IN_CWD(int, mkstemps, (char *path, int suffix), -1, ci_adopt_new_fd(s, mkstemps(path, suffix), 0))
CI_IN_CWD(int, mkostemp, (char *path, int flags), -1, ci_adopt_new_fd(s, mkostemp(path, flags), 0))
CI_IN_CWD(int, mkostemps, (char *path, int suffix, int flags), -1, ci_adopt_new_fd(s, mkostemps(path, suffix, flags), 0))
CI_IN_CWD(char *, mkdtemp, (char *path), NULL, mkdtemp(path))
CI_IN_CWD(char *, mktemp, (char *path), NULL, mkdtemp(path) && rmdir(path) == 0 ? path : NULL)
CI_IN_CWD(int, remove, (const char *path), -1, remove(path))
CI_IN(int, renamex_np, (const char *from, const char *to, unsigned flags), ci_relative(from, to), -1, renamex_np(from, to, flags))
CI_IN_CWD(int, utimes, (const char *path, const struct timeval *times), -1, utimes(path, times))
CI_IN_CWD(int, utime, (const char *path, const struct utimbuf *times), -1, utime(path, times))
CI_IN_CWD(int, statfs, (const char *path, struct statfs *st), -1, statfs(path, st))
CI_IN_CWD(int, statvfs, (const char *path, struct statvfs *st), -1, statvfs(path, st))
CI_IN_CWD(long, pathconf, (const char *path, int name), -1, pathconf(path, name))
CI_IN_CWD(int, chown, (const char *path, uid_t uid, gid_t gid), -1, chown(path, uid, gid))
CI_IN_CWD(int, lchown, (const char *path, uid_t uid, gid_t gid), -1, lchown(path, uid, gid))
CI_IN_CWD(int, chflags, (const char *path, uint32_t flags), -1, chflags(path, flags))
CI_IN(int, clonefile, (const char *from, const char *to, uint32_t flags), ci_relative(from, to), -1, clonefile(from, to, flags))
CI_IN(int, copyfile, (const char *from, const char *to, copyfile_state_t state, copyfile_flags_t flags), ci_relative(from, to), -1, copyfile(from, to, state, flags))
CI_IN_CWD(int, getattrlist, (const char *path, void *list, void *buf, size_t n, unsigned options), -1, getattrlist(path, list, buf, n, options))
CI_IN_CWD(ssize_t, getxattr, (const char *path, const char *name, void *buf, size_t n, uint32_t at, int options), -1, getxattr(path, name, buf, n, at, options))
CI_IN_CWD(int, setxattr, (const char *path, const char *name, const void *buf, size_t n, uint32_t at, int options), -1, setxattr(path, name, buf, n, at, options))
CI_IN_CWD(ssize_t, listxattr, (const char *path, char *names, size_t n, int options), -1, listxattr(path, names, n, options))
CI_IN_CWD(int, removexattr, (const char *path, const char *name, int options), -1, removexattr(path, name, options))
CI_IN_CWD(int, mkfifo, (const char *path, mode_t mode), -1, ci_mkfifo(s, path, mode))
CI_IN_CWD(int, mknod, (const char *path, mode_t mode, dev_t dev), -1, ci_mknod(s, path, mode, dev))
CI_IN_CWD(int, scandir, (const char *path, struct dirent ***list, int (*select)(const struct dirent *), int (*compare)(const struct dirent **, const struct dirent **)), -1, scandir(path, list, select, compare))
CI_IN(int, glob, (const char *pattern, int flags, int (*failed)(const char *, int), glob_t *found), pattern, GLOB_ABORTED, glob(pattern, flags, failed, found))
CI_IN_CWD(int, nftw, (const char *path, int (*fn)(const char *, const struct stat *, int, struct FTW *), int depth, int flags), -1, nftw(path, fn, depth, s ? flags & ~FTW_CHDIR : flags))
#undef CI_IN_CWD
#undef CI_IN
static int guest_mkstempsat_np(int d, char *path, int suffix) {
    CiSlot *s = CI_SLOT();
    return ci_adopt_new_fd(s, mkstempsat_np(ci_at(s, d), path, suffix), 0);
}
static int guest_mkostempsat_np(int d, char *path, int suffix, int flags) {
    CiSlot *s = CI_SLOT();
    return ci_adopt_new_fd(s, mkostempsat_np(ci_at(s, d), path, suffix, flags), 0);
}
static int guest_utimensat(int d, const char *path, const struct timespec times[2], int flags) { return utimensat(CI_AT(d), path, times, flags); }

static void *(*g_ci_mmap)(void *, size_t, int, int, int, off_t) = mmap;
static void *guest_mmap(void *at, size_t n, int prot, int flags, int fd, off_t off) {
    return g_ci_mmap(at, n, prot, flags, flags & MAP_ANON ? fd : CI_FD(fd), off);
}
static int guest_flock(int fd, int op) { return flock(CI_FD(fd), op); }
static int guest_lockf(int fd, int op, off_t n) { return lockf(CI_FD(fd), op, n); }
static int guest_fchmod(int fd, mode_t mode) { return fchmod(CI_FD(fd), mode); }
static int guest_fchown(int fd, uid_t uid, gid_t gid) { return fchown(CI_FD(fd), uid, gid); }
static int guest_fchflags(int fd, uint32_t flags) { return fchflags(CI_FD(fd), flags); }
static int guest_fstatfs(int fd, struct statfs *st) { return fstatfs(CI_FD(fd), st); }
static int guest_fstatvfs(int fd, struct statvfs *st) { return fstatvfs(CI_FD(fd), st); }
static int guest_futimes(int fd, const struct timeval *times) { return futimes(CI_FD(fd), times); }
static int guest_futimens(int fd, const struct timespec times[2]) { return futimens(CI_FD(fd), times); }
static long guest_fpathconf(int fd, int name) { return fpathconf(CI_FD(fd), name); }
static int guest_fcopyfile(int from, int to, copyfile_state_t state, copyfile_flags_t flags) { return fcopyfile(CI_FD(from), CI_FD(to), state, flags); }
static int guest_fclonefileat(int from, int d, const char *to, uint32_t flags) { return fclonefileat(CI_FD(from), CI_AT(d), to, flags); }
static ssize_t guest_fgetxattr(int fd, const char *name, void *buf, size_t n, uint32_t at, int options) { return fgetxattr(CI_FD(fd), name, buf, n, at, options); }
static int guest_fsetxattr(int fd, const char *name, const void *buf, size_t n, uint32_t at, int options) { return fsetxattr(CI_FD(fd), name, buf, n, at, options); }
static ssize_t guest_flistxattr(int fd, char *names, size_t n, int options) { return flistxattr(CI_FD(fd), names, n, options); }
static int guest_fremovexattr(int fd, const char *name, int options) { return fremovexattr(CI_FD(fd), name, options); }

static uint64_t ci_event_ident(CiSlot *s, uint64_t ident, int filter, int real) {
    if (!s || (filter != EVFILT_READ && filter != EVFILT_WRITE && filter != EVFILT_VNODE)) return ident;
    if (real) return ident <= 2 ? (uint64_t)ci_fd(s, (int)ident) : ident;
    for (int i = 0; i < 3; i++)
        if (ident == (uint64_t)atomic_load(&s->real_fd[i])) return (uint64_t)i;
    return ident;
}

#define CI_KEVENT(type, fn, ...) \
    CiSlot *s = CI_SLOT(); \
    struct type *real = changes && nchanges > 0 ? calloc((size_t)nchanges, sizeof *real) : NULL; \
    for (int i = 0; real && i < nchanges; i++) { \
        real[i] = changes[i]; \
        real[i].ident = ci_event_ident(s, changes[i].ident, changes[i].filter, 1); \
    } \
    int r = fn(ci_fd(s, kq), real, nchanges, events, nevents, __VA_ARGS__), e = errno; \
    for (int i = 0; i < r; i++) events[i].ident = ci_event_ident(s, events[i].ident, events[i].filter, 0); \
    free(real); \
    errno = e; \
    return r
static int guest_kevent(int kq, const struct kevent *changes, int nchanges, struct kevent *events, int nevents, const struct timespec *timeout) {
    CI_KEVENT(kevent, kevent, timeout);
}
static int guest_kevent64(int kq, const struct kevent64_s *changes, int nchanges, struct kevent64_s *events, int nevents, unsigned flags, const struct timespec *timeout) {
    CI_KEVENT(kevent64_s, kevent64, flags, timeout);
}
#undef CI_KEVENT

/* ---- symbol tables ---- */

typedef struct CiShim {
    const char *name;
    void *fn;
} CiShim;

/* Names match up to a $VARIANT suffix ($NOCANCEL, $DARWIN_EXTSN, $1050). */
static void *ci_find_shim(const CiShim *table, size_t count, const char *symbol) {
    size_t len = strcspn(symbol, "$");
    for (size_t i = 0; i < count; i++)
        if (!strncmp(table[i].name, symbol, len) && !table[i].name[len]) return table[i].fn;
    return NULL;
}

static int ci_is_libsystem(const char *install_name) {
    return !install_name || !install_name[0] || strstr(install_name, "libSystem") || !strncmp(install_name, "/usr/lib/system/", 16);
}

static void *shim_lookup(const char *install_name, const char *symbol) {
    static const CiShim table[] = {
        {"_exit", (void *)guest_exit}, {"__exit", (void *)guest__exit}, {"__Exit", (void *)guest__exit},
        {"_quick_exit", (void *)guest_quick_exit}, {"_fclose", (void *)guest_fclose}, {"_freopen", (void *)guest_freopen},
        {"_setvbuf", (void *)guest_setvbuf}, {"_setbuf", (void *)guest_setbuf}, {"_setbuffer", (void *)guest_setbuffer},
        {"_setlinebuf", (void *)guest_setlinebuf},
    };
    return ci_is_libsystem(install_name) ? ci_find_shim(table, sizeof table / sizeof *table, symbol) : NULL;
}

/* Track guest-spawned pthreads via retained Mach thread ports until kernel thread termination (after all TLS destructors). */
static int ci_mach_thread_is_dead(mach_port_t port) {
    mach_port_type_t ptype = 0;
    kern_return_t kr = mach_port_type(mach_task_self(), port, &ptype);
    if (kr == KERN_SUCCESS && (ptype & MACH_PORT_TYPE_DEAD_NAME)) return 1;
    thread_basic_info_data_t tbi;
    mach_msg_type_number_t cnt = THREAD_BASIC_INFO_COUNT;
    kr = thread_info(port, THREAD_BASIC_INFO, (thread_info_t)&tbi, &cnt);
    return (kr == MACH_SEND_INVALID_DEST || kr == KERN_TERMINATED) ? 1 : 0;
}

static int ci_reap_finished_guest_threads_locked(CiSlot *s) {
    int alive = 0;
    for (int i = 0; i < CI_MAX_GUEST_THREADS; i++) {
        CiGuestThreadSlot *t = &s->threads[i];
        if (!t->active) continue;
        if (t->registered && t->port != MACH_PORT_NULL && ci_mach_thread_is_dead(t->port)) {
            mach_port_deallocate(mach_task_self(), t->port);
            *t = (CiGuestThreadSlot){0, 0, MACH_PORT_NULL};
            continue;
        }
        alive++;
    }
    return alive;
}

static int ci_reap_finished_guest_threads(CiSlot *s) {
    pthread_mutex_lock(&s->mu);
    int alive = ci_reap_finished_guest_threads_locked(s);
    pthread_mutex_unlock(&s->mu);
    return alive;
}

typedef struct CiGuestThreadStart {
    void *(*fn)(void *);
    void *arg;
    CiSlot *slot;
    int index;
} CiGuestThreadStart;

static void *ci_guest_thread_trampoline(void *opaque) {
    CiGuestThreadStart st = *(CiGuestThreadStart *)opaque;
    free(opaque);
    /* Retain a Mach send right to our kernel thread port; XNU turns it into a dead name only after full thread exit. */
    pthread_mutex_lock(&st.slot->mu);
    st.slot->threads[st.index].port = mach_thread_self();
    st.slot->threads[st.index].registered = 1;
    pthread_mutex_unlock(&st.slot->mu);
    void *result;
    tls_ci_slot = st.slot;
    tl_set_thread_cwd(st.slot->cwd_dirfd);
    pthread_cleanup_push(ci_leave_thread, NULL);
    pthread_cleanup_push(ci_end_thread, st.slot);
    if (ci_sync_cwd(st.slot, ".") != 0) ci_exit(st.slot, 128 + SIGABRT, CI_EXIT_NOW);
    result = st.fn(st.arg);
    pthread_cleanup_pop(1);
    pthread_cleanup_pop(1);
    return result;
}

static int guest_pthread_create(pthread_t *thread, const pthread_attr_t *attr, void *(*start_routine)(void *), void *arg) {
    CiSlot *s = CI_SLOT();
    if (!s) return pthread_create(thread, attr, start_routine, arg);
    CiGuestThreadStart *st = malloc(sizeof *st);
    if (!st) return ENOMEM;
    pthread_mutex_lock(&s->mu);
    (void)ci_reap_finished_guest_threads_locked(s);
    int index = 0;
    while (index < CI_MAX_GUEST_THREADS && s->threads[index].active) index++;
    if (index < CI_MAX_GUEST_THREADS) s->threads[index] = (CiGuestThreadSlot){1, 0, MACH_PORT_NULL};
    pthread_mutex_unlock(&s->mu);
    *st = (CiGuestThreadStart){start_routine, arg, s, index};
    int r = index < CI_MAX_GUEST_THREADS ? pthread_create(thread, attr, ci_guest_thread_trampoline, st) : EAGAIN;
    if (r == 0) return 0;
    free(st);
    if (index < CI_MAX_GUEST_THREADS) {
        pthread_mutex_lock(&s->mu);
        s->threads[index].active = 0;
        pthread_mutex_unlock(&s->mu);
    }
    return r;
}

static int guest_pthread_create_refused(pthread_t *thread, const pthread_attr_t *attr, void *(*start_routine)(void *), void *arg) {
    (void)thread; (void)attr; (void)start_routine; (void)arg;
    return EPERM;
}

static int guest_pthread_detach(pthread_t thread) {
    CiSlot *s = CI_SLOT();
    /* Refuse detaching the supervised main guest thread: Darwin wakes pthread_join early on detach. */
    if (s && atomic_load_explicit(&s->main_guest_active, memory_order_acquire) && pthread_equal(thread, s->main_guest_tid)) return EPERM;
    return pthread_detach(thread);
}

static void (*guest_set_new_handler(void (*handler)(void)))(void) {
    CiSlot *s = CI_SLOT();
    if (!s) return NULL;
    pthread_mutex_lock(&s->mu);
    void (*prev)(void) = s->new_handler;
    s->new_handler = handler;
    pthread_mutex_unlock(&s->mu);
    return prev;
}
static kern_return_t guest_task_set_exception_ports(mach_port_t t, unsigned m, mach_port_t p, int b, int f) {
    (void)t; (void)m; (void)p; (void)b; (void)f; return KERN_SUCCESS;
}
static kern_return_t guest_task_get_exception_ports(mach_port_t t, unsigned m, unsigned *ms, mach_msg_type_number_t *c, mach_port_t *p, int *b, int *f) {
    (void)t; (void)m; (void)ms; (void)p; (void)b; (void)f; if (c) *c = 0; return KERN_SUCCESS;
}
static unsigned guest_alarm(unsigned s) { (void)s; return 0; }
static int guest_setrlimit(int r, const void *p) { (void)r; (void)p; return 0; }
static int guest_sigprocmask(int how, const sigset_t *set, sigset_t *oset) {
    int r = pthread_sigmask(how, set, oset); return r ? (errno = r, -1) : 0;
}
static int guest_setpriority(int w, unsigned id, int p) { (void)w; (void)id; (void)p; return 0; }
static pid_t guest_setsid(void) { errno = EPERM; return -1; }

static void *ci_shim_lookup(const char *install_name, const char *symbol) {
#if defined(__APPLE__) && defined(__aarch64__)
    if (atomic_load_explicit(&g_ci_once, memory_order_acquire) && g_swift_ios_avail &&
        install_name && !strcmp(install_name, "/usr/lib/swift/libswiftCore.dylib") &&
        !strcmp(symbol, "_$ss042_stdlib_isOSVersionAtLeastOrVariantVersiondE0yBi1_Bw_BwBwBwBwBwtF"))
        return (void *)ci_swift_avail_or_variant;
#endif
    if (!strcmp(symbol, "__ZSt9terminatev")) return (void *)guest_abort;
    if (!strcmp(symbol, "__ZSt15set_new_handlerPFvvE")) return (void *)guest_set_new_handler;
    if (!ci_is_libsystem(install_name)) return NULL;
    CiSlot *s = ci_slot_of_ns(tl_loading_ns());
    if (!s) s = tls_ci_slot;
    if (s) {
        const CiShim data[] = {
            {"___stdinp", &s->v_stdin}, {"___stdoutp", &s->v_stdout}, {"___stderrp", &s->v_stderr}, {"_environ", &s->env_ptr},
            {"_optind", &s->optind}, {"_optarg", &s->optarg}, {"_opterr", &s->opterr}, {"_optopt", &s->optopt},
            {"_optreset", &s->optreset},
        };
        void *var = ci_find_shim(data, sizeof data / sizeof *data, symbol);
        if (var) return var;
    }
#define CI_SHIM(name) {"_" #name, (void *)guest_##name}
    static const CiShim table[] = {
        CI_SHIM(getenv), CI_SHIM(setenv), CI_SHIM(unsetenv), CI_SHIM(putenv),
        CI_SHIM(pthread_create), {"_pthread_create_from_mach_thread", (void *)guest_pthread_create},
        {"_pthread_create_suspended_np", (void *)guest_pthread_create_refused}, CI_SHIM(pthread_detach),
        CI_SHIM(pthread_key_create), CI_SHIM(pthread_key_delete), CI_SHIM(pthread_atfork),
        CI_SHIM(sigaction), CI_SHIM(signal), {"_bsd_signal", (void *)guest_signal}, CI_SHIM(sigprocmask), CI_SHIM(raise),
        CI_SHIM(alarm), CI_SHIM(setrlimit), CI_SHIM(setpriority), CI_SHIM(setsid),
        CI_SHIM(task_set_exception_ports), CI_SHIM(task_get_exception_ports),
        CI_SHIM(pthread_kill), CI_SHIM(kill), CI_SHIM(killpg), CI_SHIM(abort),
        {"___assert_rtn", (void *)guest_assert_rtn}, {"__assert", (void *)guest_assert_legacy},
        {"___eprintf", (void *)guest_eprintf}, {"___stack_chk_fail", (void *)guest_stack_chk_fail},
        {"___chk_fail_overflow", (void *)guest_chk_fail_overflow},
        CI_SHIM(err), CI_SHIM(errc), CI_SHIM(errx), CI_SHIM(verr), CI_SHIM(verrc), CI_SHIM(verrx),
        CI_SHIM(atexit), {"___cxa_atexit", (void *)guest_cxa_atexit}, {"___cxa_finalize", (void *)guest_cxa_finalize},
        CI_SHIM(at_quick_exit), {"__tlv_atexit", (void *)guest_tlv_atexit},
        CI_SHIM(read), CI_SHIM(write), CI_SHIM(pread), CI_SHIM(pwrite), CI_SHIM(readv), CI_SHIM(writev), CI_SHIM(fstat),
        CI_SHIM(isatty), CI_SHIM(ioctl), CI_SHIM(fcntl), CI_SHIM(lseek), CI_SHIM(fsync), CI_SHIM(ftruncate), CI_SHIM(close),
        {"___close_nocancel", (void *)guest_close}, {"___open_nocancel", (void *)guest_open}, {"___openat_nocancel", (void *)guest_openat},
        CI_SHIM(dup), CI_SHIM(dup2), CI_SHIM(dup3), CI_SHIM(poll), CI_SHIM(select), CI_SHIM(dprintf), CI_SHIM(vdprintf),
        CI_SHIM(open), CI_SHIM(openat), CI_SHIM(creat), CI_SHIM(shm_open), CI_SHIM(pipe), CI_SHIM(pipe2), CI_SHIM(socket),
        CI_SHIM(socketpair), CI_SHIM(accept), CI_SHIM(connect), CI_SHIM(bind), CI_SHIM(listen), CI_SHIM(shutdown),
        CI_SHIM(getsockname), CI_SHIM(getpeername), CI_SHIM(getsockopt), CI_SHIM(setsockopt), CI_SHIM(send), CI_SHIM(sendto),
        CI_SHIM(sendmsg), CI_SHIM(recv), CI_SHIM(recvfrom), CI_SHIM(recvmsg), CI_SHIM(kqueue), CI_SHIM(mkstemp), CI_SHIM(mkstemps), CI_SHIM(mkostemp),
        CI_SHIM(mkostemps), CI_SHIM(mkstempsat_np), CI_SHIM(mkostempsat_np), CI_SHIM(opendir), CI_SHIM(fdopendir), CI_SHIM(closedir), CI_SHIM(tmpfile),
        CI_SHIM(fopen), CI_SHIM(fdopen), CI_SHIM(fileno), CI_SHIM(fflush),
        CI_SHIM(printf), CI_SHIM(vprintf), CI_SHIM(puts), CI_SHIM(putchar), {"_putchar_unlocked", (void *)guest_putchar},
        CI_SHIM(getchar), {"_getchar_unlocked", (void *)guest_getchar}, CI_SHIM(perror),
        CI_SHIM(getopt), CI_SHIM(getopt_long), CI_SHIM(getopt_long_only),
        CI_SHIM(strtok), CI_SHIM(localtime), CI_SHIM(gmtime), CI_SHIM(ctime), CI_SHIM(dirname), CI_SHIM(basename),
        CI_SHIM(srand), CI_SHIM(rand), CI_SHIM(setlocale),
        CI_SHIM(getcwd), CI_SHIM(chdir), CI_SHIM(fchdir), CI_SHIM(umask), CI_SHIM(mkdir), CI_SHIM(unlink), CI_SHIM(rmdir),
        CI_SHIM(rename), CI_SHIM(readlink), CI_SHIM(symlink), CI_SHIM(link), CI_SHIM(chmod), CI_SHIM(truncate),
        CI_SHIM(mkdirat), CI_SHIM(unlinkat), CI_SHIM(renameat), CI_SHIM(readlinkat), CI_SHIM(symlinkat), CI_SHIM(linkat),
        CI_SHIM(fchmodat), CI_SHIM(faccessat), CI_SHIM(fstatat), CI_SHIM(fts_open),
        CI_SHIM(mkdtemp), CI_SHIM(mktemp), CI_SHIM(remove), CI_SHIM(renamex_np), CI_SHIM(utimes), CI_SHIM(utime), CI_SHIM(utimensat),
        CI_SHIM(statfs), CI_SHIM(statvfs), CI_SHIM(pathconf), CI_SHIM(chown), CI_SHIM(lchown), CI_SHIM(chflags), CI_SHIM(clonefile),
        CI_SHIM(copyfile), CI_SHIM(getattrlist), CI_SHIM(getxattr), CI_SHIM(setxattr), CI_SHIM(listxattr), CI_SHIM(removexattr),
        CI_SHIM(mkfifo), CI_SHIM(mknod), CI_SHIM(scandir), CI_SHIM(glob), CI_SHIM(nftw),
        CI_SHIM(mmap), CI_SHIM(flock), CI_SHIM(lockf), {"_fdatasync", (void *)guest_fsync}, CI_SHIM(fchmod), CI_SHIM(fchown),
        CI_SHIM(fchflags), CI_SHIM(fstatfs), CI_SHIM(fstatvfs), CI_SHIM(futimes), CI_SHIM(futimens), CI_SHIM(fpathconf),
        CI_SHIM(fcopyfile), CI_SHIM(fclonefileat), CI_SHIM(fgetxattr), CI_SHIM(fsetxattr), CI_SHIM(flistxattr), CI_SHIM(fremovexattr),
        CI_SHIM(kevent), CI_SHIM(kevent64),
        CI_SHIM(scanf), CI_SHIM(vscanf), CI_SHIM(scanf_l), CI_SHIM(vscanf_l), CI_SHIM(gets), CI_SHIM(wscanf), CI_SHIM(vwscanf),
        CI_SHIM(wscanf_l), CI_SHIM(vwscanf_l), CI_SHIM(getwchar),
    };
#undef CI_SHIM
    void *base = shim_lookup(install_name, symbol);
    return base ? base : ci_find_shim(table, sizeof table / sizeof *table, symbol);
}

/* Class-level fencing of host async, callback-registration, exception-port, and global-hook APIs
   that can outlive guest pthread quiescence or mutate host process state across CI jobs.
   - Blocks 100% of _xpc_* regardless of install_name.
   - Allowlists only 9 synchronous zero-callback _dispatch_* primitives (used by Rust/C stdlib); blocks all others.
   - Prefix-blocks dyld/notify/workqueue/workgroup/raw-Mach-thread/AIO/CF-event/IOKit/ObjC/malloc/C++ hook classes. */
static int ci_host_lacks(const char *install_name, const char *symbol) {
    (void)install_name;
    if (!symbol || !symbol[0]) return 0;
    if (!strncmp(symbol, "_xpc_", 5)) return 1;
    if (!strncmp(symbol, "_dispatch_", 10)) {
        static const char *const allowed_dispatch[] = {
            "_dispatch_semaphore_create",
            "_dispatch_semaphore_signal",
            "_dispatch_semaphore_wait",
            "_dispatch_time",
            "_dispatch_walltime",
            "_dispatch_once",
            "_dispatch_once_f",
            "_dispatch_release",
            "_dispatch_retain",
        };
        for (size_t i = 0; i < sizeof allowed_dispatch / sizeof *allowed_dispatch; i++) {
            if (!strcmp(symbol, allowed_dispatch[i])) return 0;
        }
        return 1;
    }
    static const char *const blocked_prefixes[] = {
        "__dyld_register_",
        "__dyld_objc_notify_register",
        "_notify_register_",
        "_pthread_workqueue_",
        "_pthread_introspection_",
        "_os_workgroup_",
        "_thread_create",
        "_aio_",
        "_CFRunLoop",
        "_CFMessagePort",
        "_CFMachPort",
        "_CFSocket",
        "_CFFileDescriptor",
        "_CFNotificationCenter",
        "_IONotificationPort",
        "_objc_addLoadImageFunc",
    };
    for (size_t i = 0; i < sizeof blocked_prefixes / sizeof *blocked_prefixes; i++) {
        if (!strncmp(symbol, blocked_prefixes[i], strlen(blocked_prefixes[i]))) return 1;
    }
    static const char *const blocked_exact[] = {
        "_lio_listio",
        "_task_swap_exception_ports",
        "_thread_set_exception_ports",
        "_thread_swap_exception_ports",
        "_CFBundleGetFunctionPointerForName",
        "_CFBundleGetDataPointerForName",
        "_objc_setUncaughtExceptionHandler",
        "_objc_setForwardHandler",
        "_objc_setEnumerationMutationHandler",
        "_sigvec",
        "_sigset",
        "_atexit_b",
        "_abort_with_reason",
        "_abort_with_payload",
        "_terminate_with_reason",
        "_terminate_with_payload",
        "_err_set_exit",
        "_err_set_exit_b",
        "_ualarm",
        "_setitimer",
        "_malloc_logger",
        "__malloc_logger",
        "_malloc_zone_register",
        "_malloc_zone_unregister",
        "_syscall_logger",
        "__ZSt13set_terminatePFvvE",
        "__ZSt14set_unexpectedPFvvE",
    };
    for (size_t i = 0; i < sizeof blocked_exact / sizeof *blocked_exact; i++) {
        if (!strcmp(symbol, blocked_exact[i])) return 1;
    }
    return 0;
}

static void log_line(const char *line) { fprintf(stderr, "%s\n", line); }
static void ci_log_line(const char *line) {
    int fd = g_ci_log_fd;
    if (fd >= 0) dprintf(fd, "%s\n", line);
    else fprintf(stderr, "%s\n", line);
}

typedef struct RunArgs {
    TlImage *exe;
    const char *path;
} RunArgs;

static void *run_thread(void *opaque) {
    RunArgs *a = opaque;
    const char *argv[] = {a->path, NULL};
    static char home[1100];
    const char *tmp = getenv("TMPDIR");
    snprintf(home, sizeof home, "HOME=%s", tmp && *tmp ? tmp : "/tmp"); /* the app's own temporary folder on iOS */
    const char *envp[] = {home, NULL};
    atomic_store(&exit_code, tl_run_main(a->exe, 1, argv, envp));
    fflush(NULL);
    return NULL;
}

/* One program per launch: the loader has no unloading, and the Objective-C and Swift runtimes keep pointing at what
   a program registered, so a second one cannot reuse the region (nor, with the same classes, share the runtimes). */
static _Atomic int runs;
int henge_tl_ran_program(void) { return atomic_load(&runs); }
void henge_tl_mark_ran(void) { atomic_store(&runs, 1); }

int henge_tl_run(const char *path, const char *out_path, char *err, size_t errlen) {
    if (atomic_load(&runs) || !henge_jit_claim_owner(HENGE_JIT_OWNER_TL_SINGLE))
        return snprintf(err, errlen, "One program per launch (or JIT already owned by VM/CI): quit Henge and open it again."), -1;
    HengeDualMapping *jit = henge_ios_jit_get_mapping();
    if (!jit || !jit->rw_addr || !jit->rx_addr) {
        henge_jit_release_owner(HENGE_JIT_OWNER_TL_SINGLE);
        return snprintf(err, errlen, "Turn on JIT first."), -1;
    }
    if (jit->size < 4 * (size_t)TL_REGION) {
        henge_jit_release_owner(HENGE_JIT_OWNER_TL_SINGLE);
        return snprintf(err, errlen, "The JIT region is too small."), -1;
    }
    TlHost host;
    memset(&host, 0, sizeof host);
    size_t at = jit->size - TL_REGION;
    tl_host_init_region(&host, jit->rx_addr + at, jit->rw_addr + at, TL_REGION);
    host.map_install_name = tl_ios_map_install_name;
    host.shim_lookup = shim_lookup;
    host.log = log_line;
    /* From here part of the JIT region may be remapped for the program's data: no Mac in this launch. */
    atomic_store(&henge_tl_ran, 1);
    atomic_store(&runs, 1);
    fprintf(stderr, "henge: tl: loading %s\n", path);
    TlImage *exe = tl_load(&host, path, err, errlen);
    if (!exe) {
        fprintf(stderr, "henge: tl: %s\n", err);
        return -1;
    }
    fprintf(stderr, "henge: tl: loaded at %p, %zu bytes, %d missing symbols\n", tl_image_base(exe), tl_image_size(exe), tl_missing_count());
    /* Not tl_adopt_main_bundle: it hands the whole process's main bundle to the program, and Henge reads its own
       (resources, its build) for the rest of the launch. A program without windows gets by without; an app with
       windows will need it, with Henge's own reads kept apart first. */
    int out = open(out_path, O_CREAT | O_TRUNC | O_WRONLY, 0644);
    fflush(NULL);
    int saved1 = dup(1), saved2 = dup(2);
    if (out >= 0) dup2(out, 1), dup2(out, 2);
    atomic_store(&exit_code, -1);
    RunArgs a = {exe, path};
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setstacksize(&attr, 8u << 20);
    pthread_t t;
    int started = pthread_create(&t, &attr, run_thread, &a) == 0;
    pthread_attr_destroy(&attr);
    if (started) pthread_join(t, NULL);
    fflush(NULL);
    if (saved1 >= 0) dup2(saved1, 1), close(saved1);
    if (saved2 >= 0) dup2(saved2, 2), close(saved2);
    if (out >= 0) close(out);
    if (!started) return snprintf(err, errlen, "No thread for the program."), -1;
    int code = atomic_load(&exit_code);
    fprintf(stderr, "henge: tl: %s returned %d\n", path, code);
    return code;
}

/* ---- multi-run CI worker execution (persistent JIT bump arena) ---- */
#define CI_ALL_SLOTS ((1u << CI_MAX_SLOTS) - 1)
/* The loader frees replaced images only when nothing runs, and holds 64 at most: let every slot drain before that. */
#define CI_COLD_LOADS_PER_IDLE 32
static pthread_mutex_t g_ci_init_mu = PTHREAD_MUTEX_INITIALIZER; /* one-time init, the slot mask and the cold-load count */
static pthread_mutex_t g_ci_load_mu = PTHREAD_MUTEX_INITIALIZER; /* the arena reserve check together with its load */
static pthread_cond_t g_ci_slot_cond = PTHREAD_COND_INITIALIZER;
static unsigned g_ci_slot_mask = 0;
static int g_ci_cold_loads = 0;
static TlHost g_ci_host;
static _Atomic int g_ci_host_ready = 0;
static _Atomic size_t g_ci_jit_total = 0;
static _Atomic int g_ci_jobs_run = 0;
static _Atomic int g_ci_active_slots = 0;
static _Atomic int g_ci_wedged = 0;
#define CI_WEDGED "CI worker is wedged after an earlier timed-out or orphaned guest thread; relaunch iDream."

static int ci_host_ready(void) { return atomic_load_explicit(&g_ci_host_ready, memory_order_acquire); }

size_t henge_tl_ci_jit_used(void) { return ci_host_ready() ? __atomic_load_n(&g_ci_host.used, __ATOMIC_RELAXED) : 0; }

size_t henge_tl_ci_jit_total(void) {
    size_t s = atomic_load(&g_ci_jit_total);
    if (!s) {
        HengeDualMapping *jit = henge_ios_jit_get_mapping();
        if (jit) s = jit->size;
    }
    return s;
}

int henge_tl_ci_jit_available(void) {
    int owner = henge_jit_current_owner();
    return (owner == HENGE_JIT_OWNER_NONE || owner == HENGE_JIT_OWNER_TL_CI) ? 1 : 0;
}

const char *henge_tl_ci_jit_owner_name(void) {
    switch (henge_jit_current_owner()) {
    case HENGE_JIT_OWNER_NONE: return "none";
    case HENGE_JIT_OWNER_VM: return "vm";
    case HENGE_JIT_OWNER_TL_SINGLE: return "tl_single";
    case HENGE_JIT_OWNER_TL_APP: return "tl_app";
    case HENGE_JIT_OWNER_TL_CI: return "tl_ci";
    default: return "unknown";
    }
}

int henge_tl_ci_jit_mode(void) { return ci_host_ready() ? __atomic_load_n(&g_ci_host.jit_mode, __ATOMIC_RELAXED) : 0; }
int henge_tl_ci_loaded_images(void) { return ci_host_ready() ? __atomic_load_n(&g_ci_host.loaded_images, __ATOMIC_RELAXED) : 0; }
int henge_tl_ci_tlv_images(void) { return ci_host_ready() ? __atomic_load_n(&g_ci_host.tlv_images, __ATOMIC_RELAXED) : 0; }
int henge_tl_ci_rx_cache_entries(void) { return ci_host_ready() ? __atomic_load_n(&g_ci_host.rx_cache_entries, __ATOMIC_RELAXED) : 0; }
int henge_tl_ci_jobs_run(void) { return atomic_load(&g_ci_jobs_run); }
uint64_t henge_tl_ci_keys_reclaimed(void) { return atomic_load(&g_ci_keys_reclaimed); }
int henge_tl_ci_in_flight(void) { return atomic_load(&g_ci_active_slots); }
int henge_tl_ci_wedged(void) { return atomic_load(&g_ci_wedged); }

static void ci_logf(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    vdprintf(g_ci_log_fd >= 0 ? g_ci_log_fd : 2, fmt, ap);
    va_end(ap);
}

static void *ci_run_thread(void *opaque) {
    CiSlot *s = opaque;
    tls_ci_slot = s;
    tl_set_thread_cwd(s->cwd_dirfd);
    /* Publish supervised thread ID inside the child BEFORE any guest constructor or main() instruction runs. */
    s->main_guest_tid = pthread_self();
    atomic_store_explicit(&s->main_guest_active, 1, memory_order_release);
    pthread_cleanup_push(ci_leave_thread, NULL);
    pthread_cleanup_push(ci_end_thread, s);
    int rc = 0;
    if (ci_sync_cwd(s, ".") != 0) {
        s->loader_err = 1;
        snprintf(s->loader_err_msg, sizeof s->loader_err_msg, "Failed to enter the working directory: %s", strerror(errno));
    } else {
        rc = tl_run_main_ex(s->exe, s->argc, s->argv, (const char *const *)s->env_items,
                            &s->loader_err, s->loader_err_msg, sizeof s->loader_err_msg);
    }
    if (!s->loader_err) {
        atomic_store(&s->exit_code, rc & 0xFF);
        if (!atomic_load(&s->worker_exited)) {
            ci_run_tlv_exits(1);
            ci_run_atexit(s, NULL, 0);
        }
    }
    (void)ci_flush(s);
    pthread_cleanup_pop(1);
    pthread_cleanup_pop(1);
    return NULL;
}

/* Supervises pthread_join(guest_tid) so completion is signaled only AFTER actual thread exit (post-TLS destructors). */
static void *ci_joiner_thread(void *opaque) {
    CiSlot *s = opaque;
    int jrc = pthread_join(s->guest_tid, NULL);
    pthread_mutex_lock(&s->mu);
    s->join_rc = jrc;
    s->done = 1;
    pthread_cond_broadcast(&s->cond);
    pthread_mutex_unlock(&s->mu);
    return NULL;
}

static void ci_on_missing_call(const char *symbol) {
    CiSlot *s = tls_ci_slot;
    ci_logf("henge: ci: guest called unsupported symbol %s -> failing with exit 127\n", symbol ? symbol : "?");
    if (s && symbol) {
        pthread_mutex_lock(&s->mu);
        if (!s->missing_called[0]) snprintf(s->missing_called, sizeof s->missing_called, "%s", symbol);
        pthread_mutex_unlock(&s->mu);
    }
    ci_exit(s, 127, CI_EXIT_NOW);
}

static void *ci_pipe_drain_thread(void *opaque) {
    CiPipeDrain *d = opaque;
    CiSlot *s = d->slot;
    int fd = s->drain_fd[d - s->drain];
    uint8_t tmp[32768];
    for (;;) {
        ssize_t r = read(fd, tmp, sizeof tmp);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) break;
        pthread_mutex_lock(&s->mu);
        d->total += (size_t)r;
        if (d->buf && d->captured < d->cap) {
            size_t avail = d->cap - d->captured;
            size_t n = (size_t)r < avail ? (size_t)r : avail;
            memcpy(d->buf + d->captured, tmp, n);
            d->captured += n;
        }
        pthread_mutex_unlock(&s->mu);
    }
    pthread_mutex_lock(&s->mu);
    d->done = 1;
    pthread_cond_broadcast(&s->cond);
    pthread_mutex_unlock(&s->mu);
    return NULL;
}

static int ci_wait_done(CiSlot *s, const int *done, const struct timespec *deadline) {
    pthread_mutex_lock(&s->mu);
    while (!*done && pthread_cond_timedwait(&s->cond, &s->mu, deadline) != ETIMEDOUT) {}
    int r = *done;
    pthread_mutex_unlock(&s->mu);
    return r;
}

/* Leaves a drainer running in a slot that is never used again, without the caller's buffer. */
static void ci_abandon_drain(CiPipeDrain *d) {
    pthread_mutex_lock(&d->slot->mu);
    d->buf = NULL;
    d->cap = 0;
    pthread_mutex_unlock(&d->slot->mu);
    pthread_detach(d->tid);
}

static struct timespec ci_deadline(int seconds) {
    struct timespec t;
    clock_gettime(CLOCK_REALTIME, &t);
    t.tv_sec += seconds;
    return t;
}

static int ci_later(const struct timespec *a, const struct timespec *b) {
    return a->tv_sec != b->tv_sec ? a->tv_sec > b->tv_sec : a->tv_nsec >= b->tv_nsec;
}

/* Forgets the number first: once closed, another job may be given it, and must be able to close it. */
static void ci_close_fd(_Atomic int *fd, FILE *fp) {
    int n = atomic_exchange(fd, 0);
    if (fp) fclose(fp);
    else if (n > 0) close(n);
}

/* Closes and frees what a slot without running guest threads holds. 0 when a drainer did not finish by the deadline:
   the slot must then never be used again. */
static int ci_slot_close(CiSlot *s, const struct timespec *deadline, int retain_backing) {
    int ok = 1;
    for (size_t i = 0; i < s->files_count; i++) {
        fpurge(s->files[i]);
        ci_release_file(s, s->files[i]);
        fclose(s->files[i]);
    }
    for (int fd = 3; fd < CI_MAX_OWNED_FD; fd++) {
        if (ci_disown_fd(s, fd)) close(fd);
    }
    /* Closing the last write ends signals EOF to both drainer threads. */
    ci_close_fd(&s->real_fd[0], s->v_stdin);
    ci_close_fd(&s->real_fd[1], s->v_stdout);
    ci_close_fd(&s->real_fd[2], s->v_stderr);
    ci_close_fd(&s->cwd_dirfd, NULL);
    for (int i = 0; i < 2; i++) {
        CiPipeDrain *d = &s->drain[i];
        if (d->started && !ci_wait_done(s, &d->done, deadline)) {
            ci_abandon_drain(d);
            ok = 0;
            continue;
        }
        if (d->started) pthread_join(d->tid, NULL);
        ci_close_fd(&s->drain_fd[i], NULL);
    }
    if (retain_backing) return ok;
    for (size_t i = 0; i < s->env_count; i++) free(s->env_items[i]);
    free(s->env_items);
    free(s->argv);
    free(s->files);
    free(s->atexit);
    return ok;
}

#if defined(__APPLE__) && defined(__aarch64__)
static void *ci_probe_export(void *handle, const char *sym, const char *expected_base, char *err, size_t errlen) {
    (void)dlerror();
    void *p = dlsym(handle, sym);
    if (!p) return snprintf(err, errlen, "Missing required native export %s in %s.", sym, expected_base), NULL;
    Dl_info info = {0};
    const char *base = (dladdr(p, &info) && info.dli_fname) ? strrchr(info.dli_fname, '/') : NULL;
    base = base ? base + 1 : (info.dli_fname ? info.dli_fname : "");
    if (strcmp(base, expected_base) != 0)
        return snprintf(err, errlen, "Export %s provider mismatch (expected %s).", sym, expected_base), NULL;
    return p;
}

static int ci_probe_swift_runtime(char *err, size_t errlen) {
    (void)dlerror();
    void *h_swift = dlopen("/usr/lib/swift/libswiftCore.dylib", RTLD_NOLOAD | RTLD_LAZY);
    if (!h_swift) return snprintf(err, errlen, "Native libswiftCore.dylib handle unavailable."), 0;
    (void)dlerror();
    void *h_objc = dlopen("/usr/lib/libobjc.A.dylib", RTLD_NOLOAD | RTLD_LAZY);
    if (!h_objc) return dlclose(h_swift), snprintf(err, errlen, "Native libobjc.A.dylib handle unavailable."), 0;
    static const char *const sw[] = {
        "$ss26_stdlib_isOSVersionAtLeastyBi1_Bw_BwBwtF", "swift_registerProtocols",
        "swift_registerProtocolConformances", "swift_registerTypeMetadataRecords",
        "swift_stdlib_isStackAllocationSafe", "swift_isClassType",
    };
    static const char *const ob[] = {"_objc_map_images", "_objc_load_image"};
    void *avail = ci_probe_export(h_swift, sw[0], "libswiftCore.dylib", err, errlen);
    int ok = avail != NULL;
    for (size_t i = 1; ok && i < sizeof sw / sizeof *sw; i++) ok = ci_probe_export(h_swift, sw[i], "libswiftCore.dylib", err, errlen) != NULL;
    for (size_t i = 0; ok && i < sizeof ob / sizeof *ob; i++) ok = ci_probe_export(h_objc, ob[i], "libobjc.A.dylib", err, errlen) != NULL;
    dlclose(h_objc);
    dlclose(h_swift);
    if (ok) g_swift_ios_avail = (swift_ios_avail_fn)avail;
    return ok;
}
#else
static int ci_probe_swift_runtime(char *err, size_t errlen) {
    return snprintf(err, errlen, "Single-use Swift mode is unavailable on this host."), 0;
}
#endif

static int ci_latch_mode_locked(int ci_once) {
    if (ci_once < 0 || ci_once > 2) return 0;
    if (!g_ci_mode_latched) {
        if (atomic_load_explicit(&g_ci_host_ready, memory_order_relaxed) ||
            atomic_load(&g_ci_active_slots) != 0 || g_ci_slot_mask != 0)
            return 0;
        atomic_store_explicit(&g_ci_once, ci_once, memory_order_release);
        g_ci_mode_latched = 1;
        return 1;
    }
    return atomic_load_explicit(&g_ci_once, memory_order_relaxed) == ci_once;
}

int henge_tl_ci_init_mode(int ci_once) {
    pthread_mutex_lock(&g_ci_init_mu);
    int ok = ci_latch_mode_locked(ci_once);
    pthread_mutex_unlock(&g_ci_init_mu);
    return ok ? 0 : -1;
}

static int ci_init_host(HengeDualMapping *jit, char *err, size_t errlen) {
    int ci_once = atomic_load_explicit(&g_ci_once, memory_order_relaxed);
    if (ci_once && !ci_probe_swift_runtime(err, errlen)) return 0;
    const char *home = getenv("HOME");
    int fd = open(home ? home : "/", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    g_ci_thread_fchdir = (int (*)(int))dlsym(RTLD_DEFAULT, "pthread_fchdir_np");
    int ok = fd >= 0 && g_ci_thread_fchdir && g_ci_thread_fchdir(fd) == 0 && g_ci_thread_fchdir(-1) == 0;
    if (fd >= 0) close(fd);
    if (!ok) return snprintf(err, errlen, "Per-thread working directories are unavailable."), 0;
    while ((fd = open("/dev/null", O_RDWR | O_CLOEXEC)) >= 0 && fd < 3) {}
    if (fd >= 0) close(fd);
    for (int i = 0; ok && i < 2; i++)
        if (g_ci_null_fd[i] < 0) ok = (g_ci_null_fd[i] = open("/dev/null", (i ? O_RDONLY : O_WRONLY) | O_CLOEXEC)) >= 0;
    if (!ok) return snprintf(err, errlen, "No file descriptors for the worker: %s", strerror(errno)), 0;
    if (atomic_load(&runs) || atomic_load(&henge_tl_ran) || !henge_jit_claim_owner(HENGE_JIT_OWNER_TL_CI))
        return snprintf(err, errlen, "Another Mac app or VM already owns the JIT region in this launch; relaunch iDream."), 0;
    if (g_ci_log_fd < 0) g_ci_log_fd = dup(2);
    (void)signal(SIGPIPE, SIG_IGN);
    for (int i = 0; i < CI_MAX_SLOTS; i++) {
        pthread_mutex_init(&g_ci_slots[i].mu, NULL);
        pthread_cond_init(&g_ci_slots[i].cond, NULL);
    }
    static char g_ci_jobs_prefix[PATH_MAX];
    char root[PATH_MAX];
    snprintf(root, sizeof root, "%s/Documents/CI", home ? home : "");
    if (!realpath(root, g_ci_root)) g_ci_root[0] = '\0';
    tl_host_init_region(&g_ci_host, jit->rx_addr, jit->rw_addr, jit->size);
    if (!ci_once && g_ci_root[0] && snprintf(g_ci_jobs_prefix, sizeof g_ci_jobs_prefix, "%s/jobs/", g_ci_root) < (int)sizeof g_ci_jobs_prefix)
        g_ci_host.ephemeral_prefix = g_ci_jobs_prefix;
    g_ci_host.map_install_name = tl_ios_map_install_name;
    g_ci_host.shim_lookup = ci_shim_lookup;
    g_ci_host.host_lacks = ci_host_lacks;
    g_ci_host.log = ci_log_line;
    g_ci_host.processes_as_threads = 0;
    g_ci_host.no_processes = 1;
    g_ci_host.ios_kernel_rules = 1;
    g_ci_host.soft_missing = 0;
    g_ci_host.on_missing_call = ci_on_missing_call;
    g_ci_host.case_insensitive_fs = 1;
    g_ci_host.snapshot_data = ci_once ? 0 : 1;
    g_ci_host.require_snapshot = ci_once ? 0 : 1;
    g_ci_host.strict = ci_once ? 1 : 0;
    g_ci_host.ci_once = (uint8_t)ci_once;
    g_ci_host.defer_init = 1;
    g_ci_host.forbid_resolvers = 1;
    g_ci_host.environ_ptr = ci_environ_ptr;
    tl_probe_jit_modes(&g_ci_host);
    void *fn = tl_runtime_lookup("_openat");
    if (fn) g_ci_openat = (int (*)(int, const char *, int, ...))fn;
    if ((fn = tl_runtime_lookup("_fstatat"))) g_ci_fstatat = (int (*)(int, const char *, struct stat *, int))fn;
    if ((fn = tl_runtime_lookup("_opendir"))) g_ci_opendir = (DIR *(*)(const char *))fn;
    if ((fn = tl_runtime_lookup("_mmap"))) g_ci_mmap = (void *(*)(void *, size_t, int, int, int, off_t))fn;
    ci_route_host_stdio();
    atomic_store(&g_ci_jit_total, g_ci_host.size);
    atomic_store(&henge_tl_ran, 1);
    henge_tl_mark_ran();
    atomic_store_explicit(&g_ci_host_ready, 1, memory_order_release);
    return 1;
}

/* A free slot (one that already has the program loaded, if any), waiting while there is none; NULL with a reason in rc and err. */
static CiSlot *ci_slot_acquire(HengeDualMapping *jit, const char *path, int (*start_timeout)(void *), void *ctx, int ci_once, int *rc,
                               char *err, size_t errlen) {
    CiSlot *s = NULL;
    *rc = -1;
    pthread_mutex_lock(&g_ci_init_mu);
    if (!ci_latch_mode_locked(ci_once)) {
        snprintf(err, errlen, "CI execution mode mismatch; relaunch required.");
        pthread_mutex_unlock(&g_ci_init_mu);
        return NULL;
    }
    if (atomic_load_explicit(&g_ci_once, memory_order_relaxed)) {
        if (atomic_load(&g_ci_wedged)) {
            snprintf(err, errlen, "%s", CI_WEDGED);
        } else if (g_ci_once_consumed || g_ci_slot_mask != 0 || atomic_load(&g_ci_active_slots) != 0 ||
                   atomic_load_explicit(&g_ci_host_ready, memory_order_relaxed)) {
            snprintf(err, errlen, "Single-use CI mode already consumed; relaunch required.");
        } else {
            g_ci_once_consumed = 1;
            if (ci_init_host(jit, err, errlen)) {
                g_ci_slot_mask |= 1u;
                atomic_fetch_add(&g_ci_active_slots, 1);
                s = &g_ci_slots[0];
            }
        }
        pthread_mutex_unlock(&g_ci_init_mu);
        return s;
    }
    while (!atomic_load(&g_ci_wedged) && (g_ci_slot_mask == CI_ALL_SLOTS || (g_ci_slot_mask && g_ci_cold_loads >= CI_COLD_LOADS_PER_IDLE))) {
        struct timespec next = ci_deadline(0);
        next.tv_nsec += 100000000;
        if (next.tv_nsec >= 1000000000) next.tv_sec++, next.tv_nsec -= 1000000000;
        pthread_cond_timedwait(&g_ci_slot_cond, &g_ci_init_mu, &next);
        pthread_mutex_unlock(&g_ci_init_mu);
        if (start_timeout(ctx) <= 0) return *rc = -4, NULL;
        pthread_mutex_lock(&g_ci_init_mu);
    }
    if (atomic_load(&g_ci_wedged)) {
        snprintf(err, errlen, "%s", CI_WEDGED);
    } else if (atomic_load_explicit(&g_ci_host_ready, memory_order_relaxed) || ci_init_host(jit, err, errlen)) {
        int pick = __builtin_ctz(~g_ci_slot_mask);
        for (int i = 0; i < CI_MAX_SLOTS; i++) {
            if ((g_ci_slot_mask >> i & 1) || !tl_image_is_cached_ns(path, i + 1)) continue;
            pick = i;
            break;
        }
        if (!g_ci_slot_mask) g_ci_cold_loads = 0;
        g_ci_slot_mask |= 1u << pick;
        atomic_fetch_add(&g_ci_active_slots, 1);
        s = &g_ci_slots[pick];
    }
    pthread_mutex_unlock(&g_ci_init_mu);
    return s;
}

/* A slot whose job failed closed (-2) keeps its place: its threads may still run in it. */
static int ci_slot_release(CiSlot *s, int cold, int rc) {
    pthread_mutex_lock(&g_ci_init_mu);
    g_ci_cold_loads += cold;
    atomic_fetch_sub(&g_ci_active_slots, 1);
    if (rc == -2) atomic_store(&g_ci_wedged, 1);
    else if (!atomic_load_explicit(&g_ci_once, memory_order_relaxed)) g_ci_slot_mask &= ~(1u << (s - g_ci_slots));
    pthread_cond_broadcast(&g_ci_slot_cond);
    pthread_mutex_unlock(&g_ci_init_mu);
    return rc;
}

static size_t ci_arena_used(void) { return __atomic_load_n(&g_ci_host.used, __ATOMIC_RELAXED); }

static TlImage *ci_load(const char *path, int ns, int *cold, char *err, size_t errlen) {
    TlImage *exe = NULL;
    size_t reserve = 0, used;
    struct stat st;
    pthread_mutex_lock(&g_ci_load_mu);
    used = ci_arena_used();
    *cold = !tl_image_is_cached_ns(path, ns);
    if (*cold) {
        if (__atomic_load_n(&g_ci_host.jit_mode, __ATOMIC_RELAXED) == 1 && g_ci_host.estimate_jit_need) {
            size_t est = g_ci_host.estimate_jit_need(path);
            reserve = est ? (est > SIZE_MAX - (8u << 20) ? SIZE_MAX : est + (8u << 20)) : 0;
            if (reserve > 0 && reserve < (16u << 20)) reserve = 16u << 20;
        } else {
            reserve = 16u << 20;
            if (stat(path, &st) == 0 && st.st_size > 0 && (size_t)st.st_size + (8u << 20) > reserve)
                reserve = (size_t)st.st_size + (8u << 20);
        }
    }
    if (g_ci_host.size < used || g_ci_host.size - used < reserve) {
        snprintf(err, errlen, "JIT arena remaining (%zu MiB) is below admission reserve (%zu MiB) for new binary; relaunch iDream.",
                 (g_ci_host.size > used ? g_ci_host.size - used : 0) >> 20, reserve >> 20);
        ci_logf("henge: ci: admission rejected: %s\n", err);
        *cold = -1;
    } else {
        ci_logf("henge: ci: loading %s in slot %d (arena %zu/%zu MiB)\n", path, ns, used >> 20, g_ci_host.size >> 20);
        exe = tl_load_in_ns(&g_ci_host, path, ns, err, errlen);
        if (!exe) ci_logf("henge: ci: load failed: %s\n", err);
    }
    pthread_mutex_unlock(&g_ci_load_mu);
    return exe;
}

/* The job's arguments, environment, working directory, stdio and capture threads. 0, or -1 with a reason: ci_slot_close undoes it. */
static int ci_slot_open(CiSlot *s, const char *path, int argc, const char *const *argv, int envc, const char *const *envp, const char *cwd,
                        const char *in_path, HengeCiCapture *cap, char *err, size_t errlen) {
    if (argc <= 0 || !argv) argc = 1, argv = &path;
    s->argc = argc;
    if (!(s->argv = calloc((size_t)argc + 1, sizeof *s->argv))) return snprintf(err, errlen, "Out of memory allocating argv."), -1;
    memcpy(s->argv, argv, (size_t)argc * sizeof *s->argv);
    const char *tmp = getenv("TMPDIR");
    if (!tmp || !*tmp) tmp = "/tmp";
    int env_ok = ci_env_set(s, "HOME", 4, tmp, 1) == 0 && ci_env_set(s, "TMPDIR", 6, tmp, 1) == 0 && ci_env_put(s, "PATH=/usr/bin:/bin") == 0;
    for (int i = 0; env_ok && envp && i < envc; i++) {
        if (envp[i] && envp[i][0] != '=' && strchr(envp[i], '=')) env_ok = ci_env_put(s, envp[i]) == 0;
    }
    if (!env_ok) return snprintf(err, errlen, "Out of memory building guest environment."), -1;

    s->cwd_dirfd = open(cwd && *cwd ? cwd : ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (s->cwd_dirfd < 0 || fcntl(s->cwd_dirfd, F_GETPATH, s->job_root) != 0)
        return snprintf(err, errlen, "Failed to open working directory %s: %s", cwd ? cwd : ".", strerror(errno)), -1;
    atomic_store(&s->cwd_gen, 1);

    const char *actual_in = (in_path && *in_path) ? in_path : "/dev/null";
    struct stat st;
    int out[2] = {0, 0}, errs[2] = {0, 0};
    s->real_fd[0] = open(actual_in, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    if (s->real_fd[0] >= 0 && (fstat(s->real_fd[0], &st) != 0 || !(S_ISREG(st.st_mode) || !strcmp(actual_in, "/dev/null"))))
        return snprintf(err, errlen, "stdin_path must be a regular file or /dev/null."), -1;
    int ok = s->real_fd[0] >= 0 && fcntl(s->real_fd[0], F_SETFL, 0) == 0 && pipe(out) == 0;
    s->drain_fd[0] = out[0], s->real_fd[1] = out[1];
    ok = ok && pipe(errs) == 0;
    s->drain_fd[1] = errs[0], s->real_fd[2] = errs[1];
    for (int i = 0; ok && i < 2; i++) ok = fcntl(s->drain_fd[i], F_SETFD, FD_CLOEXEC) == 0 && fcntl(s->real_fd[i + 1], F_SETFD, FD_CLOEXEC) == 0;
    ok = ok && (s->v_stdin = fdopen(s->real_fd[0], "r")) && (s->v_stdout = fdopen(s->real_fd[1], "w")) &&
         (s->v_stderr = fdopen(s->real_fd[2], "w"));
    if (!ok) return snprintf(err, errlen, "Failed to set up stdio pipes: %s", strerror(errno)), -1;
    setvbuf(s->v_stderr, NULL, _IONBF, 0);

    s->drain[0] = (CiPipeDrain){.slot = s, .buf = cap ? cap->stdout_buf : NULL, .cap = cap ? cap->stdout_cap : 0};
    s->drain[1] = (CiPipeDrain){.slot = s, .buf = cap ? cap->stderr_buf : NULL, .cap = cap ? cap->stderr_cap : 0};
    for (int i = 0; i < 2; i++) {
        if (pthread_create(&s->drain[i].tid, NULL, ci_pipe_drain_thread, &s->drain[i]) != 0)
            return snprintf(err, errlen, "Failed to spawn stdio capture threads."), -1;
        s->drain[i].started = 1;
    }
    return 0;
}

/* Runs the job's main thread to its end and all its threads' ends. 0, 1 if it could not start, or -2 with a reason
   when guest code may still be running. */
static int ci_slot_execute(CiSlot *s, const char *path, int timeout_sec, const struct timespec *deadline, char *err, size_t errlen) {
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setstacksize(&attr, 8u << 20);
    pthread_mutex_lock(&g_ci_init_mu);
    int fenced = atomic_load(&g_ci_wedged), started = !fenced && pthread_create(&s->guest_tid, &attr, ci_run_thread, s) == 0;
    pthread_mutex_unlock(&g_ci_init_mu);
    pthread_attr_destroy(&attr);
    if (!started) return snprintf(err, errlen, "%s", fenced ? CI_WEDGED : "No thread for the program."), 1;
    pthread_t joiner;
    int alive = 0;
    if (pthread_create(&joiner, NULL, ci_joiner_thread, s) != 0) {
        /* Fail closed: detach running guest thread and wedge worker rather than risking an unbounded join. */
        pthread_detach(s->guest_tid);
        snprintf(err, errlen, "Failed to spawn guest join supervisor; worker fenced until iDream relaunch.");
    } else if (!ci_wait_done(s, &s->done, deadline)) {
        pthread_detach(joiner);
        snprintf(err, errlen, "Execution timed out after %ds; worker thread wedged until iDream relaunch.", timeout_sec);
    } else {
        pthread_join(joiner, NULL);
        atomic_store(&s->main_guest_active, 0);
        /* Wait up to 500ms (bounded by the deadline) for kernel termination of all guest-spawned pthreads. */
        for (int w = 0; s->join_rc == 0 && (alive = ci_reap_finished_guest_threads(s)) > 0 && w < 50; w++) {
            struct timespec now = ci_deadline(0);
            if (ci_later(&now, deadline)) break;
            usleep(10000);
        }
        if (s->join_rc == 0 && alive == 0) {
            if (!atomic_load(&s->no_flush)) ci_flush_quiesced(s);
            return 0;
        }
        if (s->join_rc != 0) snprintf(err, errlen, "Guest main thread join failed (rc=%d); worker fenced until iDream relaunch.", s->join_rc);
        else snprintf(err, errlen, "Guest left %d orphaned thread(s) alive after exit; worker fenced until iDream relaunch.", alive);
    }
    ci_logf("henge: ci: %s: %s\n", path, err);
    ci_abandon_drain(&s->drain[0]);
    ci_abandon_drain(&s->drain[1]);
    return -2;
}

int henge_tl_run_ci_mode(const char *path, int argc, const char *const *argv, int envc, const char *const *envp,
                         const char *cwd, const char *in_path, int (*start_timeout)(void *ctx), void *ctx,
                         int ci_once, HengeCiCapture *cap, char *err, size_t errlen) {
    if (cap) {
        cap->stdout_captured = 0;
        cap->stdout_total = 0;
        cap->stderr_captured = 0;
        cap->stderr_total = 0;
        cap->snapshot_reset = 0;
        cap->missing_bound = 0;
        cap->missing_called[0] = '\0';
    }
    HengeDualMapping *jit = henge_ios_jit_get_mapping();
    if (!jit || !jit->rw_addr || !jit->rx_addr) {
        snprintf(err, errlen, "Turn on JIT first.");
        return -1;
    }
    int rc;
    CiSlot *s = ci_slot_acquire(jit, path, start_timeout, ctx, ci_once, &rc, err, errlen);
    if (!s) return rc;
    int once = atomic_load_explicit(&g_ci_once, memory_order_relaxed);
    memset((char *)s + offsetof(CiSlot, exit_code), 0, sizeof *s - offsetof(CiSlot, exit_code));
    s->optind = s->opterr = s->optreset = 1;
    s->umask = 0022;
    s->rand_seed = 1;
    s->guest_sigs[SIGPIPE].sa_handler = SIG_IGN;
    atomic_store(&s->exit_code, -1);

    int ns = (int)(s - g_ci_slots) + 1, cold;
    s->exe = ci_load(path, ns, &cold, err, errlen);
    if (!s->exe) return ci_slot_release(s, cold > 0, cold < 0 ? -3 : -1);
    int miss_bound = tl_image_missing_count(s->exe), was_dirty = tl_image_needs_reset(s->exe);
    ci_logf("henge: ci: loaded at %p, %zu bytes, %d missing symbols\n", tl_image_base(s->exe), tl_image_size(s->exe), miss_bound);
    if (!once && !tl_reset_ns_dirty(ns)) {
        snprintf(err, errlen, "A previously executed image or dependency lacks a complete writable-segment snapshot; worker fenced until iDream relaunch.");
        return ci_slot_release(s, cold, -2);
    }
    if (cap) {
        cap->missing_bound = miss_bound;
        cap->snapshot_reset = !once && (was_dirty || tl_image_runs(s->exe) > 0);
    }

    struct timespec deadline = ci_deadline(2);
    int timeout_sec = 0;
    rc = ci_slot_open(s, path, argc, argv, envc, envp, cwd, in_path, cap, err, errlen);
    if (rc == 0 && (timeout_sec = start_timeout(ctx)) <= 0) rc = -4;
    if (rc != 0) {
        if (!once) tl_quiesce_reap_ns(ns);
        return ci_slot_release(s, cold, ci_slot_close(s, &deadline, once) ? rc : -2);
    }
    deadline = ci_deadline(timeout_sec);
    int ran = ci_slot_execute(s, path, timeout_sec, &deadline, err, errlen);
    if (ran < 0) return ci_slot_release(s, cold, -2);

    /* Confirmed quiescence: main guest thread joined and all spawned guest Mach thread ports are dead.
       Safe to reclaim guest pthread keys, free the job's tables, and drop the namespace's execution pins. */
    if (!once) {
        ci_reclaim_guest_pthread_keys(s);
        tl_quiesce_reap_ns(ns);
    }
    /* Bound capture drain under the execution deadline (and max 2s post-exit) so a leaked dup'd fd cannot hang CI. */
    struct timespec drain_deadline = ci_deadline(2);
    if (ci_later(&drain_deadline, &deadline)) drain_deadline = deadline;
    if (!ci_slot_close(s, &drain_deadline, once)) {
        snprintf(err, errlen, "Guest retained an open stdout/stderr descriptor past exit; worker fenced until iDream relaunch.");
        ci_logf("henge: ci: %s teardown failed; wedging worker\n", path);
        return ci_slot_release(s, cold, -2);
    }
    if (cap) {
        cap->stdout_captured = s->drain[0].captured;
        cap->stdout_total = s->drain[0].total;
        cap->stderr_captured = s->drain[1].captured;
        cap->stderr_total = s->drain[1].total;
        snprintf(cap->missing_called, sizeof cap->missing_called, "%s", s->missing_called);
    }
    if (ran > 0 || s->loader_err) {
        if (s->loader_err) snprintf(err, errlen, "%s", s->loader_err_msg[0] ? s->loader_err_msg : "Loader failure before guest entry.");
        ci_logf("henge: ci: %s did not start: %s\n", path, err);
        return ci_slot_release(s, cold, -1);
    }

    int worker_exited = atomic_load(&s->worker_exited);
    int code = atomic_load(worker_exited ? &s->worker_exit_code : &s->exit_code);
    if (s->missing_called[0]) {
        snprintf(err, errlen, "Guest invoked unsupported macOS symbol: %s", s->missing_called);
    } else if (worker_exited) {
        snprintf(err, errlen, "Guest worker thread invoked exit(%d); process-wide exit from non-main threads is unsupported in CI mode.", code);
    }
    atomic_fetch_add(&g_ci_jobs_run, 1);
    ci_logf("henge: ci: %s returned %d (stdout=%zuB stderr=%zuB)\n", path, code, s->drain[0].total, s->drain[1].total);
    return ci_slot_release(s, cold, code);
}

int henge_tl_run_ci(const char *path, int argc, const char *const *argv, int envc, const char *const *envp,
                    const char *cwd, const char *in_path, int (*start_timeout)(void *ctx), void *ctx,
                    HengeCiCapture *cap, char *err, size_t errlen) {
    return henge_tl_run_ci_mode(path, argc, argv, envc, envp, cwd, in_path, start_timeout, ctx, 0, cap, err, errlen);
}

/* ---- built-in streaming tar extractor (USTAR + PAX + GNU LongLink + base-256) ---- */
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

static unsigned long long g_tl_tar_done = 0;
static unsigned long long g_tl_tar_total = 0;

void henge_tl_tar_progress(unsigned long long *done, unsigned long long *total) {
    if (done) *done = __atomic_load_n(&g_tl_tar_done, __ATOMIC_RELAXED);
    if (total) *total = __atomic_load_n(&g_tl_tar_total, __ATOMIC_RELAXED);
}

static void tl_tar_set_err(char *err, size_t errlen, const char *fmt, ...) {
    if (!err || errlen == 0) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

static int tl_tar_is_zero(const unsigned char *h) {
    for (int i = 0; i < 512; i++) if (h[i]) return 0;
    return 1;
}

static int tl_tar_parse_num(const unsigned char *p, size_t n, uint64_t *out, int allow_b256) {
    if (allow_b256 && n > 0 && (p[0] & 0x80u)) {
        if (p[0] & 0x40u) return 0;
        uint64_t v = p[0] & 0x7fu;
        for (size_t i = 1; i < n; i++) {
            if (v > (UINT64_MAX >> 8)) return 0;
            v = (v << 8) | p[i];
        }
        *out = v;
        return 1;
    }
    size_t i = 0;
    while (i < n && (p[i] == ' ' || p[i] == '\0')) i++;
    if (i == n) { *out = 0; return 1; }
    uint64_t v = 0;
    int any = 0;
    for (; i < n && p[i] >= '0' && p[i] <= '7'; i++) {
        if (v > (UINT64_MAX >> 3)) return 0;
        v = (v << 3) | (uint64_t)(p[i] - '0');
        any = 1;
    }
    if (!any) return 0;
    if (i < n && p[i] != ' ' && p[i] != '\0') return 0;
    *out = v;
    return 1;
}

static int tl_tar_checksum_ok(const unsigned char *h) {
    uint64_t stored = 0;
    if (!tl_tar_parse_num(h + 148, 8, &stored, 0)) return 0;
    unsigned long usum = 0;
    long ssum = 0;
    for (int i = 0; i < 512; i++) {
        unsigned char c = (i >= 148 && i < 156) ? (unsigned char)' ' : h[i];
        usum += c;
        ssum += (signed char)c;
    }
    return ((uint64_t)usum == stored) || ((int64_t)stored == (int64_t)ssum);
}

static int tl_tar_sanitize_rel(const char *in, char *out, size_t outsz) {
    if (!in || outsz < 2) return 0;
    out[0] = '\0';
    size_t len = 0;
    const char *p = in;
    while (*p) {
        while (*p == '/') p++;
        if (!*p) break;
        const char *end = strchr(p, '/');
        size_t clen = end ? (size_t)(end - p) : strlen(p);
        if (clen == 1 && p[0] == '.') {
            p = end ? end : p + clen;
            continue;
        }
        if (clen == 2 && p[0] == '.' && p[1] == '.') {
            return 0;
        }
        if (len + (len ? 1 : 0) + clen >= outsz) return 0;
        if (len) out[len++] = '/';
        memcpy(out + len, p, clen);
        len += clen;
        out[len] = '\0';
        p = end ? end : p + clen;
    }
    return 1;
}

static int tl_tar_is_junk(const char *rel) {
    if (!rel || !rel[0]) return 1;
    if (strcmp(rel, "__MACOSX") == 0 || strncmp(rel, "__MACOSX/", 9) == 0) return 1;
    const char *base = strrchr(rel, '/');
    base = base ? base + 1 : rel;
    if (base[0] == '.' && base[1] == '_') return 1;
    if (strcmp(base, ".DS_Store") == 0) return 1;
    const char *p = rel;
    while (*p) {
        const char *sl = strchr(p, '/');
        size_t len = sl ? (size_t)(sl - p) : strlen(p);
        if ((len == 9 && memcmp(p, "PaxHeader", 9) == 0) ||
            (len > 11 && memcmp(p, "PaxHeaders.", 11) == 0)) return 1;
        if (!sl) break;
        p = sl + 1;
    }
    return 0;
}

static int tl_tar_mkdirs_under(const char *base, const char *rel, mode_t leaf_mode) {
    char tmp[PATH_MAX];
    int bn = snprintf(tmp, sizeof(tmp), "%s", base);
    if (bn <= 0 || (size_t)bn >= sizeof(tmp)) { errno = ENAMETOOLONG; return -1; }
    while (bn > 1 && tmp[bn - 1] == '/') tmp[--bn] = '\0';
    if (mkdir(tmp, 0755) != 0 && errno != EEXIST) {
        struct stat st;
        if (stat(tmp, &st) != 0 || !S_ISDIR(st.st_mode)) return -1;
    }
    if (!rel || !rel[0]) return 0;
    const char *p = rel;
    while (*p) {
        while (*p == '/') p++;
        if (!*p) break;
        const char *end = strchr(p, '/');
        size_t clen = end ? (size_t)(end - p) : strlen(p);
        if ((size_t)bn + 1 + clen >= sizeof(tmp)) { errno = ENAMETOOLONG; return -1; }
        tmp[bn++] = '/';
        memcpy(tmp + bn, p, clen);
        bn += (int)clen;
        tmp[bn] = '\0';
        mode_t m = end ? 0755 : leaf_mode;
        if (mkdir(tmp, m) != 0 && errno != EEXIST) {
            struct stat st;
            if (stat(tmp, &st) != 0 || !S_ISDIR(st.st_mode)) return -1;
        }
        p = end ? end : p + clen;
    }
    return 0;
}

static void tl_tar_parent(const char *rel, char *parent, size_t psz) {
    const char *sl = strrchr(rel, '/');
    if (!sl) { parent[0] = '\0'; return; }
    size_t n = (size_t)(sl - rel);
    if (n >= psz) n = psz - 1;
    memcpy(parent, rel, n);
    parent[n] = '\0';
}

static int tl_tar_write_all(int fd, const unsigned char *buf, size_t n) {
    size_t off = 0;
    while (off < n) {
        ssize_t w = write(fd, buf + off, n - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        off += (size_t)w;
    }
    return 0;
}

static int tl_tar_skip(FILE *fp, uint64_t n, uint64_t *pos) {
    if (n == 0) return 0;
    if (n <= (uint64_t)INT64_MAX && fseeko(fp, (off_t)n, SEEK_CUR) == 0) {
        *pos += n;
        __atomic_store_n(&g_tl_tar_done, (unsigned long long)(*pos), __ATOMIC_RELAXED);
        return 0;
    }
    return -1;
}

static char *tl_tar_read_meta(FILE *fp, uint64_t size, uint64_t *pos, char *err, size_t errlen) {
    if (size > 16ULL * 1024ULL * 1024ULL) {
        tl_tar_set_err(err, errlen, "tar metadata block too large (%llu bytes)", (unsigned long long)size);
        return NULL;
    }
    char *m = malloc((size_t)size + 1);
    if (!m) {
        tl_tar_set_err(err, errlen, "out of memory reading tar metadata");
        return NULL;
    }
    size_t got = size ? fread(m, 1, (size_t)size, fp) : 0;
    if (got != (size_t)size) {
        free(m);
        tl_tar_set_err(err, errlen, "truncated tar metadata block");
        return NULL;
    }
    m[size] = '\0';
    *pos += got;
    uint64_t pad = (512ULL - (size & 511ULL)) & 511ULL;
    if (tl_tar_skip(fp, pad, pos) != 0) {
        free(m);
        tl_tar_set_err(err, errlen, "failed to skip tar metadata padding");
        return NULL;
    }
    return m;
}

static void tl_tar_parse_pax(const char *buf, size_t len,
                             char **out_path, char **out_link,
                             int *out_has_size, uint64_t *out_size) {
    size_t pos = 0;
    while (pos < len) {
        size_t start = pos;
        size_t rlen = 0;
        while (pos < len && buf[pos] >= '0' && buf[pos] <= '9') {
            if (rlen > (len - start)) break;
            rlen = rlen * 10 + (size_t)(buf[pos] - '0');
            pos++;
        }
        if (rlen < 5 || pos >= len || buf[pos] != ' ' || start + rlen > len) break;
        size_t kv_start = pos + 1;
        size_t kv_end = start + rlen;
        if (buf[kv_end - 1] == '\n') kv_end--;
        const char *eq = memchr(buf + kv_start, '=', kv_end - kv_start);
        if (eq) {
            size_t klen = (size_t)(eq - (buf + kv_start));
            const char *val = eq + 1;
            size_t vlen = (size_t)((buf + kv_end) - val);
            if (klen == 4 && memcmp(buf + kv_start, "path", 4) == 0) {
                free(*out_path);
                *out_path = malloc(vlen + 1);
                if (*out_path) { memcpy(*out_path, val, vlen); (*out_path)[vlen] = '\0'; }
            } else if (klen == 8 && memcmp(buf + kv_start, "linkpath", 8) == 0) {
                free(*out_link);
                *out_link = malloc(vlen + 1);
                if (*out_link) { memcpy(*out_link, val, vlen); (*out_link)[vlen] = '\0'; }
            } else if (klen == 4 && memcmp(buf + kv_start, "size", 4) == 0) {
                uint64_t sv = 0;
                int ok = (vlen > 0);
                for (size_t j = 0; j < vlen; j++) {
                    if (val[j] < '0' || val[j] > '9' || sv > (UINT64_MAX / 10)) { ok = 0; break; }
                    uint64_t d = (uint64_t)(val[j] - '0');
                    if (sv == UINT64_MAX / 10 && d > UINT64_MAX % 10) { ok = 0; break; }
                    sv = sv * 10 + d;
                }
                if (ok) { *out_has_size = 1; *out_size = sv; }
            }
        }
        pos = start + rlen;
    }
}

static int tl_tar_copy_fd_fallback(const char *src, const char *dst, unsigned char *buf, size_t bufsz, char *err, size_t errlen) {
    int in_fd = open(src, O_RDONLY);
    if (in_fd < 0) {
        tl_tar_set_err(err, errlen, "hardlink target open failed: %s (%s)", src, strerror(errno));
        return -1;
    }
    struct stat st;
    if (fstat(in_fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(in_fd);
        tl_tar_set_err(err, errlen, "hardlink target is not a regular file: %s", src);
        return -1;
    }
    int out_fd = open(dst, O_WRONLY | O_CREAT | O_EXCL, 0644);
    if (out_fd < 0) {
        close(in_fd);
        tl_tar_set_err(err, errlen, "hardlink copy create failed: %s (%s)", dst, strerror(errno));
        return -1;
    }
    for (;;) {
        ssize_t r = read(in_fd, buf, bufsz);
        if (r < 0) {
            if (errno == EINTR) continue;
            close(in_fd); close(out_fd);
            tl_tar_set_err(err, errlen, "hardlink copy read failed: %s", strerror(errno));
            return -1;
        }
        if (r == 0) break;
        if (tl_tar_write_all(out_fd, buf, (size_t)r) != 0) {
            close(in_fd); close(out_fd);
            tl_tar_set_err(err, errlen, "hardlink copy write failed: %s", strerror(errno));
            return -1;
        }
    }
    fchmod(out_fd, (st.st_mode & 0777) | 0600);
    close(in_fd);
    if (close(out_fd) != 0) {
        tl_tar_set_err(err, errlen, "hardlink copy close failed: %s", strerror(errno));
        return -1;
    }
    return 0;
}

int henge_tl_import_tar(const char *tar_path, const char *dest_dir, char *err, size_t errlen) {
    if (err && errlen) err[0] = '\0';
    __atomic_store_n(&g_tl_tar_done, 0, __ATOMIC_RELAXED);
    __atomic_store_n(&g_tl_tar_total, 0, __ATOMIC_RELAXED);

    if (!tar_path || !dest_dir) {
        tl_tar_set_err(err, errlen, "invalid tar arguments");
        return -1;
    }
    struct stat arch_st;
    if (stat(tar_path, &arch_st) != 0) {
        tl_tar_set_err(err, errlen, "cannot stat %s: %s", tar_path, strerror(errno));
        return -1;
    }
    FILE *fp = fopen(tar_path, "rb");
    if (!fp) {
        tl_tar_set_err(err, errlen, "cannot open %s: %s", tar_path, strerror(errno));
        return -1;
    }
    const size_t bufsz = 1024 * 1024;
    unsigned char *buf = malloc(bufsz);
    if (!buf) {
        fclose(fp);
        tl_tar_set_err(err, errlen, "out of memory allocating tar buffer");
        return -1;
    }
    if (tl_tar_mkdirs_under(dest_dir, NULL, 0755) != 0) {
        free(buf); fclose(fp);
        tl_tar_set_err(err, errlen, "cannot create destination %s: %s", dest_dir, strerror(errno));
        return -1;
    }

    __atomic_store_n(&g_tl_tar_total, (unsigned long long)arch_st.st_size, __ATOMIC_RELAXED);

    char base[PATH_MAX];
    int blen = snprintf(base, sizeof(base), "%s", dest_dir);
    if (blen <= 0 || (size_t)blen >= sizeof(base)) {
        free(buf); fclose(fp);
        tl_tar_set_err(err, errlen, "destination path too long");
        return -1;
    }
    while (blen > 1 && base[blen - 1] == '/') base[--blen] = '\0';

    unsigned char hdr[512];
    char *pax_path = NULL, *pax_link = NULL;
    char *gnu_long_name = NULL, *gnu_long_link = NULL;
    int pax_has_size = 0;
    uint64_t pax_size = 0;
    uint64_t pos = 0;
    int entries = 0;
    int meta_seen = 0;
    int rc = 0;

    for (;;) {
        size_t got = fread(hdr, 1, 512, fp);
        if (got == 0) {
            if (entries == 0 && !meta_seen) {
                tl_tar_set_err(err, errlen, "empty tar archive");
                rc = -1;
            }
            break;
        }
        if (got != 512) {
            tl_tar_set_err(err, errlen, "truncated tar header");
            rc = -1;
            break;
        }
        pos += 512;
        __atomic_store_n(&g_tl_tar_done, (unsigned long long)pos, __ATOMIC_RELAXED);

        if (entries == 0 && !meta_seen) {
            if (hdr[0] == 0x1f && hdr[1] == 0x8b) {
                tl_tar_set_err(err, errlen, "gzip tar (.tar.gz/.tgz) is not supported; repack with tar -cf (no -z)");
                rc = -1; break;
            }
            if (hdr[0] == 'B' && hdr[1] == 'Z' && hdr[2] == 'h') {
                tl_tar_set_err(err, errlen, "bzip2 tar is not supported; repack with tar -cf");
                rc = -1; break;
            }
            if (hdr[0] == 0xfd && hdr[1] == '7' && hdr[2] == 'z' && hdr[3] == 'X' && hdr[4] == 'Z' && hdr[5] == 0x00) {
                tl_tar_set_err(err, errlen, "xz tar is not supported; repack with tar -cf");
                rc = -1; break;
            }
        }
        if (tl_tar_is_zero(hdr)) break;

        if (!tl_tar_checksum_ok(hdr)) {
            tl_tar_set_err(err, errlen, "corrupt tar header checksum");
            rc = -1; break;
        }

        uint64_t hdr_mode = 0644, hdr_size = 0;
        if (!tl_tar_parse_num(hdr + 100, 8, &hdr_mode, 1) ||
            !tl_tar_parse_num(hdr + 124, 12, &hdr_size, 1)) {
            tl_tar_set_err(err, errlen, "invalid tar header mode/size");
            rc = -1; break;
        }
        unsigned char type = hdr[156];

        if (type == 'x') {
            meta_seen = 1;
            char *m = tl_tar_read_meta(fp, hdr_size, &pos, err, errlen);
            if (!m) { rc = -1; break; }
            tl_tar_parse_pax(m, (size_t)hdr_size, &pax_path, &pax_link, &pax_has_size, &pax_size);
            free(m);
            continue;
        }
        if (type == 'g' || type == 'X') {
            meta_seen = 1;
            uint64_t pad = (512ULL - (hdr_size & 511ULL)) & 511ULL;
            if (tl_tar_skip(fp, hdr_size + pad, &pos) != 0) {
                tl_tar_set_err(err, errlen, "failed to skip global pax header");
                rc = -1; break;
            }
            continue;
        }
        if (type == 'L') {
            meta_seen = 1;
            free(gnu_long_name);
            gnu_long_name = tl_tar_read_meta(fp, hdr_size, &pos, err, errlen);
            if (!gnu_long_name) { rc = -1; break; }
            continue;
        }
        if (type == 'K') {
            meta_seen = 1;
            free(gnu_long_link);
            gnu_long_link = tl_tar_read_meta(fp, hdr_size, &pos, err, errlen);
            if (!gnu_long_link) { rc = -1; break; }
            continue;
        }

        char raw_name[512];
        char raw_link[256];
        const char *chosen_name = NULL;
        const char *chosen_link = NULL;

        if (pax_path) chosen_name = pax_path;
        else if (gnu_long_name) chosen_name = gnu_long_name;
        else {
            char name_part[101], prefix_part[156];
            memcpy(name_part, hdr, 100); name_part[100] = '\0';
            prefix_part[0] = '\0';
            if (memcmp(hdr + 257, "ustar\0", 6) == 0 && hdr[345] != '\0') {
                memcpy(prefix_part, hdr + 345, 155); prefix_part[155] = '\0';
            }
            if (prefix_part[0]) snprintf(raw_name, sizeof(raw_name), "%s/%s", prefix_part, name_part);
            else snprintf(raw_name, sizeof(raw_name), "%s", name_part);
            chosen_name = raw_name;
        }

        if (pax_link) chosen_link = pax_link;
        else if (gnu_long_link) chosen_link = gnu_long_link;
        else {
            memcpy(raw_link, hdr + 157, 100); raw_link[100] = '\0';
            chosen_link = raw_link;
        }

        uint64_t fsize = pax_has_size ? pax_size : hdr_size;
        uint64_t pad = (512ULL - (fsize & 511ULL)) & 511ULL;

        char rel[PATH_MAX];
        char link_target[PATH_MAX];
        int name_ok = tl_tar_sanitize_rel(chosen_name, rel, sizeof(rel));
        int link_len = snprintf(link_target, sizeof(link_target), "%s", chosen_link ? chosen_link : "");

        free(pax_path); pax_path = NULL;
        free(pax_link); pax_link = NULL;
        free(gnu_long_name); gnu_long_name = NULL;
        free(gnu_long_link); gnu_long_link = NULL;
        pax_has_size = 0; pax_size = 0;

        if (!name_ok || link_len < 0 || (size_t)link_len >= sizeof(link_target)) {
            tl_tar_set_err(err, errlen, "unsafe or too-long path in tar archive");
            rc = -1; break;
        }

        if (tl_tar_is_junk(rel)) {
            if (tl_tar_skip(fp, fsize + pad, &pos) != 0) {
                tl_tar_set_err(err, errlen, "failed to skip ignored tar entry");
                rc = -1; break;
            }
            continue;
        }

        char full[PATH_MAX];
        char parent[PATH_MAX];
        if (snprintf(full, sizeof(full), "%s/%s", base, rel) >= (int)sizeof(full)) {
            tl_tar_set_err(err, errlen, "extracted path too long: %s", rel);
            rc = -1; break;
        }
        tl_tar_parent(rel, parent, sizeof(parent));

        if (type == '5') {
            mode_t dmode = ((mode_t)hdr_mode & 0777) | 0700;
            if (tl_tar_mkdirs_under(base, rel, dmode) != 0) {
                tl_tar_set_err(err, errlen, "mkdir %s failed: %s", rel, strerror(errno));
                rc = -1; break;
            }
            if (tl_tar_skip(fp, fsize + pad, &pos) != 0) {
                tl_tar_set_err(err, errlen, "skip dir payload failed");
                rc = -1; break;
            }
            entries++;
        } else if (type == '2') {
            if (tl_tar_mkdirs_under(base, parent, 0755) != 0) {
                tl_tar_set_err(err, errlen, "mkdir parent %s failed: %s", parent, strerror(errno));
                rc = -1; break;
            }
            unlink(full);
            if (symlink(link_target, full) != 0) {
                tl_tar_set_err(err, errlen, "symlink %s -> %s failed: %s", rel, link_target, strerror(errno));
                rc = -1; break;
            }
            if (tl_tar_skip(fp, fsize + pad, &pos) != 0) {
                tl_tar_set_err(err, errlen, "skip symlink payload failed");
                rc = -1; break;
            }
            entries++;
        } else if (type == '1') {
            char target_rel[PATH_MAX], target_full[PATH_MAX];
            if (!tl_tar_sanitize_rel(link_target, target_rel, sizeof(target_rel)) ||
                !target_rel[0] ||
                snprintf(target_full, sizeof(target_full), "%s/%s", base, target_rel) >= (int)sizeof(target_full)) {
                tl_tar_set_err(err, errlen, "unsafe hardlink target: %s", link_target);
                rc = -1; break;
            }
            if (tl_tar_mkdirs_under(base, parent, 0755) != 0) {
                tl_tar_set_err(err, errlen, "mkdir parent %s failed: %s", parent, strerror(errno));
                rc = -1; break;
            }
            if (strcmp(target_full, full) != 0) {
                unlink(full);
                if (link(target_full, full) != 0) {
                    if (tl_tar_copy_fd_fallback(target_full, full, buf, bufsz, err, errlen) != 0) {
                        rc = -1; break;
                    }
                }
            }
            if (tl_tar_skip(fp, fsize + pad, &pos) != 0) {
                tl_tar_set_err(err, errlen, "skip hardlink payload failed");
                rc = -1; break;
            }
            entries++;
        } else if (type == '0' || type == '\0' || type == '7') {
            if (tl_tar_mkdirs_under(base, parent, 0755) != 0) {
                tl_tar_set_err(err, errlen, "mkdir parent %s failed: %s", parent, strerror(errno));
                rc = -1; break;
            }
            unlink(full);
            int fd = open(full, O_WRONLY | O_CREAT | O_EXCL, 0644);
            if (fd < 0) {
                tl_tar_set_err(err, errlen, "create %s failed: %s", rel, strerror(errno));
                rc = -1; break;
            }
            uint64_t rem = fsize;
            while (rem > 0) {
                size_t chunk = rem > (uint64_t)bufsz ? bufsz : (size_t)rem;
                size_t r = fread(buf, 1, chunk, fp);
                if (r == 0) {
                    tl_tar_set_err(err, errlen, "truncated file in tar: %s", rel);
                    rc = -1; break;
                }
                pos += r;
                __atomic_store_n(&g_tl_tar_done, (unsigned long long)pos, __ATOMIC_RELAXED);
                if (tl_tar_write_all(fd, buf, r) != 0) {
                    tl_tar_set_err(err, errlen, "write %s failed: %s", rel, strerror(errno));
                    rc = -1; break;
                }
                rem -= r;
            }
            fchmod(fd, ((mode_t)hdr_mode & 0777) | 0600);
            if (close(fd) != 0 && rc == 0) {
                tl_tar_set_err(err, errlen, "close %s failed: %s", rel, strerror(errno));
                rc = -1;
            }
            if (rc != 0) break;
            if (tl_tar_skip(fp, pad, &pos) != 0) {
                tl_tar_set_err(err, errlen, "skip file padding failed: %s", rel);
                rc = -1; break;
            }
            entries++;
        } else {
            if (tl_tar_skip(fp, fsize + pad, &pos) != 0) {
                tl_tar_set_err(err, errlen, "skip special entry failed");
                rc = -1; break;
            }
        }
    }

    free(pax_path);
    free(pax_link);
    free(gnu_long_name);
    free(gnu_long_link);
    free(buf);
    fclose(fp);
    if (rc == 0) {
        __atomic_store_n(&g_tl_tar_done, (unsigned long long)arch_st.st_size, __ATOMIC_RELAXED);
        return entries > 0 ? entries : 1;
    }
    return -1;
}
