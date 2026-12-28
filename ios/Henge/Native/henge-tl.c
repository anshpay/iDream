/* Mac apps without macOS (experimental): importing, describing and running them through the translation layer. */
#include "henge-tl.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <limits.h>
#include <libkern/OSByteOrder.h>
#include <mach/mach.h>
#include <mach-o/fat.h>
#include <mach-o/loader.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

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
static _Atomic int g_ci_job_active = 0;
static _Atomic int g_ci_worker_exited = 0;
static _Atomic int g_ci_worker_exit_code = 0;
static _Atomic uint64_t g_ci_keys_reclaimed = 0;
static pthread_t g_ci_main_guest_tid;
static _Atomic int g_ci_main_guest_active = 0;

/* Per-job isolated atexit / __cxa_atexit / at_quick_exit tables so guest exit hooks
   run in LIFO order on the supervised main guest thread and never leak into host libc.
   (atexit_b is blocked in ci_host_lacks so block dispose_helpers can never run post-quiescence.) */
#define CI_MAX_ATEXIT 4096

typedef struct CiAtexitEntry {
    void (*plain_fn)(void);
    void (*cxa_fn)(void *);
    void *arg;
    void *dso;
    int kind; /* 0 = plain, 1 = cxa */
    int ran;
} CiAtexitEntry;

static pthread_mutex_t g_ci_atexit_mu = PTHREAD_MUTEX_INITIALIZER;
static CiAtexitEntry *g_ci_atexit = NULL;
static size_t g_ci_atexit_count = 0;
static size_t g_ci_atexit_cap = 0;
static void (**g_ci_quick_atexit)(void) = NULL;
static size_t g_ci_quick_count = 0;
static size_t g_ci_quick_cap = 0;

static int ci_atexit_push(CiAtexitEntry entry) {
    pthread_mutex_lock(&g_ci_atexit_mu);
    if (g_ci_atexit_count >= CI_MAX_ATEXIT) {
        pthread_mutex_unlock(&g_ci_atexit_mu);
        errno = ENOMEM;
        return -1;
    }
    if (g_ci_atexit_count >= g_ci_atexit_cap) {
        size_t ncap = g_ci_atexit_cap ? g_ci_atexit_cap * 2 : 32;
        if (ncap > CI_MAX_ATEXIT) ncap = CI_MAX_ATEXIT;
        CiAtexitEntry *ni = realloc(g_ci_atexit, ncap * sizeof *ni);
        if (!ni) {
            pthread_mutex_unlock(&g_ci_atexit_mu);
            errno = ENOMEM;
            return -1;
        }
        g_ci_atexit = ni;
        g_ci_atexit_cap = ncap;
    }
    g_ci_atexit[g_ci_atexit_count++] = entry;
    pthread_mutex_unlock(&g_ci_atexit_mu);
    return 0;
}

static int guest_atexit(void (*fn)(void)) {
    if (!fn) return 0;
    if (!atomic_load(&g_ci_job_active)) return atexit(fn);
    CiAtexitEntry e = {0};
    e.plain_fn = fn;
    e.kind = 0;
    return ci_atexit_push(e);
}

static int guest_cxa_atexit(void (*fn)(void *), void *arg, void *dso) {
    if (!fn) return 0;
    if (!atomic_load(&g_ci_job_active)) return 0;
    CiAtexitEntry e = {0};
    e.cxa_fn = fn;
    e.arg = arg;
    e.dso = dso;
    e.kind = 1;
    return ci_atexit_push(e);
}

static void guest_cxa_finalize(void *dso) {
    if (!atomic_load(&g_ci_job_active)) return;
    for (;;) {
        CiAtexitEntry e = {0};
        int found = 0;
        pthread_mutex_lock(&g_ci_atexit_mu);
        for (size_t i = g_ci_atexit_count; i > 0; i--) {
            CiAtexitEntry *cur = &g_ci_atexit[i - 1];
            if (!cur->ran && (dso == NULL || cur->dso == dso)) {
                cur->ran = 1;
                e = *cur;
                found = 1;
                break;
            }
        }
        pthread_mutex_unlock(&g_ci_atexit_mu);
        if (!found) break;
        if (e.kind == 0 && e.plain_fn) e.plain_fn();
        else if (e.kind == 1 && e.cxa_fn) e.cxa_fn(e.arg);
    }
}

static int guest_at_quick_exit(void (*fn)(void)) {
    if (!fn) return 0;
    if (!atomic_load(&g_ci_job_active)) return 0;
    pthread_mutex_lock(&g_ci_atexit_mu);
    if (g_ci_quick_count >= CI_MAX_ATEXIT) {
        pthread_mutex_unlock(&g_ci_atexit_mu);
        errno = ENOMEM;
        return -1;
    }
    if (g_ci_quick_count >= g_ci_quick_cap) {
        size_t ncap = g_ci_quick_cap ? g_ci_quick_cap * 2 : 16;
        if (ncap > CI_MAX_ATEXIT) ncap = CI_MAX_ATEXIT;
        void (**ni)(void) = realloc(g_ci_quick_atexit, ncap * sizeof *ni);
        if (!ni) {
            pthread_mutex_unlock(&g_ci_atexit_mu);
            errno = ENOMEM;
            return -1;
        }
        g_ci_quick_atexit = ni;
        g_ci_quick_cap = ncap;
    }
    g_ci_quick_atexit[g_ci_quick_count++] = fn;
    pthread_mutex_unlock(&g_ci_atexit_mu);
    return 0;
}

static void ci_run_quick_atexit(void) {
    if (!atomic_load(&g_ci_job_active)) return;
    for (;;) {
        void (*fn)(void) = NULL;
        pthread_mutex_lock(&g_ci_atexit_mu);
        if (g_ci_quick_count > 0) fn = g_ci_quick_atexit[--g_ci_quick_count];
        pthread_mutex_unlock(&g_ci_atexit_mu);
        if (!fn) break;
        fn();
    }
}

static void ci_atexit_clear(void) {
    pthread_mutex_lock(&g_ci_atexit_mu);
    free(g_ci_atexit);
    g_ci_atexit = NULL;
    g_ci_atexit_count = 0;
    g_ci_atexit_cap = 0;
    free(g_ci_quick_atexit);
    g_ci_quick_atexit = NULL;
    g_ci_quick_count = 0;
    g_ci_quick_cap = 0;
    pthread_mutex_unlock(&g_ci_atexit_mu);
}

/* Per-job tracked pthread keys: reclaimed strictly after confirmed termination of all guest threads
   so repeated runs of binaries like jq (pthread_once + pthread_key_create without delete) never exhaust PTHREAD_KEYS_MAX. */
#define CI_MAX_GUEST_KEYS 512

typedef struct CiGuestKeySlot {
    int active;
    pthread_key_t key;
} CiGuestKeySlot;

static pthread_mutex_t g_ci_keys_mu = PTHREAD_MUTEX_INITIALIZER;
static CiGuestKeySlot g_ci_guest_keys[CI_MAX_GUEST_KEYS];

static int guest_pthread_key_create(pthread_key_t *key, void (*destructor)(void *)) {
    if (!atomic_load(&g_ci_job_active)) return pthread_key_create(key, destructor);
    int r = pthread_key_create(key, destructor);
    if (r != 0) return r;
    int stored = 0;
    pthread_mutex_lock(&g_ci_keys_mu);
    for (int i = 0; i < CI_MAX_GUEST_KEYS; i++) {
        if (!g_ci_guest_keys[i].active) {
            g_ci_guest_keys[i].active = 1;
            g_ci_guest_keys[i].key = *key;
            stored = 1;
            break;
        }
    }
    pthread_mutex_unlock(&g_ci_keys_mu);
    if (!stored) {
        pthread_key_delete(*key);
        return EAGAIN;
    }
    return 0;
}

static int guest_pthread_key_delete(pthread_key_t key) {
    if (atomic_load(&g_ci_job_active)) {
        pthread_mutex_lock(&g_ci_keys_mu);
        for (int i = 0; i < CI_MAX_GUEST_KEYS; i++) {
            if (g_ci_guest_keys[i].active && g_ci_guest_keys[i].key == key) {
                g_ci_guest_keys[i].active = 0;
                break;
            }
        }
        pthread_mutex_unlock(&g_ci_keys_mu);
    }
    return pthread_key_delete(key);
}

static void ci_reclaim_guest_pthread_keys(void) {
    pthread_key_t to_delete[CI_MAX_GUEST_KEYS];
    int count = 0;
    pthread_mutex_lock(&g_ci_keys_mu);
    for (int i = 0; i < CI_MAX_GUEST_KEYS; i++) {
        if (g_ci_guest_keys[i].active) {
            to_delete[count++] = g_ci_guest_keys[i].key;
            g_ci_guest_keys[i].active = 0;
        }
    }
    pthread_mutex_unlock(&g_ci_keys_mu);
    uint64_t deleted = 0;
    for (int i = 0; i < count; i++) {
        if (pthread_key_delete(to_delete[i]) == 0) deleted++;
    }
    if (deleted > 0) {
        atomic_fetch_add(&g_ci_keys_reclaimed, deleted);
    }
}

/* Virtualize all guest signal registrations in CI mode so guest function pointers are NEVER installed into the
   host process signal table (no async host-thread callback can outlive guest execution, timeout, or teardown). */
static pthread_mutex_t g_ci_sig_mu = PTHREAD_MUTEX_INITIALIZER;
static struct sigaction g_ci_guest_sigs[NSIG];
static uint8_t g_ci_guest_sigs_valid[NSIG];

static void ci_reset_guest_signals(void) {
    pthread_mutex_lock(&g_ci_sig_mu);
    memset(g_ci_guest_sigs, 0, sizeof g_ci_guest_sigs);
    memset(g_ci_guest_sigs_valid, 0, sizeof g_ci_guest_sigs_valid);
    for (int sig = 1; sig < NSIG; sig++) {
        g_ci_guest_sigs[sig].sa_handler = (sig == SIGPIPE) ? SIG_IGN : SIG_DFL;
    }
    pthread_mutex_unlock(&g_ci_sig_mu);
}

static int guest_sigaction(int sig, const struct sigaction *act, struct sigaction *oact) {
    if (!atomic_load(&g_ci_job_active)) return sigaction(sig, act, oact);
    if (sig <= 0 || sig >= NSIG) {
        errno = EINVAL;
        return -1;
    }
    if (act != NULL && (sig == SIGKILL || sig == SIGSTOP || sig == SIGILL)) {
        errno = EINVAL;
        return -1;
    }
    pthread_mutex_lock(&g_ci_sig_mu);
    if (oact != NULL) {
        if (g_ci_guest_sigs_valid[sig]) {
            *oact = g_ci_guest_sigs[sig];
        } else {
            memset(oact, 0, sizeof *oact);
            oact->sa_handler = (sig == SIGPIPE) ? SIG_IGN : SIG_DFL;
        }
    }
    if (act != NULL) {
        g_ci_guest_sigs[sig] = *act;
        g_ci_guest_sigs_valid[sig] = 1;
    }
    pthread_mutex_unlock(&g_ci_sig_mu);
    return 0;
}

static void (*guest_signal(int sig, void (*func)(int)))(int) {
    if (!atomic_load(&g_ci_job_active)) return signal(sig, func);
    if (sig <= 0 || sig >= NSIG || sig == SIGKILL || sig == SIGSTOP || sig == SIGILL) {
        errno = EINVAL;
        return SIG_ERR;
    }
    struct sigaction act, oact;
    memset(&act, 0, sizeof act);
    act.sa_handler = func;
    sigemptyset(&act.sa_mask);
    act.sa_flags = SA_RESTART;
    if (guest_sigaction(sig, &act, &oact) != 0) return SIG_ERR;
    return oact.sa_handler;
}

static void guest_exit(int code);
static void guest__exit(int code);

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

static int guest_raise(int sig) {
    if (!atomic_load(&g_ci_job_active)) return raise(sig);
    if (sig <= 0 || sig >= NSIG) {
        errno = EINVAL;
        return -1;
    }
    if (sig == SIGKILL || sig == SIGSTOP) {
        guest__exit(128 + sig);
    }
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    pthread_mutex_lock(&g_ci_sig_mu);
    if (g_ci_guest_sigs_valid[sig]) {
        sa = g_ci_guest_sigs[sig];
    } else {
        sa.sa_handler = (sig == SIGPIPE) ? SIG_IGN : SIG_DFL;
    }
    if (sa.sa_handler != SIG_DFL && sa.sa_handler != SIG_IGN && (sa.sa_flags & SA_RESETHAND)) {
        g_ci_guest_sigs[sig].sa_handler = SIG_DFL;
        g_ci_guest_sigs[sig].sa_flags &= ~SA_SIGINFO;
    }
    pthread_mutex_unlock(&g_ci_sig_mu);
    if (sa.sa_handler == SIG_IGN) return 0;
    if (sa.sa_handler == SIG_DFL) {
        if (ci_sig_default_ignores(sig)) return 0;
        guest__exit(128 + sig);
    }
    if ((sa.sa_flags & SA_SIGINFO) && sa.sa_sigaction) {
        siginfo_t si;
        memset(&si, 0, sizeof si);
        si.si_signo = sig;
        si.si_pid = getpid();
        sa.sa_sigaction(sig, &si, NULL);
        return 0;
    }
    if (sa.sa_handler) sa.sa_handler(sig);
    return 0;
}

static int guest_pthread_kill(pthread_t thread, int sig) {
    if (!atomic_load(&g_ci_job_active)) return pthread_kill(thread, sig);
    if (sig < 0 || sig >= NSIG) return EINVAL;
    if (sig == 0) return pthread_kill(thread, 0);
    if (pthread_equal(thread, pthread_self())) {
        return guest_raise(sig) == 0 ? 0 : (errno ? errno : EINVAL);
    }
    return EPERM;
}

static int guest_kill(pid_t pid, int sig) {
    if (!atomic_load(&g_ci_job_active)) return kill(pid, sig);
    if (sig < 0 || sig >= NSIG) { errno = EINVAL; return -1; }
    if (pid == getpid() || pid == 0) {
        if (sig == 0) return 0;
        return guest_raise(sig);
    }
    errno = EPERM;
    return -1;
}

static int guest_killpg(pid_t pgrp, int sig) {
    if (!atomic_load(&g_ci_job_active)) return killpg(pgrp, sig);
    if (sig < 0 || sig >= NSIG) { errno = EINVAL; return -1; }
    if (pgrp == 0 || pgrp == getpgrp()) {
        if (sig == 0) return 0;
        return guest_raise(sig);
    }
    errno = EPERM;
    return -1;
}

static void guest_abort(void) {
    if (!atomic_load(&g_ci_job_active)) abort();
    (void)guest_raise(SIGABRT);
    guest__exit(128 + SIGABRT);
}

/* Intercept libc assertion, stack-protector, fortify, C++ terminate, and BSD err*() entry points
   that otherwise invoke host abort()/exit() internally inside libSystem and kill iDream. */
static void guest_assert_rtn(const char *func, const char *file, int line, const char *expr) {
    fprintf(stderr, "Assertion failed: (%s), function %s, file %s, line %d.\n",
            expr ? expr : "", func ? func : "", file ? file : "", line);
    fflush(stderr);
    guest_abort();
}

static void guest_assert_legacy(const char *expr, const char *file, int line) {
    fprintf(stderr, "Assertion failed: (%s), file %s, line %d.\n",
            expr ? expr : "", file ? file : "", line);
    fflush(stderr);
    guest_abort();
}

static void guest_eprintf(const char *fmt, const char *file, unsigned line, const char *expr) {
    fprintf(stderr, fmt ? fmt : "%s:%u: failed assertion `%s'\n",
            file ? file : "", line, expr ? expr : "");
    fflush(stderr);
    guest_abort();
}

static void guest_stack_chk_fail(void) {
    fprintf(stderr, "Stack smashing detected in guest binary.\n");
    fflush(stderr);
    guest_abort();
}

static void guest_chk_fail_overflow(void) {
    fprintf(stderr, "Buffer overflow detected in guest binary.\n");
    fflush(stderr);
    guest_abort();
}

static void guest_verrc(int eval, int code, const char *fmt, va_list ap) {
    if (fmt) {
        vfprintf(stderr, fmt, ap);
        fprintf(stderr, ": %s\n", strerror(code));
    } else {
        fprintf(stderr, "%s\n", strerror(code));
    }
    fflush(stderr);
    guest_exit(eval);
}

static void guest_verr(int eval, const char *fmt, va_list ap) {
    guest_verrc(eval, errno, fmt, ap);
}

static void guest_verrx(int eval, const char *fmt, va_list ap) {
    if (fmt) vfprintf(stderr, fmt, ap);
    fputc('\n', stderr);
    fflush(stderr);
    guest_exit(eval);
}

static void guest_err(int eval, const char *fmt, ...) {
    int saved_errno = errno;
    va_list ap;
    va_start(ap, fmt);
    guest_verrc(eval, saved_errno, fmt, ap);
    va_end(ap);
}

static void guest_errc(int eval, int code, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    guest_verrc(eval, code, fmt, ap);
    va_end(ap);
}

static void guest_errx(int eval, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    guest_verrx(eval, fmt, ap);
    va_end(ap);
}

static int guest_pthread_atfork(void (*prepare)(void), void (*parent)(void), void (*child)(void)) {
    (void)prepare; (void)parent; (void)child;
    return 0; /* fork() is refused in CI mode; avoid leaking handlers into host libc */
}

static int ci_is_main_guest_thread(void) {
    return atomic_load_explicit(&g_ci_main_guest_active, memory_order_acquire) &&
           pthread_equal(pthread_self(), g_ci_main_guest_tid);
}

/* The program's exit() ends its own thread, not Henge. If called from a non-main worker thread in CI mode,
   never run process-wide atexit finalizers under main()'s feet and preserve the worker's exit status so main()
   returning 0 cannot mask the failure. */
static void guest_exit(int code) {
    if (atomic_load(&g_ci_job_active)) {
        if (!ci_is_main_guest_thread()) {
            int expected = 0;
            if (atomic_compare_exchange_strong(&g_ci_worker_exited, &expected, 1)) {
                atomic_store(&g_ci_worker_exit_code, code & 0xFF);
            }
            pthread_exit(NULL);
        }
        atomic_store(&exit_code, code & 0xFF);
        if (!atomic_load(&g_ci_worker_exited)) {
            guest_cxa_finalize(NULL);
        }
        fflush(NULL);
        pthread_exit(NULL);
    }
    atomic_store(&exit_code, code & 0xFF);
    fflush(NULL);
    pthread_exit(NULL);
}

static void guest__exit(int code) {
    if (atomic_load(&g_ci_job_active) && !ci_is_main_guest_thread()) {
        int expected = 0;
        if (atomic_compare_exchange_strong(&g_ci_worker_exited, &expected, 1)) {
            atomic_store(&g_ci_worker_exit_code, code & 0xFF);
        }
        pthread_exit(NULL);
    }
    atomic_store(&exit_code, code & 0xFF);
    pthread_exit(NULL);
}

static void guest_quick_exit(int code) {
    if (atomic_load(&g_ci_job_active)) {
        if (!ci_is_main_guest_thread()) {
            int expected = 0;
            if (atomic_compare_exchange_strong(&g_ci_worker_exited, &expected, 1)) {
                atomic_store(&g_ci_worker_exit_code, code & 0xFF);
            }
            pthread_exit(NULL);
        }
        atomic_store(&exit_code, code & 0xFF);
        if (!atomic_load(&g_ci_worker_exited)) {
            ci_run_quick_atexit();
        }
        pthread_exit(NULL);
    }
    atomic_store(&exit_code, code & 0xFF);
    pthread_exit(NULL);
}

/* Closing or rebinding host stdin/stdout/stderr would corrupt shared FILE* streams for subsequent CI runs. */
static int guest_fclose(FILE *fp) {
    if (fp == stdin || fp == stdout || fp == stderr) {
        fflush(fp);
        return 0;
    }
    return fclose(fp);
}

static FILE *guest_freopen(const char *path, const char *mode, FILE *fp) {
    if (fp == stdin || fp == stdout || fp == stderr) {
        fflush(fp);
        if (!path) return fp;
        errno = EACCES;
        return NULL;
    }
    return freopen(path, mode, fp);
}

static int guest_setvbuf(FILE *fp, char *buf, int mode, size_t size) {
    if (fp == stdin || fp == stdout || fp == stderr) {
        /* Never retain a pointer into guest stack/BSS inside host FILE*. */
        return setvbuf(fp, NULL, mode, buf ? 0 : size);
    }
    return setvbuf(fp, buf, mode, size);
}

static void guest_setbuf(FILE *fp, char *buf) {
    if (fp == stdin || fp == stdout || fp == stderr) {
        (void)setvbuf(fp, NULL, buf ? _IOFBF : _IONBF, 0);
        return;
    }
    setbuf(fp, buf);
}

static void guest_setbuffer(FILE *fp, char *buf, size_t size) {
    if (fp == stdin || fp == stdout || fp == stderr) {
        (void)setvbuf(fp, NULL, buf ? _IOFBF : _IONBF, 0);
        return;
    }
    setbuffer(fp, buf, (int)size);
}

static int guest_setlinebuf(FILE *fp) {
    if (fp == stdin || fp == stdout || fp == stderr) {
        return setvbuf(fp, NULL, _IOLBF, 0);
    }
    return setlinebuf(fp);
}

/* Isolated per-run guest environment table so CI jobs never mutate host environ (POSIX UB on multi-threaded iOS). */
static pthread_mutex_t g_ci_env_mu = PTHREAD_MUTEX_INITIALIZER;
static _Atomic int g_ci_env_active = 0;
static char *g_ci_env_empty[1] = {NULL};
static char **g_ci_env_items = NULL;
static char **g_ci_env_ptr = g_ci_env_empty;
static size_t g_ci_env_count = 0;
static size_t g_ci_env_cap = 0;

static void ci_env_clear_locked(void) {
    g_ci_env_ptr = g_ci_env_empty;
    for (size_t i = 0; i < g_ci_env_count; i++) free(g_ci_env_items[i]);
    free(g_ci_env_items);
    g_ci_env_items = NULL;
    g_ci_env_count = 0;
    g_ci_env_cap = 0;
}

static int ci_env_set_locked(const char *name, const char *value, int overwrite) {
    if (!name || !*name || strchr(name, '=')) { errno = EINVAL; return -1; }
    size_t nlen = strlen(name);
    for (size_t i = 0; i < g_ci_env_count; i++) {
        if (strncmp(g_ci_env_items[i], name, nlen) == 0 && g_ci_env_items[i][nlen] == '=') {
            if (!overwrite) return 0;
            size_t vlen = strlen(value ? value : "");
            char *entry = malloc(nlen + 1 + vlen + 1);
            if (!entry) { errno = ENOMEM; return -1; }
            memcpy(entry, name, nlen);
            entry[nlen] = '=';
            memcpy(entry + nlen + 1, value ? value : "", vlen + 1);
            free(g_ci_env_items[i]);
            g_ci_env_items[i] = entry;
            return 0;
        }
    }
    if (g_ci_env_count + 1 >= g_ci_env_cap) {
        size_t ncap = g_ci_env_cap ? g_ci_env_cap * 2 : 16;
        char **ni = realloc(g_ci_env_items, ncap * sizeof *ni);
        if (!ni) { errno = ENOMEM; return -1; }
        g_ci_env_items = ni;
        g_ci_env_cap = ncap;
        g_ci_env_ptr = ni;
    }
    size_t vlen = strlen(value ? value : "");
    char *entry = malloc(nlen + 1 + vlen + 1);
    if (!entry) { errno = ENOMEM; return -1; }
    memcpy(entry, name, nlen);
    entry[nlen] = '=';
    memcpy(entry + nlen + 1, value ? value : "", vlen + 1);
    g_ci_env_items[g_ci_env_count++] = entry;
    g_ci_env_items[g_ci_env_count] = NULL;
    g_ci_env_ptr = g_ci_env_items;
    return 0;
}

static char ***ci_environ_ptr(void) {
    return atomic_load(&g_ci_env_active) ? &g_ci_env_ptr : NULL;
}

static char *guest_getenv(const char *name) {
    if (!name || !*name) return NULL;
    int ns = tl_ns_of_address(__builtin_return_address(0));
    if (ns > 0) {
        char **ep = tl_ns_envp(ns);
        size_t nlen = strlen(name);
        for (size_t i = 0; ep && ep[i]; i++) {
            if (strncmp(ep[i], name, nlen) == 0 && ep[i][nlen] == '=') return ep[i] + nlen + 1;
        }
        return NULL;
    }
    if (!atomic_load(&g_ci_env_active)) return getenv(name);
    size_t nlen = strlen(name);
    char *res = NULL;
    pthread_mutex_lock(&g_ci_env_mu);
    for (size_t i = 0; i < g_ci_env_count; i++) {
        if (strncmp(g_ci_env_items[i], name, nlen) == 0 && g_ci_env_items[i][nlen] == '=') {
            res = g_ci_env_items[i] + nlen + 1;
            break;
        }
    }
    pthread_mutex_unlock(&g_ci_env_mu);
    return res;
}

static int guest_setenv(const char *name, const char *value, int overwrite) {
    if (tl_ns_of_address(__builtin_return_address(0)) > 0) return 0;
    if (!atomic_load(&g_ci_env_active)) return setenv(name, value, overwrite);
    pthread_mutex_lock(&g_ci_env_mu);
    int r = ci_env_set_locked(name, value, overwrite);
    pthread_mutex_unlock(&g_ci_env_mu);
    return r;
}

static int guest_unsetenv(const char *name) {
    if (!name || !*name || strchr(name, '=')) { errno = EINVAL; return -1; }
    if (tl_ns_of_address(__builtin_return_address(0)) > 0) return 0;
    if (!atomic_load(&g_ci_env_active)) return unsetenv(name);
    size_t nlen = strlen(name);
    pthread_mutex_lock(&g_ci_env_mu);
    for (size_t i = 0; i < g_ci_env_count; i++) {
        if (strncmp(g_ci_env_items[i], name, nlen) == 0 && g_ci_env_items[i][nlen] == '=') {
            free(g_ci_env_items[i]);
            memmove(&g_ci_env_items[i], &g_ci_env_items[i + 1], (g_ci_env_count - i) * sizeof *g_ci_env_items);
            g_ci_env_count--;
            break;
        }
    }
    pthread_mutex_unlock(&g_ci_env_mu);
    return 0;
}

static int guest_putenv(char *string) {
    if (!string) { errno = EINVAL; return -1; }
    if (tl_ns_of_address(__builtin_return_address(0)) > 0) return 0;
    if (!atomic_load(&g_ci_env_active)) return putenv(string);
    const char *eq = strchr(string, '=');
    if (!eq) return guest_unsetenv(string);
    size_t klen = (size_t)(eq - string);
    char *k = malloc(klen + 1);
    if (!k) { errno = ENOMEM; return -1; }
    memcpy(k, string, klen);
    k[klen] = '\0';
    int r = guest_setenv(k, eq + 1, 1);
    free(k);
    return r;
}

static void *shim_lookup(const char *install_name, const char *symbol) {
    if (install_name && install_name[0] != '\0' &&
        !strstr(install_name, "libSystem") &&
        strncmp(install_name, "/usr/lib/system/", 16) != 0) return NULL;
    if (!strcmp(symbol, "_exit")) return (void *)guest_exit;
    if (!strcmp(symbol, "__exit") || !strcmp(symbol, "__Exit")) return (void *)guest__exit;
    if (!strcmp(symbol, "_quick_exit")) return (void *)guest_quick_exit;
    if (!strcmp(symbol, "_fclose")) return (void *)guest_fclose;
    if (!strcmp(symbol, "_freopen")) return (void *)guest_freopen;
    if (!strcmp(symbol, "_setvbuf")) return (void *)guest_setvbuf;
    if (!strcmp(symbol, "_setbuf")) return (void *)guest_setbuf;
    if (!strcmp(symbol, "_setbuffer")) return (void *)guest_setbuffer;
    if (!strcmp(symbol, "_setlinebuf")) return (void *)guest_setlinebuf;
    return NULL;
}

/* Track guest-spawned pthreads via retained Mach thread ports until kernel thread termination (after all TLS destructors). */
#define CI_MAX_GUEST_THREADS 256

typedef struct CiGuestThreadSlot {
    int active;
    int registered;
    mach_port_t port;
} CiGuestThreadSlot;

static pthread_mutex_t g_ci_threads_mu = PTHREAD_MUTEX_INITIALIZER;
static CiGuestThreadSlot g_ci_threads[CI_MAX_GUEST_THREADS];

static int ci_mach_thread_is_dead(mach_port_t port) {
    mach_port_type_t ptype = 0;
    kern_return_t kr = mach_port_type(mach_task_self(), port, &ptype);
    if (kr == KERN_SUCCESS && (ptype & MACH_PORT_TYPE_DEAD_NAME)) return 1;
    thread_basic_info_data_t tbi;
    mach_msg_type_number_t cnt = THREAD_BASIC_INFO_COUNT;
    kr = thread_info(port, THREAD_BASIC_INFO, (thread_info_t)&tbi, &cnt);
    return (kr == MACH_SEND_INVALID_DEST || kr == KERN_TERMINATED) ? 1 : 0;
}

static int ci_reap_finished_guest_threads_locked(void) {
    int alive = 0;
    for (int i = 0; i < CI_MAX_GUEST_THREADS; i++) {
        if (!g_ci_threads[i].active) continue;
        if (g_ci_threads[i].registered && g_ci_threads[i].port != MACH_PORT_NULL) {
            if (ci_mach_thread_is_dead(g_ci_threads[i].port)) {
                mach_port_deallocate(mach_task_self(), g_ci_threads[i].port);
                g_ci_threads[i].port = MACH_PORT_NULL;
                g_ci_threads[i].registered = 0;
                g_ci_threads[i].active = 0;
                continue;
            }
        }
        alive++;
    }
    return alive;
}

static int ci_reap_finished_guest_threads(void) {
    pthread_mutex_lock(&g_ci_threads_mu);
    int alive = ci_reap_finished_guest_threads_locked();
    pthread_mutex_unlock(&g_ci_threads_mu);
    return alive;
}

typedef struct CiGuestThreadStart {
    void *(*fn)(void *);
    void *arg;
    int slot;
} CiGuestThreadStart;

static void *ci_guest_thread_trampoline(void *opaque) {
    CiGuestThreadStart *st = opaque;
    void *(*fn)(void *) = st->fn;
    void *arg = st->arg;
    int slot = st->slot;
    free(st);
    /* Retain a Mach send right to our kernel thread port; XNU turns it into a dead name only after full thread exit. */
    mach_port_t self_port = mach_thread_self();
    pthread_mutex_lock(&g_ci_threads_mu);
    if (slot >= 0 && slot < CI_MAX_GUEST_THREADS && g_ci_threads[slot].active) {
        g_ci_threads[slot].port = self_port;
        g_ci_threads[slot].registered = 1;
    } else {
        mach_port_deallocate(mach_task_self(), self_port);
    }
    pthread_mutex_unlock(&g_ci_threads_mu);
    return fn(arg);
}

static int guest_pthread_create(pthread_t *thread, const pthread_attr_t *attr, void *(*start_routine)(void *), void *arg) {
    CiGuestThreadStart *st = malloc(sizeof *st);
    if (!st) return ENOMEM;
    pthread_mutex_lock(&g_ci_threads_mu);
    (void)ci_reap_finished_guest_threads_locked();
    int slot = -1;
    for (int i = 0; i < CI_MAX_GUEST_THREADS; i++) {
        if (!g_ci_threads[i].active) {
            g_ci_threads[i].active = 1;
            g_ci_threads[i].registered = 0;
            g_ci_threads[i].port = MACH_PORT_NULL;
            slot = i;
            break;
        }
    }
    pthread_mutex_unlock(&g_ci_threads_mu);
    if (slot < 0) {
        free(st);
        return EAGAIN;
    }
    st->fn = start_routine;
    st->arg = arg;
    st->slot = slot;
    int r = pthread_create(thread, attr, ci_guest_thread_trampoline, st);
    if (r != 0) {
        pthread_mutex_lock(&g_ci_threads_mu);
        g_ci_threads[slot].active = 0;
        g_ci_threads[slot].registered = 0;
        g_ci_threads[slot].port = MACH_PORT_NULL;
        pthread_mutex_unlock(&g_ci_threads_mu);
        free(st);
    }
    return r;
}

static int guest_pthread_create_refused(pthread_t *thread, const pthread_attr_t *attr, void *(*start_routine)(void *), void *arg) {
    (void)thread; (void)attr; (void)start_routine; (void)arg;
    return EPERM;
}

static int guest_pthread_detach(pthread_t thread) {
    /* Refuse detaching the supervised main guest thread: Darwin wakes pthread_join early on detach. */
    if (atomic_load_explicit(&g_ci_main_guest_active, memory_order_acquire) &&
        pthread_equal(thread, g_ci_main_guest_tid)) {
        return EPERM;
    }
    return pthread_detach(thread);
}

static void *ci_shim_lookup(const char *install_name, const char *symbol) {
    if (!strcmp(symbol, "__ZSt9terminatev")) return (void *)guest_abort;
    if (install_name && install_name[0] != '\0' &&
        !strstr(install_name, "libSystem") &&
        strncmp(install_name, "/usr/lib/system/", 16) != 0) return NULL;
    void *base = shim_lookup(install_name, symbol);
    if (base) return base;
    if (!strcmp(symbol, "_environ")) return (void *)&g_ci_env_ptr;
    if (!strcmp(symbol, "_getenv")) return (void *)guest_getenv;
    if (!strcmp(symbol, "_setenv")) return (void *)guest_setenv;
    if (!strcmp(symbol, "_unsetenv")) return (void *)guest_unsetenv;
    if (!strcmp(symbol, "_putenv")) return (void *)guest_putenv;
    if (!strcmp(symbol, "_pthread_create") || !strcmp(symbol, "_pthread_create_from_mach_thread"))
        return (void *)guest_pthread_create;
    if (!strcmp(symbol, "_pthread_create_suspended_np"))
        return (void *)guest_pthread_create_refused;
    if (!strcmp(symbol, "_pthread_detach"))
        return (void *)guest_pthread_detach;
    if (!strcmp(symbol, "_pthread_key_create"))
        return (void *)guest_pthread_key_create;
    if (!strcmp(symbol, "_pthread_key_delete"))
        return (void *)guest_pthread_key_delete;
    if (!strcmp(symbol, "_pthread_atfork"))
        return (void *)guest_pthread_atfork;
    if (!strcmp(symbol, "_sigaction"))
        return (void *)guest_sigaction;
    if (!strcmp(symbol, "_signal") || !strcmp(symbol, "_bsd_signal"))
        return (void *)guest_signal;
    if (!strcmp(symbol, "_raise"))
        return (void *)guest_raise;
    if (!strcmp(symbol, "_pthread_kill"))
        return (void *)guest_pthread_kill;
    if (!strcmp(symbol, "_kill"))
        return (void *)guest_kill;
    if (!strcmp(symbol, "_killpg"))
        return (void *)guest_killpg;
    if (!strcmp(symbol, "_abort"))
        return (void *)guest_abort;
    if (!strcmp(symbol, "___assert_rtn"))
        return (void *)guest_assert_rtn;
    if (!strcmp(symbol, "__assert"))
        return (void *)guest_assert_legacy;
    if (!strcmp(symbol, "___eprintf"))
        return (void *)guest_eprintf;
    if (!strcmp(symbol, "___stack_chk_fail"))
        return (void *)guest_stack_chk_fail;
    if (!strcmp(symbol, "___chk_fail_overflow"))
        return (void *)guest_chk_fail_overflow;
    if (!strcmp(symbol, "_err"))
        return (void *)guest_err;
    if (!strcmp(symbol, "_errc"))
        return (void *)guest_errc;
    if (!strcmp(symbol, "_errx"))
        return (void *)guest_errx;
    if (!strcmp(symbol, "_verr"))
        return (void *)guest_verr;
    if (!strcmp(symbol, "_verrc"))
        return (void *)guest_verrc;
    if (!strcmp(symbol, "_verrx"))
        return (void *)guest_verrx;
    if (!strcmp(symbol, "_atexit"))
        return (void *)guest_atexit;
    if (!strcmp(symbol, "___cxa_atexit"))
        return (void *)guest_cxa_atexit;
    if (!strcmp(symbol, "___cxa_finalize"))
        return (void *)guest_cxa_finalize;
    if (!strcmp(symbol, "_at_quick_exit"))
        return (void *)guest_at_quick_exit;
    return NULL;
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
        "_task_set_exception_ports",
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
        "_alarm",
        "_ualarm",
        "_setitimer",
        "_malloc_logger",
        "__malloc_logger",
        "_malloc_zone_register",
        "_malloc_zone_unregister",
        "_syscall_logger",
        "__ZSt13set_terminatePFvvE",
        "__ZSt14set_unexpectedPFvvE",
        "__ZSt15set_new_handlerPFvvE",
    };
    for (size_t i = 0; i < sizeof blocked_exact / sizeof *blocked_exact; i++) {
        if (!strcmp(symbol, blocked_exact[i])) return 1;
    }
    return 0;
}

static int g_ci_log_fd = -1;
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
static pthread_mutex_t g_ci_mu = PTHREAD_MUTEX_INITIALIZER;
static TlHost g_ci_host;
static int g_ci_host_init = 0;
static _Atomic size_t g_ci_jit_used = 0;
static _Atomic size_t g_ci_jit_total = 0;
static _Atomic int g_ci_jobs_run = 0;
static _Atomic int g_ci_in_flight = 0;
static _Atomic int g_ci_wedged = 0;

size_t henge_tl_ci_jit_used(void) {
    return atomic_load(&g_ci_jit_used);
}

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

int henge_tl_ci_jobs_run(void) { return atomic_load(&g_ci_jobs_run); }
uint64_t henge_tl_ci_keys_reclaimed(void) { return atomic_load(&g_ci_keys_reclaimed); }
int henge_tl_ci_in_flight(void) { return atomic_load(&g_ci_in_flight); }
int henge_tl_ci_wedged(void) { return atomic_load(&g_ci_wedged); }

typedef struct CiRunState {
    TlImage *exe;
    int argc;
    const char *const *argv;
    const char *const *envp;
    pthread_t guest_tid;
    pthread_mutex_t mu;
    pthread_cond_t cond;
    int join_rc;
    int done;
    int detached;
    int loader_err;
    char loader_err_msg[256];
} CiRunState;

static void *ci_run_thread(void *opaque) {
    CiRunState *s = opaque;
    /* Publish supervised thread ID inside the child BEFORE any guest constructor or main() instruction runs. */
    g_ci_main_guest_tid = pthread_self();
    atomic_store_explicit(&g_ci_main_guest_active, 1, memory_order_release);
    int rc = tl_run_main_ex(s->exe, s->argc, s->argv, s->envp,
                            &s->loader_err, s->loader_err_msg, sizeof s->loader_err_msg);
    if (!s->loader_err) {
        atomic_store(&exit_code, rc & 0xFF);
        if (atomic_load(&g_ci_job_active) && !atomic_load(&g_ci_worker_exited)) {
            guest_cxa_finalize(NULL);
        }
    }
    fflush(NULL);
    return NULL;
}

/* Supervises pthread_join(guest_tid) so completion is signaled only AFTER actual thread exit (post-TLS destructors). */
static void *ci_joiner_thread(void *opaque) {
    CiRunState *s = opaque;
    int jrc = pthread_join(s->guest_tid, NULL);
    pthread_mutex_lock(&s->mu);
    s->join_rc = jrc;
    s->done = 1;
    int should_free = s->detached;
    pthread_cond_signal(&s->cond);
    pthread_mutex_unlock(&s->mu);
    if (should_free) {
        pthread_cond_destroy(&s->cond);
        pthread_mutex_destroy(&s->mu);
        free(s);
    }
    return NULL;
}

static pthread_mutex_t g_ci_missing_mu = PTHREAD_MUTEX_INITIALIZER;
static char g_ci_missing_called[256];

static void ci_on_missing_call(const char *symbol) {
    pthread_mutex_lock(&g_ci_missing_mu);
    if (!g_ci_missing_called[0] && symbol) {
        snprintf(g_ci_missing_called, sizeof g_ci_missing_called, "%s", symbol);
    }
    pthread_mutex_unlock(&g_ci_missing_mu);
    dprintf(g_ci_log_fd >= 0 ? g_ci_log_fd : 2, "henge: ci: guest called unsupported symbol %s -> failing with exit 127\n",
            symbol ? symbol : "?");
    guest__exit(127);
}

typedef struct CiPipeDrain {
    int fd;
    pthread_mutex_t mu;
    pthread_cond_t cond;
    uint8_t *buf;
    size_t cap;
    size_t captured;
    size_t total;
    int done;
    int detached;
} CiPipeDrain;

static void *ci_pipe_drain_thread(void *opaque) {
    CiPipeDrain *d = opaque;
    uint8_t tmp[32768];
    for (;;) {
        ssize_t r = read(d->fd, tmp, sizeof tmp);
        if (r < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (r == 0) break;
        pthread_mutex_lock(&d->mu);
        d->total += (size_t)r;
        if (d->buf && d->captured < d->cap) {
            size_t avail = d->cap - d->captured;
            size_t n = (size_t)r < avail ? (size_t)r : avail;
            memcpy(d->buf + d->captured, tmp, n);
            d->captured += n;
        }
        pthread_mutex_unlock(&d->mu);
    }
    close(d->fd);
    pthread_mutex_lock(&d->mu);
    d->done = 1;
    int should_free = d->detached;
    pthread_cond_signal(&d->cond);
    pthread_mutex_unlock(&d->mu);
    if (should_free) {
        pthread_cond_destroy(&d->cond);
        pthread_mutex_destroy(&d->mu);
        free(d);
    }
    return NULL;
}

static int ci_pipe_drain_wait_and_finish(CiPipeDrain *d, pthread_t t, const struct timespec *deadline,
                                         size_t *out_captured, size_t *out_total) {
    int timed_out = 0;
    pthread_mutex_lock(&d->mu);
    while (!d->done) {
        int wr = pthread_cond_timedwait(&d->cond, &d->mu, deadline);
        if (wr == ETIMEDOUT && !d->done) {
            timed_out = 1;
            d->buf = NULL;
            d->cap = 0;
            d->detached = 1;
            break;
        }
    }
    if (out_captured) *out_captured = d->captured;
    if (out_total) *out_total = d->total;
    pthread_mutex_unlock(&d->mu);
    if (timed_out) {
        pthread_detach(t);
        return 0;
    }
    pthread_join(t, NULL);
    pthread_cond_destroy(&d->cond);
    pthread_mutex_destroy(&d->mu);
    free(d);
    return 1;
}

static void ci_pipe_drain_detach(CiPipeDrain *d, pthread_t t) {
    if (!d) return;
    pthread_mutex_lock(&d->mu);
    int already_done = d->done;
    d->buf = NULL;
    d->cap = 0;
    if (!already_done) d->detached = 1;
    pthread_mutex_unlock(&d->mu);
    if (already_done) {
        pthread_join(t, NULL);
        pthread_cond_destroy(&d->cond);
        pthread_mutex_destroy(&d->mu);
        free(d);
    } else {
        pthread_detach(t);
    }
}

int henge_tl_run_ci(const char *path,
                    int argc, const char *const *argv,
                    int envc, const char *const *envp,
                    const char *cwd,
                    const char *in_path,
                    int timeout_sec,
                    HengeCiCapture *cap,
                    char *err, size_t errlen) {
    if (cap) {
        cap->stdout_captured = 0;
        cap->stdout_total = 0;
        cap->stderr_captured = 0;
        cap->stderr_total = 0;
        cap->snapshot_reset = 0;
        cap->missing_bound = 0;
        cap->missing_called[0] = '\0';
    }
    if (atomic_load(&g_ci_wedged)) {
        snprintf(err, errlen, "CI worker is wedged after an earlier timed-out or orphaned guest thread; relaunch iDream.");
        return -1;
    }
    HengeDualMapping *jit = henge_ios_jit_get_mapping();
    if (!jit || !jit->rw_addr || !jit->rx_addr) {
        snprintf(err, errlen, "Turn on JIT first.");
        return -1;
    }
    pthread_mutex_lock(&g_ci_mu);
    if (atomic_load(&g_ci_wedged)) {
        snprintf(err, errlen, "CI worker is wedged after an earlier timed-out or orphaned guest thread; relaunch iDream.");
        pthread_mutex_unlock(&g_ci_mu);
        return -1;
    }
    if (!g_ci_host_init) {
        if (atomic_load(&runs) || atomic_load(&henge_tl_ran) || !henge_jit_claim_owner(HENGE_JIT_OWNER_TL_CI)) {
            snprintf(err, errlen, "Another Mac app or VM already owns the JIT region in this launch; relaunch iDream.");
            pthread_mutex_unlock(&g_ci_mu);
            return -1;
        }
        if (g_ci_log_fd < 0) g_ci_log_fd = dup(2);
        (void)signal(SIGPIPE, SIG_IGN);
        memset(&g_ci_host, 0, sizeof g_ci_host);
        tl_host_init_region(&g_ci_host, jit->rx_addr, jit->rw_addr, jit->size);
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
        g_ci_host.snapshot_data = 1;
        g_ci_host.require_snapshot = 1;
        g_ci_host.defer_init = 1;
        g_ci_host.forbid_resolvers = 1;
        g_ci_host.environ_ptr = ci_environ_ptr;
        g_ci_host_init = 1;
        atomic_store(&g_ci_jit_total, g_ci_host.size);
        atomic_store(&henge_tl_ran, 1);
        henge_tl_mark_ran();
    }
    atomic_store(&g_ci_in_flight, 1);
    if (!tl_image_is_cached(path)) {
        size_t rem = g_ci_host.size > g_ci_host.used ? g_ci_host.size - g_ci_host.used : 0;
        size_t reserve = 16u << 20;
        struct stat st_bin;
        if (stat(path, &st_bin) == 0 && st_bin.st_size > 0) {
            size_t need = (size_t)st_bin.st_size + (8u << 20);
            if (need > reserve) reserve = need;
        }
        if (rem < reserve) {
            snprintf(err, errlen,
                     "JIT arena remaining (%zu MiB) is below admission reserve (%zu MiB) for new binary; relaunch iDream.",
                     rem >> 20, reserve >> 20);
            dprintf(g_ci_log_fd >= 0 ? g_ci_log_fd : 2, "henge: ci: admission rejected: %s\n", err);
            atomic_store(&g_ci_in_flight, 0);
            pthread_mutex_unlock(&g_ci_mu);
            return -3;
        }
    }
    dprintf(g_ci_log_fd >= 0 ? g_ci_log_fd : 2, "henge: ci: loading %s (arena %zu/%zu MiB)\n",
            path, g_ci_host.used >> 20, g_ci_host.size >> 20);
    TlImage *exe = tl_load(&g_ci_host, path, err, errlen);
    atomic_store(&g_ci_jit_used, g_ci_host.used);
    if (!exe) {
        dprintf(g_ci_log_fd >= 0 ? g_ci_log_fd : 2, "henge: ci: load failed: %s\n", err);
        atomic_store(&g_ci_in_flight, 0);
        pthread_mutex_unlock(&g_ci_mu);
        return -1;
    }
    int miss_bound = tl_image_missing_count(exe);
    if (cap) cap->missing_bound = miss_bound;
    dprintf(g_ci_log_fd >= 0 ? g_ci_log_fd : 2, "henge: ci: loaded at %p, %zu bytes, %d missing symbols\n",
            tl_image_base(exe), tl_image_size(exe), miss_bound);

    int exe_was_dirty = tl_image_needs_reset(exe);
    if (!tl_reset_all_ns0_dirty()) {
        atomic_store(&g_ci_wedged, 1);
        snprintf(err, errlen, "A previously executed image or dependency lacks a complete writable-segment snapshot; worker fenced until iDream relaunch.");
        atomic_store(&g_ci_in_flight, 0);
        pthread_mutex_unlock(&g_ci_mu);
        return -2;
    }
    if (cap) cap->snapshot_reset = (exe_was_dirty || tl_image_runs(exe) > 0) ? 1 : 0;

    int ac = argc > 0 ? argc : 1;
    const char **av = calloc((size_t)ac + 1, sizeof(char *));
    if (!av) {
        snprintf(err, errlen, "Out of memory allocating argv.");
        atomic_store(&g_ci_in_flight, 0);
        pthread_mutex_unlock(&g_ci_mu);
        return -1;
    }
    if (argc > 0 && argv) {
        for (int i = 0; i < argc; i++) av[i] = argv[i];
    } else {
        av[0] = path;
    }

    const char *tmp = getenv("TMPDIR");
    const char *home_dir = (tmp && *tmp) ? tmp : "/tmp";
    int env_ok = 1;
    pthread_mutex_lock(&g_ci_env_mu);
    ci_env_clear_locked();
    if (ci_env_set_locked("HOME", home_dir, 1) != 0 ||
        ci_env_set_locked("TMPDIR", home_dir, 1) != 0 ||
        ci_env_set_locked("PATH", "/usr/bin:/bin", 1) != 0) {
        env_ok = 0;
    }
    if (env_ok && envc > 0 && envp) {
        for (int i = 0; i < envc; i++) {
            if (!envp[i]) continue;
            const char *eq = strchr(envp[i], '=');
            if (!eq || eq == envp[i]) continue;
            size_t klen = (size_t)(eq - envp[i]);
            char *k = malloc(klen + 1);
            if (!k) {
                env_ok = 0;
                break;
            }
            memcpy(k, envp[i], klen);
            k[klen] = '\0';
            int set_rc = ci_env_set_locked(k, eq + 1, 1);
            free(k);
            if (set_rc != 0) {
                env_ok = 0;
                break;
            }
        }
    }
    const char **ev = env_ok ? calloc(g_ci_env_count + 1, sizeof(char *)) : NULL;
    if (ev) {
        for (size_t i = 0; i < g_ci_env_count; i++) ev[i] = g_ci_env_items[i];
    } else {
        ci_env_clear_locked();
    }
    pthread_mutex_unlock(&g_ci_env_mu);
    if (!ev) {
        free(av);
        snprintf(err, errlen, "Out of memory building guest environment.");
        atomic_store(&g_ci_in_flight, 0);
        pthread_mutex_unlock(&g_ci_mu);
        return -1;
    }

    const char *actual_in = (in_path && *in_path) ? in_path : "/dev/null";
    int in_fd = open(actual_in, O_RDONLY | O_NONBLOCK);
    if (in_fd >= 0) {
        struct stat st_in;
        int ok_in = (fstat(in_fd, &st_in) == 0) && (S_ISREG(st_in.st_mode) || !strcmp(actual_in, "/dev/null"));
        if (!ok_in) {
            close(in_fd);
            free(av); free(ev);
            pthread_mutex_lock(&g_ci_env_mu); ci_env_clear_locked(); pthread_mutex_unlock(&g_ci_env_mu);
            snprintf(err, errlen, "stdin_path must be a regular file or /dev/null.");
            atomic_store(&g_ci_in_flight, 0);
            pthread_mutex_unlock(&g_ci_mu);
            return -1;
        }
        int fl = fcntl(in_fd, F_GETFL);
        if (fl >= 0 && (fl & O_NONBLOCK)) (void)fcntl(in_fd, F_SETFL, fl & ~O_NONBLOCK);
    }
    int out_pipe[2] = {-1, -1}, err_pipe[2] = {-1, -1};
    if (in_fd < 0 || pipe(out_pipe) != 0 || pipe(err_pipe) != 0) {
        int e = errno;
        snprintf(err, errlen, "Failed to set up stdio pipes: %s", strerror(e));
        if (in_fd >= 0) close(in_fd);
        if (out_pipe[0] >= 0) close(out_pipe[0]), close(out_pipe[1]);
        if (err_pipe[0] >= 0) close(err_pipe[0]), close(err_pipe[1]);
        free(av); free(ev);
        pthread_mutex_lock(&g_ci_env_mu); ci_env_clear_locked(); pthread_mutex_unlock(&g_ci_env_mu);
        atomic_store(&g_ci_in_flight, 0);
        pthread_mutex_unlock(&g_ci_mu);
        return -1;
    }

    CiPipeDrain *out_d = calloc(1, sizeof *out_d);
    CiPipeDrain *err_d = calloc(1, sizeof *err_d);
    CiRunState *state = calloc(1, sizeof *state);
    if (!out_d || !err_d || !state) {
        free(out_d); free(err_d); free(state);
        close(in_fd); close(out_pipe[0]); close(out_pipe[1]); close(err_pipe[0]); close(err_pipe[1]);
        free(av); free(ev);
        pthread_mutex_lock(&g_ci_env_mu); ci_env_clear_locked(); pthread_mutex_unlock(&g_ci_env_mu);
        snprintf(err, errlen, "Out of memory allocating CI capture state.");
        atomic_store(&g_ci_in_flight, 0);
        pthread_mutex_unlock(&g_ci_mu);
        return -1;
    }
    out_d->fd = out_pipe[0];
    out_d->buf = cap ? cap->stdout_buf : NULL;
    out_d->cap = cap ? cap->stdout_cap : 0;
    pthread_mutex_init(&out_d->mu, NULL);
    pthread_cond_init(&out_d->cond, NULL);
    err_d->fd = err_pipe[0];
    err_d->buf = cap ? cap->stderr_buf : NULL;
    err_d->cap = cap ? cap->stderr_cap : 0;
    pthread_mutex_init(&err_d->mu, NULL);
    pthread_cond_init(&err_d->cond, NULL);

    pthread_t out_t, err_t;
    int out_t_ok = (pthread_create(&out_t, NULL, ci_pipe_drain_thread, out_d) == 0);
    int err_t_ok = out_t_ok && (pthread_create(&err_t, NULL, ci_pipe_drain_thread, err_d) == 0);
    if (!err_t_ok) {
        int rb_failed = 0;
        close(out_pipe[1]);
        close(err_pipe[1]);
        if (out_t_ok) {
            struct timespec rb_dl;
            clock_gettime(CLOCK_REALTIME, &rb_dl);
            rb_dl.tv_sec += 2;
            if (!ci_pipe_drain_wait_and_finish(out_d, out_t, &rb_dl, NULL, NULL)) rb_failed = 1;
        } else {
            close(out_pipe[0]); pthread_cond_destroy(&out_d->cond); pthread_mutex_destroy(&out_d->mu); free(out_d);
        }
        close(err_pipe[0]); pthread_cond_destroy(&err_d->cond); pthread_mutex_destroy(&err_d->mu); free(err_d);
        free(state);
        close(in_fd);
        free(av); free(ev);
        pthread_mutex_lock(&g_ci_env_mu); ci_env_clear_locked(); pthread_mutex_unlock(&g_ci_env_mu);
        if (rb_failed) {
            atomic_store(&g_ci_wedged, 1);
            snprintf(err, errlen, "Failed to spawn stdio capture threads and partial drainer cleanup timed out; worker fenced.");
            atomic_store(&g_ci_in_flight, 0);
            pthread_mutex_unlock(&g_ci_mu);
            return -2;
        }
        snprintf(err, errlen, "Failed to spawn stdio capture threads.");
        atomic_store(&g_ci_in_flight, 0);
        pthread_mutex_unlock(&g_ci_mu);
        return -1;
    }

    /* Change cwd only after all non-mutating setup (open, pipes, drainer threads) succeeds. */
    char prev_cwd[1024] = "";
    int changed_cwd = 0;
    if (cwd && *cwd) {
        if (getcwd(prev_cwd, sizeof prev_cwd) == NULL || chdir(cwd) != 0) {
            int e = errno;
            close(in_fd); close(out_pipe[1]); close(err_pipe[1]);
            struct timespec rb_dl;
            clock_gettime(CLOCK_REALTIME, &rb_dl);
            rb_dl.tv_sec += 2;
            int out_rb = ci_pipe_drain_wait_and_finish(out_d, out_t, &rb_dl, NULL, NULL);
            int err_rb = ci_pipe_drain_wait_and_finish(err_d, err_t, &rb_dl, NULL, NULL);
            free(state);
            free(av); free(ev);
            pthread_mutex_lock(&g_ci_env_mu); ci_env_clear_locked(); pthread_mutex_unlock(&g_ci_env_mu);
            if (!out_rb || !err_rb) {
                atomic_store(&g_ci_wedged, 1);
                snprintf(err, errlen, "Failed to chdir to %s (%s) and capture cleanup timed out; worker fenced.", cwd, strerror(e));
                atomic_store(&g_ci_in_flight, 0);
                pthread_mutex_unlock(&g_ci_mu);
                return -2;
            }
            snprintf(err, errlen, "Failed to chdir to %s: %s", cwd, strerror(e));
            atomic_store(&g_ci_in_flight, 0);
            pthread_mutex_unlock(&g_ci_mu);
            return -1;
        }
        changed_cwd = 1;
    }

    state->exe = exe;
    state->argc = ac;
    state->argv = av;
    state->envp = ev;
    pthread_mutex_init(&state->mu, NULL);
    pthread_cond_init(&state->cond, NULL);

    pthread_mutex_lock(&g_ci_missing_mu);
    g_ci_missing_called[0] = '\0';
    pthread_mutex_unlock(&g_ci_missing_mu);

    fflush(NULL);
    int saved0 = dup(0), saved1 = dup(1), saved2 = dup(2);
    if (saved0 < 0 || saved1 < 0 || saved2 < 0 ||
        dup2(in_fd, 0) < 0 || dup2(out_pipe[1], 1) < 0 || dup2(err_pipe[1], 2) < 0) {
        int e = errno;
        int rb_failed = 0;
        if (saved0 >= 0) { if (dup2(saved0, 0) < 0) rb_failed = 1; close(saved0); } else rb_failed = 1;
        if (saved1 >= 0) { if (dup2(saved1, 1) < 0) rb_failed = 1; close(saved1); } else rb_failed = 1;
        if (saved2 >= 0) { if (dup2(saved2, 2) < 0) rb_failed = 1; close(saved2); } else rb_failed = 1;
        close(in_fd);
        close(out_pipe[1]);
        close(err_pipe[1]);
        struct timespec rb_deadline;
        clock_gettime(CLOCK_REALTIME, &rb_deadline);
        rb_deadline.tv_sec += 2;
        int out_rb = ci_pipe_drain_wait_and_finish(out_d, out_t, &rb_deadline, NULL, NULL);
        int err_rb = ci_pipe_drain_wait_and_finish(err_d, err_t, &rb_deadline, NULL, NULL);
        if (!out_rb || !err_rb) rb_failed = 1;
        pthread_cond_destroy(&state->cond); pthread_mutex_destroy(&state->mu); free(state);
        if (changed_cwd && prev_cwd[0] && chdir(prev_cwd) != 0) rb_failed = 1;
        free(av); free(ev);
        pthread_mutex_lock(&g_ci_env_mu); ci_env_clear_locked(); pthread_mutex_unlock(&g_ci_env_mu);
        if (rb_failed) {
            atomic_store(&g_ci_wedged, 1);
            snprintf(err, errlen, "Failed to redirect stdio (%s) and rollback did not complete cleanly; worker fenced.", strerror(e));
            atomic_store(&g_ci_in_flight, 0);
            pthread_mutex_unlock(&g_ci_mu);
            return -2;
        }
        snprintf(err, errlen, "Failed to redirect stdio descriptors: %s", strerror(e));
        atomic_store(&g_ci_in_flight, 0);
        pthread_mutex_unlock(&g_ci_mu);
        return -1;
    }
    close(in_fd);
    close(out_pipe[1]);
    close(err_pipe[1]);
    fpurge(stdin);
    clearerr(stdin);
    clearerr(stdout);
    clearerr(stderr);
    optind = 1;
    optreset = 1;
    opterr = 1;
    mode_t saved_umask = umask(0022);
    ci_reset_guest_signals();
    atomic_store(&exit_code, -1);
    atomic_store(&g_ci_worker_exited, 0);
    atomic_store(&g_ci_worker_exit_code, 0);
    atomic_store(&g_ci_env_active, 1);
    atomic_store(&g_ci_job_active, 1);

    struct timespec exec_deadline;
    clock_gettime(CLOCK_REALTIME, &exec_deadline);
    if (timeout_sec > 0) exec_deadline.tv_sec += timeout_sec;
    else exec_deadline.tv_sec += 3600;

    atomic_store_explicit(&g_ci_main_guest_active, 0, memory_order_release);
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setstacksize(&attr, 8u << 20);
    int started = pthread_create(&state->guest_tid, &attr, ci_run_thread, state) == 0;
    pthread_attr_destroy(&attr);

    int timed_out = 0;
    int joiner_failed = 0;
    int join_rc = 0;
    if (started) {
        pthread_t joiner_tid;
        if (pthread_create(&joiner_tid, NULL, ci_joiner_thread, state) != 0) {
            /* Fail closed: detach running guest thread and wedge worker rather than risking an unbounded join. */
            pthread_detach(state->guest_tid);
            atomic_store(&g_ci_wedged, 1);
            joiner_failed = 1;
        } else {
            pthread_mutex_lock(&state->mu);
            while (!state->done) {
                int wr = pthread_cond_timedwait(&state->cond, &state->mu, &exec_deadline);
                if (wr == ETIMEDOUT && !state->done) {
                    timed_out = 1;
                    state->detached = 1;
                    break;
                }
            }
            join_rc = state->join_rc;
            pthread_mutex_unlock(&state->mu);
            if (timed_out) {
                pthread_detach(joiner_tid);
                atomic_store(&g_ci_wedged, 1);
            } else {
                pthread_join(joiner_tid, NULL);
                if (join_rc != 0) {
                    atomic_store(&g_ci_wedged, 1);
                }
            }
        }
    }
    atomic_store(&g_ci_main_guest_active, 0);

    int orphaned_threads = 0;
    if (!timed_out && !joiner_failed && join_rc == 0 && started) {
        /* Wait up to 500ms (bounded by exec_deadline) for kernel termination of all guest-spawned pthreads. */
        for (int w = 0; w < 50; w++) {
            orphaned_threads = ci_reap_finished_guest_threads();
            if (orphaned_threads == 0) break;
            struct timespec now;
            clock_gettime(CLOCK_REALTIME, &now);
            if (now.tv_sec > exec_deadline.tv_sec ||
                (now.tv_sec == exec_deadline.tv_sec && now.tv_nsec >= exec_deadline.tv_nsec)) {
                break;
            }
            usleep(10000);
        }
        orphaned_threads = ci_reap_finished_guest_threads();
        if (orphaned_threads > 0) {
            atomic_store(&g_ci_wedged, 1);
        }
    }

    /* Refresh JIT usage even after runtime dlopen() calls during guest execution. */
    atomic_store(&g_ci_jit_used, g_ci_host.used);

    if (timed_out || joiner_failed || join_rc != 0 || orphaned_threads > 0) {
        /* Disarm any process-wide interval timers as defense in depth before early return. */
        struct itimerval zero_it;
        memset(&zero_it, 0, sizeof zero_it);
        (void)setitimer(ITIMER_REAL, &zero_it, NULL);
        (void)setitimer(ITIMER_VIRTUAL, &zero_it, NULL);
        (void)setitimer(ITIMER_PROF, &zero_it, NULL);
        /* Detach pipe drainers first (clearing caller buffer pointers), then restore host stdio & cwd safely. */
        ci_pipe_drain_detach(out_d, out_t);
        ci_pipe_drain_detach(err_d, err_t);
        (void)dup2(saved0, 0); close(saved0);
        (void)dup2(saved1, 1); close(saved1);
        (void)dup2(saved2, 2); close(saved2);
        if (changed_cwd && prev_cwd[0]) (void)chdir(prev_cwd);
        umask(saved_umask);
        if (timed_out) {
            snprintf(err, errlen, "Execution timed out after %ds; worker thread wedged until iDream relaunch.", timeout_sec);
            dprintf(g_ci_log_fd >= 0 ? g_ci_log_fd : 2, "henge: ci: %s timed out after %ds\n", path, timeout_sec);
        } else if (joiner_failed) {
            snprintf(err, errlen, "Failed to spawn guest join supervisor; worker fenced until iDream relaunch.");
            dprintf(g_ci_log_fd >= 0 ? g_ci_log_fd : 2, "henge: ci: %s joiner spawn failed\n", path);
        } else if (join_rc != 0) {
            snprintf(err, errlen, "Guest main thread join failed (rc=%d); worker fenced until iDream relaunch.", join_rc);
            dprintf(g_ci_log_fd >= 0 ? g_ci_log_fd : 2, "henge: ci: %s join failed rc=%d\n", path, join_rc);
            pthread_cond_destroy(&state->cond);
            pthread_mutex_destroy(&state->mu);
            free(state);
        } else {
            snprintf(err, errlen, "Guest left %d orphaned thread(s) alive after exit; worker fenced until iDream relaunch.", orphaned_threads);
            dprintf(g_ci_log_fd >= 0 ? g_ci_log_fd : 2, "henge: ci: %s left %d orphaned threads\n", path, orphaned_threads);
            pthread_cond_destroy(&state->cond);
            pthread_mutex_destroy(&state->mu);
            free(state);
        }
        atomic_store(&g_ci_in_flight, 0);
        pthread_mutex_unlock(&g_ci_mu);
        return -2;
    }

    atomic_store(&g_ci_env_active, 0);
    atomic_store(&g_ci_job_active, 0);
    /* Disarm any process-wide interval timers (alarm/setitimer) before restoring signal dispositions. */
    struct itimerval zero_it;
    memset(&zero_it, 0, sizeof zero_it);
    (void)setitimer(ITIMER_REAL, &zero_it, NULL);
    (void)setitimer(ITIMER_VIRTUAL, &zero_it, NULL);
    (void)setitimer(ITIMER_PROF, &zero_it, NULL);
    /* Confirmed quiescence: main guest thread joined and all spawned guest Mach thread ports are dead.
       Safe to reclaim guest pthread keys, clear per-job atexit/signal tables, and free deferred retired images. */
    ci_reclaim_guest_pthread_keys();
    ci_atexit_clear();
    ci_reset_guest_signals();
    tl_quiesce_reap();
    umask(saved_umask);
    fflush(NULL);
    fpurge(stdin);
    clearerr(stdin);
    clearerr(stdout);
    clearerr(stderr);
    /* Restoring fd 1/2 closes the last write ends of out_pipe/err_pipe, signaling EOF to both drainer threads. */
    int restore_failed = 0;
    if (dup2(saved0, 0) < 0) restore_failed = 1;
    close(saved0);
    if (dup2(saved1, 1) < 0) restore_failed = 1;
    close(saved1);
    if (dup2(saved2, 2) < 0) restore_failed = 1;
    close(saved2);

    /* Bound capture drain under the execution deadline (and max 2s post-exit) so a leaked dup'd fd cannot hang CI. */
    struct timespec drain_deadline;
    clock_gettime(CLOCK_REALTIME, &drain_deadline);
    drain_deadline.tv_sec += 2;
    if (timeout_sec > 0 &&
        (exec_deadline.tv_sec < drain_deadline.tv_sec ||
         (exec_deadline.tv_sec == drain_deadline.tv_sec && exec_deadline.tv_nsec < drain_deadline.tv_nsec))) {
        drain_deadline = exec_deadline;
    }
    size_t out_cap = 0, out_tot = 0, err_cap = 0, err_tot = 0;
    int out_joined = ci_pipe_drain_wait_and_finish(out_d, out_t, &drain_deadline, &out_cap, &out_tot);
    int err_joined = ci_pipe_drain_wait_and_finish(err_d, err_t, &drain_deadline, &err_cap, &err_tot);
    if (cap) {
        cap->stdout_captured = out_cap;
        cap->stdout_total = out_tot;
        cap->stderr_captured = err_cap;
        cap->stderr_total = err_tot;
        pthread_mutex_lock(&g_ci_missing_mu);
        snprintf(cap->missing_called, sizeof cap->missing_called, "%s", g_ci_missing_called);
        pthread_mutex_unlock(&g_ci_missing_mu);
    }

    int loader_err = state->loader_err;
    char loader_err_msg[256];
    snprintf(loader_err_msg, sizeof loader_err_msg, "%s", state->loader_err_msg);

    if (changed_cwd && prev_cwd[0] && chdir(prev_cwd) != 0) restore_failed = 1;
    pthread_mutex_lock(&g_ci_env_mu);
    ci_env_clear_locked();
    pthread_mutex_unlock(&g_ci_env_mu);
    pthread_cond_destroy(&state->cond);
    pthread_mutex_destroy(&state->mu);
    free(state);
    free(av);
    free(ev);

    if (!out_joined || !err_joined || restore_failed) {
        atomic_store(&g_ci_wedged, 1);
        snprintf(err, errlen, "%s",
                 restore_failed
                     ? "Failed to restore host stdio descriptors or working directory; worker fenced until iDream relaunch."
                     : "Guest retained an open stdout/stderr descriptor past exit; worker fenced until iDream relaunch.");
        dprintf(g_ci_log_fd >= 0 ? g_ci_log_fd : 2, "henge: ci: %s teardown failed (out=%d err=%d restore=%d); wedging worker\n",
                path, out_joined, err_joined, restore_failed);
        atomic_store(&g_ci_in_flight, 0);
        pthread_mutex_unlock(&g_ci_mu);
        return -2;
    }

    if (loader_err) {
        snprintf(err, errlen, "%s", loader_err_msg[0] ? loader_err_msg : "Loader failure before guest entry.");
        dprintf(g_ci_log_fd >= 0 ? g_ci_log_fd : 2, "henge: ci: %s loader error: %s\n", path, err);
        atomic_store(&g_ci_in_flight, 0);
        pthread_mutex_unlock(&g_ci_mu);
        return -1;
    }

    if (!started) {
        snprintf(err, errlen, "No thread for the program.");
        dprintf(g_ci_log_fd >= 0 ? g_ci_log_fd : 2, "henge: ci: %s failed to spawn guest thread\n", path);
        atomic_store(&g_ci_in_flight, 0);
        pthread_mutex_unlock(&g_ci_mu);
        return -1;
    }

    int code = atomic_load(&exit_code);
    if (atomic_load(&g_ci_worker_exited)) {
        int wcode = atomic_load(&g_ci_worker_exit_code);
        code = wcode;
        if (cap && cap->missing_called[0]) {
            snprintf(err, errlen, "Guest invoked unsupported macOS symbol: %s", cap->missing_called);
        } else {
            snprintf(err, errlen,
                     "Guest worker thread invoked exit(%d); process-wide exit from non-main threads is unsupported in CI mode.",
                     wcode);
        }
    } else if (cap && cap->missing_called[0]) {
        snprintf(err, errlen, "Guest invoked unsupported macOS symbol: %s", cap->missing_called);
    }
    atomic_fetch_add(&g_ci_jobs_run, 1);
    dprintf(g_ci_log_fd >= 0 ? g_ci_log_fd : 2, "henge: ci: %s returned %d (stdout=%zuB stderr=%zuB)\n",
            path, code, cap ? cap->stdout_total : 0, cap ? cap->stderr_total : 0);
    atomic_store(&g_ci_in_flight, 0);
    pthread_mutex_unlock(&g_ci_mu);
    return code;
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
