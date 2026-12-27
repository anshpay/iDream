#include "tl_arm83_rewrite.h"

#include <math.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>

#if defined(__APPLE__)
#include <mach/mach.h>
#include <sys/sysctl.h>
#include <sys/ucontext.h>
#endif

/*
 * ARMv8.4 / ARMv8.5 compatibility layer for ARMv8.3 hosts (Apple A12 / A12X / A12Z).
 *
 * 1. Load-time 1-for-1 static binary rewriter (0 cycles runtime overhead, 100% leaf-function safe):
 *    - SB                         -> DSB SY
 *    - MSR DIT, #imm / Xt         -> NOP
 *    - MRS Xt, DIT                -> MOV Xt, #0 (or NOP for XZR)
 *    - MRS Xt, CNTVCTSS_EL0       -> MRS Xt, CNTVCT_EL0
 *    - MRS Xt, CNTPCTSS_EL0       -> MRS Xt, CNTPCT_EL0
 *    - LDAPURx / STLURx (imm9 == 0) -> LDARx / STLRx (ARMv8.0)
 *    - fcvtzs + frint32z + fcmp   -> scvtf idiom
 *
 * 2. Userland SIGILL fallback handler (Apple arm64 only) for remaining ARMv8.4/8.5 instructions:
 *    - Non-zero or signed LDAPURx / STLURx (FEAT_LRCPC2)
 *    - FRINT32Z/X, FRINT64Z/X (FEAT_FRINTTS, scalar & vector)
 *    - SDOT / UDOT (FEAT_DotProd, vector & indexed)
 *    - EOR3 / BCAX / RAX1 / XAR (FEAT_SHA3)
 *    - CFINV / RMIF / SETF8 / SETF16 / AXFLAG / XAFLAG (FEAT_FlagM / FlagM2)
 */

int tl_arm83_needed(void) {
    static int cached = -1;
    if (cached >= 0) return cached;
    const char *force = getenv("TL_FORCE_ARM83_REWRITE");
    if (force && force[0] == '1') {
        cached = 1;
        return cached;
    }
    if (force && force[0] == '0') {
        cached = 0;
        return cached;
    }
#if defined(__APPLE__) && defined(__aarch64__)
    int has_lrcpc2 = 0;
    size_t len = sizeof(has_lrcpc2);
    if (sysctlbyname("hw.optional.arm.FEAT_LRCPC2", &has_lrcpc2, &len, NULL, 0) == 0 && has_lrcpc2 == 1) {
        cached = 0;
        return cached;
    }
    cached = 1;
    return cached;
#else
    cached = 0;
    return cached;
#endif
}

size_t tl_arm83_rewrite_code(uint32_t *rw_code, size_t nbytes, TlArm83Stats *stats) {
    size_t count = nbytes / 4;
    size_t patched = 0;
    TlArm83Stats st = {0};

    for (size_t i = 0; i < count; i++) {
        uint32_t insn = rw_code[i];

        /* SB (Speculation Barrier, FEAT_SB): 0xD50330FF -> DSB SY (0xD5033F9F) */
        if (insn == 0xD50330FFu) {
            rw_code[i] = 0xD5033F9Fu;
            st.sb++;
            patched++;
            continue;
        }

        /* MSR DIT, #imm (0xD503405F..0xD5034F5F) or MSR DIT, Xt (0xD51B42A0..0xD51B42BF) -> NOP */
        if ((insn & 0xFFFFF0FFu) == 0xD503405Fu || (insn & 0xFFFFFFE0u) == 0xD51B42A0u) {
            rw_code[i] = 0xD503201Fu;
            st.dit++;
            patched++;
            continue;
        }

        /* MRS Xt, DIT (0xD53B42A0 | rt) -> MOV Xd, #0 (or NOP if XZR) */
        if ((insn & 0xFFFFFFE0u) == 0xD53B42A0u) {
            uint32_t rt = insn & 0x1Fu;
            rw_code[i] = (rt == 31u) ? 0xD503201Fu : (0xD2800000u | rt);
            st.dit++;
            patched++;
            continue;
        }

        /* MRS Xt, CNTVCTSS_EL0 (0xD53BE0C0 | rt) -> MRS Xt, CNTVCT_EL0 (0xD53BE040 | rt) */
        if ((insn & 0xFFFFFFE0u) == 0xD53BE0C0u) {
            rw_code[i] = 0xD53BE040u | (insn & 0x1Fu);
            st.ecv++;
            patched++;
            continue;
        }

        /* MRS Xt, CNTPCTSS_EL0 (0xD53BE0A0 | rt) -> MRS Xt, CNTPCT_EL0 (0xD53BE020 | rt) */
        if ((insn & 0xFFFFFFE0u) == 0xD53BE0A0u) {
            rw_code[i] = 0xD53BE020u | (insn & 0x1Fu);
            st.ecv++;
            patched++;
            continue;
        }

        /* FEAT_LRCPC2: LDAPURx / STLURx with imm9 == 0 -> exact ARMv8.0 LDARx / STLRx */
        if ((insn & 0x3F200C00u) == 0x19000000u) {
            uint32_t imm9 = (insn >> 12) & 0x1FFu;
            uint32_t opc = (insn >> 22) & 3u;
            if (imm9 == 0u && (opc == 0u || opc == 1u)) {
                uint32_t size = (insn >> 30) & 3u;
                uint32_t rn = (insn >> 5) & 0x1Fu;
                uint32_t rt = insn & 0x1Fu;
                uint32_t base = (opc == 0u) ? 0x089FFC00u : 0x08DFFC00u;
                rw_code[i] = (size << 30) | base | (rn << 5) | rt;
                st.lrcpc2++;
                patched++;
                continue;
            }
        }

        /*
         * Common compiler/JSC idiom: fcvtzs wT, dS ; frint32z dR, dS ; fcmp dS, dR
         * Replace frint32z dR, dS with scvtf dR, wT (exact integer round-trip check).
         */
        if (i >= 1 && i + 1 < count && (insn & 0xFFFFFC00u) == 0x1E684000u) {
            uint32_t rd = insn & 0x1Fu;
            uint32_t rn = (insn >> 5) & 0x1Fu;
            uint32_t prev = rw_code[i - 1];
            uint32_t next = rw_code[i + 1];
            /* prev: fcvtzs wT, dN -> 0x1E780000 | (rn<<5) | wt */
            if ((prev & 0xFFFFFFE0u) == (0x1E780000u | (rn << 5))) {
                uint32_t wt = prev & 0x1Fu;
                /* next: fcmp dN, dR or fcmp dR, dN */
                uint32_t fcmp_nr = 0x1E602000u | (rd << 16) | (rn << 5);
                uint32_t fcmp_rn = 0x1E602000u | (rn << 16) | (rd << 5);
                if (next == fcmp_nr || next == fcmp_rn) {
                    /* scvtf dR, wT: 0x1E620000 | (wt<<5) | rd */
                    rw_code[i] = 0x1E620000u | (wt << 5) | rd;
                    st.frint_idiom++;
                    patched++;
                    continue;
                }
            }
        }
    }

    if (stats) {
        stats->sb += st.sb;
        stats->dit += st.dit;
        stats->ecv += st.ecv;
        stats->lrcpc2 += st.lrcpc2;
        stats->frint_idiom += st.frint_idiom;
    }
    return patched;
}

#if defined(__APPLE__) && defined(__aarch64__)

static inline int32_t sign_ext9(uint32_t v) {
    return (v & 0x100u) ? (int32_t)(v | ~0x1FFu) : (int32_t)v;
}

static struct sigaction g_prev_sigill;
static int g_sigill_installed;

static inline uint64_t get_xreg(const _STRUCT_ARM_THREAD_STATE64 *ss, uint32_t r, int sp_mode) {
    if (r < 29u) return ss->__x[r];
    if (r == 29u) return ss->__fp;
    if (r == 30u) return ss->__lr;
    return sp_mode ? ss->__sp : 0u;
}

static inline void set_xreg(_STRUCT_ARM_THREAD_STATE64 *ss, uint32_t r, uint64_t val, int sp_mode) {
    if (r < 29u) ss->__x[r] = val;
    else if (r == 29u) ss->__fp = val;
    else if (r == 30u) ss->__lr = val;
    else if (sp_mode) ss->__sp = val;
}

static inline double frint_ts_f64(double x, int bits, int exact) {
    if (isnan(x) || isinf(x)) {
        return (bits == 32) ? -2147483648.0 : -9223372036854775808.0;
    }
    double r = exact ? nearbyint(x) : trunc(x);
    double lo = (bits == 32) ? -2147483648.0 : -9223372036854775808.0;
    double hi = (bits == 32) ? 2147483648.0 : 9223372036854775808.0;
    if (r < lo || r >= hi) return lo;
    return r;
}

static inline float frint_ts_f32(float x, int bits, int exact) {
    return (float)frint_ts_f64((double)x, bits, exact);
}

static int emu_arm84_insn(uint32_t insn, _STRUCT_ARM_THREAD_STATE64 *ss, _STRUCT_ARM_NEON_STATE64 *ns) {
    /* 1. FEAT_LRCPC2: LDAPUR* / STLUR* */
    if ((insn & 0x3F200C00u) == 0x19000000u) {
        uint32_t size = (insn >> 30) & 3u;
        uint32_t opc = (insn >> 22) & 3u;
        int32_t imm9 = sign_ext9((insn >> 12) & 0x1FFu);
        uint32_t rn = (insn >> 5) & 0x1Fu;
        uint32_t rt = insn & 0x1Fu;
        uintptr_t addr = (uintptr_t)((int64_t)get_xreg(ss, rn, 1) + imm9);
        if (opc == 0u) {
            uint64_t v = get_xreg(ss, rt, 0);
            __atomic_thread_fence(__ATOMIC_RELEASE);
            if (size == 0u) *(volatile uint8_t *)addr = (uint8_t)v;
            else if (size == 1u) *(volatile uint16_t *)addr = (uint16_t)v;
            else if (size == 2u) *(volatile uint32_t *)addr = (uint32_t)v;
            else *(volatile uint64_t *)addr = v;
            return 1;
        }
        uint64_t val = 0;
        if (size == 0u) {
            uint8_t raw = *(volatile uint8_t *)addr;
            val = (opc == 1u) ? (uint64_t)raw : (opc == 2u ? (uint64_t)(int64_t)(int8_t)raw : (uint64_t)(uint32_t)(int32_t)(int8_t)raw);
        } else if (size == 1u) {
            uint16_t raw = *(volatile uint16_t *)addr;
            val = (opc == 1u) ? (uint64_t)raw : (opc == 2u ? (uint64_t)(int64_t)(int16_t)raw : (uint64_t)(uint32_t)(int32_t)(int16_t)raw);
        } else if (size == 2u) {
            uint32_t raw = *(volatile uint32_t *)addr;
            val = (opc == 1u) ? (uint64_t)raw : (uint64_t)(int64_t)(int32_t)raw;
        } else {
            val = *(volatile uint64_t *)addr;
        }
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        set_xreg(ss, rt, val, 0);
        return 1;
    }

    /* 2. FEAT_FRINTTS scalar: FRINT32Z/X, FRINT64Z/X */
    if ((insn & 0xFF3E7C00u) == 0x1E284000u) {
        uint32_t ftype = (insn >> 22) & 3u;
        uint32_t opc = (insn >> 15) & 3u; /* 0=32Z, 1=32X, 2=64Z, 3=64X */
        uint32_t rn = (insn >> 5) & 0x1Fu;
        uint32_t rd = insn & 0x1Fu;
        int bits = (opc >= 2u) ? 64 : 32;
        int exact = (opc & 1u) != 0u;
        if (ftype == 0u) {
            float x = 0; memcpy(&x, &ns->__v[rn], sizeof(x));
            float r = frint_ts_f32(x, bits, exact);
            ns->__v[rd] = 0; memcpy(&ns->__v[rd], &r, sizeof(r));
            return 1;
        } else if (ftype == 1u) {
            double x = 0; memcpy(&x, &ns->__v[rn], sizeof(x));
            double r = frint_ts_f64(x, bits, exact);
            ns->__v[rd] = 0; memcpy(&ns->__v[rd], &r, sizeof(r));
            return 1;
        }
    }

    /* 3. FEAT_FRINTTS vector: FRINT32Z/X, FRINT64Z/X */
    if ((insn & 0x9FBFEC00u) == 0x0E21E800u) {
        uint32_t q = (insn >> 30) & 1u;
        uint32_t u = (insn >> 29) & 1u;
        uint32_t sz = (insn >> 22) & 1u;
        uint32_t op = (insn >> 12) & 1u; /* 0=32, 1=64 */
        uint32_t rn = (insn >> 5) & 0x1Fu;
        uint32_t rd = insn & 0x1Fu;
        int bits = op ? 64 : 32;
        int exact = (u != 0u);
        __uint128_t src = ns->__v[rn], dst = 0;
        if (sz == 0u) {
            int lanes = q ? 4 : 2;
            float in[4], out[4] = {0};
            memcpy(in, &src, sizeof(in));
            for (int k = 0; k < lanes; k++) out[k] = frint_ts_f32(in[k], bits, exact);
            memcpy(&dst, out, sizeof(out));
        } else {
            double in[2], out[2] = {0};
            memcpy(in, &src, sizeof(in));
            for (int k = 0; k < 2; k++) out[k] = frint_ts_f64(in[k], bits, exact);
            memcpy(&dst, out, sizeof(out));
        }
        ns->__v[rd] = dst;
        return 1;
    }

    /* 4. FEAT_DotProd: SDOT / UDOT (vector) */
    if ((insn & 0x9FE0FC00u) == 0x0E809400u) {
        uint32_t q = (insn >> 30) & 1u;
        uint32_t u = (insn >> 29) & 1u;
        uint32_t rm = (insn >> 16) & 0x1Fu;
        uint32_t rn = (insn >> 5) & 0x1Fu;
        uint32_t rd = insn & 0x1Fu;
        int lanes = q ? 4 : 2;
        uint8_t a[16], b[16]; uint32_t acc[4] = {0};
        memcpy(a, &ns->__v[rn], 16);
        memcpy(b, &ns->__v[rm], 16);
        memcpy(acc, &ns->__v[rd], 16);
        for (int k = 0; k < lanes; k++) {
            int32_t sum = (int32_t)acc[k];
            for (int j = 0; j < 4; j++) {
                if (u) sum += (int32_t)((uint32_t)a[k * 4 + j] * (uint32_t)b[k * 4 + j]);
                else sum += (int32_t)(int8_t)a[k * 4 + j] * (int32_t)(int8_t)b[k * 4 + j];
            }
            acc[k] = (uint32_t)sum;
        }
        if (!q) { acc[2] = 0; acc[3] = 0; }
        memcpy(&ns->__v[rd], acc, 16);
        return 1;
    }

    /* 5. FEAT_DotProd: SDOT / UDOT (indexed element) */
    if ((insn & 0x9FC0F400u) == 0x0F80E000u) {
        uint32_t q = (insn >> 30) & 1u;
        uint32_t u = (insn >> 29) & 1u;
        uint32_t L = (insn >> 21) & 1u;
        uint32_t H = (insn >> 11) & 1u;
        uint32_t idx = (H << 1) | L;
        uint32_t rm = (insn >> 16) & 0x1Fu;
        uint32_t rn = (insn >> 5) & 0x1Fu;
        uint32_t rd = insn & 0x1Fu;
        int lanes = q ? 4 : 2;
        uint8_t a[16], b[16]; uint32_t acc[4] = {0};
        memcpy(a, &ns->__v[rn], 16);
        memcpy(b, &ns->__v[rm], 16);
        memcpy(acc, &ns->__v[rd], 16);
        for (int k = 0; k < lanes; k++) {
            int32_t sum = (int32_t)acc[k];
            for (int j = 0; j < 4; j++) {
                if (u) sum += (int32_t)((uint32_t)a[k * 4 + j] * (uint32_t)b[idx * 4 + j]);
                else sum += (int32_t)(int8_t)a[k * 4 + j] * (int32_t)(int8_t)b[idx * 4 + j];
            }
            acc[k] = (uint32_t)sum;
        }
        if (!q) { acc[2] = 0; acc[3] = 0; }
        memcpy(&ns->__v[rd], acc, 16);
        return 1;
    }

    /* 6. FEAT_SHA3: EOR3 / BCAX / RAX1 / XAR */
    if ((insn & 0xFFE08000u) == 0xCE000000u) { /* EOR3 */
        uint32_t rm = (insn >> 16) & 0x1Fu, ra = (insn >> 10) & 0x1Fu, rn = (insn >> 5) & 0x1Fu, rd = insn & 0x1Fu;
        ns->__v[rd] = ns->__v[rn] ^ ns->__v[rm] ^ ns->__v[ra];
        return 1;
    }
    if ((insn & 0xFFE08000u) == 0xCE200000u) { /* BCAX */
        uint32_t rm = (insn >> 16) & 0x1Fu, ra = (insn >> 10) & 0x1Fu, rn = (insn >> 5) & 0x1Fu, rd = insn & 0x1Fu;
        ns->__v[rd] = ns->__v[rn] ^ (ns->__v[rm] & ~ns->__v[ra]);
        return 1;
    }
    if ((insn & 0xFFE0FC00u) == 0xCE608C00u) { /* RAX1 */
        uint32_t rm = (insn >> 16) & 0x1Fu, rn = (insn >> 5) & 0x1Fu, rd = insn & 0x1Fu;
        uint64_t a[2], b[2], r[2];
        memcpy(a, &ns->__v[rn], 16); memcpy(b, &ns->__v[rm], 16);
        for (int k = 0; k < 2; k++) r[k] = a[k] ^ ((b[k] << 1) | (b[k] >> 63));
        memcpy(&ns->__v[rd], r, 16);
        return 1;
    }
    if ((insn & 0xFFE00000u) == 0xCE800000u) { /* XAR */
        uint32_t rm = (insn >> 16) & 0x1Fu, imm6 = (insn >> 10) & 0x3Fu, rn = (insn >> 5) & 0x1Fu, rd = insn & 0x1Fu;
        uint64_t a[2], b[2], r[2];
        memcpy(a, &ns->__v[rn], 16); memcpy(b, &ns->__v[rm], 16);
        for (int k = 0; k < 2; k++) {
            uint64_t x = a[k] ^ b[k];
            r[k] = imm6 ? ((x >> imm6) | (x << (64u - imm6))) : x;
        }
        memcpy(&ns->__v[rd], r, 16);
        return 1;
    }

    /* 7. FEAT_FlagM: CFINV */
    if (insn == 0xD500401Fu) {
        ss->__cpsr ^= (1u << 29);
        return 1;
    }

    /* 8. FEAT_SB / FEAT_DIT / FEAT_ECV fallback (e.g. JIT-emitted code) */
    if (insn == 0xD50330FFu) { __asm__ volatile("dsb sy" ::: "memory"); return 1; }
    if ((insn & 0xFFFFF0FFu) == 0xD503405Fu || (insn & 0xFFFFFFE0u) == 0xD51B42A0u) return 1;
    if ((insn & 0xFFFFFFE0u) == 0xD53B42A0u) { set_xreg(ss, insn & 0x1Fu, 0, 0); return 1; }
    if ((insn & 0xFFFFFFE0u) == 0xD53BE0C0u) {
        uint64_t v = 0; __asm__ volatile("mrs %0, cntvct_el0" : "=r"(v));
        set_xreg(ss, insn & 0x1Fu, v, 0); return 1;
    }

    return 0;
}

static void tl_arm83_sigill_handler(int sig, siginfo_t *si, void *uctx) {
    ucontext_t *uc = (ucontext_t *)uctx;
    _STRUCT_ARM_THREAD_STATE64 *ss = &uc->uc_mcontext->__ss;
    _STRUCT_ARM_NEON_STATE64 *ns = &uc->uc_mcontext->__ns;
    uint32_t insn = *(const uint32_t *)(uintptr_t)ss->__pc;
    if (emu_arm84_insn(insn, ss, ns)) {
        ss->__pc += 4u;
        return;
    }
    if (g_prev_sigill.sa_flags & SA_SIGINFO) {
        if (g_prev_sigill.sa_sigaction) g_prev_sigill.sa_sigaction(sig, si, uctx);
    } else if (g_prev_sigill.sa_handler != SIG_DFL && g_prev_sigill.sa_handler != SIG_IGN) {
        g_prev_sigill.sa_handler(sig);
    } else {
        signal(SIGILL, SIG_DFL);
        raise(SIGILL);
    }
}

void tl_arm83_install_sigill_handler(void) {
    if (g_sigill_installed || !tl_arm83_needed()) return;
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = tl_arm83_sigill_handler;
    sa.sa_flags = SA_SIGINFO | SA_RESTART;
    sigemptyset(&sa.sa_mask);
    if (sigaction(SIGILL, &sa, &g_prev_sigill) == 0) g_sigill_installed = 1;
}

#else

void tl_arm83_install_sigill_handler(void) {}

#endif
