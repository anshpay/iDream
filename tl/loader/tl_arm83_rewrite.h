#ifndef TL_ARM83_REWRITE_H
#define TL_ARM83_REWRITE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct TlArm83Stats {
    size_t sb;
    size_t dit;
    size_t ecv;
    size_t lrcpc2;
    size_t frint_idiom;
} TlArm83Stats;

/* Returns 1 when host CPU lacks ARMv8.4/8.5 (e.g. A12/A12X/A12Z) or TL_FORCE_ARM83_REWRITE=1. */
int tl_arm83_needed(void);

/* Install the userland SIGILL fallback handler for non-in-place ARMv8.4/8.5 instructions. */
void tl_arm83_install_sigill_handler(void);

/* In-place 1-for-1 static rewriter for an executable code buffer (RW view). Returns patch count. */
size_t tl_arm83_rewrite_code(uint32_t *rw_code, size_t nbytes, TlArm83Stats *stats);

#ifdef __cplusplus
}
#endif

#endif /* TL_ARM83_REWRITE_H */
