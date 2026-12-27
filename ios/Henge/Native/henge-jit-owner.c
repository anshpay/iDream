/* Platform-independent atomic JIT ownership shared across VM, AppKit, single-run CLI, CI, and Mac tests. */
#include "henge-ios-jit.h"

#include <stdatomic.h>

static _Atomic int henge_jit_owner = HENGE_JIT_OWNER_NONE;

HENGE_EXPORT bool henge_jit_claim_owner(int owner)
{
    int cur = atomic_load_explicit(&henge_jit_owner, memory_order_acquire);
    if (cur == owner && owner == HENGE_JIT_OWNER_TL_CI) return true;
    int expected = HENGE_JIT_OWNER_NONE;
    return atomic_compare_exchange_strong_explicit(
        &henge_jit_owner, &expected, owner,
        memory_order_acq_rel, memory_order_acquire);
}

HENGE_EXPORT void henge_jit_release_owner(int owner)
{
    int expected = owner;
    (void)atomic_compare_exchange_strong_explicit(
        &henge_jit_owner, &expected, HENGE_JIT_OWNER_NONE,
        memory_order_acq_rel, memory_order_acquire);
}

HENGE_EXPORT int henge_jit_current_owner(void)
{
    return atomic_load_explicit(&henge_jit_owner, memory_order_acquire);
}
