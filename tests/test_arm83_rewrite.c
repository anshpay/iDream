#include "../tl/loader/tl_arm83_rewrite.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>

int main(void) {
    uint32_t code[] = {
        0xD50330FFu, /* 0: sb -> dsb sy (0xD5033F9F) */
        0xD503415Fu, /* 1: msr dit, #1 -> nop (0xD503201F) */
        0xD51B42A3u, /* 2: msr dit, x3 -> nop (0xD503201F) */
        0xD53B42A5u, /* 3: mrs x5, dit -> mov x5, #0 (0xD2800005) */
        0xD53B42BFu, /* 4: mrs xzr, dit -> nop (0xD503201F) */
        0xD53BE0C7u, /* 5: mrs x7, cntvctss_el0 -> mrs x7, cntvct_el0 (0xD53BE047) */
        0xD53BE0A8u, /* 6: mrs x8, cntpctss_el0 -> mrs x8, cntpct_el0 (0xD53BE028) */
        0xD9400041u, /* 7: ldapur x1, [x2, #0] -> ldar x1, [x2] (0xC8DFFC41) */
        0xD9000062u, /* 8: stlur x2, [x3, #0] -> stlr x2, [x3] (0xC89FFC62) */
        0xD9408041u, /* 9: ldapur x1, [x2, #8] -> unchanged (handled by SIGILL) */
        0x1E780024u, /* 10: fcvtzs w4, d1 */
        0x1E684022u, /* 11: frint32z d2, d1 -> scvtf d2, w4 (0x1E620082) */
        0x1E622020u, /* 12: fcmp d1, d2 */
        0x8B010000u, /* 13: add x0, x0, x1 -> unchanged */
    };

    TlArm83Stats st = {0};
    size_t n = tl_arm83_rewrite_code(code, sizeof(code), &st);
    assert(n == 10);
    assert(st.sb == 1);
    assert(st.dit == 4);
    assert(st.ecv == 2);
    assert(st.lrcpc2 == 2);
    assert(st.frint_idiom == 1);

    assert(code[0] == 0xD5033F9Fu);
    assert(code[1] == 0xD503201Fu);
    assert(code[2] == 0xD503201Fu);
    assert(code[3] == 0xD2800005u);
    assert(code[4] == 0xD503201Fu);
    assert(code[5] == 0xD53BE047u);
    assert(code[6] == 0xD53BE028u);
    assert(code[7] == 0xC8DFFC41u);
    assert(code[8] == 0xC89FFC62u);
    assert(code[9] == 0xD9408041u);
    assert(code[10] == 0x1E780024u);
    assert(code[11] == 0x1E620082u);
    assert(code[12] == 0x1E622020u);
    assert(code[13] == 0x8B010000u);

    printf("PASS: tl_arm83_rewrite verified %zu static rewrites (sb=%zu dit=%zu ecv=%zu lrcpc2=%zu frint=%zu)\n",
           n, st.sb, st.dit, st.ecv, st.lrcpc2, st.frint_idiom);
    return 0;
}
