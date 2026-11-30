/* SPDX-License-Identifier: MIT */
/*
 * Host test of the SMC driver's messages (proto.c), with what lab R46 saw. Built and run by
 * ../../test.ps1. The driver's _DSD lookup is the shared reader, tested with the ans and mtp
 * drivers.
 */

#include "../proto.h"

#include <stdio.h>

static int g_failures;

#define CHECK(cond)                                                    \
    do {                                                               \
        if (!(cond)) {                                                 \
            g_failures++;                                              \
            printf("    FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        }                                                              \
    } while (0)

int main(void)
{
    CHECK(smc_msg_initialize(0) == 0x17);
    /* "gP1c", 4 bytes, id 1 */
    CHECK(smc_msg_write_key(0x67503163, 4, 1) == 0x6750316300041011ull);
    /* R46: the SMC refused a read of gP1c with 0x41082, RESULT 0x82, ID 1 */
    CHECK(smc_msg_result(0x41082) == 0x82 && smc_msg_id(0x41082) == 1);
    /* R46: the shared area at 0x38de7c000, in the region 0x38de00000 + 0x100000 */
    CHECK(smc_region_holds(0x38de00000, 0x100000, 0x38de7c000, 4));
    CHECK(smc_region_holds(0x38de00000, 0x100000, 0x38defc000, 0x4000));
    printf("smc host test: %s\n", g_failures ? "FAILED" : "passed");
    return g_failures ? 1 : 0;
}
