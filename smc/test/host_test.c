/* SPDX-License-Identifier: MIT */
/*
 * Host test of the SMC's messages and values (proto.c). Built and run by ../../test.ps1.
 * Keys, types, flags and values are the M4's (SiliconNT findings/0251).
 */

#include "../proto.h"

#include <stdio.h>
#include <string.h>

static int g_failures;

#define CHECK(cond) \
    ((cond) ? (void)0 : (void)(g_failures++, printf("    FAIL line %d: %s\n", __LINE__, #cond)))

int main(void)
{
    const uint8_t b0av[SMC_INFO_BYTES] = {2, 'u', 'i', '1', '6', 0x84};
    uint8_t little[2] = {0x1c, 0x31}, big[4] = {1, 2, 3, 4}, text[9] = "bq40z651";

    CHECK(smc_msg_initialize(0) == 0x17);
    /* the trackpad's reset pin: "gP1c", 4 bytes */
    CHECK(smc_msg_command(SMC_MSG_WRITE_KEY, 0x67503163, 4, 5) == 0x6750316300045011);

    /* B0AP read with id 2; a key that is not there */
    CHECK(smc_msg_result(0x0000188e00042000) == 0 && smc_msg_id(0x0000188e00042000) == 2);
    CHECK(smc_msg_value(0x0000188e00042000) == 0x188e);
    CHECK(smc_msg_result(0x3084) == SMC_RESULT_NOT_FOUND);
    CHECK(smc_msg_type(0x7102000000000018) == SMC_MSG_NOTIFICATION);

    CHECK(smc_info_type(b0av) == 0x75693136);
    smc_swap(b0av[SMC_INFO_FLAGS], little, sizeof(little));
    CHECK(!memcmp(little, "\x1c\x31", 2));
    smc_swap(0x90, big, sizeof(big));
    CHECK(!memcmp(big, "\x04\x03\x02\x01", 4));
    smc_swap(0x90, text, sizeof(text));
    CHECK(!memcmp(text, "bq40z651", 9));

    CHECK(smc_region_holds(0x38de00000, 0x100000, 0x38de7c000, 120));
    CHECK(!smc_region_holds(0x38de00000, 0x100000, 0x38deffffc, 120));

    printf("smc host test: %s\n", g_failures ? "FAILED" : "passed");
    return g_failures ? 1 : 0;
}
