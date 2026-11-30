/* SPDX-License-Identifier: MIT */
/*
 * Host test of the SMC driver's pure parts: looking its names up in _DSD
 * (../../coproc/acpi_dsd.c) and the messages (proto.c). Built and run by ../../test.ps1. The
 * node's names are the M4's (lab R93), the messages and addresses what lab R46 saw.
 */

#include "../../coproc/acpi_dsd.h"
#include "../proto.h"

#include <stdio.h>
#include <string.h>

static int g_failures;

#define CHECK(cond)                                                    \
    do {                                                               \
        if (!(cond)) {                                                 \
            g_failures++;                                              \
            printf("    FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        }                                                              \
    } while (0)

/* An ACPI output buffer, built argument by argument (layout in ../../coproc/acpi_dsd.h). */
static uint8_t g_buf[1024];
static uint32_t g_len;

static void put16(uint32_t at, uint32_t v)
{
    g_buf[at] = (uint8_t)v;
    g_buf[at + 1] = (uint8_t)(v >> 8);
}

static void put32(uint32_t at, uint32_t v)
{
    put16(at, v);
    put16(at + 2, v >> 16);
}

static void arg(uint16_t type, const void *data, uint16_t len)
{
    put16(g_len, type);
    put16(g_len + 2, len);
    memcpy(g_buf + g_len + 4, data, len);
    g_len += 4 + (len > 4 ? len : 4u);
}

static uint32_t begin_package(void)
{
    g_len += 4;
    return g_len - 4;
}

static void end_package(uint32_t at)
{
    put16(at, 3);
    put16(at + 2, g_len - at - 4);
}

static void prop_strs(const char *key, const char *const *s, uint32_t n)
{
    uint32_t p = begin_package(), q;

    arg(1, key, (uint16_t)(strlen(key) + 1));
    q = begin_package();
    for (uint32_t i = 0; i < n; i++)
        arg(1, s[i], (uint16_t)(strlen(s[i]) + 1));
    end_package(q);
    end_package(p);
}

/* The SMC0 node's _DSD on the M4, with one integer property of the device tree. */
static void build_dsd(void)
{
    static const uint8_t uuid[16] = {0x14, 0xd8, 0xff, 0xda, 0xba, 0x6e, 0x8c, 0x4d,
                                     0x8a, 0x91, 0xbc, 0x9b, 0xbf, 0x4a, 0xa3, 0x01};
    static const char *const mem[] = {"smc-0", "smc-1", "smc-2", "smc-region"};
    static const char *const irq[] = {"smc-0", "smc-1", "smc-2", "smc-3"};
    static const char *const key = "smc/a-number";
    uint8_t v[4] = {0, 0, 0x10, 0};
    uint32_t props, p;

    memset(g_buf, 0, sizeof(g_buf));
    g_len = 12;
    arg(2, uuid, 16);
    props = begin_package();
    p = begin_package();
    arg(1, key, (uint16_t)(strlen(key) + 1));
    arg(0, v, 4);
    end_package(p);
    prop_strs("memory-names", mem, 4);
    prop_strs("interrupt-names", irq, 4);
    end_package(props);
    put32(0, 0x426f6541);
    put32(4, g_len);
    put32(8, 2);
}

static void test_dsd(void)
{
    struct coproc_dsd_value mem, irq;
    uint32_t at = 99;

    build_dsd();
    CHECK(coproc_dsd_get(g_buf, g_len, "memory-names", &mem) == COPROC_DSD_OK);
    CHECK(coproc_dsd_get(g_buf, g_len, "interrupt-names", &irq) == COPROC_DSD_OK);
    CHECK(coproc_dsd_find_name(&mem, "smc-0", &at) == COPROC_DSD_OK && at == 0);
    CHECK(coproc_dsd_find_name(&mem, "smc-region", &at) == COPROC_DSD_OK && at == 3);
    CHECK(coproc_dsd_find_name(&irq, "smc-2", &at) == COPROC_DSD_OK && at == 2);
    CHECK(coproc_dsd_find_name(&mem, "smc-sram", &at) == COPROC_DSD_MISSING);
}

static void test_proto(void)
{
    CHECK(smc_msg_initialize(0) == 0x17);
    /* "gP1c", 4 bytes, id 1 */
    CHECK(smc_msg_write_key(0x67503163, 4, 1) == 0x6750316300041011ull);
    /* R46: the SMC refused a read of gP1c with 0x41082, RESULT 0x82, ID 1 */
    CHECK(smc_msg_result(0x41082) == 0x82 && smc_msg_id(0x41082) == 1);
    /* R46: the shared area at 0x38de7c000, in the region 0x38de00000 + 0x100000 */
    CHECK(smc_region_holds(0x38de00000, 0x100000, 0x38de7c000, 4));
    CHECK(smc_region_holds(0x38de00000, 0x100000, 0x38defc000, 0x4000));
    CHECK(!smc_region_holds(0x38de00000, 0x100000, 0x38defe000, 0x4000));
    CHECK(!smc_region_holds(0x38de00000, 0x100000, 0x8de7c000, 4));
}

int main(void)
{
    test_dsd();
    test_proto();
    printf("smc host test: %s\n", g_failures ? "FAILED" : "passed");
    return g_failures ? 1 : 0;
}
