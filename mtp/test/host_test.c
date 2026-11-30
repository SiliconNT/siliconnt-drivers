/* SPDX-License-Identifier: MIT */
/*
 * Host test of the MTP driver's pure parts: _DSD (dsd.c), packets (proto.c), the
 * trackpad's files (fwfile.c), DAPF entries and page tables (dart.c) and the translation
 * layer (hid/). Built and run by ../../test.ps1. Packets, reports and frames are what labs
 * R43 and R46 recorded (no STM report: they hold the serial number); names, properties
 * and the trackpad's size the M4's (lab R46's device tree, findings/0185).
 */

#include "../dart.h"
#include "../dsd.h"
#include "../fwfile.h"
#include "../hid/hid.h"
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

/* dart.c reaches registers through coproc_env.h; this test calls only its pure parts. */
uint32_t coproc_env_read32(struct coproc_regs *regs, uint32_t offset)
{
    (void)regs, (void)offset;
    return 0;
}
void coproc_env_write32(struct coproc_regs *regs, uint32_t offset, uint32_t value)
{
    (void)regs, (void)offset, (void)value;
}
void coproc_env_write64(struct coproc_regs *regs, uint32_t offset, uint64_t value)
{
    (void)regs, (void)offset, (void)value;
}
void coproc_env_udelay(struct coproc_env *env, uint32_t usec)
{
    (void)env, (void)usec;
}
void coproc_env_wmb(struct coproc_env *env)
{
    (void)env;
}

/* R43: tp-accel's initialization message, its answer to 0x95, a ready notification. */
static const uint8_t init_tp_accel[132] = {
    0x08, 0x12, 0x78, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x6d, 0x00, 0x00, 0x00, 0x00, 0x00,
    0xf0, 0x01, 0x00, 0x05, 0x74, 0x70, 0x2d, 0x61, 0x63, 0x63, 0x65, 0x6c, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x22, 0x00, 0x06, 0x00, 0xff, 0x09, 0x03, 0xa1,
    0x01, 0x06, 0x00, 0xff, 0x09, 0x03, 0x15, 0x00, 0x26, 0xff, 0x00, 0x85, 0xc0, 0x96, 0x6b, 0x00,
    0x75, 0x08, 0x81, 0x02, 0x76, 0x00, 0x40, 0x95, 0x02, 0xb1, 0x01, 0xc0, 0x07, 0x00, 0x23, 0x00,
    0x41, 0x70, 0x70, 0x6c, 0x65, 0x20, 0x49, 0x6e, 0x74, 0x65, 0x72, 0x6e, 0x61, 0x6c, 0x20, 0x4b,
    0x65, 0x79, 0x62, 0x6f, 0x61, 0x72, 0x64, 0x20, 0x2f, 0x20, 0x54, 0x72, 0x61, 0x63, 0x6b, 0x70,
    0x61, 0x64, 0x00, 0x02, 0x00, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0xf6, 0x78, 0x44, 0xa6,
};
static const uint8_t ack_95[24] = {
    0x08, 0x11, 0x0c, 0x00, 0x03, 0x00, 0x00, 0x00, 0x80, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x95, 0x02, 0x00, 0x01, 0xdf, 0xeb, 0xf2, 0xfe,
};
static const uint8_t ready_stm[4] = {0xf1, 0x03, 0x00, 0x00};

/* R46: the first frame of the one- to five-finger strokes, one pressed, one with no finger. */
static const uint8_t frame_2[98] = {
    0x75, 0x8f, 0x20, 0x04, 0x8e, 0x7e, 0x02, 0x00, 0x00, 0x01, 0x07, 0x97, 0x02, 0x00, 0x06, 0x00,
    0x3c, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x41, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0xe1, 0x00, 0xa6, 0x0e, 0x08, 0x00, 0x02, 0x01, 0x00, 0x00, 0xf5, 0xfb, 0x2f, 0x05, 0x00, 0x00,
    0x00, 0x00, 0x9b, 0x03, 0xb6, 0x02, 0xba, 0x33, 0x51, 0x00, 0xba, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x01, 0x00, 0x00, 0x00, 0x03, 0x01, 0x00, 0x00, 0xd1, 0x00, 0x47, 0x09, 0x00, 0x00, 0x00, 0x00,
    0x24, 0x03, 0x36, 0x02, 0xc6, 0x3d, 0x17, 0x00, 0x33, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x00,
    0x00, 0x00,
};
static const uint8_t frame_3[128] = {
    0x75, 0xdd, 0x20, 0x04, 0x83, 0x0d, 0x03, 0x00, 0x00, 0x01, 0x07, 0x97, 0x02, 0x00, 0x06, 0x00,
    0x5a, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x00, 0x10, 0x61, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x1d, 0x00, 0x09, 0x0d, 0x74, 0x00, 0x04, 0x04, 0x02, 0xff, 0x0e, 0xfc, 0xcc, 0x07, 0x00, 0x00,
    0x00, 0x00, 0xc5, 0x02, 0xc1, 0x02, 0xd0, 0x14, 0x8b, 0x00, 0x48, 0x01, 0x00, 0x00, 0x00, 0x00,
    0x3e, 0x00, 0x00, 0x00, 0x05, 0x01, 0x00, 0x00, 0x2e, 0x00, 0x6b, 0x0d, 0x00, 0x00, 0x00, 0x00,
    0x14, 0x03, 0xc6, 0x02, 0xf2, 0x03, 0xa4, 0x00, 0x5f, 0x01, 0x00, 0x00, 0x00, 0x00, 0x32, 0x00,
    0x00, 0x00, 0x06, 0x01, 0x00, 0x00, 0xdf, 0x09, 0x98, 0x11, 0x00, 0x00, 0x00, 0x00, 0x20, 0x03,
    0xc6, 0x02, 0x3c, 0x01, 0x8e, 0x00, 0x4f, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
};
static const uint8_t frame_4[158] = {
    0x75, 0xf8, 0x20, 0x04, 0x18, 0xbb, 0x03, 0x00, 0x00, 0x01, 0x07, 0x97, 0x02, 0x00, 0x06, 0x00,
    0x78, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x10, 0x61, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0xc4, 0x09, 0x63, 0x12, 0x2c, 0x00, 0x07, 0x04, 0x03, 0x01, 0x1a, 0x0c, 0x09, 0x10, 0x1c, 0x00,
    0x0b, 0x00, 0x39, 0x03, 0xcc, 0x02, 0x21, 0x68, 0x8c, 0x00, 0x4b, 0x01, 0x00, 0x00, 0x00, 0x00,
    0x1f, 0x00, 0x00, 0x00, 0x08, 0x04, 0x02, 0x01, 0x8f, 0x03, 0xc3, 0x13, 0xbf, 0xff, 0xa4, 0x00,
    0xee, 0x02, 0x92, 0x02, 0xb0, 0x74, 0x91, 0x00, 0x55, 0x01, 0x00, 0x00, 0x00, 0x00, 0x09, 0x00,
    0x00, 0x00, 0x09, 0x01, 0x00, 0x00, 0x48, 0xf3, 0x36, 0x0c, 0x00, 0x00, 0x00, 0x00, 0x46, 0x03,
    0xed, 0x02, 0xe2, 0x1b, 0x2a, 0x00, 0x46, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x0a, 0x01, 0x00, 0x00, 0xbb, 0xf8, 0xc7, 0x10, 0x00, 0x00, 0x00, 0x00, 0xcf, 0x02, 0xc3, 0x02,
    0xfe, 0x31, 0x1f, 0x00, 0x3e, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
};
static const uint8_t frame_5[188] = {
    0x75, 0xf6, 0x20, 0x04, 0xc5, 0x05, 0x04, 0x00, 0x00, 0x01, 0x07, 0x97, 0x02, 0x00, 0x06, 0x00,
    0x96, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x00, 0x10, 0x61, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x87, 0xfa, 0x32, 0x10, 0x4d, 0x00, 0x01, 0x04, 0x02, 0xff, 0x40, 0xff, 0x38, 0x1c, 0xeb, 0xff,
    0x22, 0x00, 0x2b, 0x03, 0xd7, 0x02, 0x00, 0x40, 0xa3, 0x00, 0x27, 0x01, 0x00, 0x00, 0x00, 0x00,
    0x0e, 0x00, 0x00, 0x00, 0x02, 0x04, 0x04, 0xff, 0xb1, 0xf0, 0x82, 0x09, 0xfa, 0xff, 0xfb, 0xff,
    0x1a, 0x03, 0xae, 0x02, 0x00, 0x40, 0x60, 0x00, 0xe3, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0d, 0x00,
    0x00, 0x00, 0x03, 0x04, 0x03, 0xff, 0xb5, 0xf7, 0xdb, 0x19, 0xd8, 0xff, 0x24, 0x00, 0xe6, 0x02,
    0x9f, 0x02, 0x00, 0x40, 0x6a, 0x00, 0xfb, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0d, 0x00, 0x00, 0x00,
    0x04, 0x01, 0x00, 0x00, 0x04, 0xf2, 0x51, 0x11, 0x00, 0x00, 0x00, 0x00, 0x07, 0x03, 0xad, 0x02,
    0x44, 0x00, 0x1e, 0x00, 0x3d, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0a, 0x00, 0x00, 0x00, 0x0b, 0x04,
    0x01, 0xff, 0x2d, 0xff, 0xfc, 0x03, 0x16, 0x00, 0x03, 0x00, 0xa3, 0x05, 0xc3, 0x02, 0x8b, 0x71,
    0xa5, 0x00, 0xb0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x19, 0x00, 0x00, 0x00,
};
static const uint8_t frame_press[68] = {
    0x75, 0x19, 0x20, 0x04, 0x4a, 0x73, 0x04, 0x00, 0x00, 0x01, 0x07, 0x97, 0x02, 0x00, 0x06, 0x00,
    0x1e, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x01, 0x10, 0x60, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x17, 0xfa, 0xc4, 0x07, 0xa1, 0x00, 0x05, 0x04, 0x02, 0xff, 0x93, 0xfa, 0xfc, 0x06, 0xe8, 0xff,
    0x04, 0x00, 0x09, 0x03, 0xf5, 0x02, 0x00, 0x40, 0xa5, 0x00, 0x76, 0x01, 0x00, 0x00, 0x00, 0x00,
    0x9d, 0x00, 0x00, 0x00,
};
static const uint8_t frame_none[38] = {
    0x75, 0xb9, 0x20, 0x04, 0xf3, 0xba, 0x00, 0x00, 0x00, 0x01, 0x07, 0x97, 0x02, 0x00, 0x06, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0xe1, 0x00, 0xa6, 0x0e, 0x00, 0x00,
};

/* The M4's 0xd9 (findings/0185): 12480 x 7680, x -5896..6416, y -163..7363. */
static const uint8_t dims_m4[17] = {0xd9, 0xc0, 0x30, 0, 0, 0x00, 0x1e, 0, 0, 0xf8,
                                    0xe8, 0x5d, 0xff, 0x10, 0x19, 0xc3, 0x1c};

/* An ACPI output buffer, built argument by argument (layout in ../../smc/dsd.h). */
static uint8_t g_buf[2048];
static uint32_t g_len;

static void put32(uint32_t at, uint32_t v)
{
    for (int i = 0; i < 4; i++)
        g_buf[at + i] = (uint8_t)(v >> (8 * i));
}

static void arg(uint16_t type, const void *data, uint16_t len)
{
    g_buf[g_len] = (uint8_t)type;
    g_buf[g_len + 1] = (uint8_t)(type >> 8);
    g_buf[g_len + 2] = (uint8_t)len;
    g_buf[g_len + 3] = (uint8_t)(len >> 8);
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
    uint32_t len = g_len - at - 4;

    g_buf[at] = 3;
    g_buf[at + 1] = 0;
    g_buf[at + 2] = (uint8_t)len;
    g_buf[at + 3] = (uint8_t)(len >> 8);
}

static void key(const char *k)
{
    arg(1, k, (uint16_t)(strlen(k) + 1));
}

static void prop_strs(const char *k, const char *const *s, uint32_t n)
{
    uint32_t p = begin_package(), q;

    key(k);
    q = begin_package();
    for (uint32_t i = 0; i < n; i++)
        key(s[i]);
    end_package(q);
    end_package(p);
}

/* n words: an integer for one, else a package of integers, as the firmware writes them. */
static void prop_words(const char *k, const uint32_t *w, uint32_t n)
{
    uint32_t p = begin_package(), q;

    key(k);
    if (n == 1) {
        arg(0, w, 4);
    } else {
        q = begin_package();
        for (uint32_t i = 0; i < n; i++)
            arg(0, &w[i], 4);
        end_package(q);
    }
    end_package(p);
}

/* The MTP0 node's _DSD on the M4: two DAPF entries of its nine, regs "/reg" keys. */
static void build_dsd(int regs, int with_buffers)
{
    static const uint8_t uuid[16] = {0x14, 0xd8, 0xff, 0xda, 0xba, 0x6e, 0x8c, 0x4d,
                                     0x8a, 0x91, 0xbc, 0x9b, 0xbf, 0x4a, 0xa3, 0x01};
    static const char *const mem[] = {
        "mtp-0", "mtp-1", "dart-mtp-0", "dart-mtp-1", "dockchannel-mtp-0", "dockchannel-mtp-1",
        "dockchannel-mtp-2", "dockchannel-mtp-3", "dockchannel-mtp-4", "dockchannel-mtp-5",
        "mtp-sram", "mtp-buffers"};
    static const char *const irq[] = {"mtp-0", "mtp-1", "mtp-2", "mtp-3", "dart-mtp-0",
                                      "dockchannel-mtp-0"};
    static const uint32_t dapf[26] = {
        0x8828c000, 3, 0x8828c06f, 3, 1, 0, 0, 0, 0, 0, 0, 0, 0x00010300,
        0x8829c800, 3, 0x8829c9a7, 3, 1, 0, 0, 0, 0, 0, 0, 0, 0x00010300};
    static const uint32_t reset[4] = {0x10d, 0x704b5734, 0x67503163, 0x10000};
    static const uint32_t zero = 0;
    uint32_t props;

    memset(g_buf, 0, sizeof(g_buf));
    g_len = 12;
    arg(2, uuid, 16);
    props = begin_package();
    prop_strs("memory-names", mem, with_buffers ? 12 : 11);
    prop_strs("interrupt-names", irq, 6);
    prop_words("dart-mtp/sid-count", &zero, 1);
    prop_words("dart-mtp/dapf-instance-0", dapf, 26);
    prop_words("multi-touch/function-afe-reset", reset, 4);
    for (int i = 0; i < regs; i++)
        prop_words(i ? "mapper-x/reg" : "mapper-mtp/reg", &zero, 1);
    end_package(props);
    put32(0, 0x426f6541);
    put32(4, g_len);
    put32(8, 2);
}

static void test_dsd(void)
{
    struct mtp_dsd dsd;

    build_dsd(1, 1);
    CHECK(mtp_dsd_parse(g_buf, g_len, &dsd) == MTP_DSD_OK);
    CHECK(dsd.range[MTP_RGN_ASC] == 0 && dsd.range[MTP_RGN_DAPF] == 3 &&
          dsd.range[MTP_RGN_DC_IRQ] == 5 && dsd.range[MTP_RGN_DC_DATA] == 7 &&
          dsd.range[MTP_RGN_BUFFERS] == 11);
    CHECK(dsd.line[MTP_LINE_MBOX] == 2 && dsd.line[MTP_LINE_DART] == 4 &&
          dsd.line[MTP_LINE_DC] == 5);
    CHECK(dsd.stream == 0 && dsd.dapf_entries == 2 && dsd.dapf[1][2] == 0x8829c9a7);
    CHECK(dsd.has_reset && dsd.reset[2] == 0x67503163 && dsd.reset[3] == 0x10000);
    build_dsd(2, 1);
    CHECK(mtp_dsd_parse(g_buf, g_len, &dsd) == MTP_DSD_BAD_PROPERTY);
    build_dsd(1, 0);
    CHECK(mtp_dsd_parse(g_buf, g_len, &dsd) == MTP_DSD_MISSING);
}

static void test_proto(void)
{
    uint8_t buf[64], p[32], bad[sizeof(ack_95)];
    struct mtp_packet pkt;
    struct mtp_init init;
    struct mtp_gpio gpio;
    size_t used = 0, n;
    uint8_t iface = 0;
    static const uint8_t gpio_req[5] = {0xa0, 1, 2, 0, 3};
    static const uint8_t gpio_ack[10] = {0xa1, 0, 0, 0, 0, 0xa0, 1, 2, 0, 3};
    static const uint8_t pm2[9] = {0x40, 2, 1, 0, 0, 0xbc, 0x02, 0x00, 0xe0};

    CHECK(mtp_parse(init_tp_accel, sizeof(init_tp_accel), &pkt, &used) == MTP_PARSE_PACKET);
    CHECK(used == sizeof(init_tp_accel) && pkt.channel == MTP_CH_REPORT && pkt.len == 0x6d);
    CHECK(mtp_parse_init(pkt.data, pkt.len, &init) && init.iface == 5 && init.last &&
          strcmp(init.name, "tp-accel") == 0 && init.desc_len == 34);
    CHECK(mtp_parse(init_tp_accel, 100, &pkt, &used) == MTP_PARSE_MORE);
    CHECK(mtp_parse(init_tp_accel + 1, 100, &pkt, &used) == MTP_PARSE_BAD);

    CHECK(mtp_parse(ack_95, sizeof(ack_95), &pkt, &used) == MTP_PARSE_PACKET);
    CHECK(mtp_is_answer(&pkt, MTP_IFACE_COMM, 3, MTP_FLAGS_SET_FEATURE, MTP_CMD_FIRMWARE));
    CHECK(!mtp_is_answer(&pkt, MTP_IFACE_COMM, 2, MTP_FLAGS_SET_FEATURE, MTP_CMD_FIRMWARE));
    memcpy(bad, ack_95, sizeof(bad));
    bad[20] ^= 1;
    CHECK(mtp_parse(bad, sizeof(bad), &pkt, &used) == MTP_PARSE_DROP && used == sizeof(bad));
    CHECK(mtp_parse_ready(ready_stm, sizeof(ready_stm), &iface) && iface == 3);

    /* what the driver sends parses back, checksum and all */
    n = mtp_build(buf, sizeof(buf), 0, 7, MTP_FLAGS_SET_FEATURE, p,
                  (uint16_t)mtp_cmd_firmware(p, 1, 0x10000, 79280));
    CHECK(n == 36 && mtp_parse(buf, n, &pkt, &used) == MTP_PARSE_PACKET);
    CHECK(pkt.channel == MTP_CH_CMD && pkt.seq == 7 && pkt.len == 16 && pkt.data[3] == 1 &&
          pkt.data[6] == 0x01 && pkt.data[12] == 0xb0 && pkt.data[13] == 0x35);
    CHECK(mtp_cmd_power2(p, 1, MTP_POWER_OFF, MTP_POWER_WILL, MTP_HOST_STEP_FAILED) == 9 &&
          memcmp(p, pm2, 9) == 0);
    CHECK(mtp_cmd_power1(p, 1, 2) == 4 && p[0] == 0x40 && p[1] == 1 && p[3] == 2);
    CHECK(mtp_parse_gpio(gpio_req, 5, &gpio) && gpio.iface == 1 && gpio.gpio == 2 &&
          gpio.cmd == 3);
    CHECK(mtp_cmd_gpio_ack(p, 0, gpio_req, 5) == 10 && memcmp(p, gpio_ack, 10) == 0);
}

static void test_fwfile(void)
{
    uint8_t fw_file[40] = {'H', 'I', 'D', 'F', 1, 0, 0, 0, 32, 0, 0, 0, 8, 0, 0, 0, 3};
    static const uint8_t power[] = "function-afe-reset\0\x00\x32\x00\x01";
    uint8_t bad_power[sizeof(power)];
    struct mtp_fw fw;
    struct mtp_power pw;

    CHECK(mtp_fw_check(fw_file, sizeof(fw_file), &fw) && fw.offset == 32 && fw.size == 8);
    mtp_fw_set_iface(fw_file, &fw, 1);
    CHECK(fw_file[35] == 1);
    CHECK(!mtp_fw_check(fw_file, 39, &fw));
    fw_file[16] = 8;
    CHECK(!mtp_fw_check(fw_file, sizeof(fw_file), &fw));
    fw_file[0] = 'X';
    CHECK(!mtp_fw_check(fw_file, sizeof(fw_file), &fw));

    /* the M4's power-sequence: off writes high, waits 50 ms; on writes low */
    CHECK(mtp_power_parse(power, sizeof(power) - 1, &pw) && pw.steps == 1);
    CHECK(strcmp(pw.step[0].function, "function-afe-reset") == 0 && pw.step[0].on_ms == 0 &&
          pw.step[0].off_ms == 50 && !pw.step[0].on_high && pw.step[0].off_high);
    CHECK(mtp_power_level(0x10000, true) == 0x10001 && mtp_power_level(0x10000, false) == 0x10000);
    CHECK(!mtp_power_parse(power, sizeof(power) - 2, &pw));
    memcpy(bad_power, power, sizeof(power));
    bad_power[sizeof(power) - 2] = 2;
    CHECK(!mtp_power_parse(bad_power, sizeof(power) - 1, &pw));
}

static void test_dart(void)
{
    static const uint32_t entry[13] = {0x8828c000, 3, 0x8828c06f, 3, 1, 0, 0, 0, 0, 0, 0, 0,
                                       0x00010300};
    struct mtp_dapf_entry e;
    struct mtp_pt_layout l;

    mtp_dapf_decode(entry, &e);
    CHECK(e.start == 0x38828c000 && e.end == 0x38828c06f && e.r20 == 1 && e.r4 == 0 &&
          e.r0 == 0x31);
    /* the 1 MiB the firmware keeps (docs/design/firmware.md) */
    CHECK(mtp_pt_layout(0x100000, &l) && l.l2_tables == 1 && l.buf_offset == 0x8000 &&
          l.buf_size == 0xf8000);
    CHECK(!mtp_pt_layout(0x6000, &l) && !mtp_pt_layout(0x8000, &l));
    CHECK(mtp_pt_l1_index(MTP_IOVA_BASE) == 0 && mtp_pt_l2_index(MTP_IOVA_BASE) == 2);
    CHECK(mtp_pt_l1_index(0x2000000) == 1 && mtp_pt_l2_index(0x2000000) == 0);
    CHECK(mtp_pt_leaf(0x10000004000) == 0xfff1000000401ull);
    CHECK(mtp_pt_table(0x10000004000) == 0x1000000401ull);
    CHECK(mtp_pt_ttbr(0x10000004000) == 0x10000005);
}

static void test_keyboard(void)
{
    static const uint8_t a[10] = {1, 2, 0, 0x04};               /* Shift+A */
    static const uint8_t f1[10] = {1, 0, 0, 0x3a};              /* the top row's first key */
    static const uint8_t fn_f1[10] = {1, 0, 0, 0x3a, 0, 0, 0, 0, 0, 2};
    static const uint8_t f3_f10[10] = {1, 0, 0, 0x3c, 0x43};    /* Mission Control, mute */
    struct mtp_hid_keys k;

    CHECK(mtp_hid_keyboard(a, 10, &k) && k.keyboard[0] == MTP_HID_ID_KEYBOARD &&
          k.keyboard[1] == 2 && k.keyboard[3] == 0x04 && k.consumer[1] == 0);
    CHECK(mtp_hid_keyboard(f1, 10, &k) && k.keyboard[3] == 0 && k.consumer[1] == 0x70);
    CHECK(mtp_hid_keyboard(fn_f1, 10, &k) && k.keyboard[3] == 0x3a && k.consumer[1] == 0);
    CHECK(mtp_hid_keyboard(f3_f10, 10, &k) && k.keyboard[3] == 0x3c && k.keyboard[4] == 0 &&
          k.consumer[1] == 0xe2);
    CHECK(!mtp_hid_keyboard(a, 9, &k));
}

static uint16_t rd16(const uint8_t *p)
{
    return (uint16_t)(p[0] | (p[1] << 8));
}

static void test_touchpad(void)
{
    uint8_t desc[MTP_HID_DESCRIPTOR_MAX], r[MTP_HID_TOUCHPAD_LEN], moved[sizeof(frame_press)];
    uint8_t lifted[sizeof(frame_none)];
    static const uint8_t span_x[5] = {0x27, 0x18, 0x30, 0, 0}; /* Logical Maximum 12312 */
    struct mtp_tp_dims dims;
    struct mtp_tp_state st;
    struct mtp_tp_seq seq;
    size_t n, kbd_only;
    int opened = 0;

    CHECK(mtp_tp_dims_parse(dims_m4, sizeof(dims_m4), &dims) && dims.width == 12480 &&
          dims.height == 7680 && dims.min_x == -5896 && dims.max_y == 7363);
    kbd_only = mtp_hid_descriptor(desc, sizeof(desc), NULL);
    n = mtp_hid_descriptor(desc, sizeof(desc), &dims);
    CHECK(kbd_only > 0 && n > kbd_only && mtp_hid_descriptor(desc, 100, &dims) == 0);
    for (size_t i = 0; i + 5 <= n; i++)
        opened += memcmp(desc + i, span_x, 5) == 0;
    CHECK(opened == MTP_HID_CONTACTS);

    /* touch, press, lift: the lifted contact once more with the tip switch clear */
    memset(&st, 0, sizeof(st));
    CHECK(mtp_hid_touchpad(frame_press, sizeof(frame_press), &dims, true, true, &st, r) ==
          MTP_HID_TOUCHPAD_LEN);
    CHECK(r[0] == MTP_HID_ID_TOUCHPAD && r[1] == 3 && r[2] == 5 && rd16(r + 3) == 4507 &&
          rd16(r + 5) == 5575 && rd16(r + 31) == 0x80e4 && r[33] == 1 && r[34] == 1);
    mtp_hid_touchpad(frame_none, sizeof(frame_none), &dims, true, true, &st, r);
    CHECK(r[1] == 1 && r[2] == 5 && rd16(r + 3) == 4507 && r[33] == 1 && r[34] == 0);
    mtp_hid_touchpad(frame_none, sizeof(frame_none), &dims, true, true, &st, r);
    CHECK(r[33] == 0);
    CHECK(mtp_hid_touchpad(frame_press, sizeof(frame_press), &dims, false, false, &st, r) == 0);

    /* contacts are the fingers on the surface (state 3 or 4) */
    memset(&st, 0, sizeof(st));
    mtp_hid_touchpad(frame_2, sizeof(frame_2), &dims, true, true, &st, r);
    CHECK(r[33] == 0);
    mtp_hid_touchpad(frame_3, sizeof(frame_3), &dims, true, true, &st, r);
    CHECK(r[33] == 1);
    memset(&st, 0, sizeof(st));
    mtp_hid_touchpad(frame_4, sizeof(frame_4), &dims, true, true, &st, r);
    CHECK(r[33] == 2);
    memset(&st, 0, sizeof(st));
    mtp_hid_touchpad(frame_5, sizeof(frame_5), &dims, true, true, &st, r);
    CHECK(r[33] == 4 && r[1 + 6 * 3 + 1] == 11 && rd16(r + 1 + 6 * 3 + 2) == 5685 &&
          rd16(r + 1 + 6 * 3 + 4) == 6343);

    /* mouse: a new finger moves nothing, then 160 and -40 units of movement */
    memset(&st, 0, sizeof(st));
    CHECK(mtp_hid_mouse(frame_press, sizeof(frame_press), &st, r) == MTP_HID_MOUSE_LEN &&
          r[0] == MTP_HID_ID_MOUSE && r[1] == 1 && r[2] == 0 && r[3] == 0);
    memcpy(moved, frame_press, sizeof(moved));
    moved[46] = 160, moved[47] = 0, moved[48] = (uint8_t)-40, moved[49] = 0xff;
    mtp_hid_mouse(moved, sizeof(moved), &st, r);
    CHECK(r[2] == 10 && r[3] == 2 && st.mouse_y == 8);

    /* frames lost: only a skip while fingers were reported counts */
    memset(&seq, 0, sizeof(seq));
    CHECK(!mtp_tp_frames_lost(&seq, frame_press, sizeof(frame_press)));
    moved[1] = 0x1b;
    CHECK(mtp_tp_frames_lost(&seq, moved, sizeof(moved)));
    memcpy(lifted, frame_none, sizeof(lifted));
    lifted[1] = 0x1c;
    CHECK(!mtp_tp_frames_lost(&seq, lifted, sizeof(lifted)));
    CHECK(!mtp_tp_frames_lost(&seq, frame_press, sizeof(frame_press)));
}

int main(void)
{
    test_dsd();
    test_proto();
    test_fwfile();
    test_dart();
    test_keyboard();
    test_touchpad();
    printf("mtp host test: %s\n", g_failures ? "FAILED" : "passed");
    return g_failures ? 1 : 0;
}
