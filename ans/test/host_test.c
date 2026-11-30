/* SPDX-License-Identifier: MIT */
/*
 * Host test of the miniport's pure parts: the SCSI layer (scsi.c), the NVMe requests
 * (protocol.c), the resource filter (resfilter.c), the _DSD parser (dsd.c) and the log's
 * formatter (format.c). Built and run by ../../test.ps1.
 *
 * One to three ordinary cases for each command and request, on the Apple M4's controller
 * as identified (with a made-up serial number). The expected answers are what
 * stornvme.sys 10.0.26300.9457 gives (SiliconNT findings/0092). Buffers are allocated to
 * the exact size the code is told, so AddressSanitizer sees any access past them.
 *
 *   host_test            run everything
 *   host_test <name>     run the tests whose name contains <name>
 */

#include "../dsd.h"
#include "../format.h"
#include "../protocol.h"
#include "../resfilter.h"
#include "../scsi.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_failures;
static int g_checks;

#define CHECK(cond)                                                                    \
    do {                                                                               \
        g_checks++;                                                                    \
        if (!(cond)) {                                                                 \
            g_failures++;                                                              \
            printf("    FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);                 \
        }                                                                              \
    } while (0)

/* ------------------------------------------------------------------------------- */
/* Helpers                                                                           */

/* A block of n bytes, filled with fill. */
static uint8_t *mem(uint32_t n, uint8_t fill)
{
    uint8_t *p = malloc(n ? n : 1);

    if (!p) {
        printf("out of memory\n");
        exit(2);
    }
    memset(p, fill, n);
    return p;
}

static bool all_are(const uint8_t *p, uint32_t n, uint8_t v)
{
    for (uint32_t i = 0; i < n; i++)
        if (p[i] != v)
            return false;
    return true;
}

static void set16(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
}

static void set32(uint8_t *p, uint32_t v)
{
    set16(p, v);
    set16(p + 2, v >> 16);
}

static void set64(uint8_t *p, uint64_t v)
{
    set32(p, (uint32_t)v);
    set32(p + 4, (uint32_t)(v >> 32));
}

static uint32_t get16(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8);
}

static uint32_t get32(const uint8_t *p)
{
    return get16(p) | (get16(p + 2) << 16);
}

static void bset16(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}

static void bset24(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 16);
    bset16(p + 1, v);
}

static void bset32(uint8_t *p, uint32_t v)
{
    bset16(p, v >> 16);
    bset16(p + 2, v);
}

static void bset64(uint8_t *p, uint64_t v)
{
    bset32(p, (uint32_t)(v >> 32));
    bset32(p + 4, (uint32_t)v);
}

static uint32_t bget32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

static uint64_t bget64(const uint8_t *p)
{
    return ((uint64_t)bget32(p) << 32) | bget32(p + 4);
}

static struct ans_completion done_with(int status, uint32_t dw0, uint32_t dw1)
{
    struct ans_completion c;

    c.status = status;
    c.result = dw0;
    c.result1 = dw1;
    c.phase = 0;
    return c;
}

/* The health log: byte 0 critical warning, bytes 1-2 the composite temperature (K). */
static uint8_t *health_log(uint8_t warning, uint32_t kelvin)
{
    uint8_t *h = mem(512, 0);

    h[0] = warning;
    set16(h + 1, kelvin);
    return h;
}

/* A pattern that differs from byte to byte. */
static uint8_t *pattern(uint32_t n, uint32_t seed)
{
    uint8_t *p = mem(n, 0);

    for (uint32_t i = 0; i < n; i++)
        p[i] = (uint8_t)(i * 7u + seed);
    return p;
}

/* ------------------------------------------------------------------------------- */
/* The controller                                                                    */

#define NLUNS 3
#define MAX_XFER (63u * 4096u) /* the miniport's largest transfer */

static const char g_serial[] = "FAKE0123456789ABCDEF"; /* made up, 20 characters */
static const uint64_t g_blocks[NLUNS] = {122138133ull, 768, 32768};
static const uint8_t g_luns[NLUNS] = {0, 1, 2};

static struct ans_info g_info;
static struct ans_ns g_ns[NLUNS];
static struct ans_scsi_ctrl g_ctrl;
static struct ans_scsi_state g_state;
static struct ans_range g_ranges[ANS_MAX_RANGES];

/*
 * The Apple M4's controller as identified: three namespaces of 4096-byte blocks without
 * metadata or protection, a volatile write cache, deallocate, firmware download and
 * commit, one firmware slot, MDTS 2^8 pages, no NGUID or EUI64, VER 0. A test that
 * changes it calls this again.
 */
static void fixture(void)
{
    memset(&g_info, 0, sizeof(g_info));
    g_info.blocks = g_blocks[0];
    g_info.block_size = 4096;
    g_info.mdts_bytes = 256u * 4096u;
    memcpy(g_info.serial, g_serial, sizeof(g_serial));
    memset(g_info.model, ' ', 40);
    memcpy(g_info.model, "APPLE SSD AP0512Z", 17);
    g_info.model[40] = '\0';
    memcpy(g_info.firmware, "2000.1.0", 9);
    g_info.nn = 3;
    g_info.sanicap = 4;
    g_info.vid = 0x106b;
    g_info.ssvid = 0x106b;
    g_info.oacs = 4;
    g_info.oncs = 4;
    g_info.vwc = 1;
    g_info.frmw = 2;
    for (uint32_t i = 0; i < NLUNS; i++) {
        memset(&g_ns[i], 0, sizeof(g_ns[i]));
        g_ns[i].blocks = g_blocks[i];
        g_ns[i].block_size = 4096;
        g_ns[i].usable = true;
    }
    g_ctrl.info = &g_info;
    g_ctrl.max_transfer = MAX_XFER;
    g_ctrl.temp_threshold = 0xffff;
    g_ctrl.nluns = NLUNS;
    g_ctrl.luns = g_luns;
    /* as after a start: the unit started, no MODE SELECT yet */
    memset(&g_state, 0, sizeof(g_state));
    g_state.unit_started = true;
    g_ctrl.state = &g_state;
}

/* ------------------------------------------------------------------------------- */
/* SCSI helpers                                                                      */

#define D_IN ANS_SRB_FLAGS_DATA_IN
#define D_OUT ANS_SRB_FLAGS_DATA_OUT

static void scsi(const struct ans_ns *ns, uint32_t nsid, const uint8_t *cdb, uint32_t cdb_len,
                 uint32_t flags, uint8_t *buf, uint32_t len, struct ans_scsi_reply *r)
{
    memset(r, 0xa5, sizeof(*r));
    ans_scsi_execute(&g_ctrl, ns, nsid, cdb, cdb_len, flags, buf, len, g_ranges,
                     ANS_MAX_RANGES, r);
}

/* LUN l: namespace l + 1. */
static void lun(uint32_t l, const uint8_t *cdb, uint32_t cdb_len, uint32_t flags, uint8_t *buf,
                uint32_t len, struct ans_scsi_reply *r)
{
    scsi(&g_ns[l], l + 1, cdb, cdb_len, flags, buf, len, r);
}

static void lun_done(uint32_t l, const uint8_t *cdb, uint32_t cdb_len, uint8_t *buf,
                     uint32_t len, const struct ans_completion *cqe, const uint8_t *data,
                     struct ans_scsi_reply *r)
{
    ans_scsi_admin_done(&g_ctrl, &g_ns[l], l + 1, cdb, cdb_len, buf, len, cqe, data, r);
}

static bool good(const struct ans_scsi_reply *r)
{
    return r->action == ANS_SCSI_COMPLETE && r->srb_status == ANS_SRB_SUCCESS &&
           r->status == ANS_SCSI_GOOD && !r->sense;
}

static bool good_len(const struct ans_scsi_reply *r, uint32_t len)
{
    return good(r) && r->set_length && r->length == len;
}

/* GOOD, the transfer length left as it was */
static bool good_nolen(const struct ans_scsi_reply *r)
{
    return good(r) && !r->set_length;
}

static bool failed(const struct ans_scsi_reply *r, uint8_t srb, uint8_t key, uint8_t asc,
                   uint8_t ascq)
{
    return r->action == ANS_SCSI_COMPLETE && r->srb_status == srb &&
           r->status == ANS_SCSI_CHECK_CONDITION && r->sense && r->sense_key == key &&
           r->asc == asc && r->ascq == ascq;
}

/* stornvme's Sense(st, 5, asc) */
static bool refused(const struct ans_scsi_reply *r, uint8_t srb, uint8_t asc)
{
    return failed(r, srb, ANS_SENSE_ILLEGAL_REQUEST, asc, 0);
}

/* An SRB status and nothing else: no SCSI status, no sense, no transfer length */
static bool plain(const struct ans_scsi_reply *r, uint8_t srb)
{
    return r->action == ANS_SCSI_COMPLETE && r->srb_status == srb &&
           r->status == ANS_SCSI_GOOD && !r->sense && !r->set_length;
}

static bool admin_is(const struct ans_scsi_reply *r, uint8_t opcode, uint32_t nsid,
                     uint32_t cdw10, uint32_t cdw11, uint32_t bytes, bool to_device)
{
    const struct ans_nvme_cmd *c = &r->admin.cmd;

    return r->action == ANS_SCSI_ADMIN && c->opcode == opcode && c->flags == 0 &&
           c->nsid == nsid && c->cdw10 == cdw10 && c->cdw11 == cdw11 && c->cdw12 == 0 &&
           c->cdw13 == 0 && c->cdw14 == 0 && c->cdw15 == 0 && r->admin.bytes == bytes &&
           r->admin.to_device == to_device && r->admin.buf_offset == 0;
}

/* ------------------------------------------------------------------------------- */
/* NVMe status to SCSI (stornvme NVMeMapError 0xd9a8), sense data (0xfc28)           */

static void test_scsi_nvme_error(void)
{
    struct ans_scsi_reply r;

    CHECK(ans_nvme_ok(0) && !ans_nvme_ok(0x002));
    memset(&r, 0xa5, sizeof(r));
    ans_scsi_nvme_error(0, &r);
    CHECK(r.action == ANS_SCSI_COMPLETE && r.srb_status == ANS_SRB_SUCCESS &&
          r.status == ANS_SCSI_GOOD && !r.sense);
    /* invalid field in command: 5/24h */
    ans_scsi_nvme_error(0x002, &r);
    CHECK(failed(&r, ANS_SRB_ERROR, ANS_SENSE_ILLEGAL_REQUEST, 0x24, 0));
    /* unrecovered read error: 3/11h */
    ans_scsi_nvme_error(0x281, &r);
    CHECK(failed(&r, ANS_SRB_ERROR, ANS_SENSE_MEDIUM_ERROR, 0x11, 0));
}

static void test_scsi_sense(void)
{
    static const uint8_t want[18] = {0xf0, 0, 0x05, 0, 0, 0, 0, 0x0a, 0, 0,
                                     0,    0, 0x24, 0, 0, 0, 0, 0};
    struct ans_scsi_reply r;
    uint8_t *s = mem(32, 0xee);

    memset(&r, 0, sizeof(r));
    ans_scsi_fail(&r, ANS_SRB_INVALID_REQUEST, ANS_SENSE_ILLEGAL_REQUEST, 0x24, 0);
    CHECK(refused(&r, ANS_SRB_INVALID_REQUEST, 0x24));
    CHECK(ans_scsi_sense(&r, s, 32) == 18 && memcmp(s, want, 18) == 0 && all_are(s + 18, 14, 0));
    free(s);
    /* temperatures as Windows reports them (stornvme 0x1c0f8): 0 is "not reported" */
    CHECK((uint16_t)ans_kelvin_to_celsius(0) == 0x8000);
    CHECK(ans_kelvin_to_celsius(300) == 27);
}

/* ------------------------------------------------------------------------------- */
/* Commands answered from what the core found                                       */

static void inquiry(uint32_t l, uint8_t evpd, uint8_t page, uint8_t *b, uint32_t len,
                    struct ans_scsi_reply *r)
{
    uint8_t cdb[6] = {0x12, 0, 0, 0, 0xff, 0};

    cdb[1] = evpd;
    cdb[2] = page;
    lun(l, cdb, 6, D_IN, b, len, r);
}

/* INQUIRY (stornvme ScsiInquiryRequest 0x8fb8): standard data, VPD 83h, VPD B0h */
static void test_scsi_inquiry(void)
{
    struct ans_scsi_reply r;
    uint8_t want[0x44];
    uint8_t *b;

    fixture();
    memset(want, 0, sizeof(want));
    want[2] = 0x06;
    want[3] = 0x12;
    want[4] = 0x37;
    want[7] = 0x02;
    memcpy(want + 8, "NVMe    ", 8);
    memcpy(want + 16, "APPLE SSD AP0512", 16);
    memcpy(want + 32, ".1.0", 4); /* the last four characters of "2000.1.0" */
    b = mem(255, 0xee);
    inquiry(0, 0, 0, b, 255, &r);
    CHECK(good_len(&r, 0x3c) && memcmp(b, want, 0x3c) == 0);
    free(b);

    /* VPD 83h: one SCSI name string, VID, model, NSID and serial number (68 bytes) */
    memcpy(want, "106B", 4);
    memcpy(want + 4, g_info.model, 40);
    memcpy(want + 44, "0002", 4);
    memcpy(want + 48, g_serial, 20);
    b = mem(0x4c, 0xee);
    inquiry(1, 1, 0x83, b, 0x4c, &r);
    CHECK(good_len(&r, 0x4c) && b[1] == 0x83 && b[3] == 0x48 && b[4] == 0x03 && b[5] == 0x08 &&
          b[7] == 0x44 && memcmp(b + 8, want, 0x44) == 0);
    free(b);

    /* VPD B0h, block limits */
    memset(want, 0, sizeof(want));
    want[1] = 0xb0;
    want[3] = 0x3c;
    bset32(want + 8, MAX_XFER / 4096);  /* MAXIMUM TRANSFER LENGTH */
    bset32(want + 20, 0x01000000);       /* MAXIMUM UNMAP LBA COUNT */
    bset32(want + 24, ANS_MAX_RANGES);   /* MAXIMUM UNMAP BLOCK DESCRIPTOR COUNT */
    b = mem(0x40, 0xee);
    inquiry(0, 1, 0xb0, b, 0x40, &r);
    CHECK(good_nolen(&r) && memcmp(b, want, 0x40) == 0);
    free(b);
}

/* READ CAPACITY(10) and (16) (stornvme ScsiReadCapacityRequest 0x9488) */
static void test_scsi_capacity(void)
{
    uint8_t cdb[16];
    struct ans_scsi_reply r;
    uint8_t *b = mem(32, 0xee);

    fixture();
    memset(cdb, 0, sizeof(cdb));
    cdb[0] = 0x25;
    lun(0, cdb, 10, D_IN, b, 8, &r);
    CHECK(good_len(&r, 8) && bget32(b) == g_blocks[0] - 1 && bget32(b + 4) == 4096);
    cdb[0] = 0x9e;
    cdb[1] = 0x10;
    lun(1, cdb, 16, D_IN, b, 32, &r);
    CHECK(good_len(&r, 32) && bget64(b) == g_blocks[1] - 1 && bget32(b + 8) == 4096 &&
          all_are(b + 12, 20, 0));
    free(b);
}

/* REPORT LUNS (stornvme ScsiReportLunsCommand 0x22cb8) */
static void test_scsi_report_luns(void)
{
    static const uint8_t want[32] = {0, 0, 0, 0x18, 0xee, 0xee, 0xee, 0xee, 0, 0, 0, 0, 0, 0, 0, 0,
                                     0, 1, 0, 0,    0,    0,    0,    0,    0, 2, 0, 0, 0, 0, 0, 0};
    uint8_t cdb[12] = {0xa0, 0, 0, 0, 0, 0, 0, 0, 0x10, 0, 0, 0};
    struct ans_scsi_reply r;
    uint8_t *b = mem(32, 0xee);

    fixture();
    lun(0, cdb, 12, D_IN, b, 32, &r);
    CHECK(good_nolen(&r) && memcmp(b, want, 32) == 0);
    free(b);
}

/* ------------------------------------------------------------------------------- */
/* I/O commands handed to the core                                                   */

/* READ(10) and WRITE(16) (stornvme 0x97a0, BuildReadWriteCommand 0x8030) */
static void test_scsi_read_write(void)
{
    struct ans_scsi_reply r;
    uint8_t cdb[16];

    fixture();
    memset(cdb, 0, sizeof(cdb));
    cdb[0] = 0x28;
    bset32(cdb + 2, 16);
    bset16(cdb + 7, 2);
    lun(0, cdb, 10, D_IN, NULL, 8192, &r);
    CHECK(r.action == ANS_SCSI_READ && r.lba == 16 && r.blocks == 2 && !r.fua);

    memset(cdb, 0, sizeof(cdb));
    cdb[0] = 0x8a;
    cdb[1] = 0x08; /* FUA */
    bset64(cdb + 2, 0x100000010ull);
    bset32(cdb + 10, 1);
    lun(0, cdb, 16, D_OUT, NULL, 4096, &r);
    CHECK(r.action == ANS_SCSI_WRITE && r.lba == 0x100000010ull && r.blocks == 1 && r.fua);
}

/* UNMAP (stornvme ScsiUnmapRequest 0xaee0): every descriptor into the caller's array */
static void test_scsi_unmap(void)
{
    uint8_t cdb[10] = {0x42, 0, 0, 0, 0, 0, 0, 0, 40, 0};
    struct ans_scsi_reply r;
    uint8_t *b = mem(40, 0);

    fixture();
    bset16(b, 38);
    bset16(b + 2, 32);
    bset64(b + 8, 100);
    bset32(b + 16, 8);
    bset64(b + 24, 5);
    bset32(b + 32, 1);
    lun(0, cdb, 10, D_OUT, b, 40, &r);
    CHECK(r.action == ANS_SCSI_UNMAP && r.nranges == 2 && g_ranges[0].lba == 100 &&
          g_ranges[0].blocks == 8 && g_ranges[1].lba == 5 && g_ranges[1].blocks == 1);
    free(b);
}

/* SYNCHRONIZE CACHE(10), TEST UNIT READY (stornvme ScsiToNVMe 0xa870) */
static void test_scsi_simple(void)
{
    uint8_t cdb[10];
    struct ans_scsi_reply r;

    fixture();
    memset(cdb, 0, sizeof(cdb));
    cdb[0] = 0x35;
    lun(0, cdb, 10, 0, NULL, 0, &r);
    CHECK(r.action == ANS_SCSI_FLUSH);
    cdb[0] = 0x00;
    lun(1, cdb, 6, 0, NULL, 0, &r);
    CHECK(good_nolen(&r));
}

/* ------------------------------------------------------------------------------- */
/* Commands that run admin commands                                                  */

/* START STOP UNIT (stornvme 0xa1e0): the last LUN's STOP sets power state NPSS */
static void test_scsi_start_stop(void)
{
    uint8_t cdb[6] = {0x1b, 0, 0, 0, 0, 0};
    struct ans_scsi_reply r;
    struct ans_completion c = done_with(0, 0, 0);

    fixture();
    g_ctrl.nluns = 1;
    lun(0, cdb, 6, 0, NULL, 0, &r);
    CHECK(admin_is(&r, 0x09, 0, 0x02, 0, 0, false));
    lun_done(0, cdb, 6, NULL, 0, &c, NULL, &r);
    CHECK(good_nolen(&r));
    fixture();
}

/* PERSISTENT RESERVE IN, OUT (stornvme 0x22920, 0x22a40) */
static void test_scsi_reserve(void)
{
    static const uint8_t m4[8] = {0x00, 0x08, 0x04, 0x80, 0, 0, 0, 0};
    uint8_t in[10] = {0x5e, 0x02, 0, 0, 0, 0, 0, 0, 8, 0};
    uint8_t out[10] = {0x5f, 0, 0x01, 0, 0, 0, 0, 0, 24, 0};
    struct ans_scsi_reply r;
    struct ans_completion c = done_with(0, 0, 0);
    uint8_t *b = mem(24, 0);

    fixture();
    /* REPORT CAPABILITIES: Get Features 83h, then what ONCS and RESCAP say */
    lun(0, in, 10, D_IN, b, 8, &r);
    CHECK(admin_is(&r, 0x0a, 1, 0x83, 0, 0, false));
    lun_done(0, in, 10, b, 8, &c, NULL, &r);
    CHECK(good_nolen(&r) && memcmp(b, m4, 8) == 0);
    /* the M4 has no reservations (ONCS bit 5) */
    lun(0, out, 10, D_OUT, b, 24, &r);
    CHECK(refused(&r, ANS_SRB_INVALID_REQUEST, 0x24));
    free(b);
}

/* READ BUFFER(16) mode 1Ch (stornvme 0xabec): no telemetry on the M4 (LPA 0) */
static void test_scsi_read_buffer(void)
{
    uint8_t cdb[16];
    struct ans_scsi_reply r;
    uint8_t *b = mem(0x200, 0xee);

    fixture();
    memset(cdb, 0, sizeof(cdb));
    cdb[0] = 0x9b;
    cdb[1] = 0x1c;
    lun(0, cdb, 16, D_IN, b, 0x200, &r);
    CHECK(plain(&r, ANS_SRB_INVALID_REQUEST));
    free(b);
}

/* MODE SENSE(6) and (10), caching page (stornvme 0x9100): the health log, then 06h */
static void test_scsi_mode_sense(void)
{
    uint8_t cdb[10];
    uint8_t want[28];
    struct ans_scsi_reply r;
    struct ans_completion c;
    uint8_t *b = mem(255, 0xee), *h = health_log(0, 300);

    fixture();
    memset(cdb, 0, sizeof(cdb));
    cdb[0] = 0x1a;
    cdb[2] = 0x08;
    cdb[4] = 0xff;
    lun(0, cdb, 6, D_IN, b, 255, &r);
    CHECK(admin_is(&r, 0x02, 0xffffffffu, 0x007f0002u, 0, 512, false));
    c = done_with(0, 0, 0);
    lun_done(0, cdb, 6, b, 255, &c, h, &r);
    CHECK(admin_is(&r, 0x0a, 0, 0x06, 0, 0, false));
    c = done_with(0, 1, 0);
    lun_done(0, cdb, 6, b, 255, &c, h, &r);
    memset(want, 0, sizeof(want));
    want[0] = 0x17;
    want[2] = 0x10; /* DPOFUA */
    want[4] = 0x08;
    want[5] = 0x0a;
    want[6] = 0x04; /* WCE */
    CHECK(good_len(&r, 0x18) && memcmp(b, want, 0x18) == 0);

    memset(cdb, 0, sizeof(cdb));
    cdb[0] = 0x5a;
    cdb[2] = 0x08;
    cdb[8] = 0xff;
    lun(0, cdb, 10, D_IN, b, 255, &r);
    c = done_with(0, 0, 0);
    lun_done(0, cdb, 10, b, 255, &c, h, &r);
    c = done_with(0, 1, 0);
    lun_done(0, cdb, 10, b, 255, &c, h, &r);
    memset(want, 0, sizeof(want));
    want[1] = 0x1a;
    want[3] = 0x10;
    want[8] = 0x08;
    want[9] = 0x0a;
    want[10] = 0x04;
    CHECK(good_len(&r, 0x1c) && memcmp(b, want, 0x1c) == 0);
    free(h);
    free(b);
}

/* MODE SELECT(6), caching page (stornvme 0x22798): WCE to Set Features 06h */
static void test_scsi_mode_select(void)
{
    uint8_t cdb[6] = {0x15, 0x10, 0, 0, 16, 0};
    struct ans_scsi_reply r;
    struct ans_completion c = done_with(0, 0, 0);
    uint8_t *b = mem(16, 0);

    fixture();
    b[4] = 0x08;
    b[5] = 0x0a;
    b[6] = 0x04;
    lun(0, cdb, 6, D_OUT, b, 16, &r);
    CHECK(admin_is(&r, 0x09, 0, 0x06, 1, 0, false));
    CHECK(g_state.write_cache == ANS_WC_ON); /* set again at the next start */
    lun_done(0, cdb, 6, b, 16, &c, NULL, &r);
    CHECK(good_nolen(&r));
    free(b);
    fixture();
}

/* LOG SENSE pages 00h and 0Dh (stornvme ScsiLogSenseRequest 0x226e0) */
static void test_scsi_log_sense(void)
{
    static const uint8_t p00[7] = {0x00, 0x00, 0x00, 0x03, 0x00, 0x0d, 0x2f};
    static const uint8_t p0d[16] = {0x0d, 0, 0, 0x0c, 0, 0, 0x03, 0x02, 0, 0x1b,
                                    0,    1, 3, 2,    0, 0xff};
    uint8_t cdb[10] = {0x4d, 0, 0x40, 0, 0, 0, 0, 0, 0xff, 0};
    struct ans_scsi_reply r;
    struct ans_completion c = done_with(0, 0, 0);
    uint8_t *b = mem(255, 0xee), *h = health_log(0, 300);

    fixture();
    lun(0, cdb, 10, D_IN, b, 255, &r);
    CHECK(good_nolen(&r) && memcmp(b, p00, 7) == 0 && all_are(b + 7, 255 - 7, 0));

    cdb[2] = 0x4d;
    lun(0, cdb, 10, D_IN, b, 255, &r);
    CHECK(admin_is(&r, 0x02, 0xffffffffu, 0x007f0002u, 0, 512, false));
    lun_done(0, cdb, 10, b, 255, &c, h, &r);
    CHECK(good_nolen(&r) && memcmp(b, p0d, 16) == 0);
    free(h);
    free(b);
}

/* WRITE BUFFER modes 0Eh and 0Fh (stornvme ScsiWriteDataBuffer 0x23260) */
static void test_scsi_write_buffer(void)
{
    uint8_t cdb[10];
    struct ans_scsi_reply r;
    struct ans_completion c = done_with(0, 0, 0);
    uint8_t *b = pattern(0x1000, 1);

    fixture();
    /* Firmware Image Download, offset and length in dwords */
    memset(cdb, 0, sizeof(cdb));
    cdb[0] = 0x3b;
    cdb[1] = 0x0e;
    bset24(cdb + 3, 0x2000);
    bset24(cdb + 6, 0x1000);
    lun(0, cdb, 10, D_OUT, b, 0x1000, &r);
    CHECK(admin_is(&r, 0x11, 0, 0x3ff, 0x800, 0x1000, true));
    lun_done(0, cdb, 10, b, 0x1000, &c, NULL, &r);
    CHECK(good_nolen(&r));
    free(b);

    /* Firmware Commit of slot 1, CA 1: the controller is reset afterwards */
    memset(cdb, 0, sizeof(cdb));
    cdb[0] = 0x3b;
    cdb[1] = 0x0f;
    cdb[2] = 1;
    lun(0, cdb, 10, D_OUT, NULL, 0, &r);
    CHECK(admin_is(&r, 0x10, 0, 0x09, 0, 0, false));
    lun_done(0, cdb, 10, NULL, 0, &c, NULL, &r);
    CHECK(good_nolen(&r) && r.reset_controller);
}

/* SANITIZE (stornvme ScsiSanitizeRequest 0x22dd0) */
static void test_scsi_sanitize(void)
{
    uint8_t cdb[10] = {0x48, 0x02, 0, 0, 0, 0, 0, 0, 0, 0};
    struct ans_scsi_reply r;
    struct ans_completion c = done_with(0, 0, 0);

    fixture();
    /* the M4: SANICAP has overwrite only, OACS no Format NVM */
    lun(0, cdb, 10, 0, NULL, 0, &r);
    CHECK(refused(&r, ANS_SRB_INVALID_REQUEST, 0x24));
    /* with block erase (SANICAP bit 1): Sanitize */
    g_info.sanicap = 2;
    lun(0, cdb, 10, 0, NULL, 0, &r);
    CHECK(admin_is(&r, 0x84, 0, 0x02, 0, 0, false));
    lun_done(0, cdb, 10, NULL, 0, &c, NULL, &r);
    CHECK(good_nolen(&r));
    fixture();
}

/* SECURITY PROTOCOL IN (stornvme 0x22ff0) */
static void test_scsi_security(void)
{
    uint8_t cdb[12] = {0xa2, 0xef, 0x12, 0x34, 0, 0, 0, 0, 0x02, 0, 0, 0};
    struct ans_scsi_reply r;
    struct ans_completion c = done_with(0, 0, 0);
    uint8_t *b = mem(512, 0xee), *d = pattern(512, 3);

    fixture();
    /* the M4 has no Security Send/Receive (OACS bit 0) */
    lun(0, cdb, 12, D_IN, b, 512, &r);
    CHECK(refused(&r, ANS_SRB_INVALID_REQUEST, 0x24));
    /* with it: Security Receive, SECP << 24 | SPSP << 8, the length */
    g_info.oacs = 5;
    lun(0, cdb, 12, D_IN, b, 512, &r);
    CHECK(admin_is(&r, 0x82, 0, 0xef123400u, 512, 512, false));
    lun_done(0, cdb, 12, b, 512, &c, d, &r);
    CHECK(good_nolen(&r) && memcmp(b, d, 512) == 0);
    free(d);
    free(b);
    fixture();
}

/* A LUN without a namespace (stornvme ScsiToNVMe 0xa870) */
static void test_scsi_no_namespace(void)
{
    uint8_t cdb[6] = {0x12, 0, 0, 0, 0xff, 0};
    struct ans_scsi_reply r;
    uint8_t *b = mem(64, 0xee);

    fixture();
    scsi(NULL, 4, cdb, 6, D_IN, b, 64, &r);
    CHECK(failed(&r, ANS_SRB_NO_DEVICE, ANS_SENSE_ILLEGAL_REQUEST, 0x25, 0));
    free(b);
}

/* ------------------------------------------------------------------------------- */
/* NVMe requests                                                                     */

#define QUERY_PROPERTY 0x2d1400u
#define SET_PROPERTY 0x2d93fcu
#define SET_TEMPERATURE 0x2dd200u
#define MINIPORT_FIRMWARE 0x1b0780u
#define STREAMS_OPEN 0x2d2828u

#define Q_DATA 0x2cu  /* DataOffset of a query: the data right after the descriptor (0x50) */
#define QX_DATA 0x44u /* of a SETPROTO request (0x68) */
#define FIXED_MARK 0x5a5a5a5au

/* An SRB_IO_CONTROL request of len bytes: the header, then zeros. */
static uint8_t *ioctl_buf(uint32_t len, const char *signature, uint32_t code)
{
    uint8_t *b = mem(len, 0);

    set32(b, 0x1c);
    memcpy(b + 4, signature, 8);
    set32(b + 0x10, code);
    set32(b + 0x18, len - 0x1c);
    return b;
}

/* A STORAGE_PROTOCOL_SPECIFIC_DATA request whose data (dlen bytes at off) ends the buffer. */
static uint8_t *protocol_buf(const char *signature, uint32_t code, uint32_t type, uint32_t req,
                             uint32_t sub, uint32_t off, uint32_t dlen, uint32_t *len)
{
    uint32_t n = 0x24 + off + dlen;
    uint8_t *b = ioctl_buf(n, signature, code);

    set32(b + 0x24, 3); /* NVMe */
    set32(b + 0x28, type);
    set32(b + 0x2c, req);
    set32(b + 0x30, sub);
    set32(b + 0x34, off);
    set32(b + 0x38, dlen);
    set32(b + 0x3c, FIXED_MARK);
    *len = n;
    return b;
}

static uint8_t *query(uint32_t type, uint32_t req, uint32_t dlen, uint32_t *len)
{
    return protocol_buf("PROTOCOL", QUERY_PROPERTY, type, req, 0, Q_DATA, dlen, len);
}

static void proto_lun(uint32_t l, uint8_t *b, uint32_t len, struct ans_proto_reply *r)
{
    memset(r, 0xa5, sizeof(*r));
    ans_proto_ioctl(&g_ctrl, &g_ns[l], l + 1, false, b, len, r);
}

static void proto_done(uint32_t l, uint8_t *b, uint32_t len, const struct ans_completion *cqe,
                       const uint8_t *data, struct ans_proto_reply *r)
{
    ans_proto_done(&g_ctrl, &g_ns[l], l + 1, false, b, len, cqe, data, r);
}

static bool answered(const struct ans_proto_reply *r, uint8_t srb)
{
    return r->complete && r->srb_status == srb;
}

/* An admin command on its way, cdw12-15 not looked at. */
static bool command_is(const struct ans_proto_reply *r, uint8_t opcode, uint32_t nsid,
                       uint32_t cdw10, uint32_t cdw11, uint32_t bytes, uint32_t buf_offset,
                       bool to_device)
{
    const struct ans_nvme_cmd *c = &r->cmd.cmd;

    return !r->complete && !r->io_queue && !r->reset_controller && c->opcode == opcode &&
           c->nsid == nsid && c->cdw10 == cdw10 && c->cdw11 == cdw11 && r->cmd.bytes == bytes &&
           r->cmd.buf_offset == buf_offset && r->cmd.to_device == to_device;
}

/* Protocol-specific queries (stornvme IoctlQueryProtocolInfoProcess 0x1b288) */
static void test_proto_query(void)
{
    struct ans_proto_reply r;
    struct ans_completion c;
    uint32_t len;
    uint8_t *b, *d;

    fixture();
    /* Identify controller: the data at the caller's offset, DataLength the bytes */
    b = query(1, 0x01, 0x1000, &len);
    proto_lun(0, b, len, &r);
    CHECK(command_is(&r, 0x06, 0, 0x01, 0, 0x1000, 0x50, false));
    d = pattern(0x1000, 11);
    c = done_with(0, 0, 0);
    proto_done(0, b, len, &c, d, &r);
    CHECK(answered(&r, ANS_SRB_SUCCESS) && memcmp(b + 0x50, d, 0x1000) == 0 &&
          get32(b + 0x38) == 0x1000 && get32(b + 0x3c) == FIXED_MARK);
    free(d);
    free(b);

    /* the health log: 512 bytes, NSID FFFFFFFFh */
    b = query(2, 0x02, 0x200, &len);
    proto_lun(0, b, len, &r);
    CHECK(command_is(&r, 0x02, 0xffffffffu, 0x007f0002u, 0, 0x200, 0x50, false));
    d = pattern(0x200, 13);
    proto_done(0, b, len, &c, d, &r);
    CHECK(answered(&r, ANS_SRB_SUCCESS) && memcmp(b + 0x50, d, 0x200) == 0 &&
          get32(b + 0x38) == 0x200);
    free(d);
    free(b);

    /* the volatile write cache feature: no data, the answer in FixedProtocolReturnData */
    b = query(3, 0x06, 0, &len);
    proto_lun(0, b, len, &r);
    CHECK(command_is(&r, 0x0a, 0xffffffffu, 0x06, 0, 0, 0x50, false));
    c = done_with(0, 1, 0);
    proto_done(0, b, len, &c, NULL, &r);
    CHECK(answered(&r, ANS_SRB_SUCCESS) && get32(b + 0x3c) == 1 && get32(b + 0x38) == 0);
    free(b);
}

/* Set Features from IOCTL_STORAGE_SET_PROPERTY */
static void test_proto_setproto(void)
{
    struct ans_proto_reply r;
    struct ans_completion c = done_with(0, 7, 0);
    uint32_t len;
    uint8_t *b = protocol_buf("SETPROTO", SET_PROPERTY, 3, 0x10, 0x44, QX_DATA, 0, &len);

    fixture();
    proto_lun(0, b, len, &r);
    CHECK(command_is(&r, 0x09, 0xffffffffu, 0x10, 0x44, 0, 0x68, true));
    proto_done(0, b, len, &c, NULL, &r);
    CHECK(answered(&r, ANS_SRB_SUCCESS) && get32(b + 0x38) == 0 && get32(b + 0x3c) == FIXED_MARK);
    free(b);
}

/*
 * The temperature query: the health log, then the over- and under-temperature thresholds
 * of each sensor that reports.
 */
static void test_proto_temperature(void)
{
    static const uint32_t seq[7][2] = {{0, 0}, {1, 0}, {1, 1}, {2, 0}, {2, 1}, {3, 0}, {3, 1}};
    static const uint32_t temps[4] = {38, 37, 0x8000, 32};
    struct ans_proto_reply r;
    struct ans_completion c = done_with(0, 0, 0);
    uint32_t len = 0x34 + 9 * 16;
    uint8_t *b = ioctl_buf(len, "TEMPERAT", QUERY_PROPERTY), *h = health_log(0, 311);

    fixture();
    proto_lun(0, b, len, &r);
    CHECK(command_is(&r, 0x02, 0xffffffffu, 0x007f0002u, 0, 512, 0, false));
    /* the composite temperature and sensors 1 and 3: four entries */
    set16(h + 0xc8, 310);
    set16(h + 0xcc, 305);
    proto_done(0, b, len, &c, h, &r);
    CHECK(get16(b + 0x28) == 4);
    for (uint32_t k = 0; k < 7; k++) {
        uint32_t s = seq[k][0], under = seq[k][1];

        CHECK(command_is(&r, 0x0a, 0, 0x04, (s << 16) | (under << 20), 0, 0, false));
        c = done_with(0, under ? 263 + s : 343 + s, 0);
        proto_done(0, b, len, &c, NULL, &r);
    }
    CHECK(answered(&r, ANS_SRB_SUCCESS));
    for (uint32_t s = 0; s < 4; s++) {
        const uint8_t *e = b + 0x34 + 16 * s;

        CHECK(get16(e) == s && get16(e + 2) == temps[s] && get16(e + 4) == 70 + s);
    }
    free(h);
    free(b);
}

/* The endurance query: the endurance group log */
static void test_proto_endurance(void)
{
    struct ans_proto_reply r;
    struct ans_completion c = done_with(0, 0, 0);
    uint8_t *b = ioctl_buf(0x54, "ENDURINF", QUERY_PROPERTY), *d = pattern(512, 0);

    fixture();
    proto_lun(0, b, 0x54, &r);
    CHECK(command_is(&r, 0x02, 0xffffffffu, 0x007f0009u, 0, 512, 0, false));
    d[5] = 7;
    proto_done(0, b, 0x54, &c, d, &r);
    CHECK(answered(&r, ANS_SRB_SUCCESS) && get32(b + 0x24) == 0x1d && get32(b + 0x30) == 7 &&
          memcmp(b + 0x34, d + 0x30, 16) == 0 && memcmp(b + 0x44, d + 0x40, 16) == 0);
    free(d);
    free(b);
}

/* IOCTL_STORAGE_SET_TEMPERATURE_THRESHOLD: Set Features 04h, the threshold in kelvin */
static void test_proto_set_temperature(void)
{
    struct ans_proto_reply r;
    struct ans_completion c = done_with(0, 0, 0);
    uint8_t *b = ioctl_buf(0x2c, "SETTEMPT", SET_TEMPERATURE);

    fixture();
    set32(b + 0x1c, 1);
    set32(b + 0x20, 0x10);
    set16(b + 0x24, 1);
    set16(b + 0x26, 2);
    set16(b + 0x28, (uint16_t)-10);
    proto_lun(0, b, 0x2c, &r);
    CHECK(command_is(&r, 0x09, 0, 0x04, 263u | (2u << 16) | (1u << 20), 0, 0, false));
    proto_done(0, b, 0x2c, &c, NULL, &r);
    CHECK(answered(&r, ANS_SRB_SUCCESS));
    free(b);
}

/* Reserved queues and streams: none on the M4 (no directives, OACS bit 5) */
static void test_proto_queues_streams(void)
{
    struct ans_proto_reply r;
    uint8_t *b = ioctl_buf(0x40, "QUEUEINF", QUERY_PROPERTY);

    fixture();
    proto_lun(0, b, 0x40, &r);
    CHECK(answered(&r, ANS_SRB_SUCCESS));
    free(b);
    b = ioctl_buf(0x4c, "XXXXXXXX", STREAMS_OPEN);
    set32(b + 0x1c, 1);
    proto_lun(0, b, 0x4c, &r);
    CHECK(answered(&r, ANS_SRB_ERROR));
    free(b);
}

/* ------------------------------------------------------------------------------- */
/* Firmware requests                                                                 */

#define FW_DATA 0x38u /* DataBufferOffset */

static uint8_t *firmware_buf(uint32_t function, uint32_t dlen, uint32_t *len)
{
    uint32_t n = FW_DATA + dlen;
    uint8_t *b = ioctl_buf(n, "FIRMWARE", MINIPORT_FIRMWARE);

    set32(b + 0x1c, 1);
    set32(b + 0x20, 0x18);
    set32(b + 0x24, function);
    set32(b + 0x28, 1); /* FIRMWARE_REQUEST_FLAG_CONTROLLER */
    set32(b + 0x2c, FW_DATA);
    set32(b + 0x30, dlen);
    *len = n;
    return b;
}

static bool fw_answered(const struct ans_proto_reply *r, const uint8_t *b, uint8_t srb, uint32_t rc)
{
    return answered(r, srb) && get32(b + 0x14) == rc;
}

/* GET_INFO, ACTIVATE (STORAGE_FIRMWARE_INFO version 1, one slot) */
static void test_proto_firmware(void)
{
    struct ans_proto_reply r;
    struct ans_completion c = done_with(0, 0, 0);
    uint8_t *b, *d, *log = mem(512, 0);
    const uint8_t *o;
    uint32_t len;

    fixture();
    log[0] = 0x01;
    memcpy(log + 8, "2000.1.0", 8);
    b = firmware_buf(1, 0x20, &len);
    set32(b + FW_DATA, 1);
    set32(b + FW_DATA + 4, 0x10);
    proto_lun(0, b, len, &r);
    CHECK(command_is(&r, 0x02, 0xffffffffu, 0x007f0003u, 0, 512, 0, false));
    proto_done(0, b, len, &c, log, &r);
    o = b + FW_DATA;
    CHECK(fw_answered(&r, b, ANS_SRB_SUCCESS, 0));
    CHECK(get32(o) == 1 && get32(o + 4) == 0x10 && o[8] == 1 && o[9] == 1 && o[10] == 1 &&
          o[11] == 0xff && o[16] == 1 && memcmp(o + 24, "2000.1.0", 8) == 0);
    free(b);
    free(log);

    /* DOWNLOAD, version 1: the image at 18h */
    b = firmware_buf(2, 0x18 + 0x1000, &len);
    set32(b + FW_DATA, 1);
    set32(b + FW_DATA + 4, 0x18);
    set64(b + FW_DATA + 8, 0x2000);
    set64(b + FW_DATA + 16, 0x1000);
    proto_lun(0, b, len, &r);
    CHECK(command_is(&r, 0x11, 0, 0x3ff, 0x800, 0x1000, FW_DATA + 0x18, true));
    d = pattern(0x1000, 9);
    proto_done(0, b, len, &c, d, &r);
    CHECK(fw_answered(&r, b, ANS_SRB_SUCCESS, 0));
    free(d);
    free(b);

    /* ACTIVATE slot 1, CA 1: the controller is reset afterwards */
    b = firmware_buf(3, 0x0c, &len);
    set32(b + FW_DATA, 1);
    set32(b + FW_DATA + 4, 0x0c);
    b[FW_DATA + 8] = 1;
    proto_lun(0, b, len, &r);
    CHECK(command_is(&r, 0x10, 0, 0x09, 0, 0, 0, false));
    proto_done(0, b, len, &c, NULL, &r);
    CHECK(fw_answered(&r, b, ANS_SRB_SUCCESS, 0) && r.reset_controller);
    free(b);
}

/* ------------------------------------------------------------------------------- */
/* IOCTL_STORAGE_PROTOCOL_COMMAND                                                    */

#define PC_DATA 0x90u

/* An admin Identify from the device into the caller's buffer */
static void test_proto_command(void)
{
    struct ans_proto_reply r;
    struct ans_completion c = done_with(0, 0x1234, 0x5678);
    uint32_t len = PC_DATA + 0x1000;
    uint8_t *b = mem(len, 0), *d = pattern(0x1000, 29);

    fixture();
    set32(b + 0x00, 1);
    set32(b + 0x04, 0x54);
    set32(b + 0x08, 3);
    set32(b + 0x10, 0xff); /* ReturnStatus: Storport presets FFh */
    set32(b + 0x18, 0x40);
    set32(b + 0x24, 0x1000);
    set32(b + 0x34, PC_DATA);
    set32(b + 0x38, 1);
    b[0x50] = 0x06;
    for (uint32_t i = 0; i < 6; i++)
        set32(b + 0x78 + 4 * i, 0x10 + i);
    memset(&r, 0xa5, sizeof(r));
    ans_proto_command(&g_ctrl, &g_ns[0], 1, false, b, len, &r);
    CHECK(!r.complete && !r.io_queue && r.cmd.cmd.opcode == 0x06 && r.cmd.cmd.nsid == 1 &&
          r.cmd.cmd.cdw10 == 0x10 && r.cmd.cmd.cdw15 == 0x15 && r.cmd.bytes == 0x1000 &&
          r.cmd.buf_offset == PC_DATA && !r.cmd.to_device);
    proto_done(0, b, len, &c, d, &r);
    CHECK(answered(&r, ANS_SRB_SUCCESS) && get32(b + 0x10) == 1 && get32(b + 0x40) == 0x1234 &&
          get32(b + 0x44) == 0x5678 && memcmp(b + PC_DATA, d, 0x1000) == 0);
    free(d);
    free(b);
}

/* ------------------------------------------------------------------------------- */
/* Resource requirements                                                             */

/*
 * The M4's node: fifteen memory ranges and five interrupts in one alternative list;
 * the interrupts at places 2 and 4 stay.
 */
static void test_resfilter(void)
{
    static const uint32_t keep[2] = {4, 2};
    uint32_t count = 15 + 5;
    uint32_t len = ANS_RES_HEADER + ANS_RES_LIST_HEADER + count * ANS_RES_DESCRIPTOR;
    uint32_t left = len - 3 * ANS_RES_DESCRIPTOR;
    uint8_t *b = mem(len, 0), *want = mem(len, 0);
    struct ans_res_result res;

    set32(b, len);
    set32(b + 28, 1);
    set16(b + ANS_RES_HEADER, 1);
    set16(b + ANS_RES_HEADER + 2, 1);
    set32(b + ANS_RES_HEADER + 4, count);
    for (uint32_t i = 0; i < count; i++) {
        uint8_t *e = b + ANS_RES_HEADER + ANS_RES_LIST_HEADER + i * ANS_RES_DESCRIPTOR;

        memset(e, (int)(0x10 + i), ANS_RES_DESCRIPTOR);
        e[0] = 0;
        e[1] = i < 15 ? 3 : ANS_RES_TYPE_INTERRUPT;
    }
    /* what is left: the ranges, then the interrupts at places 2 and 4 */
    memcpy(want, b, ANS_RES_HEADER + ANS_RES_LIST_HEADER + 15 * ANS_RES_DESCRIPTOR);
    memcpy(want + ANS_RES_HEADER + ANS_RES_LIST_HEADER + 15 * ANS_RES_DESCRIPTOR,
           b + ANS_RES_HEADER + ANS_RES_LIST_HEADER + 17 * ANS_RES_DESCRIPTOR, ANS_RES_DESCRIPTOR);
    memcpy(want + ANS_RES_HEADER + ANS_RES_LIST_HEADER + 16 * ANS_RES_DESCRIPTOR,
           b + ANS_RES_HEADER + ANS_RES_LIST_HEADER + 19 * ANS_RES_DESCRIPTOR, ANS_RES_DESCRIPTOR);
    set32(want, left);
    set32(want + ANS_RES_HEADER + 4, count - 3);

    ans_res_filter(b, keep, 2, &res);
    CHECK(get32(b) == left && memcmp(b, want, left) == 0);
    CHECK(res.lists == 1 && res.kept == 2 && res.removed == 3);
    free(want);
    free(b);
}

/* ------------------------------------------------------------------------------- */
/* _DSD                                                                              */

#define ACPI_BUF 4096u

struct acpi_buf {
    uint8_t b[ACPI_BUF];
    uint32_t n;
};

/* Appends an argument; returns where it starts. */
static uint32_t arg(struct acpi_buf *a, uint16_t type, const void *data, uint16_t len)
{
    uint32_t at = a->n;
    uint32_t size = 4 + (len > 4 ? len : 4u);

    set16(a->b + at, type);
    set16(a->b + at + 2, len);
    memset(a->b + at + 4, 0, size - 4);
    memcpy(a->b + at + 4, data, len);
    a->n += size;
    return at;
}

static uint32_t begin_package(struct acpi_buf *a)
{
    uint32_t at = a->n;

    a->n += 4;
    return at;
}

static void end_package(struct acpi_buf *a, uint32_t at)
{
    set16(a->b + at, 3);
    set16(a->b + at + 2, a->n - at - 4);
}

static void prop(struct acpi_buf *a, const char *key, uint32_t value)
{
    uint32_t p = begin_package(a);
    uint8_t v[4];

    set32(v, value);
    arg(a, 1, key, (uint16_t)(strlen(key) + 1));
    arg(a, 0, v, 4);
    end_package(a, p);
}

static void prop_strs(struct acpi_buf *a, const char *key, const char *const *s, uint32_t n)
{
    uint32_t p = begin_package(a), q;

    arg(a, 1, key, (uint16_t)(strlen(key) + 1));
    q = begin_package(a);
    for (uint32_t i = 0; i < n; i++)
        arg(a, 1, s[i], (uint16_t)(strlen(s[i]) + 1));
    end_package(a, q);
    end_package(a, p);
}

/*
 * The ANS0 node's _DSD as ACPI hands it back for the M4 (firmware p0020 3eafda4): the
 * names of the ranges and lines in the order of the tree, nvme-secure-bar (left out on
 * machines without it), sart-version, the line of the controller, and a property of the
 * device tree the driver does not know.
 */
static void build_dsd(struct acpi_buf *a, bool secure_bar, uint32_t sart)
{
    static const uint8_t uuid[16] = {0x14, 0xd8, 0xff, 0xda, 0xba, 0x6e, 0x8c, 0x4d,
                                     0x8a, 0x91, 0xbc, 0x9b, 0xbf, 0x4a, 0xa3, 0x01};
    static const char *const mem_names[] = {"ans-0",  "ans-1",      "ans-3",      "ans-4",
                                            "ans-5",  "ans-6",      "ans-7",      "ans-8",
                                            "ans-nvme", "ans-10",   "ans-11",     "ans-12",
                                            "sart-ans-0", "sart-ans-1", "ans-pmgr"};
    static const char *const irq_names[] = {"ans-0", "ans-1", "ans-2", "ans-3", "ans-4"};
    uint32_t props;

    memset(a, 0, sizeof(*a));
    a->n = 12;
    arg(a, 2, uuid, 16);
    props = begin_package(a);
    prop_strs(a, "memory-names", mem_names, 15);
    prop_strs(a, "interrupt-names", irq_names, 5);
    if (secure_bar)
        prop(a, "nvme-secure-bar", 1);
    prop(a, "sart-version", sart);
    prop(a, "ans/nvme-interrupt-idx", 4);
    prop(a, "ans/nvme-queue-entries", 64);
    end_package(a, props);
    set32(a->b, 0x426f6541);
    set32(a->b + 4, a->n);
    set32(a->b + 8, 2);
}

static void test_dsd(void)
{
    static struct acpi_buf a;
    struct ans_dsd d;

    build_dsd(&a, true, 3);
    CHECK(ans_dsd_parse(a.b, a.n, &d) == COPROC_DSD_OK);
    CHECK(d.sart_version == 3 && d.secure_bar);
    CHECK(d.range[ANS_RGN_NVME] == 8 && d.range[ANS_RGN_ASC] == 0 &&
          d.range[ANS_RGN_SART] == 12 && d.range[ANS_RGN_PMGR] == 14);
    CHECK(d.line[ANS_LINE_NVME] == 4 && d.line[ANS_LINE_MBOX] == 2);

    build_dsd(&a, false, 2);
    CHECK(ans_dsd_parse(a.b, a.n, &d) == COPROC_DSD_OK);
    CHECK(d.sart_version == 2 && !d.secure_bar);

    /* too small a buffer: ACPI says in the header how much it needs */
    memset(a.b, 0, 12);
    set32(a.b, 0x426f6541);
    set32(a.b + 4, 5000);
    set32(a.b + 8, 2);
    CHECK(ans_dsd_next_size(a.b) == 5000);
}

/* ------------------------------------------------------------------------------- */
/* Formatter                                                                         */

static void test_format(void)
{
    char buf[128];
    size_t n;

    n = ans_format(buf, sizeof(buf), "%s %d %u %x %02x %08x %llu %llx", "ab", -5, 7u, 0xbeefu,
                   3u, 0x1234u, 18446744073709551615ull, 0x123456789abcdefull);
    CHECK(strcmp(buf, "ab -5 7 beef 03 00001234 18446744073709551615 123456789abcdef") == 0);
    CHECK(n == strlen(buf));
    ans_format(buf, sizeof(buf), "[%5llu.%06llu] %s|%-4s|%c|%%|%X", 12ull, 345ull, "x", "a",
               'z', 0xabu);
    CHECK(strcmp(buf, "[   12.000345] x|a   |z|%|AB") == 0);
    /* cut off, always terminated */
    n = ans_format(buf, 6, "%s", "abcdefgh");
    CHECK(n == 5 && strcmp(buf, "abcde") == 0);
}

/* ------------------------------------------------------------------------------- */

struct test {
    const char *name;
    void (*fn)(void);
};

static const struct test g_tests[] = {
    {"scsi_nvme_error", test_scsi_nvme_error},
    {"scsi_sense", test_scsi_sense},
    {"scsi_inquiry", test_scsi_inquiry},
    {"scsi_capacity", test_scsi_capacity},
    {"scsi_report_luns", test_scsi_report_luns},
    {"scsi_read_write", test_scsi_read_write},
    {"scsi_unmap", test_scsi_unmap},
    {"scsi_simple", test_scsi_simple},
    {"scsi_start_stop", test_scsi_start_stop},
    {"scsi_reserve", test_scsi_reserve},
    {"scsi_read_buffer", test_scsi_read_buffer},
    {"scsi_mode_sense", test_scsi_mode_sense},
    {"scsi_mode_select", test_scsi_mode_select},
    {"scsi_log_sense", test_scsi_log_sense},
    {"scsi_write_buffer", test_scsi_write_buffer},
    {"scsi_sanitize", test_scsi_sanitize},
    {"scsi_security", test_scsi_security},
    {"scsi_no_namespace", test_scsi_no_namespace},
    {"proto_query", test_proto_query},
    {"proto_setproto", test_proto_setproto},
    {"proto_temperature", test_proto_temperature},
    {"proto_endurance", test_proto_endurance},
    {"proto_set_temperature", test_proto_set_temperature},
    {"proto_queues_streams", test_proto_queues_streams},
    {"proto_firmware", test_proto_firmware},
    {"proto_command", test_proto_command},
    {"resfilter", test_resfilter},
    {"dsd", test_dsd},
    {"format", test_format},
};

int main(int argc, char **argv)
{
    const char *filter = argc > 1 ? argv[1] : NULL;
    int ran = 0;

    for (size_t i = 0; i < sizeof(g_tests) / sizeof(g_tests[0]); i++) {
        int before = g_failures;

        if (filter && !strstr(g_tests[i].name, filter))
            continue;
        g_tests[i].fn();
        ran++;
        printf("%s %s\n", g_failures == before ? "ok  " : "FAIL", g_tests[i].name);
    }
    printf("host test: %d tests, %d checks, %d failed\n", ran, g_checks, g_failures);
    return g_failures ? 1 : 0;
}
