/* SPDX-License-Identifier: MIT */
/*
 * Host test of the miniport's pure parts: the SCSI layer (scsi.c), the NVMe requests
 * (protocol.c), the resource filter (resfilter.c), the _DSD parser (dsd.c) and the log's
 * formatter (format.c). Built and run by ../../test.ps1.
 *
 * The SCSI layer and the NVMe requests are held to what stornvme.sys 10.0.26300.9457
 * answers (SiliconNT findings/0092 and the reverse engineering behind it: the report of
 * p0014-g3 and RE-B, RE-C and RE-D of p0014-g8; the comments name those and stornvme's
 * functions by address, as scsi.c and protocol.c do). The controller is
 * the Apple M4's as identified, with a made-up serial number. Every one of the 256
 * opcodes is executed with every kind of buffer, and every reply must be one the
 * miniport can act on.
 *
 * Three kinds of check:
 *   CHECK  must hold; a failure fails the run.
 *   DIFF   what stornvme does, where the code does something else today. Printed and
 *          counted, it does not fail the run: whether the code changes is for the plan to
 *          decide. It goes quiet once the code does what stornvme does.
 *   BUG    must hold and does not, because of a bug in the code under test that is
 *          reported, not fixed here. Printed and counted, it does not fail the run.
 *
 * Buffers are allocated to the exact size the code is told, so AddressSanitizer sees any
 * access past them. Where stornvme reads or writes past the request and the code does as
 * it does (findings/0092), a test sets g_slack: buffers then have that much more memory
 * under them, filled with SLACK_FILL, and the test checks what was read or written there.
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
static int g_diffs;
static int g_bugs;
static int g_prints = 40; /* failure lines the sweeps may still print */

#define CHECK(cond)                                                                    \
    do {                                                                               \
        g_checks++;                                                                    \
        if (!(cond)) {                                                                 \
            g_failures++;                                                              \
            printf("    FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);                 \
        }                                                                              \
    } while (0)

#define DIFF(cond, why)                                                                \
    do {                                                                               \
        g_checks++;                                                                    \
        if (!(cond)) {                                                                 \
            g_diffs++;                                                                 \
            printf("    DIFF %s:%d: %s\n", __FILE__, __LINE__, why);                   \
        }                                                                              \
    } while (0)

#define BUG(cond, why)                                                                 \
    do {                                                                               \
        g_checks++;                                                                    \
        if (!(cond)) {                                                                 \
            g_bugs++;                                                                  \
            printf("    BUG  %s:%d: %s\n", __FILE__, __LINE__, why);                   \
        }                                                                              \
    } while (0)

/* ------------------------------------------------------------------------------- */
/* Helpers                                                                           */

#define SLACK      0x1100u /* past the longest UNMAP stornvme reads: 8 + 256 x 16 bytes */
#define SLACK_FILL 0xcd

static uint32_t g_slack; /* set by a test; 0 again before the next */

/* A block of n bytes, filled with fill; g_slack more bytes of SLACK_FILL under it. */
static uint8_t *mem(uint32_t n, uint8_t fill)
{
    uint8_t *p = malloc((size_t)n + g_slack);

    if (!p && n + g_slack) {
        printf("out of memory\n");
        exit(2);
    }
    if (n)
        memset(p, fill, n);
    if (g_slack)
        memset(p + n, SLACK_FILL, g_slack);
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
#define MAX_XFER (63u * 4096u) /* the fixture's min(MDTS 1 MiB, 2 MiB, the miniport's) */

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
 * commit, one firmware slot, MDTS 2^8 pages, no NGUID or EUI64, VER 0. Tests change it
 * and call this again.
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
    g_info.version = 0;
    g_info.sanicap = 4;
    g_info.vid = 0x106b;
    g_info.ssvid = 0x106b;
    g_info.oacs = 4;
    g_info.oncs = 4;
    g_info.vwc = 1;
    g_info.frmw = 2;
    g_info.lpa = 0;
    g_info.npss = 0;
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

/* One that has everything the M4 lacks, for the sweeps. */
static void fixture_rich(void)
{
    static const uint8_t eui[8] = {0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77};

    fixture();
    g_info.oacs = 7;
    g_info.sanicap = 3;
    g_info.frmw = 0x17;
    g_info.fna = 7;
    g_info.lpa = 0xff;
    g_info.fwug = 1;
    g_info.version = 0x20000;
    g_info.wctemp = 358;
    g_info.cctemp = 373;
    g_ns[0].nsfeat = 0x11;
    g_ns[0].npwg = 7;
    g_ns[0].nows = 31;
    g_ns[0].npdg = 7;
    g_ns[0].npda = 7;
    memcpy(g_ns[1].eui64, eui, sizeof(eui));
    g_ns[2].block_size = 512;
    g_ctrl.temp_threshold = 350;
    g_info.npss = 4;
    g_info.dmrl = 4;
    g_info.dmsl = 0x123456789ull;
    g_info.cap = 1ull << 36; /* CAP.NSSRS */
    g_ns[0].rescap = 0x7f;
    g_state.unit_stops = NLUNS - 1; /* the next STOP UNIT stops the controller */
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

/* SRB_STATUS_ERROR and nothing else: an admin command that could not be run */
static bool bare_error(const struct ans_scsi_reply *r)
{
    return plain(r, ANS_SRB_ERROR);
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

/* What ans_scsi_sense() writes into len bytes: the 18 bytes, cut short, the rest zero. */
static bool sense_image(const struct ans_scsi_reply *r, uint32_t len)
{
    uint8_t want[18];
    uint32_t n = len < 18 ? len : 18;
    uint8_t *s = mem(len, 0xee);
    bool ok;

    memset(want, 0, sizeof(want));
    want[0] = 0xf0; /* current error, fixed format, VALID: as stornvme (0xfc28) */
    want[2] = r->sense_key;
    want[7] = 10;
    want[12] = r->asc;
    want[13] = r->ascq;
    ok = ans_scsi_sense(r, s, len) == n && (n == 0 || memcmp(s, want, n) == 0) &&
         all_are(s + n, len - n, 0);
    free(s);
    return ok;
}

/* ------------------------------------------------------------------------------- */
/* NVMe status to SCSI (stornvme NVMeMapError 0xd9a8)                                 */

struct map_row {
    uint16_t status; /* type << 8 | code */
    uint8_t srb, scsi, key, asc, ascq;
};

/* Every row of stornvme's table; any other status: SRB_STATUS_ERROR, GOOD, no sense. */
static const struct map_row g_map[] = {
    {0x001, 0x04, 0x02, 0x5, 0x20, 0x00}, {0x012, 0x04, 0x02, 0x5, 0x20, 0x00},
    {0x015, 0x04, 0x02, 0x5, 0x20, 0x00}, {0x002, 0x04, 0x02, 0x5, 0x24, 0x00},
    {0x013, 0x04, 0x02, 0x5, 0x24, 0x00}, {0x014, 0x04, 0x02, 0x5, 0x24, 0x00},
    {0x016, 0x04, 0x02, 0x5, 0x24, 0x00}, {0x018, 0x04, 0x02, 0x5, 0x24, 0x00},
    {0x01a, 0x04, 0x02, 0x5, 0x24, 0x00}, {0x01e, 0x04, 0x02, 0x5, 0x24, 0x00},
    {0x003, 0x04, 0x02, 0x5, 0x23, 0x00}, {0x004, 0x04, 0x02, 0x3, 0x00, 0x00},
    {0x081, 0x04, 0x02, 0x3, 0x00, 0x00}, {0x005, 0x04, 0x40, 0xb, 0x0b, 0x08},
    {0x006, 0x04, 0x02, 0x4, 0x44, 0x00}, {0x007, 0x04, 0x40, 0xb, 0x00, 0x00},
    {0x008, 0x04, 0x40, 0xb, 0x00, 0x00}, {0x009, 0x04, 0x40, 0xb, 0x00, 0x00},
    {0x00a, 0x04, 0x40, 0xb, 0x00, 0x00}, {0x00b, 0x04, 0x02, 0x5, 0x20, 0x09},
    {0x00c, 0x04, 0x02, 0x5, 0x2c, 0x00}, {0x00d, 0x04, 0x02, 0x5, 0x00, 0x00},
    {0x00e, 0x04, 0x02, 0x5, 0x00, 0x00}, {0x00f, 0x04, 0x02, 0x5, 0x00, 0x00},
    {0x010, 0x04, 0x02, 0x5, 0x00, 0x00}, {0x011, 0x04, 0x02, 0x5, 0x00, 0x00},
    {0x019, 0x04, 0x02, 0x5, 0x2a, 0x00}, {0x01b, 0x04, 0x22, 0xb, 0x00, 0x00},
    {0x01c, 0x04, 0x02, 0x4, 0x00, 0x00}, {0x01d, 0x18, 0x02, 0x2, 0x04, 0x04},
    {0x023, 0x17, 0x02, 0x5, 0x20, 0x02}, {0x080, 0x04, 0x02, 0x5, 0x21, 0x00},
    {0x082, 0x04, 0x02, 0x2, 0x04, 0x01}, /* ASCQ 00 with DNR (RE-D 2.4) */
    {0x083, 0x04, 0x18, 0x0, 0x00, 0x00}, /* with that sense (RE-D 2.4) */
    {0x101, 0x04, 0x02, 0x5, 0x26, 0x00}, {0x106, 0x04, 0x02, 0x5, 0x24, 0x00},
    {0x108, 0x04, 0x02, 0x5, 0x24, 0x00}, {0x109, 0x04, 0x02, 0x5, 0x24, 0x00},
    {0x10c, 0x04, 0x02, 0x5, 0x24, 0x00}, {0x10d, 0x04, 0x02, 0x5, 0x24, 0x00},
    {0x10e, 0x04, 0x02, 0x5, 0x24, 0x00}, {0x10f, 0x04, 0x02, 0x5, 0x24, 0x00},
    {0x113, 0x04, 0x02, 0x5, 0x24, 0x00}, {0x114, 0x04, 0x02, 0x5, 0x24, 0x00},
    {0x115, 0x04, 0x02, 0x5, 0x24, 0x00}, {0x116, 0x04, 0x02, 0x5, 0x24, 0x00},
    {0x11b, 0x04, 0x02, 0x5, 0x24, 0x00}, {0x11c, 0x04, 0x02, 0x5, 0x24, 0x00},
    {0x11e, 0x04, 0x02, 0x5, 0x24, 0x00}, {0x11f, 0x04, 0x02, 0x5, 0x24, 0x00},
    {0x120, 0x04, 0x02, 0x5, 0x24, 0x00}, {0x121, 0x04, 0x02, 0x5, 0x24, 0x00},
    {0x122, 0x04, 0x02, 0x5, 0x24, 0x00}, {0x180, 0x04, 0x02, 0x5, 0x24, 0x00},
    {0x181, 0x04, 0x02, 0x5, 0x24, 0x00}, {0x183, 0x04, 0x02, 0x5, 0x24, 0x00},
    {0x10a, 0x04, 0x02, 0x5, 0x31, 0x01}, {0x10b, 0x04, 0x02, 0x6, 0x00, 0x00},
    {0x110, 0x04, 0x02, 0x6, 0x00, 0x00}, {0x111, 0x04, 0x02, 0x6, 0x00, 0x00},
    {0x112, 0x04, 0x02, 0x6, 0x00, 0x00}, {0x11a, 0x04, 0x02, 0x6, 0x00, 0x00},
    {0x182, 0x04, 0x02, 0x7, 0x24, 0x00}, {0x100, 0x04, 0x02, 0x5, 0x00, 0x00},
    {0x102, 0x04, 0x02, 0x5, 0x00, 0x00}, {0x103, 0x04, 0x02, 0x5, 0x00, 0x00},
    {0x105, 0x04, 0x02, 0x5, 0x00, 0x00}, {0x107, 0x04, 0x02, 0x5, 0x00, 0x00},
    {0x118, 0x04, 0x02, 0x5, 0x00, 0x00}, {0x119, 0x04, 0x02, 0x5, 0x00, 0x00},
    {0x280, 0x04, 0x02, 0x3, 0x03, 0x00}, {0x281, 0x04, 0x02, 0x3, 0x11, 0x00},
    {0x282, 0x04, 0x02, 0x3, 0x10, 0x01}, {0x283, 0x04, 0x02, 0x3, 0x10, 0x02},
    {0x284, 0x04, 0x02, 0x3, 0x10, 0x03}, {0x285, 0x04, 0x02, 0xe, 0x1d, 0x00},
    {0x286, 0x04, 0x02, 0x7, 0x20, 0x09}, /* 04 for an SRB (RE-D 2.4) */
};

static void test_scsi_nvme_error(void)
{
    /* CRD, More, DNR: not looked at, success is SCT 0 and SC 0 (0xc3fc); but DNR with 0/82 */
    static const uint32_t extra[5] = {0, 0x1800, 0x2000, 0x4000, 0x7800};

    for (uint32_t s = 0; s < 0x800; s++) {
        struct map_row want;

        want.status = (uint16_t)s;
        want.srb = (uint8_t)(s == 0 ? 0x01 : 0x04);
        want.scsi = 0;
        want.key = want.asc = want.ascq = 0;
        for (size_t i = 0; i < sizeof(g_map) / sizeof(g_map[0]); i++)
            if ((uint32_t)g_map[i].status == s)
                want = g_map[i];
        for (uint32_t e = 0; e < 5; e++) {
            struct ans_scsi_reply r;
            bool sense = want.scsi != 0;
            uint8_t ascq = (uint8_t)(s == 0x082 && (extra[e] & 0x4000) ? 0 : want.ascq);
            bool ok;

            CHECK(ans_nvme_ok((int)(s | extra[e])) == (s == 0));
            memset(&r, 0xa5, sizeof(r));
            ans_scsi_nvme_error((int)(s | extra[e]), &r);
            ok = r.action == ANS_SCSI_COMPLETE && r.srb_status == want.srb &&
                 r.status == want.scsi && r.sense == sense &&
                 (!sense || (r.sense_key == want.key && r.asc == want.asc && r.ascq == ascq));
            g_checks++;
            if (!ok) {
                g_failures++;
                printf("    FAIL status 0x%03x: SRB 0x%02x, SCSI 0x%02x, sense %d %x/%02x/%02x\n",
                       s | extra[e], r.srb_status, r.status, r.sense ? 1 : 0, r.sense_key, r.asc,
                       r.ascq);
            }
        }
    }
}

/* ------------------------------------------------------------------------------- */
/* Sense data (stornvme NVMeSetSenseData 0xfc28)                                      */

static void test_scsi_sense(void)
{
    static const uint32_t sizes[] = {0, 1, 2, 7, 8, 13, 14, 17, 18, 19, 32, 96, 255};
    static const uint8_t want[18] = {0xf0, 0, 0x05, 0, 0, 0, 0, 0x0a, 0, 0,
                                     0,    0, 0x24, 0, 0, 0, 0, 0};
    struct ans_scsi_reply r;
    uint8_t *s;

    memset(&r, 0, sizeof(r));
    ans_scsi_fail(&r, ANS_SRB_INVALID_REQUEST, ANS_SENSE_ILLEGAL_REQUEST, 0x24, 0);
    CHECK(refused(&r, ANS_SRB_INVALID_REQUEST, 0x24));
    s = mem(32, 0xee);
    CHECK(ans_scsi_sense(&r, s, 32) == 18 && memcmp(s, want, 18) == 0 && all_are(s + 18, 14, 0));
    free(s);
    /* cut short, never past the buffer; the rest of a longer one is zeroed */
    for (size_t i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++)
        CHECK(sense_image(&r, sizes[i]));
    s = mem(8, 0xee);
    CHECK(ans_scsi_sense(&r, s, 8) == 8 && memcmp(s, want, 8) == 0);
    free(s);

    /* an ASCQ */
    memset(&r, 0, sizeof(r));
    ans_scsi_nvme_error(0x005, &r);
    for (size_t i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++)
        CHECK(sense_image(&r, sizes[i]));
    /* a reservation conflict's: key, ASC and ASCQ 0 */
    memset(&r, 0, sizeof(r));
    ans_scsi_nvme_error(0x083, &r);
    CHECK(r.sense && sense_image(&r, 18) && sense_image(&r, 32));
    /* a failure without sense */
    memset(&r, 0, sizeof(r));
    ans_scsi_fail(&r, ANS_SRB_INVALID_REQUEST, ANS_SENSE_ILLEGAL_REQUEST, 0x24, 0);
    ans_scsi_plain_fail(&r, ANS_SRB_BAD_SRB_BLOCK_LENGTH);
    CHECK(plain(&r, ANS_SRB_BAD_SRB_BLOCK_LENGTH));

    /* temperatures as Windows reports them (stornvme 0x1c0f8): 0 is "not reported" */
    CHECK((uint16_t)ans_kelvin_to_celsius(0) == 0x8000);
    CHECK(ans_kelvin_to_celsius(273) == 0 && ans_kelvin_to_celsius(300) == 27);
    CHECK(ans_kelvin_to_celsius(1) == -272 && ans_kelvin_to_celsius(373) == 100);
}

/* ------------------------------------------------------------------------------- */
/* INQUIRY (stornvme ScsiInquiryRequest 0x8fb8)                                       */

static void inquiry(uint32_t l, uint8_t evpd, uint8_t page, uint8_t *b, uint32_t len,
                    struct ans_scsi_reply *r)
{
    uint8_t cdb[6] = {0x12, 0, 0, 0, 0xff, 0};

    cdb[1] = evpd;
    cdb[2] = page;
    lun(l, cdb, 6, D_IN, b, len, r);
}

/* VPD 80h with exactly the room it needs, then with a byte less. */
static void check_vpd80(uint32_t l, const char *serial)
{
    struct ans_scsi_reply r;
    uint32_t n = (uint32_t)strlen(serial), total = n + 4;
    uint8_t *b = mem(total, 0xee);

    inquiry(l, 1, 0x80, b, total, &r);
    CHECK(good_len(&r, total) && b[0] == 0 && b[1] == 0x80 && b[2] == 0 &&
          (uint32_t)b[3] == n && memcmp(b + 4, serial, n) == 0);
    free(b);
    b = mem(total - 1, 0xee);
    inquiry(l, 1, 0x80, b, total - 1, &r);
    CHECK(refused(&r, ANS_SRB_INVALID_REQUEST, 0x24) && all_are(b, total - 1, 0));
    free(b);
}

/* VPD 83h: one designator, UTF-8, association 0, SCSI name string. */
static void check_vpd83(uint32_t l, const uint8_t *designator, uint32_t n)
{
    struct ans_scsi_reply r;
    uint32_t total = n + 8;
    uint8_t *b = mem(total, 0xee);

    inquiry(l, 1, 0x83, b, total, &r);
    CHECK(good_len(&r, total) && b[0] == 0 && b[1] == 0x83 && b[2] == 0 &&
          (uint32_t)b[3] == n + 4 && b[4] == 0x03 && b[5] == 0x08 && b[6] == 0 &&
          (uint32_t)b[7] == n && memcmp(b + 8, designator, n) == 0);
    free(b);
    b = mem(total - 1, 0xee);
    inquiry(l, 1, 0x83, b, total - 1, &r);
    CHECK(refused(&r, ANS_SRB_INVALID_REQUEST, 0x24) && all_are(b, total - 1, 0));
    free(b);
}

/* Standard INQUIRY's PRODUCT REVISION with firmware revision fr. */
static bool revision_is(const char *fr, const char *want)
{
    struct ans_scsi_reply r;
    uint8_t *b = mem(0x3c, 0xee);
    bool ok;

    fixture();
    memset(g_info.firmware, 0, sizeof(g_info.firmware));
    memcpy(g_info.firmware, fr, strlen(fr));
    inquiry(0, 0, 0, b, 0x3c, &r);
    ok = good_len(&r, 0x3c) && memcmp(b + 32, want, 4) == 0 && all_are(b + 36, 24, 0);
    free(b);
    fixture();
    return ok;
}

static void test_scsi_inquiry(void)
{
    static const uint8_t eui[8] = {0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77};
    static const uint8_t p00[11] = {0x00, 0x00, 0x00, 0x06, 0x00, 0x80,
                                    0x83, 0xb0, 0xb1, 0xb2, 0x00};
    static const uint8_t b1[8] = {0x00, 0xb1, 0x00, 0x3c, 0x00, 0x01, 0x00, 0x00};
    static const uint8_t unknown[] = {0x01, 0x7f, 0x86, 0x89, 0x8f, 0xb3, 0xb6, 0xc0, 0xff};
    struct ans_scsi_reply r;
    uint8_t want[0x4c];
    char text[48];
    uint8_t *b;

    fixture();

    /* standard data: 60 bytes; the allocation length is not read */
    memset(want, 0, sizeof(want));
    want[2] = 0x06;
    want[3] = 0x12;
    want[4] = 0x37;
    want[7] = 0x02;
    memcpy(want + 8, "NVMe    ", 8);
    memcpy(want + 16, "APPLE SSD AP0512", 16);
    memcpy(want + 32, ".1.0", 4); /* the last four characters of "2000.1.0" */
    for (uint32_t l = 0; l < NLUNS; l++) {
        b = mem(255, 0xee);
        inquiry(l, 0, 0, b, 255, &r);
        CHECK(good_len(&r, 0x3c) && memcmp(b, want, 0x3c) == 0 &&
              all_are(b + 0x3c, 255 - 0x3c, 0xee));
        free(b);
    }
    b = mem(255, 0xee);
    {
        uint8_t cdb[6] = {0x12, 0, 0, 0, 5, 0};
        lun(0, cdb, 6, D_IN, b, 255, &r);
        CHECK(good_len(&r, 0x3c) && memcmp(b, want, 0x3c) == 0);
    }
    free(b);
    /* shorter buffers: as much as fits, the transfer length left alone below 60 bytes */
    b = mem(10, 0xee);
    inquiry(0, 0, 0, b, 10, &r);
    CHECK(good_nolen(&r) && memcmp(b, want, 10) == 0);
    free(b);
    b = mem(0x3b, 0xee);
    inquiry(0, 0, 0, b, 0x3b, &r);
    CHECK(good_nolen(&r) && memcmp(b, want, 0x3b) == 0);
    free(b);
    b = mem(0x3c, 0xee);
    inquiry(0, 0, 0, b, 0x3c, &r);
    CHECK(good_len(&r, 0x3c) && memcmp(b, want, 0x3c) == 0);
    free(b);
    /* no room at all: INTERNAL_ERROR */
    b = mem(0, 0);
    inquiry(0, 0, 0, b, 0, &r);
    CHECK(refused(&r, ANS_SRB_INTERNAL_ERROR, 0x24));
    free(b);
    inquiry(0, 0, 0, NULL, 0, &r);
    CHECK(refused(&r, ANS_SRB_INTERNAL_ERROR, 0x24));
    /* a page code without EVPD */
    b = mem(255, 0xee);
    inquiry(0, 0, 0x80, b, 255, &r);
    CHECK(refused(&r, ANS_SRB_INVALID_REQUEST, 0x24));
    free(b);
    /* IEEE 1667 with OACS bit 0; PROTECT with protection information */
    g_info.oacs = 5;
    g_ns[1].dps = 1;
    b = mem(0x3c, 0xee);
    inquiry(1, 0, 0, b, 0x3c, &r);
    CHECK(good_len(&r, 0x3c) && b[5] == 1 && b[58] == 0xff && b[59] == 0xc0);
    free(b);
    fixture();

    /* the revision: the last 4 printable characters, no spaces (0x1cb10, RE-C 1.4) */
    CHECK(revision_is("241.40.4", "40.4")); /* the M4's */
    CHECK(revision_is("1234    ", "1234") && revision_is("12345", "2345"));
    CHECK(revision_is("AB      ", "AB  ") && revision_is("", "    ") &&
          revision_is("        ", "    "));
    CHECK(revision_is("A B C DE", "BCDE") && revision_is("  X Y  Z", "XYZ "));
    CHECK(revision_is("12\x01" "3\x7f" "4", "1234") && revision_is("~!12\x1f", "~!12"));

    /* VPD 00h; EVPD zeroes the whole buffer first */
    b = mem(255, 0xee);
    inquiry(0, 1, 0x00, b, 255, &r);
    CHECK(good_len(&r, 0x0b) && memcmp(b, p00, 11) == 0 && all_are(b + 11, 255 - 11, 0));
    free(b);
    b = mem(0x0b, 0xee);
    inquiry(2, 1, 0x00, b, 0x0b, &r);
    CHECK(good_len(&r, 0x0b) && memcmp(b, p00, 11) == 0);
    free(b);
    b = mem(0x0a, 0xee);
    inquiry(0, 1, 0x00, b, 0x0a, &r);
    CHECK(refused(&r, ANS_SRB_INVALID_REQUEST, 0x24) && all_are(b, 0x0a, 0));
    free(b);
    inquiry(0, 1, 0x00, NULL, 0, &r);
    CHECK(refused(&r, ANS_SRB_INVALID_REQUEST, 0x24));

    /* VPD 80h: serial number, '_', the NSID in hex, '.' (30 characters) */
    for (uint32_t l = 0; l < NLUNS; l++) {
        snprintf(text, sizeof(text), "%s_%08X.", g_serial, (unsigned)(l + 1));
        check_vpd80(l, text);
    }
    /* VPD 83h: VID, model, NSID, serial number (68 bytes) */
    for (uint32_t l = 0; l < NLUNS; l++) {
        uint8_t d[0x44];
        memcpy(d, "106B", 4);
        memcpy(d + 4, g_info.model, 40);
        snprintf(text, sizeof(text), "%04X", (unsigned)(l + 1));
        memcpy(d + 44, text, 4);
        memcpy(d + 48, g_serial, 20);
        check_vpd83(l, d, sizeof(d));
    }
    /* with an EUI64: 20 characters, "eui." and 16 hex digits */
    memcpy(g_ns[0].eui64, eui, sizeof(eui));
    check_vpd80(0, "0011_2233_4455_6677.");
    check_vpd83(0, (const uint8_t *)"eui.0011223344556677", 20);
    /* with an NGUID too, which wins: 40 characters, "eui." and 32 hex digits */
    for (uint32_t i = 0; i < 16; i++)
        g_ns[0].nguid[i] = (uint8_t)(i + 1);
    check_vpd80(0, "0102_0304_0506_0708_090A_0B0C_0D0E_0F10.");
    check_vpd83(0, (const uint8_t *)"eui.0102030405060708090A0B0C0D0E0F10", 36);
    fixture();

    /* VPD B0h, block limits: 64 bytes needed, the transfer length not written */
    memset(want, 0, sizeof(want));
    want[1] = 0xb0;
    want[3] = 0x3c;
    bset32(want + 8, MAX_XFER / 4096);  /* MAXIMUM TRANSFER LENGTH */
    bset32(want + 20, 0x01000000);       /* MAXIMUM UNMAP LBA COUNT: 64 GiB of blocks */
    bset32(want + 24, ANS_MAX_RANGES);   /* MAXIMUM UNMAP BLOCK DESCRIPTOR COUNT */
    b = mem(0x40, 0xee);
    inquiry(0, 1, 0xb0, b, 0x40, &r);
    CHECK(good_nolen(&r) && memcmp(b, want, 0x40) == 0);
    free(b);
    b = mem(255, 0xee);
    inquiry(1, 1, 0xb0, b, 255, &r);
    CHECK(good_nolen(&r) && memcmp(b, want, 0x40) == 0 && all_are(b + 0x40, 255 - 0x40, 0));
    free(b);
    b = mem(0x3f, 0xee);
    inquiry(0, 1, 0xb0, b, 0x3f, &r);
    CHECK(refused(&r, ANS_SRB_INVALID_REQUEST, 0x24));
    free(b);
    /* the optimal sizes with NSFEAT OPTPERF */
    g_ns[0].nsfeat = 0x10;
    g_ns[0].npwg = 7;
    g_ns[0].nows = 31;
    g_ns[0].npdg = 15;
    g_ns[0].npda = 7;
    b = mem(0x40, 0xee);
    inquiry(0, 1, 0xb0, b, 0x40, &r);
    CHECK(good_nolen(&r) && b[6] == 0 && b[7] == 8 && bget32(b + 12) == 32 &&
          bget32(b + 28) == 16 && bget32(b + 32) == 0x80000008u && bget32(b + 8) == 63);
    free(b);
    /* without deallocate no unmap fields at all */
    g_info.oncs = 0;
    b = mem(0x40, 0xee);
    inquiry(0, 1, 0xb0, b, 0x40, &r);
    CHECK(good_nolen(&r) && all_are(b + 20, 16, 0) && bget32(b + 12) == 32);
    free(b);
    fixture();
    /*
     * The limits of identify CNS 06h (RE-C 1.4): DMRL, and DMSL clamped to 32 bits. DMRL
     * alone says that the controller deallocates (0x8978).
     */
    g_info.dmrl = 16;
    g_info.dmsl = 0x00123456;
    b = mem(0x40, 0xee);
    inquiry(0, 1, 0xb0, b, 0x40, &r);
    CHECK(good_nolen(&r) && bget32(b + 20) == 0x00123456 && bget32(b + 24) == 16);
    g_info.dmsl = 0xffffffffull;
    inquiry(0, 1, 0xb0, b, 0x40, &r);
    CHECK(bget32(b + 20) == 0xffffffffu);
    g_info.dmsl = 0x100000001ull;
    inquiry(0, 1, 0xb0, b, 0x40, &r);
    CHECK(bget32(b + 20) == 0xffffffffu);
    g_info.dmsl = 0;
    inquiry(0, 1, 0xb0, b, 0x40, &r);
    CHECK(bget32(b + 20) == 0x01000000 && bget32(b + 24) == 16);
    g_info.oncs = 0;
    inquiry(0, 1, 0xb0, b, 0x40, &r);
    CHECK(bget32(b + 20) == 0x01000000 && bget32(b + 24) == 16);
    g_info.dmrl = 0;
    g_info.dmsl = 0x00123456;
    inquiry(0, 1, 0xb0, b, 0x40, &r);
    CHECK(good_nolen(&r) && all_are(b + 20, 16, 0));
    g_info.oncs = 4;
    inquiry(0, 1, 0xb0, b, 0x40, &r);
    CHECK(bget32(b + 20) == 0x00123456 && bget32(b + 24) == 256);
    free(b);
    fixture();
    /* MDTS capped at 2 MiB; 512-byte blocks */
    g_info.mdts_bytes = 0;
    g_ctrl.max_transfer = 4u << 20;
    g_ns[2].block_size = 512;
    b = mem(0x40, 0xee);
    inquiry(0, 1, 0xb0, b, 0x40, &r);
    CHECK(good_nolen(&r) && bget32(b + 8) == 512);
    inquiry(2, 1, 0xb0, b, 0x40, &r);
    CHECK(good_nolen(&r) && bget32(b + 8) == 4096 && bget32(b + 20) == 0x08000000u);
    free(b);
    fixture();

    /* VPD B1h: 8 bytes needed, rotation rate 1 (not rotating), the transfer length kept */
    b = mem(8, 0xee);
    inquiry(0, 1, 0xb1, b, 8, &r);
    CHECK(good_nolen(&r) && memcmp(b, b1, 8) == 0);
    free(b);
    b = mem(64, 0xee);
    inquiry(0, 1, 0xb1, b, 64, &r);
    CHECK(good_nolen(&r) && memcmp(b, b1, 8) == 0 && all_are(b + 8, 56, 0));
    free(b);
    b = mem(7, 0xee);
    inquiry(0, 1, 0xb1, b, 7, &r);
    CHECK(refused(&r, ANS_SRB_INVALID_REQUEST, 0x24));
    free(b);

    /* VPD B2h: LBPU with deallocate, provisioning type 2 with NSFEAT bit 0, else 1 or 0 */
    b = mem(8, 0xee);
    inquiry(0, 1, 0xb2, b, 8, &r);
    CHECK(good_len(&r, 8) && b[0] == 0 && b[1] == 0xb2 && b[2] == 0 && b[3] == 4 && b[4] == 0 &&
          b[5] == 0x80 && b[6] == 1 && b[7] == 0);
    g_ns[0].nsfeat = 1;
    inquiry(0, 1, 0xb2, b, 8, &r);
    CHECK(good_len(&r, 8) && b[5] == 0x80 && b[6] == 2);
    g_info.oncs = 0;
    inquiry(0, 1, 0xb2, b, 8, &r);
    CHECK(good_len(&r, 8) && b[5] == 0 && b[6] == 2);
    g_ns[0].nsfeat = 0;
    inquiry(0, 1, 0xb2, b, 8, &r);
    CHECK(good_len(&r, 8) && b[5] == 0 && b[6] == 0);
    g_info.dmrl = 1;
    inquiry(0, 1, 0xb2, b, 8, &r);
    CHECK(good_len(&r, 8) && b[5] == 0x80 && b[6] == 1);
    free(b);
    fixture();
    b = mem(7, 0xee);
    inquiry(0, 1, 0xb2, b, 7, &r);
    CHECK(refused(&r, ANS_SRB_INVALID_REQUEST, 0x24));
    free(b);

    /* any other page */
    for (size_t i = 0; i < sizeof(unknown); i++) {
        b = mem(255, 0xee);
        inquiry(0, 1, unknown[i], b, 255, &r);
        CHECK(refused(&r, ANS_SRB_INVALID_REQUEST, 0x24) && all_are(b, 255, 0));
        free(b);
    }
}

/* ------------------------------------------------------------------------------- */
/* READ CAPACITY (stornvme ScsiReadCapacityRequest 0x9488)                            */

static void capacity(uint32_t l, bool sixteen, uint8_t *b, uint32_t len,
                     struct ans_scsi_reply *r)
{
    uint8_t cdb[16];

    memset(cdb, 0, sizeof(cdb));
    if (sixteen) {
        cdb[0] = 0x9e;
        cdb[1] = 0x10;
        lun(l, cdb, 16, D_IN, b, len, r);
    } else {
        cdb[0] = 0x25;
        lun(l, cdb, 10, D_IN, b, len, r);
    }
}

/* READ CAPACITY(16) of LUN 0: the exponent byte. */
static uint32_t exponent(void)
{
    struct ans_scsi_reply r;
    uint8_t *b = mem(32, 0xee);
    uint32_t e;

    capacity(0, true, b, 32, &r);
    e = good_len(&r, 32) ? (uint32_t)b[13] : 0xffu;
    free(b);
    return e;
}

static void test_scsi_capacity(void)
{
    struct ans_scsi_reply r;
    uint8_t cdb[16];
    uint8_t *b;

    fixture();
    for (uint32_t l = 0; l < NLUNS; l++) {
        uint64_t last = g_blocks[l] - 1;

        b = mem(8, 0xee);
        capacity(l, false, b, 8, &r);
        CHECK(good_len(&r, 8) && bget32(b) == (uint32_t)last && bget32(b + 4) == 4096);
        free(b);
        b = mem(32, 0xee);
        capacity(l, true, b, 32, &r);
        CHECK(good_len(&r, 32) && bget64(b) == last && bget32(b + 8) == 4096 &&
              all_are(b + 12, 20, 0));
        free(b);
    }
    CHECK(g_blocks[0] - 1 == 0x0747ae14u);
    /* the (16) answer's length follows the buffer: 32, 16 or 12 bytes */
    b = mem(64, 0xee);
    capacity(0, true, b, 64, &r);
    CHECK(good_len(&r, 32));
    free(b);
    b = mem(31, 0xee);
    capacity(0, true, b, 31, &r);
    CHECK(good_len(&r, 16) && bget64(b) == g_blocks[0] - 1);
    free(b);
    b = mem(16, 0xee);
    capacity(0, true, b, 16, &r);
    CHECK(good_len(&r, 16) && all_are(b + 12, 4, 0));
    free(b);
    b = mem(12, 0xee);
    capacity(0, true, b, 12, &r);
    CHECK(good_len(&r, 12) && bget32(b + 8) == 4096);
    free(b);
    /* too small, or none */
    b = mem(11, 0xee);
    capacity(0, true, b, 11, &r);
    CHECK(refused(&r, ANS_SRB_INVALID_REQUEST, 0x24));
    free(b);
    b = mem(7, 0xee);
    capacity(0, false, b, 7, &r);
    CHECK(refused(&r, ANS_SRB_INVALID_REQUEST, 0x24));
    free(b);
    capacity(0, false, NULL, 8, &r);
    CHECK(refused(&r, ANS_SRB_INVALID_REQUEST, 0x24));
    /* any 16-byte CDB needs 12 bytes, also READ CAPACITY(10) */
    memset(cdb, 0, sizeof(cdb));
    cdb[0] = 0x25;
    b = mem(8, 0xee);
    lun(0, cdb, 16, D_IN, b, 8, &r);
    CHECK(refused(&r, ANS_SRB_INVALID_REQUEST, 0x24));
    free(b);
    b = mem(12, 0xee);
    lun(0, cdb, 16, D_IN, b, 12, &r);
    CHECK(good_len(&r, 8) && bget32(b) == 0x0747ae14u);
    free(b);
    /* 9Eh with another service action; 9Eh in a CDB that is not 16 bytes gets (10) */
    cdb[0] = 0x9e;
    cdb[1] = 0x11;
    b = mem(32, 0xee);
    lun(0, cdb, 16, D_IN, b, 32, &r);
    CHECK(refused(&r, ANS_SRB_INVALID_REQUEST, 0x20));
    cdb[1] = 0x10;
    lun(0, cdb, 12, D_IN, b, 32, &r);
    CHECK(good_len(&r, 8) && bget32(b) == 0x0747ae14u);
    /* the allocation length, PMI and LBA are not read */
    memset(cdb, 0xff, sizeof(cdb));
    cdb[0] = 0x9e;
    cdb[1] = 0x10;
    lun(0, cdb, 16, D_IN, b, 32, &r);
    CHECK(good_len(&r, 32) && bget64(b) == g_blocks[0] - 1);
    free(b);

    /* more than 32 bits of blocks */
    b = mem(32, 0xee);
    g_ns[0].blocks = 0x100000001ull;
    capacity(0, false, b, 8, &r);
    CHECK(good_len(&r, 8) && bget32(b) == 0xffffffffu);
    capacity(0, true, b, 32, &r);
    CHECK(good_len(&r, 32) && bget64(b) == 0x100000000ull);
    g_ns[0].blocks = 0x100000000ull;
    capacity(0, false, b, 8, &r);
    CHECK(good_len(&r, 8) && bget32(b) == 0xffffffffu);
    g_ns[0].blocks = 0xffffffffull;
    capacity(0, false, b, 8, &r);
    CHECK(good_len(&r, 8) && bget32(b) == 0xfffffffeu);
    fixture();

    /* logical blocks per physical block */
    CHECK(exponent() == 0);
    g_ns[0].block_size = 512;
    CHECK(exponent() == 3);
    g_ns[0].nsfeat = 0x10; /* OPTPERF: from the preferred write granularity */
    g_ns[0].npwg = 0;
    CHECK(exponent() == 0);
    g_ns[0].block_size = 4096;
    g_ns[0].npwg = 7;
    CHECK(exponent() == 3);
    g_ns[0].npwg = 2; /* 12 KiB rounded up to 16 KiB */
    CHECK(exponent() == 2);
    fixture();
    /* LBPME with NSFEAT bit 0; LBPRZ never */
    g_ns[0].nsfeat = 1;
    capacity(0, true, b, 32, &r);
    CHECK(good_len(&r, 32) && b[14] == 0x80);
    fixture();
    /* a namespace with metadata or protection: last LBA 0, the block size still given */
    g_ns[0].metadata = 8;
    g_ns[0].usable = false;
    capacity(0, true, b, 32, &r);
    CHECK(good_len(&r, 32) && bget64(b) == 0 && bget32(b + 8) == 4096);
    capacity(0, false, b, 8, &r);
    CHECK(good_len(&r, 8) && bget32(b) == 0 && bget32(b + 4) == 4096);
    fixture();
    free(b);
}

/* ------------------------------------------------------------------------------- */
/* REPORT LUNS (stornvme ScsiReportLunsCommand 0x22cb8)                               */

static void report_luns(const struct ans_ns *ns, uint32_t nsid, uint8_t *b, uint32_t len,
                        struct ans_scsi_reply *r)
{
    uint8_t cdb[12] = {0xa0, 0, 0, 0, 0, 0, 0, 0, 0x10, 0, 0, 0};

    scsi(ns, nsid, cdb, 12, D_IN, b, len, r);
}

static void test_scsi_report_luns(void)
{
    uint8_t want[32] = {0, 0, 0, 0x18, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                        0, 1, 0, 0,    0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0};
    static const uint8_t gap_luns[2] = {0, 2};
    struct ans_scsi_reply r;
    uint8_t *b;

    fixture();
    /* the transfer length is never written, bytes 4-7 neither (RE-C 1.6) */
    memset(want + 4, 0xee, 4);
    b = mem(32, 0xee);
    report_luns(&g_ns[0], 1, b, 32, &r);
    CHECK(good_nolen(&r) && memcmp(b, want, 32) == 0);
    free(b);
    b = mem(64, 0xee);
    report_luns(&g_ns[2], 3, b, 64, &r);
    CHECK(good_nolen(&r) && memcmp(b, want, 32) == 0 && all_are(b + 32, 32, 0xee));
    free(b);
    /* a LUN without a namespace answers it too */
    b = mem(32, 0xee);
    report_luns(NULL, 4, b, 32, &r);
    CHECK(good_nolen(&r) && memcmp(b, want, 32) == 0);
    free(b);
    /* too small: DATA_OVERRUN with the list length only, for Storport to ask again */
    b = mem(31, 0xee);
    report_luns(&g_ns[0], 1, b, 31, &r);
    CHECK(plain(&r, ANS_SRB_DATA_OVERRUN) && memcmp(b, want, 4) == 0 && all_are(b + 4, 27, 0xee));
    free(b);
    b = mem(4, 0xee);
    report_luns(&g_ns[0], 1, b, 4, &r);
    CHECK(plain(&r, ANS_SRB_DATA_OVERRUN) && memcmp(b, want, 4) == 0);
    free(b);
    b = mem(3, 0xee); /* no room for it */
    report_luns(&g_ns[0], 1, b, 3, &r);
    CHECK(plain(&r, ANS_SRB_DATA_OVERRUN) && all_are(b, 3, 0xee));
    free(b);
    report_luns(&g_ns[0], 1, NULL, 0, &r);
    CHECK(plain(&r, ANS_SRB_DATA_OVERRUN));

    /* the unit of LUN 1 was removed: its place is left alone, the list is as long (0x1e460) */
    g_state.hidden[0] = 1u << 1;
    b = mem(32, 0xee);
    report_luns(&g_ns[0], 1, b, 32, &r);
    CHECK(good_nolen(&r) && memcmp(b, want, 16) == 0 && all_are(b + 16, 8, 0xee) &&
          memcmp(b + 24, want + 24, 8) == 0);
    free(b);
    g_state.hidden[0] = 0;

    /* stornvme lists 8 bytes per NSID up to the last one, an entry where its namespace is */
    g_ctrl.nluns = 2;
    g_ctrl.luns = gap_luns;
    b = mem(64, 0);
    report_luns(&g_ns[0], 1, b, 64, &r);
    CHECK(good(&r));
    DIFF(bget32(b) == 24 && b[8 + 16 + 1] == 2,
         "REPORT LUNS with namespace 2 missing: stornvme's list is 24 bytes, LUN 2 in the "
         "third entry (0x22cb8); the code packs 16");
    free(b);
    /* the place of the one that is missing is not written */
    b = mem(32, 0xee);
    report_luns(&g_ns[0], 1, b, 32, &r);
    CHECK(good_nolen(&r) && bget32(b) == 24 && all_are(b + 4, 4, 0xee) && all_are(b + 8, 8, 0) &&
          all_are(b + 16, 8, 0xee) && b[24] == 0 && b[25] == 2 && all_are(b + 26, 6, 0));
    report_luns(&g_ns[0], 1, b, 31, &r);
    CHECK(plain(&r, ANS_SRB_DATA_OVERRUN));
    free(b);
    fixture();
}

/* ------------------------------------------------------------------------------- */
/* READ, WRITE (stornvme 0x97a0, BuildReadWriteCommand 0x8030)                        */

/* Writes the CDB; returns its length. */
static uint32_t rw_cdb(uint8_t *cdb, uint8_t op, uint64_t lba, uint32_t count, bool fua)
{
    memset(cdb, 0, 16);
    cdb[0] = op;
    switch (op) {
        case 0x08:
        case 0x0a:
            cdb[1] = (uint8_t)((lba >> 16) & 0x1f);
            cdb[2] = (uint8_t)(lba >> 8);
            cdb[3] = (uint8_t)lba;
            cdb[4] = (uint8_t)count;
            return 6;
        case 0x28:
        case 0x2a:
            cdb[1] = (uint8_t)(fua ? 0x08 : 0);
            bset32(cdb + 2, (uint32_t)lba);
            bset16(cdb + 7, count);
            return 10;
        case 0xa8:
        case 0xaa:
            cdb[1] = (uint8_t)(fua ? 0x08 : 0);
            bset32(cdb + 2, (uint32_t)lba);
            bset32(cdb + 6, count);
            return 12;
        default:
            cdb[1] = (uint8_t)(fua ? 0x08 : 0);
            bset64(cdb + 2, lba);
            bset32(cdb + 10, count);
            return 16;
    }
}

static bool is_rw(const struct ans_scsi_reply *r, enum ans_scsi_action action, uint64_t lba,
                  uint32_t blocks, bool fua)
{
    return r->action == action && r->lba == lba && r->blocks == blocks && r->fua == fua;
}

static void test_scsi_read_write(void)
{
    static const uint8_t ops[4] = {0x28, 0x2a, 0x88, 0x8a};
    static const uint8_t other[4] = {0x08, 0x0a, 0xa8, 0xaa};
    struct ans_scsi_reply r;
    uint8_t cdb[16];
    uint32_t n;

    fixture();
    for (uint32_t k = 0; k < 4; k++) {
        uint8_t op = ops[k];
        bool write = op == 0x2a || op == 0x8a;
        uint32_t dir = write ? D_OUT : D_IN;
        enum ans_scsi_action act = write ? ANS_SCSI_WRITE : ANS_SCSI_READ;

        for (uint32_t l = 0; l < NLUNS; l++) {
            uint64_t end = g_blocks[l];

            n = rw_cdb(cdb, op, 16, 2, false);
            lun(l, cdb, n, dir, NULL, 8192, &r);
            CHECK(is_rw(&r, act, 16, 2, false));
            /* FUA (byte 1 bit 3) for reads and writes */
            n = rw_cdb(cdb, op, 16, 2, true);
            lun(l, cdb, n, dir, NULL, 8192, &r);
            CHECK(is_rw(&r, act, 16, 2, true));
            /* the block count is the transfer length's, not the CDB's */
            n = rw_cdb(cdb, op, 16, 5, false);
            lun(l, cdb, n, dir, NULL, 8192, &r);
            CHECK(is_rw(&r, act, 16, 2, false));
            n = rw_cdb(cdb, op, 16, 0, false);
            lun(l, cdb, n, dir, NULL, 4096, &r);
            CHECK(is_rw(&r, act, 16, 1, false));
            /*
             * the last two blocks; past the end is sent too, as stornvme sends it: the
             * controller answers 80h, which scsi_nvme_error maps to 5/21h (user's decision)
             */
            n = rw_cdb(cdb, op, end - 2, 2, false);
            lun(l, cdb, n, dir, NULL, 8192, &r);
            CHECK(is_rw(&r, act, end - 2, 2, false));
            n = rw_cdb(cdb, op, end - 1, 2, false);
            lun(l, cdb, n, dir, NULL, 8192, &r);
            CHECK(is_rw(&r, act, end - 1, 2, false));
            n = rw_cdb(cdb, op, end, 1, false);
            lun(l, cdb, n, dir, NULL, 4096, &r);
            CHECK(is_rw(&r, act, end, 1, false));
            /* the transfer length: none, or not whole blocks */
            n = rw_cdb(cdb, op, 0, 1, false);
            lun(l, cdb, n, dir, NULL, 0, &r);
            CHECK(refused(&r, ANS_SRB_INVALID_REQUEST, 0x24));
            lun(l, cdb, n, dir, NULL, 4095, &r);
            CHECK(refused(&r, ANS_SRB_INVALID_REQUEST, 0x24));
            lun(l, cdb, n, dir, NULL, 512, &r);
            CHECK(refused(&r, ANS_SRB_INVALID_REQUEST, 0x24));
            /* no direction at all */
            lun(l, cdb, n, 0, NULL, 4096, &r);
            CHECK(refused(&r, ANS_SRB_INVALID_REQUEST, 0x24));
        }
        n = rw_cdb(cdb, op, 0xffffffffffffffffull, 1, false);
        lun(0, cdb, n, dir, NULL, 4096, &r);
        CHECK(is_rw(&r, act, (op == 0x88 || op == 0x8a) ? 0xffffffffffffffffull : 0xffffffffull,
                    1, false));
        n = rw_cdb(cdb, op, 0xffffffffu, 1, false);
        lun(0, cdb, n, dir, NULL, 4096, &r);
        CHECK(is_rw(&r, act, 0xffffffffull, 1, false));
    }
    /* the high bytes of READ(16)'s LBA */
    n = rw_cdb(cdb, 0x88, 0x100000010ull, 1, false);
    lun(0, cdb, n, D_IN, NULL, 4096, &r);
    CHECK(is_rw(&r, ANS_SCSI_READ, 0x100000010ull, 1, false));
    /* the CDB's length, not the opcode, says how wide the LBA is (RE-C 1.1, 1.5) */
    rw_cdb(cdb, 0x88, 0x1122334455667788ull, 1, false);
    lun(0, cdb, 10, D_IN, NULL, 4096, &r);
    CHECK(is_rw(&r, ANS_SCSI_READ, 0x11223344, 1, false));
    lun(0, cdb, 12, D_IN, NULL, 4096, &r);
    CHECK(is_rw(&r, ANS_SCSI_READ, 0x11223344, 1, false));
    cdb[0] = 0x28;
    lun(0, cdb, 16, D_IN, NULL, 4096, &r);
    CHECK(is_rw(&r, ANS_SCSI_READ, 0x1122334455667788ull, 1, false));
    cdb[0] = 0x2a;
    lun(0, cdb, 16, D_OUT, NULL, 4096, &r);
    CHECK(is_rw(&r, ANS_SCSI_WRITE, 0x1122334455667788ull, 1, false));
    cdb[0] = 0x8a;
    lun(0, cdb, 10, D_OUT, NULL, 4096, &r);
    CHECK(is_rw(&r, ANS_SCSI_WRITE, 0x11223344, 1, false));
    /* 512-byte blocks */
    g_ns[2].block_size = 512;
    n = rw_cdb(cdb, 0x28, 7, 1, false);
    lun(2, cdb, n, D_IN, NULL, 512, &r);
    CHECK(is_rw(&r, ANS_SCSI_READ, 7, 1, false));
    lun(2, cdb, n, D_IN, NULL, 4096, &r);
    CHECK(is_rw(&r, ANS_SCSI_READ, 7, 8, false));
    fixture();

    /* READ/WRITE(6) and (12) are not taken (stornvme ScsiToNVMe 0xa870) */
    for (uint32_t k = 0; k < 4; k++) {
        bool write = other[k] == 0x0a || other[k] == 0xaa;
        n = rw_cdb(cdb, other[k], 1, 1, false);
        lun(0, cdb, n, write ? D_OUT : D_IN, NULL, 4096, &r);
        CHECK(refused(&r, ANS_SRB_INVALID_REQUEST, 0x20));
    }

    /*
     * stornvme checks only that a direction is given (SrbFlags & C0h), not which (0x97a0);
     * the user decided the driver does the same (findings/0092)
     */
    n = rw_cdb(cdb, 0x28, 16, 1, false);
    lun(0, cdb, n, D_OUT, NULL, 4096, &r);
    CHECK(is_rw(&r, ANS_SCSI_READ, 16, 1, false));
    lun(0, cdb, n, D_IN | D_OUT, NULL, 4096, &r);
    CHECK(is_rw(&r, ANS_SCSI_READ, 16, 1, false));
    n = rw_cdb(cdb, 0x2a, 16, 1, false);
    lun(0, cdb, n, D_IN, NULL, 4096, &r);
    CHECK(is_rw(&r, ANS_SCSI_WRITE, 16, 1, false));
    lun(0, cdb, n, D_IN | D_OUT, NULL, 4096, &r);
    CHECK(is_rw(&r, ANS_SCSI_WRITE, 16, 1, false));
}

/* ------------------------------------------------------------------------------- */
/* UNMAP (stornvme ScsiUnmapRequest 0xaee0)                                           */

static uint8_t *unmap_params(uint32_t n, const uint64_t *lba, const uint32_t *count,
                             uint32_t *len)
{
    uint32_t size = 8 + 16 * n;
    uint8_t *b = mem(size, 0);

    bset16(b, size - 2);
    bset16(b + 2, 16 * n);
    for (uint32_t i = 0; i < n; i++) {
        bset64(b + 8 + 16 * i, lba[i]);
        bset32(b + 16 + 16 * i, count[i]);
    }
    *len = size;
    return b;
}

static void unmap(uint32_t l, uint8_t anchor, uint8_t *b, uint32_t len, struct ans_range *ranges,
                  uint32_t max, struct ans_scsi_reply *r)
{
    uint8_t cdb[10] = {0x42, 0, 0, 0, 0, 0, 0, 0, 0, 0};

    cdb[1] = anchor;
    bset16(cdb + 7, len);
    memset(r, 0xa5, sizeof(*r));
    ans_scsi_execute(&g_ctrl, &g_ns[l], l + 1, cdb, 10, D_OUT, b, len, ranges, max, r);
}

static void test_scsi_unmap(void)
{
    static const uint64_t lba3[3] = {100, 5, 0};
    static const uint32_t count3[3] = {8, 0, 1};
    struct ans_scsi_reply r;
    struct ans_range *ranges;
    uint64_t lba[257];
    uint32_t count[257];
    uint32_t len;
    uint8_t *b;

    g_slack = SLACK; /* descriptors are read past the parameters, as stornvme reads them */
    fixture();
    /*
     * As stornvme (sub_14000aee0): every descriptor goes into the caller's array as it is,
     * one of no blocks too (user's decision, findings/0092)
     */
    ranges = malloc(3 * sizeof(*ranges));
    b = unmap_params(3, lba3, count3, &len);
    unmap(0, 0, b, len, ranges, 3, &r);
    CHECK(r.action == ANS_SCSI_UNMAP && r.nranges == 3 && ranges[0].lba == 100 &&
          ranges[0].blocks == 8 && ranges[1].lba == 5 && ranges[1].blocks == 0 &&
          ranges[2].lba == 0 && ranges[2].blocks == 1);
    free(b);
    free(ranges);
    /* only blocks of no length: sent all the same */
    lba[0] = 7;
    count[0] = 0;
    b = unmap_params(1, lba, count, &len);
    unmap(0, 0, b, len, g_ranges, ANS_MAX_RANGES, &r);
    CHECK(r.action == ANS_SCSI_UNMAP && r.nranges == 1 && g_ranges[0].lba == 7 &&
          g_ranges[0].blocks == 0);
    free(b);
    /* no descriptors: sent, the core makes it NR FFh */
    b = mem(0x18, 0); /* the 24 bytes stornvme wants, no descriptor in them */
    unmap(0, 0, b, 0x18, g_ranges, ANS_MAX_RANGES, &r);
    CHECK(r.action == ANS_SCSI_UNMAP && r.nranges == 0);
    free(b);
    /* the last block of namespace 2, and past it: sent, the controller answers (80h) */
    lba[0] = 767;
    count[0] = 1;
    b = unmap_params(1, lba, count, &len);
    unmap(1, 0, b, len, g_ranges, ANS_MAX_RANGES, &r);
    CHECK(r.action == ANS_SCSI_UNMAP && r.nranges == 1 && g_ranges[0].lba == 767);
    free(b);
    count[0] = 2;
    b = unmap_params(1, lba, count, &len);
    unmap(1, 0, b, len, g_ranges, ANS_MAX_RANGES, &r);
    CHECK(r.action == ANS_SCSI_UNMAP && r.nranges == 1 && g_ranges[0].lba == 767 &&
          g_ranges[0].blocks == 2);
    free(b);
    lba[0] = 0x8000000000000000ull;
    count[0] = 0xffffffffu;
    b = unmap_params(1, lba, count, &len);
    unmap(0, 0, b, len, g_ranges, ANS_MAX_RANGES, &r);
    CHECK(r.action == ANS_SCSI_UNMAP && r.nranges == 1 &&
          g_ranges[0].lba == 0x8000000000000000ull && g_ranges[0].blocks == 0xffffffffu);
    free(b);

    /* ANCHOR */
    lba[0] = 1;
    count[0] = 1;
    b = unmap_params(1, lba, count, &len);
    unmap(0, 1, b, len, g_ranges, ANS_MAX_RANGES, &r);
    CHECK(refused(&r, ANS_SRB_INVALID_REQUEST, 0x24));
    /* fewer than 24 bytes of parameters, or none */
    unmap(0, 0, b, 0x17, g_ranges, ANS_MAX_RANGES, &r);
    CHECK(refused(&r, ANS_SRB_BAD_SRB_BLOCK_LENGTH, 0x24));
    unmap(0, 0, NULL, 0, g_ranges, ANS_MAX_RANGES, &r);
    CHECK(refused(&r, ANS_SRB_BAD_SRB_BLOCK_LENGTH, 0x24));
    /* no deallocate (ONCS bit 2) */
    g_info.oncs = 0;
    unmap(0, 0, b, len, g_ranges, ANS_MAX_RANGES, &r);
    CHECK(refused(&r, ANS_SRB_INVALID_REQUEST, 0x24));
    fixture();
    /* a block descriptor data length that is not a multiple of 16 */
    free(b);
    lba[1] = 9;
    count[1] = 3;
    b = unmap_params(2, lba, count, &len);
    bset16(b + 2, 40);
    unmap(0, 0, b, len, g_ranges, ANS_MAX_RANGES, &r);
    CHECK(r.action == ANS_SCSI_UNMAP && r.nranges == 2 && g_ranges[1].lba == 9 &&
          g_ranges[1].blocks == 3);
    /* more descriptors than the parameters hold: read past them, as stornvme reads them */
    bset16(b + 2, 64);
    unmap(0, 0, b, len, g_ranges, ANS_MAX_RANGES, &r);
    CHECK(r.action == ANS_SCSI_UNMAP && r.nranges == 4 && g_ranges[1].lba == 9 &&
          g_ranges[2].lba == 0xcdcdcdcdcdcdcdcdull && g_ranges[2].blocks == 0xcdcdcdcdu &&
          g_ranges[3].lba == 0xcdcdcdcdcdcdcdcdull && g_ranges[3].blocks == 0xcdcdcdcdu);
    /* more than the caller has room for */
    bset16(b + 2, 32);
    ranges = malloc(sizeof(*ranges));
    unmap(0, 0, b, len, ranges, 1, &r);
    CHECK(refused(&r, ANS_SRB_BAD_SRB_BLOCK_LENGTH, 0x24));
    free(ranges);
    free(b);
    /* 256 descriptors at most */
    for (uint32_t i = 0; i < 257; i++) {
        lba[i] = 1000 + 10 * (uint64_t)i;
        count[i] = 1 + i % 8;
    }
    ranges = malloc(256 * sizeof(*ranges));
    b = unmap_params(256, lba, count, &len);
    unmap(0, 0, b, len, ranges, 256, &r);
    CHECK(r.action == ANS_SCSI_UNMAP && r.nranges == 256 && ranges[255].lba == 1000 + 2550 &&
          ranges[255].blocks == 8);
    free(b);
    b = unmap_params(257, lba, count, &len);
    unmap(0, 0, b, len, ranges, 256, &r);
    CHECK(refused(&r, ANS_SRB_BAD_SRB_BLOCK_LENGTH, 0x24));
    free(b);
    /* DMRL of identify CNS 06h instead of 256; it alone says the controller deallocates */
    g_info.dmrl = 3;
    b = unmap_params(3, lba, count, &len);
    unmap(0, 0, b, len, ranges, 256, &r);
    CHECK(r.action == ANS_SCSI_UNMAP && r.nranges == 3);
    g_info.oncs = 0;
    unmap(0, 0, b, len, ranges, 256, &r);
    CHECK(r.action == ANS_SCSI_UNMAP && r.nranges == 3);
    g_info.oncs = 4;
    free(b);
    b = unmap_params(4, lba, count, &len);
    unmap(0, 0, b, len, ranges, 256, &r);
    CHECK(refused(&r, ANS_SRB_BAD_SRB_BLOCK_LENGTH, 0x24));
    g_info.dmrl = 255;
    unmap(0, 0, b, len, ranges, 256, &r);
    CHECK(r.action == ANS_SCSI_UNMAP && r.nranges == 4);
    free(b);
    fixture();
    /* 256 said, one given: all 256 taken, 255 of them from past the parameters */
    b = unmap_params(1, lba, count, &len);
    bset16(b + 2, 256 * 16);
    unmap(0, 0, b, len, ranges, 256, &r);
    CHECK(r.action == ANS_SCSI_UNMAP && r.nranges == 256 && ranges[0].lba == 1000 &&
          ranges[255].lba == 0xcdcdcdcdcdcdcdcdull && ranges[255].blocks == 0xcdcdcdcdu);
    free(b);
    free(ranges);
}

/* ------------------------------------------------------------------------------- */
/* SYNCHRONIZE CACHE and the commands answered at once (stornvme ScsiToNVMe 0xa870)   */

static void test_scsi_simple(void)
{
    static const uint8_t no_ops[3] = {0x00, 0x2f, 0x8f};
    static const uint8_t refused_ops[] = {0x03, 0x04, 0x07, 0x16, 0x17, 0x3c, 0x3e, 0x41,
                                          0x4c, 0x85, 0x89, 0x91, 0x93, 0xa1, 0xa3, 0xaf};
    struct ans_scsi_reply r;
    uint8_t cdb[16];

    fixture();
    memset(cdb, 0, sizeof(cdb));
    cdb[0] = 0x35;
    for (uint32_t l = 0; l < NLUNS; l++) {
        lun(l, cdb, 10, 0, NULL, 0, &r);
        CHECK(r.action == ANS_SCSI_FLUSH);
    }
    g_info.vwc = 0; /* nothing to flush: GOOD at once */
    lun(0, cdb, 10, 0, NULL, 0, &r);
    CHECK(good_nolen(&r));
    fixture();
    for (size_t i = 0; i < sizeof(no_ops); i++) {
        memset(cdb, 0, sizeof(cdb));
        cdb[0] = no_ops[i];
        cdb[4] = 1;
        lun(1, cdb, 16, 0, NULL, 0, &r);
        CHECK(good_nolen(&r));
    }
    /* everything else: INVALID_REQUEST, 5/20h (also SYNCHRONIZE CACHE(16), 91h) */
    for (size_t i = 0; i < sizeof(refused_ops); i++) {
        memset(cdb, 0, sizeof(cdb));
        cdb[0] = refused_ops[i];
        lun(0, cdb, 16, D_IN, NULL, 0, &r);
        CHECK(refused(&r, ANS_SRB_INVALID_REQUEST, 0x20));
    }
}

/* ------------------------------------------------------------------------------- */
/* START STOP UNIT (stornvme 0xa1e0, RE-C 1.3)                                        */

static void start_stop(uint32_t l, uint8_t byte1, uint8_t byte4, struct ans_scsi_reply *r)
{
    uint8_t cdb[6] = {0x1b, 0, 0, 0, 0, 0};

    cdb[1] = byte1;
    cdb[4] = byte4;
    lun(l, cdb, 6, 0, NULL, 0, r);
}

static void test_scsi_start_stop(void)
{
    uint8_t cdb[6] = {0x1b, 0, 0, 0, 0, 0};
    struct ans_scsi_reply r;
    struct ans_completion c;

    fixture();
    g_info.npss = 4;
    /* IMMED, START or STOP: refused, and not counted */
    for (uint32_t i = 0; i < 4; i++) {
        start_stop(i % NLUNS, 0x01, (uint8_t)(i & 1), &r);
        CHECK(refused(&r, ANS_SRB_INVALID_REQUEST, 0x24));
    }
    CHECK(g_state.unit_started && g_state.unit_stops == 0);
    /* START of a started unit: nothing */
    start_stop(0, 0, 1, &r);
    CHECK(good_nolen(&r));
    /* as many STOPs as there are LUNs, whichever they are for: the last power state (NPSS) */
    start_stop(0, 0, 0, &r);
    CHECK(good_nolen(&r));
    start_stop(0, 0, 0, &r);
    CHECK(good_nolen(&r));
    start_stop(1, 0, 1, &r); /* still started: no command, the count stays */
    CHECK(good_nolen(&r) && g_state.unit_started);
    start_stop(2, 0, 0, &r);
    CHECK(admin_is(&r, 0x09, 0, 0x02, 4, 0, false) && !g_state.unit_started);
    c = done_with(0, 0, 0);
    lun_done(2, cdb, 6, NULL, 0, &c, NULL, &r);
    CHECK(good_nolen(&r));
    /* a STOP more than there are LUNs */
    start_stop(0, 0, 0, &r);
    CHECK(admin_is(&r, 0x09, 0, 0x02, 4, 0, false));
    /* the next START: power state 0, and the count begins again */
    start_stop(1, 0, 1, &r);
    CHECK(admin_is(&r, 0x09, 0, 0x02, 0, 0, false) && g_state.unit_started);
    lun_done(1, cdb, 6, NULL, 0, &c, NULL, &r);
    CHECK(good_nolen(&r));
    start_stop(1, 0, 1, &r);
    CHECK(good_nolen(&r));
    start_stop(0, 0, 0, &r);
    CHECK(good_nolen(&r));
    start_stop(0, 0, 0, &r);
    CHECK(good_nolen(&r));
    /* POWER CONDITION, its modifier, NO_FLUSH and LOEJ are not looked at */
    start_stop(0, 0xfe, 0xfe, &r);
    CHECK(admin_is(&r, 0x09, 0, 0x02, 4, 0, false));
    start_stop(0, 0xfe, 0xff, &r);
    CHECK(admin_is(&r, 0x09, 0, 0x02, 0, 0, false));
    fixture();
    /* one LUN: its STOP; with NPSS 0, as the M4 has it, that is power state 0 */
    g_ctrl.nluns = 1;
    start_stop(0, 0, 0, &r);
    CHECK(admin_is(&r, 0x09, 0, 0x02, 0, 0, false));
    /* not run, or failed: what was noted stays */
    lun_done(0, cdb, 6, NULL, 0, NULL, NULL, &r);
    CHECK(bare_error(&r) && !g_state.unit_started);
    start_stop(0, 0, 1, &r);
    c = done_with(0x002, 0, 0);
    lun_done(0, cdb, 6, NULL, 0, &c, NULL, &r);
    CHECK(failed(&r, ANS_SRB_ERROR, 5, 0x24, 0) && g_state.unit_started);
    fixture();
}

/* ------------------------------------------------------------------------------- */
/* PERSISTENT RESERVE IN, OUT (stornvme 0x22920, 0x22a40, RE-C 1.9, 1.10)             */

/* REPORT CAPABILITIES on LUN 0, its Get Features ended with c: 8 bytes that were fill. */
static uint8_t *capabilities(uint8_t fill, const struct ans_completion *c,
                             struct ans_scsi_reply *r)
{
    static const uint8_t cdb[10] = {0x5e, 0x02, 0, 0, 0, 0, 0, 0, 8, 0};
    uint8_t *b = mem(8, fill);

    lun(0, cdb, 10, D_IN, b, 8, r);
    CHECK(admin_is(r, 0x0a, 1, 0x83, 0, 0, false) && all_are(b, 8, fill));
    lun_done(0, cdb, 10, b, 8, c, NULL, r);
    return b;
}

static void test_scsi_reserve_in(void)
{
    /* where the bits of RESCAP go: the byte, the bit; bit 7 nowhere */
    static const uint8_t place[7][2] = {{2, 0x01}, {4, 0x02}, {4, 0x08}, {4, 0x20},
                                        {4, 0x40}, {4, 0x80}, {5, 0x01}};
    static const uint8_t m4[8] = {0x00, 0x08, 0x04, 0x80, 0, 0, 0, 0};
    static const uint8_t m4_ff[8] = {0x00, 0x08, 0x66, 0x8e, 0x15, 0xfe, 0xff, 0xff};
    static const uint8_t all[8] = {0x00, 0x08, 0x05, 0x81, 0xea, 0x01, 0, 0};
    static const uint8_t other[] = {0, 1, 3, 4, 0x1f};
    uint8_t cdb[10] = {0x5e, 0x02, 0, 0, 0, 0, 0, 0, 8, 0};
    struct ans_scsi_reply r;
    struct ans_completion c = done_with(0, 0, 0);
    uint8_t want[8];
    uint8_t *b;

    fixture();
    /* REPORT CAPABILITIES: whatever ONCS and RESCAP say; the buffer is not zeroed first */
    b = capabilities(0, &c, &r);
    CHECK(good_nolen(&r) && !r.plain_success && memcmp(b, m4, 8) == 0);
    free(b);
    b = capabilities(0xff, &c, &r);
    CHECK(good_nolen(&r) && memcmp(b, m4_ff, 8) == 0);
    free(b);
    /* bit 0 of what the feature is, no other of its bits */
    c = done_with(0, 0xfffffffeu, 0xffffffffu);
    b = capabilities(0, &c, &r);
    CHECK(good_nolen(&r) && memcmp(b, m4, 8) == 0);
    free(b);
    /* the LUN's RESCAP */
    c = done_with(0, 1, 0);
    g_ns[0].rescap = 0xff;
    b = capabilities(0, &c, &r);
    CHECK(good_nolen(&r) && memcmp(b, all, 8) == 0);
    free(b);
    c = done_with(0, 0, 0);
    for (uint32_t i = 0; i < 8; i++) {
        g_ns[0].rescap = (uint8_t)(1u << i);
        memcpy(want, m4, 8);
        if (i < 7)
            want[place[i][0]] = (uint8_t)(want[place[i][0]] | place[i][1]);
        b = capabilities(0, &c, &r);
        CHECK(good_nolen(&r) && memcmp(b, want, 8) == 0);
        free(b);
    }
    fixture();
    /* another LUN's; the bits above the service action are not looked at */
    b = mem(64, 0xee);
    cdb[1] = 0xe2;
    g_ns[1].rescap = 1;
    lun(1, cdb, 10, D_IN, b, 64, &r);
    CHECK(admin_is(&r, 0x0a, 2, 0x83, 0, 0, false));
    lun_done(1, cdb, 10, b, 64, &c, NULL, &r);
    CHECK(good_nolen(&r) && b[2] == 0x67 && all_are(b + 6, 58, 0xee));
    fixture();
    /* the Get Features failed: SUCCESS all the same, over the sense its error made */
    cdb[1] = 0x02;
    c = done_with(0x002, 1, 0);
    memset(b, 0, 64);
    lun(0, cdb, 10, D_IN, b, 64, &r);
    lun_done(0, cdb, 10, b, 64, &c, NULL, &r);
    CHECK(r.action == ANS_SCSI_COMPLETE && r.srb_status == ANS_SRB_SUCCESS && r.plain_success &&
          r.status == ANS_SCSI_CHECK_CONDITION && r.sense && r.sense_key == 5 && r.asc == 0x24 &&
          r.ascq == 0 && !r.set_length && sense_image(&r, 18));
    CHECK(b[0] == 0 && b[1] == 8 && b[2] == 4 && b[3] == 0x81);
    c = done_with(0x4083, 0, 0);
    lun(0, cdb, 10, D_IN, b, 64, &r);
    lun_done(0, cdb, 10, b, 64, &c, NULL, &r);
    CHECK(r.srb_status == ANS_SRB_SUCCESS && r.plain_success &&
          r.status == ANS_SCSI_RESERVATION_CONFLICT && r.sense && r.sense_key == 0 && r.asc == 0 &&
          b[3] == 0x80);
    c = done_with(0x01d, 0, 0); /* 18h elsewhere */
    lun(0, cdb, 10, D_IN, b, 64, &r);
    lun_done(0, cdb, 10, b, 64, &c, NULL, &r);
    CHECK(r.srb_status == ANS_SRB_SUCCESS && r.plain_success && r.sense && r.sense_key == 2);
    c = done_with(0x7ff, 0, 0); /* a status that makes no sense data */
    lun(0, cdb, 10, D_IN, b, 64, &r);
    lun_done(0, cdb, 10, b, 64, &c, NULL, &r);
    CHECK(r.srb_status == ANS_SRB_SUCCESS && r.status == ANS_SCSI_GOOD && !r.sense);
    /* not run: 04, nothing written */
    memset(b, 0xee, 64);
    lun(0, cdb, 10, D_IN, b, 64, &r);
    lun_done(0, cdb, 10, b, 64, NULL, NULL, &r);
    CHECK(bare_error(&r) && all_are(b, 64, 0xee));
    /* less room than the allocation length, an allocation length below 8: 06, no sense */
    bset16(cdb + 7, 65);
    lun(0, cdb, 10, D_IN, b, 64, &r);
    CHECK(plain(&r, ANS_SRB_INVALID_REQUEST));
    bset16(cdb + 7, 64);
    lun(0, cdb, 10, D_IN, b, 64, &r);
    CHECK(r.action == ANS_SCSI_ADMIN);
    bset16(cdb + 7, 0x140);
    lun(0, cdb, 10, D_IN, b, 64, &r);
    CHECK(plain(&r, ANS_SRB_INVALID_REQUEST));
    bset16(cdb + 7, 7);
    lun(0, cdb, 10, D_IN, b, 64, &r);
    CHECK(plain(&r, ANS_SRB_INVALID_REQUEST));

    /* the other service actions without reservations (ONCS bit 5): 06, no sense */
    bset16(cdb + 7, 8);
    for (size_t i = 0; i < sizeof(other); i++) {
        cdb[1] = other[i];
        lun(0, cdb, 10, D_IN, b, 64, &r);
        CHECK(plain(&r, ANS_SRB_INVALID_REQUEST));
    }
    /* with ONCS bit 5 and no RESCAP: 0, 1 and 3 the same, the others refused; the
       allocation length is looked at first */
    g_info.oncs = 0x24;
    for (size_t i = 0; i < sizeof(other); i++) {
        cdb[1] = other[i];
        bset16(cdb + 7, 8);
        lun(0, cdb, 10, D_IN, b, 64, &r);
        if (other[i] < 4)
            CHECK(plain(&r, ANS_SRB_INVALID_REQUEST));
        else
            CHECK(refused(&r, ANS_SRB_INVALID_REQUEST, 0x24));
        bset16(cdb + 7, 65);
        lun(0, cdb, 10, D_IN, b, 64, &r);
        CHECK(plain(&r, ANS_SRB_INVALID_REQUEST));
    }
    CHECK(all_are(b, 64, 0xee));
    free(b);
    fixture();
}

/*
 * A SCOPE other than 0 with a service action other than 0, 3, 6 and 7 is left out: there
 * stornvme goes on with an empty command, probably by mistake (RE-C 1.10).
 */
static void test_scsi_reserve_out(void)
{
    static const uint8_t scoped[4] = {0, 3, 6, 7};
    uint8_t cdb[10] = {0x5f, 0, 0, 0, 0, 0, 0, 0, 24, 0};
    struct ans_scsi_reply r;
    uint8_t *b = mem(24, 0);

    fixture();
    /* TYPE is 1, 3 or 5-8; another one with service action 1, 2, 4 or 5: 06, no sense */
    for (uint32_t sa = 0; sa < 0x20; sa++) {
        for (uint32_t type = 0; type < 16; type++) {
            bool known = type == 1 || type == 3 || (type >= 5 && type <= 8);

            cdb[1] = (uint8_t)sa;
            cdb[2] = (uint8_t)type;
            lun(0, cdb, 10, D_OUT, b, 24, &r);
            if (!known && (sa == 1 || sa == 2 || sa == 4 || sa == 5))
                CHECK(plain(&r, ANS_SRB_INVALID_REQUEST));
            else /* no reservations (ONCS bit 5) */
                CHECK(refused(&r, ANS_SRB_INVALID_REQUEST, 0x24));
        }
    }
    for (size_t i = 0; i < sizeof(scoped); i++) {
        cdb[1] = (uint8_t)(0xe0 | scoped[i]);
        cdb[2] = 0xf1;
        lun(0, cdb, 10, D_OUT, b, 24, &r);
        CHECK(refused(&r, ANS_SRB_INVALID_REQUEST, 0x24));
    }
    /* ONCS bit 5 alone or RESCAP alone is not enough; before the data's length (06) */
    cdb[1] = 0;
    cdb[2] = 1;
    g_info.oncs = 0x24;
    lun(0, cdb, 10, D_OUT, b, 24, &r);
    CHECK(refused(&r, ANS_SRB_INVALID_REQUEST, 0x24));
    lun(0, cdb, 10, D_OUT, NULL, 0, &r);
    CHECK(refused(&r, ANS_SRB_INVALID_REQUEST, 0x24));
    g_info.oncs = 4;
    g_ns[0].rescap = 0x7f;
    lun(0, cdb, 10, D_OUT, b, 24, &r);
    CHECK(refused(&r, ANS_SRB_INVALID_REQUEST, 0x24));
    lun(0, cdb, 10, D_OUT, b, 23, &r);
    CHECK(refused(&r, ANS_SRB_INVALID_REQUEST, 0x24));
    free(b);
    fixture();
}

/* ------------------------------------------------------------------------------- */
/* READ BUFFER(16) (stornvme 0xabec, 0x1d368, RE-C 1.11), without telemetry (LPA 0)   */

static void test_scsi_read_buffer(void)
{
    static const uint8_t ids[] = {0x01, 0x0f, 0x10, 0x11, 0xef, 0xf0, 0xff};
    uint8_t cdb[16];
    struct ans_scsi_reply r;
    uint8_t *b = mem(0x200, 0xee);

    fixture();
    memset(cdb, 0, sizeof(cdb));
    cdb[0] = 0x9b;
    /* modes other than 1Ch: 06, no sense */
    for (uint32_t mode = 0; mode < 0x20; mode++) {
        if (mode == 0x1c)
            continue;
        cdb[1] = (uint8_t)(0xe0 | mode);
        lun(0, cdb, 16, D_IN, b, 0x200, &r);
        CHECK(plain(&r, ANS_SRB_INVALID_REQUEST));
        lun(0, cdb, 16, D_IN, NULL, 0, &r);
        CHECK(plain(&r, ANS_SRB_INVALID_REQUEST));
    }
    /* mode 1Ch, buffer 0 (byte 14): its header needs 30h bytes */
    cdb[1] = 0xfc;
    lun(0, cdb, 16, D_IN, b, 0x30, &r);
    CHECK(plain(&r, ANS_SRB_INVALID_REQUEST));
    lun(0, cdb, 16, D_IN, b, 0x200, &r);
    CHECK(plain(&r, ANS_SRB_INVALID_REQUEST));
    lun(0, cdb, 16, D_IN, b, 0x2f, &r);
    CHECK(plain(&r, ANS_SRB_BAD_SRB_BLOCK_LENGTH));
    lun(0, cdb, 16, D_IN, NULL, 0x200, &r);
    CHECK(plain(&r, ANS_SRB_BAD_SRB_BLOCK_LENGTH));
    cdb[2] = 0x10; /* not the buffer's number */
    lun(0, cdb, 16, D_IN, b, 0, &r);
    CHECK(plain(&r, ANS_SRB_BAD_SRB_BLOCK_LENGTH));
    /* the other buffers: 06, whatever the length */
    for (size_t i = 0; i < sizeof(ids); i++) {
        cdb[14] = ids[i];
        lun(0, cdb, 16, D_IN, b, 0x200, &r);
        CHECK(plain(&r, ANS_SRB_INVALID_REQUEST));
        lun(0, cdb, 16, D_IN, b, 0x2f, &r);
        CHECK(plain(&r, ANS_SRB_INVALID_REQUEST));
    }
    CHECK(all_are(b, 0x200, 0xee));
    free(b);
}

/* ------------------------------------------------------------------------------- */
/* MODE SENSE (stornvme ScsiModeSenseRequest 0x9100, completions 0x8c90 and 0x89b0)   */

static void mode_sense_cdb(uint8_t *cdb, bool ten, uint8_t byte2)
{
    memset(cdb, 0, 10);
    cdb[0] = ten ? 0x5a : 0x1a;
    cdb[2] = byte2;
    if (ten)
        cdb[8] = 0xff;
    else
        cdb[4] = 0xff;
}

/* Runs MODE SENSE on LUN l to the end: the health log, then (VWC) the cache feature. */
static void mode_sense_all(uint32_t l, const uint8_t *cdb, uint8_t *b, uint32_t len,
                           uint8_t warning, uint32_t wce, struct ans_scsi_reply *r)
{
    uint8_t *h = health_log(warning, 300);
    struct ans_completion c = done_with(0, 0, 0);

    lun(l, cdb, cdb[0] == 0x5a ? 10u : 6u, D_IN, b, len, r);
    if (r->action == ANS_SCSI_ADMIN)
        lun_done(l, cdb, cdb[0] == 0x5a ? 10u : 6u, b, len, &c, h, r);
    c.result = wce;
    if (r->action == ANS_SCSI_ADMIN)
        lun_done(l, cdb, cdb[0] == 0x5a ? 10u : 6u, b, len, &c, h, r);
    free(h);
}

static void test_scsi_mode_sense(void)
{
    static const uint8_t bad_pages[] = {0x00, 0x01, 0x0a, 0x1c, 0x3e, 0x48, 0x88, 0xc8, 0x7f};
    struct ans_scsi_reply r;
    struct ans_completion c;
    uint8_t cdb[10];
    uint8_t want[28];
    uint8_t *b, *h;

    fixture();
    /* step by step: the health log, then Get Features 06h */
    mode_sense_cdb(cdb, false, 0x08);
    b = mem(255, 0xee);
    h = health_log(0, 300);
    lun(0, cdb, 6, D_IN, b, 255, &r);
    CHECK(admin_is(&r, 0x02, 0xffffffffu, 0x007f0002u, 0, 512, false));
    CHECK(all_are(b, 255, 0xee));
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
    CHECK(good_len(&r, 0x18) && memcmp(b, want, 0x18) == 0 && all_are(b + 0x18, 255 - 0x18, 0));
    free(h);
    /* WCE is DW0 bit 0 */
    mode_sense_all(0, cdb, b, 255, 0, 0xfffffffeu, &r);
    CHECK(good_len(&r, 0x18) && b[6] == 0);
    /* WP from the health log's critical warning bit 3 (read only) */
    mode_sense_all(0, cdb, b, 255, 0x08, 1, &r);
    CHECK(good_len(&r, 0x18) && b[2] == 0x90);
    mode_sense_all(0, cdb, b, 255, 0xf7, 1, &r);
    CHECK(good_len(&r, 0x18) && b[2] == 0x10);
    /* page 3Fh is page 08h */
    mode_sense_cdb(cdb, false, 0x3f);
    mode_sense_all(2, cdb, b, 255, 0, 1, &r);
    CHECK(good_len(&r, 0x18) && memcmp(b, want, 0x18) == 0);
    /* DBD, LLBAA, the subpage and the allocation length are not read */
    mode_sense_cdb(cdb, false, 0x08);
    cdb[1] = 0x18;
    cdb[3] = 0xff;
    cdb[4] = 0;
    mode_sense_all(1, cdb, b, 255, 0, 1, &r);
    CHECK(good_len(&r, 0x18) && memcmp(b, want, 0x18) == 0);
    free(b);
    /* MODE SENSE(10) */
    mode_sense_cdb(cdb, true, 0x08);
    b = mem(255, 0xee);
    mode_sense_all(0, cdb, b, 255, 0, 1, &r);
    memset(want, 0, sizeof(want));
    want[1] = 0x1a;
    want[3] = 0x10;
    want[8] = 0x08;
    want[9] = 0x0a;
    want[10] = 0x04;
    CHECK(good_len(&r, 0x1c) && memcmp(b, want, 0x1c) == 0 && all_are(b + 0x1c, 255 - 0x1c, 0));
    free(b);
    /* the lengths follow the buffer: 20 page bytes when they fit, else 12 */
    {
        static const uint32_t lens6[4][3] = {{16, 0x0f, 16}, {0x17, 0x0f, 16}, {0x18, 0x17, 0x18},
                                             {0x40, 0x17, 0x18}};
        static const uint32_t lens10[4][3] = {{20, 0x12, 20}, {0x1b, 0x12, 20}, {0x1c, 0x1a, 0x1c},
                                              {0x40, 0x1a, 0x1c}};
        for (uint32_t i = 0; i < 4; i++) {
            mode_sense_cdb(cdb, false, 0x08);
            b = mem(lens6[i][0], 0xee);
            mode_sense_all(0, cdb, b, lens6[i][0], 0, 1, &r);
            CHECK(good_len(&r, lens6[i][2]) && (uint32_t)b[0] == lens6[i][1] && b[4] == 8 &&
                  b[6] == 4 && all_are(b + 7, lens6[i][0] - 7, 0));
            free(b);
            mode_sense_cdb(cdb, true, 0x08);
            b = mem(lens10[i][0], 0xee);
            mode_sense_all(0, cdb, b, lens10[i][0], 0, 1, &r);
            CHECK(good_len(&r, lens10[i][2]) && b[0] == 0 && (uint32_t)b[1] == lens10[i][1] &&
                  b[8] == 8 && b[10] == 4 && all_are(b + 11, lens10[i][0] - 11, 0));
            free(b);
        }
    }
    /* refused: PC not 00b (changeable, default, saved), any other page */
    b = mem(255, 0xee);
    for (size_t i = 0; i < sizeof(bad_pages); i++) {
        mode_sense_cdb(cdb, false, bad_pages[i]);
        lun(0, cdb, 6, D_IN, b, 255, &r);
        CHECK(refused(&r, ANS_SRB_INVALID_REQUEST, 0x24));
        mode_sense_cdb(cdb, true, bad_pages[i]);
        lun(0, cdb, 10, D_IN, b, 255, &r);
        CHECK(refused(&r, ANS_SRB_INVALID_REQUEST, 0x24));
    }
    free(b);
    /* no buffer, less than the header, less than the header and 12 */
    mode_sense_cdb(cdb, false, 0x08);
    lun(0, cdb, 6, D_IN, NULL, 255, &r);
    CHECK(refused(&r, ANS_SRB_INVALID_REQUEST, 0x24));
    b = mem(3, 0xee);
    lun(0, cdb, 6, D_IN, b, 3, &r);
    CHECK(refused(&r, ANS_SRB_INVALID_REQUEST, 0x24));
    free(b);
    b = mem(15, 0xee);
    lun(0, cdb, 6, D_IN, b, 15, &r);
    CHECK(refused(&r, ANS_SRB_DATA_OVERRUN, 0x24));
    free(b);
    mode_sense_cdb(cdb, true, 0x08);
    b = mem(7, 0xee);
    lun(0, cdb, 10, D_IN, b, 7, &r);
    CHECK(refused(&r, ANS_SRB_INVALID_REQUEST, 0x24));
    free(b);
    b = mem(19, 0xee);
    lun(0, cdb, 10, D_IN, b, 19, &r);
    CHECK(refused(&r, ANS_SRB_DATA_OVERRUN, 0x24));
    free(b);

    /* no volatile write cache: no second command, WCE 0 */
    g_info.vwc = 0;
    mode_sense_cdb(cdb, false, 0x08);
    b = mem(255, 0xee);
    h = health_log(0, 300);
    lun(0, cdb, 6, D_IN, b, 255, &r);
    c = done_with(0, 0, 0);
    lun_done(0, cdb, 6, b, 255, &c, h, &r);
    CHECK(good_len(&r, 0x18) && b[0] == 0x17 && b[2] == 0x10 && b[4] == 8 && b[6] == 0);
    fixture();

    /* the health log not read: the mapped error, nothing written */
    memset(b, 0xee, 255);
    lun(0, cdb, 6, D_IN, b, 255, &r);
    lun_done(0, cdb, 6, b, 255, NULL, h, &r);
    CHECK(bare_error(&r) && all_are(b, 255, 0xee));
    lun(0, cdb, 6, D_IN, b, 255, &r);
    c = done_with(0x004, 0, 0);
    lun_done(0, cdb, 6, b, 255, &c, h, &r);
    CHECK(failed(&r, ANS_SRB_ERROR, 3, 0, 0) && all_are(b, 255, 0xee));
    /* the cache feature not read: the mapped error, the data already written */
    lun(0, cdb, 6, D_IN, b, 255, &r);
    c = done_with(0, 0, 0);
    lun_done(0, cdb, 6, b, 255, &c, h, &r);
    lun_done(0, cdb, 6, b, 255, NULL, h, &r);
    CHECK(bare_error(&r) && b[0] == 0x17 && b[4] == 0x08);
    lun(0, cdb, 6, D_IN, b, 255, &r);
    lun_done(0, cdb, 6, b, 255, &c, h, &r);
    c = done_with(0x002, 0, 0);
    lun_done(0, cdb, 6, b, 255, &c, h, &r);
    CHECK(failed(&r, ANS_SRB_ERROR, 5, 0x24, 0) && b[0] == 0x17 && b[4] == 0x08);
    free(h);
    free(b);
}

/* ------------------------------------------------------------------------------- */
/* MODE SELECT (stornvme ScsiModeSelectRequest 0x22798)                               */

static uint8_t *select_params(bool ten, uint32_t bdl, uint8_t code, uint8_t page_len,
                              uint8_t flags, uint32_t page_room, uint32_t *len)
{
    uint32_t head = ten ? 8u : 4u, size = head + bdl + page_room;
    uint8_t *b = mem(size, 0);

    if (ten)
        bset16(b + 6, bdl);
    else
        b[3] = (uint8_t)bdl;
    if (page_room >= 3) {
        b[head + bdl] = code;
        b[head + bdl + 1] = page_len;
        b[head + bdl + 2] = flags;
    }
    *len = size;
    return b;
}

static void select_cdb(uint8_t *cdb, bool ten, uint8_t byte1, uint32_t len)
{
    memset(cdb, 0, 10);
    cdb[0] = ten ? 0x55 : 0x15;
    cdb[1] = byte1;
    if (ten)
        bset16(cdb + 7, len);
    else
        cdb[4] = (uint8_t)len;
}

static void test_scsi_mode_select(void)
{
    struct ans_scsi_reply r;
    struct ans_completion c;
    uint8_t cdb[10];
    uint32_t len;
    uint8_t *b;

    fixture();
    /* the caching page's WCE goes to Set Features 06h, the rest is not looked at */
    b = select_params(false, 0, 0x08, 0x0a, 0x04, 12, &len);
    select_cdb(cdb, false, 0x10, len);
    CHECK(!g_state.wce_set);
    lun(0, cdb, 6, D_OUT, b, len, &r);
    CHECK(admin_is(&r, 0x09, 0, 0x06, 1, 0, false));
    /* remembered when the command is built (0x22884, RE-C 1.6) */
    CHECK(g_state.wce_set && g_state.wce_on);
    c = done_with(0, 0, 0);
    lun_done(0, cdb, 6, b, len, &c, NULL, &r);
    CHECK(good_nolen(&r));
    /* SV (CDW10 bit 31) as stornvme sets it: when the controller said it can be saved */
    g_info.wc_saveable = true;
    lun(0, cdb, 6, D_OUT, b, len, &r);
    CHECK(admin_is(&r, 0x09, 0, 0x80000006u, 1, 0, false));
    g_info.wc_saveable = false;
    b[6] = 0xfb;
    lun(0, cdb, 6, D_OUT, b, len, &r);
    CHECK(admin_is(&r, 0x09, 0, 0x06, 0, 0, false));
    b[6] = 0x05;
    cdb[1] = 0x11; /* SP is not looked at */
    lun(2, cdb, 6, D_OUT, b, len, &r);
    CHECK(admin_is(&r, 0x09, 0, 0x06, 1, 0, false));
    /* PS and SPF in the page code byte are not looked at */
    b[4] = 0x88;
    lun(0, cdb, 6, D_OUT, b, len, &r);
    CHECK(r.action == ANS_SCSI_ADMIN);
    b[4] = 0x48;
    lun(0, cdb, 6, D_OUT, b, len, &r);
    CHECK(r.action == ANS_SCSI_ADMIN);
    /* PF 0; another page; another page length */
    cdb[1] = 0x00;
    lun(0, cdb, 6, D_OUT, b, len, &r);
    CHECK(refused(&r, ANS_SRB_INVALID_REQUEST, 0x24));
    cdb[1] = 0x10;
    b[4] = 0x0a;
    lun(0, cdb, 6, D_OUT, b, len, &r);
    CHECK(refused(&r, ANS_SRB_INVALID_REQUEST, 0x24));
    b[4] = 0x08;
    b[5] = 0x0b;
    lun(0, cdb, 6, D_OUT, b, len, &r);
    CHECK(refused(&r, ANS_SRB_INVALID_REQUEST, 0x24));
    b[5] = 0x0a;
    /* less than 12 bytes of page, less than the header, no buffer */
    lun(0, cdb, 6, D_OUT, b, len - 1, &r);
    CHECK(refused(&r, ANS_SRB_INVALID_REQUEST, 0x24));
    lun(0, cdb, 6, D_OUT, b, 3, &r);
    CHECK(refused(&r, ANS_SRB_INVALID_REQUEST, 0x24));
    lun(0, cdb, 6, D_OUT, NULL, len, &r);
    CHECK(refused(&r, ANS_SRB_INVALID_REQUEST, 0x24));
    /* no volatile write cache */
    g_info.vwc = 0;
    lun(0, cdb, 6, D_OUT, b, len, &r);
    CHECK(refused(&r, ANS_SRB_INVALID_REQUEST, 0x24));
    /* what is refused is not remembered */
    fixture();
    g_info.vwc = 0;
    lun(0, cdb, 6, D_OUT, b, len, &r);
    g_info.vwc = 1;
    cdb[1] = 0x00;
    lun(0, cdb, 6, D_OUT, b, len, &r);
    cdb[1] = 0x10;
    lun(0, cdb, 6, D_OUT, b, len - 1, &r);
    lun(0, cdb, 6, D_OUT, NULL, len, &r);
    CHECK(!g_state.wce_set);
    /* the Set Features did not run, or failed: remembered all the same; the last one counts */
    lun(0, cdb, 6, D_OUT, b, len, &r);
    lun_done(0, cdb, 6, b, len, NULL, NULL, &r);
    CHECK(bare_error(&r) && g_state.wce_set && g_state.wce_on);
    b[6] = 0xfb;
    lun(1, cdb, 6, D_OUT, b, len, &r);
    c = done_with(0x002, 0, 0);
    lun_done(1, cdb, 6, b, len, &c, NULL, &r);
    CHECK(failed(&r, ANS_SRB_ERROR, 5, 0x24, 0) && g_state.wce_set && !g_state.wce_on);
    free(b);

    /* a block descriptor before the page */
    b = select_params(false, 8, 0x08, 0x0a, 0x04, 12, &len);
    select_cdb(cdb, false, 0x10, len);
    lun(0, cdb, 6, D_OUT, b, len, &r);
    CHECK(admin_is(&r, 0x09, 0, 0x06, 1, 0, false));
    lun(0, cdb, 6, D_OUT, b, len - 1, &r);
    CHECK(refused(&r, ANS_SRB_INVALID_REQUEST, 0x24));
    free(b);
    /* MODE SELECT(10): an 8-byte header, the block descriptor length in bytes 6-7 */
    b = select_params(true, 16, 0x08, 0x0a, 0x04, 12, &len);
    select_cdb(cdb, true, 0x10, len);
    lun(1, cdb, 10, D_OUT, b, len, &r);
    CHECK(admin_is(&r, 0x09, 0, 0x06, 1, 0, false));
    bset16(b + 6, 0x100);
    lun(1, cdb, 10, D_OUT, b, len, &r);
    CHECK(refused(&r, ANS_SRB_INVALID_REQUEST, 0x24));
    lun(1, cdb, 10, D_OUT, b, 7, &r);
    CHECK(refused(&r, ANS_SRB_INVALID_REQUEST, 0x24));
    free(b);
}

/* ------------------------------------------------------------------------------- */
/* LOG SENSE (stornvme ScsiLogSenseRequest 0x226e0)                                   */

static void log_sense_cdb(uint8_t *cdb, uint8_t byte1, uint8_t byte2, uint8_t subpage)
{
    memset(cdb, 0, 10);
    cdb[0] = 0x4d;
    cdb[1] = byte1;
    cdb[2] = byte2;
    cdb[3] = subpage;
    cdb[8] = 0xff;
}

/* LOG SENSE page 2Fh with the health log's temperature kelvin: the temperature byte. */
static uint32_t log_temperature(uint32_t kelvin)
{
    struct ans_scsi_reply r;
    struct ans_completion c = done_with(0, 0, 0);
    uint8_t cdb[10];
    uint8_t *b = mem(12, 0xee), *h = health_log(0, kelvin);
    uint32_t t;

    log_sense_cdb(cdb, 0, 0x6f, 0);
    lun(0, cdb, 10, D_IN, b, 12, &r);
    lun_done(0, cdb, 10, b, 12, &c, h, &r);
    t = good_nolen(&r) ? (uint32_t)b[10] : 0x100u;
    free(b);
    free(h);
    return t;
}

static void test_scsi_log_sense(void)
{
    static const uint8_t p00[7] = {0x00, 0x00, 0x00, 0x03, 0x00, 0x0d, 0x2f};
    static const uint8_t p0d[16] = {0x0d, 0, 0, 0x0c, 0, 0, 0x03, 0x02, 0, 0x1b,
                                    0,    1, 3, 2,    0, 0xff};
    static const uint8_t p2f[12] = {0x2f, 0, 0, 0x08, 0, 0, 0x23, 0x04, 0, 0, 0x1b, 0};
    static const uint8_t bad[] = {0x0d, 0x8d, 0xcd, 0x4e, 0x6e, 0x70, 0x7f, 0x42, 0x4c};
    struct ans_scsi_reply r;
    struct ans_completion c;
    uint8_t cdb[10];
    uint8_t *b, *h;

    fixture();
    /* page 00h at once; the transfer length is never written */
    log_sense_cdb(cdb, 0, 0x40, 0);
    b = mem(255, 0xee);
    lun(0, cdb, 10, D_IN, b, 255, &r);
    CHECK(good_nolen(&r) && memcmp(b, p00, 7) == 0 && all_are(b + 7, 255 - 7, 0));
    free(b);
    b = mem(7, 0xee);
    lun(0, cdb, 10, D_IN, b, 7, &r);
    CHECK(good_nolen(&r) && memcmp(b, p00, 7) == 0);
    log_sense_cdb(cdb, 0x02, 0x40, 0); /* PPC is not looked at */
    lun(0, cdb, 10, D_IN, b, 7, &r);
    CHECK(good_nolen(&r));
    free(b);
    b = mem(6, 0xee);
    log_sense_cdb(cdb, 0, 0x40, 0);
    lun(0, cdb, 10, D_IN, b, 6, &r);
    CHECK(refused(&r, ANS_SRB_INVALID_REQUEST, 0x24));
    free(b);

    /* page 0Dh, temperature: the health log; the reference temperature from the threshold */
    h = health_log(0, 300);
    log_sense_cdb(cdb, 0, 0x4d, 0);
    b = mem(255, 0xee);
    lun(0, cdb, 10, D_IN, b, 255, &r);
    CHECK(admin_is(&r, 0x02, 0xffffffffu, 0x007f0002u, 0, 512, false) && all_are(b, 255, 0));
    c = done_with(0, 0, 0);
    lun_done(0, cdb, 10, b, 255, &c, h, &r);
    CHECK(good_nolen(&r) && memcmp(b, p0d, 16) == 0 && all_are(b + 16, 255 - 16, 0));
    free(b);
    g_ctrl.temp_threshold = 0x150;
    b = mem(16, 0xee);
    lun(0, cdb, 10, D_IN, b, 16, &r);
    lun_done(0, cdb, 10, b, 16, &c, h, &r);
    CHECK(good_nolen(&r) && memcmp(b, p0d, 15) == 0 && b[15] == 0x3f);
    free(b);
    fixture();
    /* 10 bytes are enough; the second parameter only with 16 */
    b = mem(15, 0xee);
    lun(0, cdb, 10, D_IN, b, 15, &r);
    lun_done(0, cdb, 10, b, 15, &c, h, &r);
    CHECK(good_nolen(&r) && memcmp(b, p0d, 10) == 0 && all_are(b + 10, 5, 0));
    free(b);
    b = mem(10, 0xee);
    lun(0, cdb, 10, D_IN, b, 10, &r);
    lun_done(0, cdb, 10, b, 10, &c, h, &r);
    CHECK(good_nolen(&r) && memcmp(b, p0d, 10) == 0);
    free(b);
    b = mem(9, 0xee);
    lun(0, cdb, 10, D_IN, b, 9, &r);
    CHECK(refused(&r, ANS_SRB_INVALID_REQUEST, 0x24));
    free(b);

    /* page 2Fh, informational exceptions */
    log_sense_cdb(cdb, 0, 0x6f, 0);
    b = mem(12, 0xee);
    lun(1, cdb, 10, D_IN, b, 12, &r);
    CHECK(admin_is(&r, 0x02, 0xffffffffu, 0x007f0002u, 0, 512, false));
    lun_done(1, cdb, 10, b, 12, &c, h, &r);
    CHECK(good_nolen(&r) && memcmp(b, p2f, 12) == 0);
    free(b);
    b = mem(11, 0xee);
    lun(1, cdb, 10, D_IN, b, 11, &r);
    CHECK(refused(&r, ANS_SRB_INVALID_REQUEST, 0x24));
    free(b);
    /* the temperature byte (stornvme 0x23a90) */
    CHECK(log_temperature(0) == 0 && log_temperature(273) == 0 && log_temperature(274) == 1);
    CHECK(log_temperature(0x20f) == 0xfe && log_temperature(0x210) == 0xfe);
    CHECK(log_temperature(0xfffe) == 0xfe && log_temperature(0xffff) == 0xff);

    /* SP; PC other than 01b; another page; a subpage */
    b = mem(64, 0xee);
    log_sense_cdb(cdb, 1, 0x40, 0);
    lun(0, cdb, 10, D_IN, b, 64, &r);
    CHECK(refused(&r, ANS_SRB_INVALID_REQUEST, 0x24));
    for (size_t i = 0; i < sizeof(bad); i++) {
        log_sense_cdb(cdb, 0, bad[i], 0);
        lun(0, cdb, 10, D_IN, b, 64, &r);
        CHECK(refused(&r, ANS_SRB_INVALID_REQUEST, 0x24));
    }
    log_sense_cdb(cdb, 0, 0x4d, 1);
    lun(0, cdb, 10, D_IN, b, 64, &r);
    CHECK(refused(&r, ANS_SRB_INVALID_REQUEST, 0x24));
    log_sense_cdb(cdb, 0, 0x4d, 0);
    lun(0, cdb, 10, D_IN, NULL, 64, &r);
    CHECK(refused(&r, ANS_SRB_INVALID_REQUEST, 0x24));
    /* the health log not read */
    lun(0, cdb, 10, D_IN, b, 64, &r);
    lun_done(0, cdb, 10, b, 64, NULL, h, &r);
    CHECK(bare_error(&r));
    lun(0, cdb, 10, D_IN, b, 64, &r);
    c = done_with(0x006, 0, 0);
    lun_done(0, cdb, 10, b, 64, &c, h, &r);
    CHECK(failed(&r, ANS_SRB_ERROR, 4, 0x44, 0));
    free(b);
    free(h);
}

/* ------------------------------------------------------------------------------- */
/* WRITE BUFFER (stornvme ScsiWriteDataBuffer 0x23260)                                */

static void download_cdb(uint8_t *cdb, uint32_t offset, uint32_t len)
{
    memset(cdb, 0, 10);
    cdb[0] = 0x3b;
    cdb[1] = 0x0e;
    bset24(cdb + 3, offset);
    bset24(cdb + 6, len);
}

static void commit_cdb(uint8_t *cdb, uint8_t slot)
{
    memset(cdb, 0, 10);
    cdb[0] = 0x3b;
    cdb[1] = 0x0f;
    cdb[2] = slot;
}

/* WRITE BUFFER mode 0Fh on LUN 0 ended with status (after a retry with status2, if any). */
static void commit(uint8_t slot, int status, int status2, struct ans_scsi_reply *r)
{
    uint8_t cdb[10];
    struct ans_completion c = done_with(status, 0, 0);

    commit_cdb(cdb, slot);
    lun(0, cdb, 10, D_OUT, NULL, 0, r);
    lun_done(0, cdb, 10, NULL, 0, &c, NULL, r);
    if (r->action == ANS_SCSI_ADMIN) {
        c.status = status2;
        lun_done(0, cdb, 10, NULL, 0, &c, NULL, r);
    }
}

static void test_scsi_write_buffer(void)
{
    static const uint8_t bad_modes[] = {0x00, 0x02, 0x05, 0x07, 0x0a, 0x0d, 0x1f};
    struct ans_scsi_reply r;
    struct ans_completion c;
    uint8_t cdb[10];
    uint8_t *b;

    fixture();
    /* mode 0Eh: Firmware Image Download from the request's buffer */
    b = pattern(0x1000, 1);
    download_cdb(cdb, 0x2000, 0x1000);
    lun(0, cdb, 10, D_OUT, b, 0x1000, &r);
    CHECK(admin_is(&r, 0x11, 0, 0x3ff, 0x800, 0x1000, true));
    c = done_with(0, 0, 0);
    lun_done(0, cdb, 10, b, 0x1000, &c, NULL, &r);
    CHECK(good_nolen(&r));
    /* the buffer ID and the bits above the mode are not looked at; nor is OACS */
    cdb[1] = 0xee;
    cdb[2] = 0x55;
    g_info.oacs = 0;
    lun(1, cdb, 10, D_OUT, b, 0x1000, &r);
    CHECK(admin_is(&r, 0x11, 0, 0x3ff, 0x800, 0x1000, true));
    fixture();
    /* offset and length in dwords */
    download_cdb(cdb, 0x2001, 0x1000);
    lun(0, cdb, 10, D_OUT, b, 0x1000, &r);
    CHECK(refused(&r, ANS_SRB_INVALID_REQUEST, 0x24));
    download_cdb(cdb, 0x2000, 0xffe);
    lun(0, cdb, 10, D_OUT, b, 0x1000, &r);
    CHECK(refused(&r, ANS_SRB_INVALID_REQUEST, 0x24));
    /* more than the request carries: sent, as stornvme sends it (0x140020558) */
    download_cdb(cdb, 0, 0x1000);
    lun(0, cdb, 10, D_OUT, b, 0x800, &r);
    CHECK(admin_is(&r, 0x11, 0, 0x3ff, 0, 0x1000, true) && r.admin.buf_offset == 0);
    /* stornvme sends a length of 0 on (NUMD FFFFFFFFh); so does the driver (user's decision) */
    download_cdb(cdb, 0, 0);
    lun(0, cdb, 10, D_OUT, b, 0x1000, &r);
    CHECK(r.action == ANS_SCSI_ADMIN && r.admin.cmd.cdw10 == 0xffffffffu && r.admin.bytes == 0);
    free(b);
    /* more than one command may carry */
    b = mem(MAX_XFER + 4, 0x5a);
    download_cdb(cdb, 0, MAX_XFER + 4);
    lun(0, cdb, 10, D_OUT, b, MAX_XFER + 4, &r);
    CHECK(refused(&r, ANS_SRB_BAD_SRB_BLOCK_LENGTH, 0x24));
    download_cdb(cdb, 0, MAX_XFER);
    lun(0, cdb, 10, D_OUT, b, MAX_XFER + 4, &r);
    CHECK(admin_is(&r, 0x11, 0, MAX_XFER / 4 - 1, 0, MAX_XFER, true));
    free(b);
    /* the firmware update granularity: FWUG FFh 4 bytes, else FWUG x 4 KiB */
    b = mem(0x2000, 0x5a);
    g_info.fwug = 0xff;
    download_cdb(cdb, 0, 4);
    lun(0, cdb, 10, D_OUT, b, 0x2000, &r);
    CHECK(admin_is(&r, 0x11, 0, 0, 0, 4, true));
    g_info.fwug = 1;
    download_cdb(cdb, 0, 0x1004);
    lun(0, cdb, 10, D_OUT, b, 0x2000, &r);
    CHECK(refused(&r, ANS_SRB_BAD_SRB_BLOCK_LENGTH, 0x24));
    download_cdb(cdb, 4, 0x2000); /* the offset is not held to it */
    lun(0, cdb, 10, D_OUT, b, 0x2000, &r);
    CHECK(admin_is(&r, 0x11, 0, 0x7ff, 1, 0x2000, true));
    fixture();
    /* the download failed */
    download_cdb(cdb, 0, 0x1000);
    lun(0, cdb, 10, D_OUT, b, 0x2000, &r);
    lun_done(0, cdb, 10, b, 0x2000, NULL, NULL, &r);
    CHECK(bare_error(&r));
    lun(0, cdb, 10, D_OUT, b, 0x2000, &r);
    c = done_with(0x107, 0, 0);
    lun_done(0, cdb, 10, b, 0x2000, &c, NULL, &r);
    CHECK(failed(&r, ANS_SRB_ERROR, 5, 0, 0));
    free(b);

    /* mode 0Fh: Firmware Commit; slot 0 lets the controller choose */
    commit_cdb(cdb, 0);
    lun(0, cdb, 10, D_OUT, NULL, 0, &r);
    CHECK(admin_is(&r, 0x10, 0, 0x08, 0, 0, false));
    commit_cdb(cdb, 1);
    lun(0, cdb, 10, D_OUT, NULL, 0, &r);
    CHECK(admin_is(&r, 0x10, 0, 0x09, 0, 0, false));
    commit_cdb(cdb, 2);
    lun(0, cdb, 10, D_OUT, NULL, 0, &r);
    CHECK(refused(&r, ANS_SRB_INVALID_REQUEST, 0x24));
    commit_cdb(cdb, 0xff);
    lun(0, cdb, 10, D_OUT, NULL, 0, &r);
    CHECK(refused(&r, ANS_SRB_INVALID_REQUEST, 0x24));
    g_info.frmw = 0x0e; /* seven slots */
    commit_cdb(cdb, 7);
    lun(0, cdb, 10, D_OUT, NULL, 0, &r);
    CHECK(admin_is(&r, 0x10, 0, 0x0f, 0, 0, false));
    commit_cdb(cdb, 8);
    lun(0, cdb, 10, D_OUT, NULL, 0, &r);
    CHECK(refused(&r, ANS_SRB_INVALID_REQUEST, 0x24));
    fixture();
    /* CA 1 (activate at the next reset): success resets the controller */
    commit(1, 0, 0, &r);
    CHECK(good_nolen(&r) && r.reset_controller);
    commit_cdb(cdb, 1);
    lun(0, cdb, 10, D_OUT, NULL, 0, &r);
    lun_done(0, cdb, 10, NULL, 0, NULL, NULL, &r);
    CHECK(bare_error(&r) && !r.reset_controller);
    commit(1, 0x107, 0, &r);
    CHECK(bare_error(&r) && !r.reset_controller);
    commit(1, 0x10b, 0, &r);
    CHECK(good_nolen(&r) && !r.reset_controller);
    g_info.cap = 1ull << 36; /* CAP.NSSRS: there is a subsystem reset */
    commit(1, 0x110, 0, &r);
    CHECK(good_nolen(&r) && r.reset_controller);
    g_info.cap = 0;
    commit(1, 0x110, 0, &r);
    CHECK(good_nolen(&r) && !r.reset_controller); /* no subsystem reset, and no other */
    commit(1, 0x111, 0, &r);
    CHECK(good_nolen(&r) && r.reset_controller);
    commit(1, 0x4111, 0, &r);
    CHECK(good_nolen(&r) && r.reset_controller);
    commit(1, 0x106, 0, &r);
    CHECK(bare_error(&r) && !r.reset_controller);
    commit(1, 0x206, 0, &r);
    CHECK(bare_error(&r));
    commit(1, 0x002, 0, &r);
    CHECK(bare_error(&r));
    /* CA 3 (at once) with FRMW bit 4; another SCT 1 failure: once more with CA 1 */
    g_info.frmw = 0x12;
    commit_cdb(cdb, 1);
    lun(0, cdb, 10, D_OUT, NULL, 0, &r);
    CHECK(admin_is(&r, 0x10, 0, 0x19, 0, 0, false));
    commit(1, 0, 0, &r);
    CHECK(good_nolen(&r) && !r.reset_controller);
    lun(0, cdb, 10, D_OUT, NULL, 0, &r);
    c = done_with(0x106, 0, 0);
    lun_done(0, cdb, 10, NULL, 0, &c, NULL, &r);
    CHECK(admin_is(&r, 0x10, 0, 0x09, 0, 0, false));
    lun_done(0, cdb, 10, NULL, 0, &c, NULL, &r);
    CHECK(bare_error(&r) && !r.reset_controller);
    commit(1, 0x106, 0, &r);
    CHECK(good_nolen(&r) && r.reset_controller);
    commit(1, 0x107, 0, &r);
    CHECK(bare_error(&r));
    commit(1, 0x10b, 0, &r);
    CHECK(good_nolen(&r) && !r.reset_controller);
    commit(1, 0x111, 0, &r);
    CHECK(good_nolen(&r) && r.reset_controller);
    commit(1, 0x206, 0, &r);
    CHECK(bare_error(&r));
    fixture();

    /* any other mode */
    for (size_t i = 0; i < sizeof(bad_modes); i++) {
        commit_cdb(cdb, 0);
        cdb[1] = bad_modes[i];
        lun(0, cdb, 10, D_OUT, NULL, 0, &r);
        CHECK(refused(&r, ANS_SRB_INVALID_REQUEST, 0x24));
    }
}

/* ------------------------------------------------------------------------------- */
/* SANITIZE (stornvme ScsiSanitizeRequest 0x22dd0)                                    */

static void sanitize(uint32_t l, uint8_t byte1, struct ans_scsi_reply *r)
{
    uint8_t cdb[10] = {0x48, 0, 0, 0, 0, 0, 0, 0, 0, 0};

    cdb[1] = byte1;
    lun(l, cdb, 10, 0, NULL, 0, r);
}

static void test_scsi_sanitize(void)
{
    static const uint8_t bad[] = {0x00, 0x01, 0x04, 0x1f, 0x82, 0x83, 0xa2};
    uint8_t cdb[10] = {0x48, 0x02, 0, 0, 0, 0, 0, 0, 0, 0};
    struct ans_scsi_reply r;
    struct ans_completion c;

    fixture();
    /* the M4: SANICAP has overwrite only, OACS no Format NVM: neither erase */
    sanitize(0, 0x02, &r);
    CHECK(refused(&r, ANS_SRB_INVALID_REQUEST, 0x24));
    sanitize(0, 0x03, &r);
    CHECK(refused(&r, ANS_SRB_INVALID_REQUEST, 0x24));
    /* IMMED, OVERWRITE, EXIT FAILURE MODE */
    g_info.sanicap = 3;
    for (size_t i = 0; i < sizeof(bad); i++) {
        sanitize(0, bad[i], &r);
        CHECK(refused(&r, ANS_SRB_INVALID_REQUEST, 0x24));
    }
    /* Sanitize: block erase (SANICAP bit 1), crypto erase (bit 0), AUSE from bit 5 */
    g_info.sanicap = 2;
    sanitize(1, 0x02, &r);
    CHECK(admin_is(&r, 0x84, 0, 0x02, 0, 0, false));
    sanitize(1, 0x22, &r);
    CHECK(admin_is(&r, 0x84, 0, 0x0a, 0, 0, false));
    sanitize(1, 0x03, &r);
    CHECK(refused(&r, ANS_SRB_INVALID_REQUEST, 0x24));
    g_info.sanicap = 1;
    sanitize(1, 0x03, &r);
    CHECK(admin_is(&r, 0x84, 0, 0x04, 0, 0, false));
    sanitize(1, 0x23, &r);
    CHECK(admin_is(&r, 0x84, 0, 0x0c, 0, 0, false));
    /* how it ended */
    lun_done(1, cdb, 10, NULL, 0, NULL, NULL, &r);
    CHECK(bare_error(&r));
    sanitize(1, 0x23, &r);
    c = done_with(0, 0, 0);
    lun_done(1, cdb, 10, NULL, 0, &c, NULL, &r);
    CHECK(good_nolen(&r));
    sanitize(1, 0x23, &r);
    c = done_with(0x01d, 0, 0);
    lun_done(1, cdb, 10, NULL, 0, &c, NULL, &r);
    CHECK(r.action == ANS_SCSI_COMPLETE && r.srb_status == 0x05 && !r.sense); /* 0x1f7b0 */
    sanitize(1, 0x23, &r);
    c = done_with(0x002, 0, 0);
    lun_done(1, cdb, 10, NULL, 0, &c, NULL, &r);
    CHECK(bare_error(&r)); /* any other error */

    /* else Format NVM with secure erase, when it does not reach other namespaces */
    g_info.sanicap = 0;
    g_info.oacs = 6;
    sanitize(1, 0x02, &r);
    CHECK(admin_is(&r, 0x80, 2, 0x200, 0, 0, false));
    g_ns[1].lbaf = 1;
    sanitize(1, 0x02, &r);
    CHECK(admin_is(&r, 0x80, 2, 0x201, 0, 0, false));
    sanitize(1, 0x03, &r); /* crypto erase needs FNA bit 2 */
    CHECK(refused(&r, ANS_SRB_INVALID_REQUEST, 0x24));
    g_info.fna = 4;
    sanitize(1, 0x03, &r);
    CHECK(admin_is(&r, 0x80, 2, 0x401, 0, 0, false));
    g_info.fna = 2; /* secure erase of every namespace, and there are three */
    sanitize(1, 0x02, &r);
    CHECK(refused(&r, ANS_SRB_INVALID_REQUEST, 0x24));
    g_info.nn = 1;
    sanitize(1, 0x02, &r);
    CHECK(r.action == ANS_SCSI_ADMIN && r.admin.cmd.opcode == 0x80);
    DIFF(r.action == ANS_SCSI_ADMIN && r.admin.cmd.nsid == 0xffffffffu,
         "SANITIZE by Format NVM with FNA bit 1 (secure erase for all namespaces): stornvme "
         "uses NSID FFFFFFFFh (0x22dd0), the code the LUN's (it looks at FNA bit 0)");
    g_info.nn = 3;
    g_info.fna = 1;
    sanitize(1, 0x02, &r);
    CHECK(r.action == ANS_SCSI_ADMIN && r.admin.cmd.opcode == 0x80);
    DIFF(r.action == ANS_SCSI_ADMIN && r.admin.cmd.nsid == 2,
         "SANITIZE by Format NVM with FNA bit 0 only: stornvme uses the LUN's NSID "
         "(0x22dd0), the code FFFFFFFFh");
    fixture();
}

/* ------------------------------------------------------------------------------- */
/* SECURITY PROTOCOL IN/OUT (stornvme 0x22ff0, 0x23128)                               */

static void security_cdb(uint8_t *cdb, bool in, uint8_t inc512, uint32_t len)
{
    memset(cdb, 0, 12);
    cdb[0] = in ? 0xa2 : 0xb5;
    cdb[1] = 0xef;
    cdb[2] = 0x12;
    cdb[3] = 0x34;
    cdb[4] = inc512;
    bset32(cdb + 6, len);
}

static void test_scsi_security(void)
{
    struct ans_scsi_reply r;
    struct ans_completion c = done_with(0, 0, 0);
    uint8_t cdb[12];
    uint8_t *b, *d;

    fixture();
    /* the M4 has no Security Send/Receive (OACS bit 0) */
    security_cdb(cdb, true, 0, 512);
    b = mem(512, 0xee);
    lun(0, cdb, 12, D_IN, b, 512, &r);
    CHECK(refused(&r, ANS_SRB_INVALID_REQUEST, 0x24));
    security_cdb(cdb, false, 0, 512);
    lun(0, cdb, 12, D_OUT, b, 512, &r);
    CHECK(refused(&r, ANS_SRB_INVALID_REQUEST, 0x24));

    g_info.oacs = 5;
    /* IN: Security Receive, SECP << 24 | SPSP << 8, the length; NSID 0 */
    security_cdb(cdb, true, 0, 512);
    lun(0, cdb, 12, D_IN, b, 512, &r);
    CHECK(admin_is(&r, 0x82, 0, 0xef123400u, 512, 512, false));
    d = pattern(512, 3);
    lun_done(0, cdb, 12, b, 512, &c, d, &r);
    CHECK(good_nolen(&r) && memcmp(b, d, 512) == 0); /* the transfer length stays (RE-C 1.8) */
    free(b);
    /* a smaller buffer than the length: 06h, as stornvme answers it */
    b = mem(256, 0xee);
    lun(0, cdb, 12, D_IN, b, 256, &r);
    CHECK(refused(&r, ANS_SRB_INVALID_REQUEST, 0x24));
    free(b);
    free(d);
    /* INC_512, in 32 bits: 800000h blocks is a length of 0 */
    b = mem(1024, 0xee);
    security_cdb(cdb, true, 0x80, 2);
    lun(0, cdb, 12, D_IN, b, 1024, &r);
    CHECK(admin_is(&r, 0x82, 0, 0xef123400u, 1024, 1024, false));
    lun(0, cdb, 12, D_IN, b, 1023, &r);
    CHECK(refused(&r, ANS_SRB_INVALID_REQUEST, 0x24));
    security_cdb(cdb, true, 0x80, 0x800000);
    lun(0, cdb, 12, D_IN, NULL, 0, &r);
    CHECK(admin_is(&r, 0x82, 0, 0xef123400u, 0, 0, false));
    free(b);
    /* more than one command carries: no limit of its own, as in stornvme */
    b = mem(MAX_XFER + 4, 0xee);
    security_cdb(cdb, true, 0, MAX_XFER + 4);
    lun(0, cdb, 12, D_IN, b, MAX_XFER + 4, &r);
    CHECK(admin_is(&r, 0x82, 0, 0xef123400u, MAX_XFER + 4, MAX_XFER + 4, false));
    lun(0, cdb, 12, D_IN, NULL, 0, &r);
    CHECK(refused(&r, ANS_SRB_INVALID_REQUEST, 0x24));
    free(b);
    /* nothing */
    security_cdb(cdb, true, 0, 0);
    lun(0, cdb, 12, D_IN, NULL, 0, &r);
    CHECK(admin_is(&r, 0x82, 0, 0xef123400u, 0, 0, false));
    lun_done(0, cdb, 12, NULL, 0, &c, NULL, &r);
    CHECK(good_nolen(&r));
    /* OUT: Security Send from the request's buffer */
    b = pattern(512, 5);
    security_cdb(cdb, false, 0, 512);
    lun(0, cdb, 12, D_OUT, b, 512, &r);
    CHECK(admin_is(&r, 0x81, 0, 0xef123400u, 512, 512, true));
    lun_done(0, cdb, 12, b, 512, &c, NULL, &r);
    CHECK(good_nolen(&r));
    security_cdb(cdb, false, 0, 1024);
    lun(0, cdb, 12, D_OUT, b, 512, &r);
    CHECK(refused(&r, ANS_SRB_INVALID_REQUEST, 0x24));
    /* a LUN without a namespace takes both */
    security_cdb(cdb, false, 0, 512);
    scsi(NULL, 4, cdb, 12, D_OUT, b, 512, &r);
    CHECK(admin_is(&r, 0x81, 0, 0xef123400u, 512, 512, true));
    security_cdb(cdb, true, 0, 512);
    scsi(NULL, 4, cdb, 12, D_IN, b, 512, &r);
    CHECK(admin_is(&r, 0x82, 0, 0xef123400u, 512, 512, false));
    /* how it ended */
    lun(0, cdb, 12, D_IN, b, 512, &r);
    lun_done(0, cdb, 12, b, 512, NULL, NULL, &r);
    CHECK(bare_error(&r));
    lun(0, cdb, 12, D_IN, b, 512, &r);
    c = done_with(0x002, 0, 0);
    lun_done(0, cdb, 12, b, 512, &c, NULL, &r);
    CHECK(failed(&r, ANS_SRB_ERROR, 5, 0x24, 0));
    free(b);
    fixture();
}

/* ------------------------------------------------------------------------------- */
/* Success: SCT 0 and SC 0, whatever CRD, More and DNR say (stornvme 0xc3fc, RE-D 2.2) */

static const int g_bits[5] = {0x0800, 0x1000, 0x2000, 0x4000, 0x7800};

/* cdb on LUN 0, every command of it ended with status: was there one, and GOOD at the end? */
static bool ends_good(const uint8_t *cdb, uint32_t cdb_len, uint32_t flags, uint8_t *buf,
                      uint32_t len, int status)
{
    struct ans_scsi_reply r;
    struct ans_completion c = done_with(status, 0, 0);
    uint32_t steps = 0;

    lun(0, cdb, cdb_len, flags, buf, len, &r);
    for (; r.action == ANS_SCSI_ADMIN && steps < 4; steps++) {
        uint8_t *d = mem(r.admin.bytes, 0);

        lun_done(0, cdb, cdb_len, buf, len, &c, d, &r);
        free(d);
    }
    return steps > 0 && good(&r) && !r.plain_success;
}

static void test_scsi_status_bits(void)
{
    static const uint8_t stop[6] = {0x1b, 0, 0, 0, 0, 0};
    static const uint8_t erase[10] = {0x48, 0x02, 0, 0, 0, 0, 0, 0, 0, 0};
    static const uint8_t capable[10] = {0x5e, 0x02, 0, 0, 0, 0, 0, 0, 8, 0};
    struct ans_scsi_reply r;
    uint8_t cdb[16];
    uint32_t len;
    uint8_t *b;

    for (uint32_t i = 0; i < 5; i++) {
        fixture_rich();
        b = mem(512, 0);
        mode_sense_cdb(cdb, false, 0x08);
        CHECK(ends_good(cdb, 6, D_IN, b, 512, g_bits[i]));
        log_sense_cdb(cdb, 0, 0x4d, 0);
        CHECK(ends_good(cdb, 10, D_IN, b, 512, g_bits[i]));
        CHECK(ends_good(capable, 10, D_IN, b, 8, g_bits[i]));
        security_cdb(cdb, true, 0, 512);
        CHECK(ends_good(cdb, 12, D_IN, b, 512, g_bits[i]));
        security_cdb(cdb, false, 0, 512);
        CHECK(ends_good(cdb, 12, D_OUT, b, 512, g_bits[i]));
        CHECK(ends_good(stop, 6, 0, NULL, 0, g_bits[i]));
        g_info.sanicap = 0; /* by Format NVM */
        g_info.fna = 0;
        CHECK(ends_good(erase, 10, 0, NULL, 0, g_bits[i]));
        free(b);
        fixture();
        b = mem(4096, 0);
        download_cdb(cdb, 0, 4096);
        CHECK(ends_good(cdb, 10, D_OUT, b, 4096, g_bits[i]));
        free(b);
        commit(1, g_bits[i], 0, &r);
        CHECK(good_nolen(&r) && r.reset_controller);
        b = select_params(false, 0, 0x08, 0x0a, 0x04, 12, &len);
        select_cdb(cdb, false, 0x10, len);
        CHECK(ends_good(cdb, 6, D_OUT, b, len, g_bits[i]));
        free(b);
    }
    fixture();
}

/* ------------------------------------------------------------------------------- */
/* No namespace, short CDBs (stornvme ScsiToNVMe 0xa870)                              */

static void test_scsi_no_namespace(void)
{
    struct ans_scsi_reply r;
    struct ans_ns empty;
    uint8_t cdb[16];
    uint8_t *b;

    fixture();
    b = mem(64, 0xee);
    for (uint32_t op = 0; op < 256; op++) {
        memset(cdb, 0, sizeof(cdb));
        cdb[0] = (uint8_t)op;
        scsi(NULL, 4, cdb, 16, D_IN, b, 64, &r);
        if (op == 0xa0)
            CHECK(good_nolen(&r));
        else if (op == 0xa2 || op == 0xb5)
            CHECK(refused(&r, ANS_SRB_INVALID_REQUEST, 0x24)); /* OACS bit 0, not the LUN */
        else
            CHECK(failed(&r, ANS_SRB_NO_DEVICE, 5, 0x25, 0) && r.opcode == (uint8_t)op);
    }
    /* a namespace without a block size counts as none */
    memset(&empty, 0, sizeof(empty));
    empty.blocks = 100;
    memset(cdb, 0, sizeof(cdb));
    cdb[0] = 0x12;
    scsi(&empty, 1, cdb, 6, D_IN, b, 64, &r);
    CHECK(failed(&r, ANS_SRB_NO_DEVICE, 5, 0x25, 0));
    /* no CDB, or shorter than 6 bytes: NO_DEVICE, 5/20h, before anything else */
    scsi(&g_ns[0], 1, NULL, 6, D_IN, b, 64, &r);
    CHECK(failed(&r, ANS_SRB_NO_DEVICE, 5, 0x20, 0) && r.opcode == 0);
    for (uint32_t n = 0; n < 6; n++) {
        uint8_t *c = mem(n, 0x12);
        scsi(&g_ns[0], 1, c, n, D_IN, b, 64, &r);
        CHECK(failed(&r, ANS_SRB_NO_DEVICE, 5, 0x20, 0) && r.opcode == (n ? 0x12 : 0));
        scsi(NULL, 4, c, n, D_IN, b, 64, &r);
        CHECK(failed(&r, ANS_SRB_NO_DEVICE, 5, 0x20, 0));
        free(c);
    }
    free(b);
}

/* ------------------------------------------------------------------------------- */
/* Every opcode with every kind of buffer                                            */

#define SWEEP_RANGES 8

/* What is wrong with a reply, or NULL. */
static const char *reply_problem(const struct ans_scsi_reply *r, uint8_t op,
                                 const struct ans_ns *ns, uint32_t len,
                                 const struct ans_range *ranges)
{
    (void)ranges; /* UNMAP's ranges go out as the parameters have them (stornvme) */
    if (r->opcode != op)
        return "the opcode is not in the reply";
    switch (r->action) {
        case ANS_SCSI_COMPLETE:
            if (r->plain_success && (op != 0x5e || r->srb_status != ANS_SRB_SUCCESS))
                return "plain_success where stornvme does not force SUCCESS";
            if (r->srb_status == ANS_SRB_SUCCESS && (r->status != ANS_SCSI_GOOD || r->sense) &&
                !r->plain_success)
                return "SUCCESS with an error status";
            if (r->status == ANS_SCSI_CHECK_CONDITION && !r->sense)
                return "CHECK CONDITION without sense";
            if (r->sense && r->status != ANS_SCSI_CHECK_CONDITION &&
                r->status != ANS_SCSI_TASK_ABORTED && r->status != ANS_SCSI_COMMAND_TERMINATED &&
                r->status != ANS_SCSI_RESERVATION_CONFLICT)
                return "sense without an error status";
            if (r->set_length && r->length > len)
                return "a transfer length beyond the buffer";
            return NULL;
        case ANS_SCSI_READ:
        case ANS_SCSI_WRITE:
            if (!ns || ns->block_size == 0)
                return "I/O without a namespace";
            if ((r->action == ANS_SCSI_READ) != (op == 0x28 || op == 0x88) ||
                (r->action == ANS_SCSI_WRITE) != (op == 0x2a || op == 0x8a))
                return "I/O from another opcode";
            if (r->blocks == 0 || (uint64_t)r->blocks * ns->block_size != len)
                return "I/O of another size than the transfer";
            /* past the namespace's end is sent too: the controller answers (stornvme) */
            return NULL;
        case ANS_SCSI_FLUSH:
            return op == 0x35 ? NULL : "a flush from another opcode";
        case ANS_SCSI_UNMAP:
            /* no ranges, ranges of no blocks and ranges past the end are sent (stornvme) */
            if (op != 0x42 || !ns || r->nranges > SWEEP_RANGES)
                return "a bad UNMAP";
            return NULL;
        case ANS_SCSI_ADMIN:
            if (r->admin.bytes > 2u * 1024u * 1024u)
                return "an admin command larger than 2 MiB";
            if ((op == 0x1b && r->admin.cmd.opcode != 0x09) ||
                (op == 0x5e && r->admin.cmd.opcode != 0x0a) || op == 0x5f || op == 0x9b)
                return "an admin command stornvme does not send";
            /* WRITE BUFFER goes out longer than its request, as stornvme sends it */
            if (r->admin.to_device && (uint64_t)r->admin.buf_offset + r->admin.bytes > len &&
                op != 0x3b)
                return "admin data taken from past the buffer";
            return NULL;
        default:
            return "an action that does not exist";
    }
}

static bool sense_writes(const struct ans_scsi_reply *r)
{
    static const uint32_t sizes[6] = {0, 1, 17, 18, 19, 64};

    for (uint32_t i = 0; i < 6; i++)
        if (!sense_image(r, sizes[i]))
            return false;
    return true;
}

/*
 * Runs one CDB and, while it wants admin commands, ends them one way or another (pick
 * chooses); returns what was wrong, or NULL.
 */
static const char *run_one(const struct ans_ns *ns, uint32_t nsid, const uint8_t *cdb,
                           uint32_t cdb_len, uint32_t flags, uint8_t *buf, uint32_t len,
                           uint32_t pick)
{
    static const int statuses[13] = {0,     0x002, 0x004, 0x106, 0x107, 0x10b,  0x110,
                                     0x01d, 0x281, 0x082, 0x083, 0x700, 0x4000};
    struct ans_range *ranges = malloc(SWEEP_RANGES * sizeof(*ranges));
    struct ans_scsi_reply r;
    const char *p;

    memset(&r, 0xa5, sizeof(r));
    ans_scsi_execute(&g_ctrl, ns, nsid, cdb, cdb_len, flags, buf, len, ranges, SWEEP_RANGES, &r);
    p = reply_problem(&r, cdb[0], ns, len, ranges);
    for (uint32_t step = 0; !p && r.action == ANS_SCSI_ADMIN; step++) {
        uint32_t k = pick + step;
        struct ans_completion c = done_with(statuses[k % 13], k * 0x01010101u, 0);
        uint8_t *data;

        if (step == 4) {
            p = "more than four admin commands";
            break;
        }
        data = pattern(r.admin.bytes, k);
        ans_scsi_admin_done(&g_ctrl, ns, nsid, cdb, cdb_len, buf, len, k % 5 == 4 ? NULL : &c,
                            data, &r);
        free(data);
        p = reply_problem(&r, cdb[0], ns, len, ranges);
        if (!p && r.action != ANS_SCSI_COMPLETE && r.action != ANS_SCSI_ADMIN)
            p = "an admin command that ended in I/O";
    }
    if (!p && r.action == ANS_SCSI_COMPLETE && r.sense && !sense_writes(&r))
        p = "sense data not as stornvme writes it";
    free(ranges);
    return p;
}

static void sweep_count(const char *p, uint32_t op, uint32_t cdb_len, uint32_t len, uint32_t flags,
                        bool has_ns)
{
    g_checks++;
    if (!p)
        return;
    g_failures++;
    if (g_prints > 0) {
        g_prints--;
        printf("    FAIL opcode 0x%02x, CDB %u, buffer %u, flags 0x%02x, %s: %s\n", op, cdb_len,
               len, flags, has_ns ? "namespace" : "no namespace", p);
    }
}

static void test_scsi_sweep(void)
{
    static const uint32_t lens[10] = {0, 1, 8, 12, 18, 24, 64, 255, 512, 4096};

    g_slack = SLACK;
    static const uint32_t cdb_lens[4] = {6, 10, 12, 16};
    static const uint32_t flag_set[4] = {0, D_IN, D_OUT, D_IN | D_OUT};

    for (uint32_t rich = 0; rich < 2; rich++) {
        for (uint32_t op = 0; op < 256; op++) {
            for (uint32_t ci = 0; ci < 4; ci++) {
                uint32_t cl = cdb_lens[ci];
                uint8_t *cdb = mem(cl, 0);

                cdb[0] = (uint8_t)op;
                if (op == 0x5e) { /* REPORT CAPABILITIES */
                    cdb[1] = 0x02;
                    if (cl >= 10)
                        cdb[8] = 8;
                }
                if (op == 0x9b) /* telemetry */
                    cdb[1] = 0x1c;
                for (uint32_t li = 0; li < 11; li++) {
                    uint32_t len = li < 10 ? lens[li] : 0; /* the 11th: no buffer at all */

                    for (uint32_t fi = 0; fi < 4; fi++) {
                        for (uint32_t has_ns = 0; has_ns < 2; has_ns++) {
                            uint8_t *buf = li < 10 ? mem(len, 0xee) : NULL;
                            const char *p;

                            if (rich)
                                fixture_rich();
                            else
                                fixture();
                            p = run_one(has_ns ? &g_ns[0] : NULL, has_ns ? 1u : 4u, cdb, cl,
                                        flag_set[fi], buf, len, op + li + fi);
                            sweep_count(p, op, cl, len, flag_set[fi], has_ns != 0);
                            free(buf);
                        }
                    }
                }
                free(cdb);
            }
        }
    }
    fixture();
}

static uint32_t g_seed = 0x2545f491u;

static uint32_t rnd(void)
{
    g_seed ^= g_seed << 13;
    g_seed ^= g_seed >> 17;
    g_seed ^= g_seed << 5;
    return g_seed;
}

/* Random CDBs, biased towards the fields that lead somewhere, with random buffers. */
static void test_scsi_fuzz(void)
{
    static const uint8_t ops[] = {0x00, 0x12, 0x15, 0x1a, 0x1b, 0x25, 0x28, 0x2a, 0x2f, 0x35,
                                  0x3b, 0x42, 0x48, 0x4d, 0x55, 0x5a, 0x88, 0x8a, 0x8f, 0x9e,
                                  0xa0, 0xa2, 0xb5, 0x5e, 0x5f, 0x9b};
    static const uint8_t pages[] = {0x00, 0x80, 0x83, 0xb0, 0xb1, 0xb2, 0x08, 0x3f, 0x0d, 0x2f};
    static const uint32_t lens[] = {0, 1, 7, 8, 11, 12, 16, 20, 24, 28, 31, 32, 64, 255, 512,
                                    4096, 8192};
    static const uint32_t flag_set[4] = {0, D_IN, D_OUT, D_IN | D_OUT};

    g_slack = SLACK;
    for (uint32_t it = 0; it < 60000; it++) {
        uint32_t op = (rnd() & 3) ? (uint32_t)ops[rnd() % sizeof(ops)] : (rnd() & 0xff);
        uint32_t cl = 6 + rnd() % 11;
        uint32_t len = lens[rnd() % (sizeof(lens) / sizeof(lens[0]))];
        uint32_t flags = flag_set[rnd() % 4];
        uint32_t l = rnd() % 4;
        uint8_t *cdb = mem(cl, 0);
        uint8_t *buf = mem(len, 0);
        const char *p;

        if (rnd() & 1)
            fixture_rich();
        else
            fixture();
        g_state.unit_started = (rnd() & 1) != 0;
        g_state.unit_stops = rnd() % 4;
        for (uint32_t i = 0; i < cl; i++)
            cdb[i] = (uint8_t)rnd();
        cdb[0] = (uint8_t)op;
        if (rnd() & 1) { /* fields that pass the first checks */
            cdb[2] = pages[rnd() % sizeof(pages)];
            cdb[3] = 0;
            if (op == 0x4d)
                cdb[2] = (uint8_t)(0x40 | (cdb[2] & 0x3f));
            if (op == 0x12 || op == 0x42 || op == 0x48)
                cdb[1] = (uint8_t)(op == 0x48 ? 2 + (rnd() & 1) : op == 0x12 ? 1 : 0);
            if (op == 0x15 || op == 0x55)
                cdb[1] = 0x10;
            if (op == 0x3b) {
                cdb[1] = (uint8_t)(0x0e + (rnd() & 1));
                cdb[2] = (uint8_t)(rnd() & 1);
                cdb[3] = cdb[4] = cdb[5] = 0;
                if (cl >= 10) {
                    cdb[6] = 0;
                    cdb[7] = (uint8_t)(rnd() & 0x3f);
                    cdb[8] = (uint8_t)(rnd() & 0xfc);
                }
            }
            if (op == 0x9e)
                cdb[1] = 0x10;
            if (op == 0x1b)
                cdb[1] = 0;
            if (op == 0x5e) {
                cdb[1] = (uint8_t)(rnd() % 5);
                if (cl >= 10) {
                    cdb[7] = 0;
                    cdb[8] = (uint8_t)(rnd() & 0x0f);
                }
            }
            if (op == 0x9b) {
                cdb[1] = 0x1c;
                if (cl >= 15)
                    cdb[14] = (uint8_t)(rnd() & 0x10);
            }
            if ((op == 0xa2 || op == 0xb5) && cl >= 10) {
                cdb[4] = (uint8_t)(cdb[4] & 0x80);
                cdb[6] = cdb[7] = 0;
            }
        }
        for (uint32_t i = 0; i < len; i++)
            buf[i] = (uint8_t)rnd();
        if (len >= 24 && (rnd() & 1)) { /* parameters that look like UNMAP's or MODE SELECT's */
            bset16(buf + 2, 16 * (rnd() % 4));
            buf[3] = (uint8_t)(rnd() % 3 == 0 ? 0 : buf[3] & 0x0f);
            buf[4] = 0x08;
            buf[5] = 0x0a;
        }
        p = run_one(l < 3 ? &g_ns[l] : NULL, l + 1, cdb, cl, flags, buf, len, rnd());
        sweep_count(p, op, cl, len, flags, l < 3);
        free(cdb);
        free(buf);
    }
    fixture();
}

/* ------------------------------------------------------------------------------- */
/* Protocol helpers                                                                  */

#define QUERY_PROPERTY 0x2d1400u
#define SET_PROPERTY 0x2d93fcu
#define SET_TEMPERATURE 0x2dd200u
#define MINIPORT_FIRMWARE 0x1b0780u

#define Q_DATA 0x2cu  /* DataOffset of a query: the data right after the descriptor (0x50) */
#define QX_DATA 0x44u /* of an "Ex" query or a SETPROTO request (0x68) */
#define FIXED_MARK 0x5a5a5a5au

#define RESET_STATUS 0x0e /* SRB_STATUS_BUS_RESET: a reset ended the request (RE-D 2.5) */

/* An SRB_IO_CONTROL request of len bytes: the header, then zeros. */
static uint8_t *ioctl_buf(uint32_t len, const char *signature, uint32_t code)
{
    uint8_t *b = mem(len, 0);

    if (len >= 0x1c) {
        set32(b, 0x1c);
        memcpy(b + 4, signature, 8);
        set32(b + 0x10, code);
        set32(b + 0x18, len - 0x1c);
    }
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

static uint8_t *query(uint32_t type, uint32_t req, uint32_t sub, uint32_t dlen, uint32_t *len)
{
    return protocol_buf("PROTOCOL", QUERY_PROPERTY, type, req, sub,
                        type == 4 || type == 5 ? QX_DATA : Q_DATA, dlen, len);
}

static void proto_lun(uint32_t l, uint8_t *b, uint32_t len, struct ans_proto_reply *r)
{
    memset(r, 0xa5, sizeof(*r));
    ans_proto_ioctl(&g_ctrl, &g_ns[l], l + 1, false, b, len, r);
}

/* An adapter request: Storport sends it to LUN 0 with SrbFlags bit 0. */
static void proto_adapter(uint8_t *b, uint32_t len, struct ans_proto_reply *r)
{
    memset(r, 0xa5, sizeof(*r));
    ans_proto_ioctl(&g_ctrl, &g_ns[0], 1, true, b, len, r);
}

static void proto_done(uint32_t l, bool adapter, uint8_t *b, uint32_t len,
                       const struct ans_completion *cqe, const uint8_t *data,
                       struct ans_proto_reply *r)
{
    ans_proto_done(&g_ctrl, &g_ns[l], l + 1, adapter, b, len, cqe, data, r);
}

/* Ends the command of r with status (data: a pattern of its size). */
static void proto_end(uint32_t l, bool adapter, uint8_t *b, uint32_t len, int status, uint32_t dw0,
                      struct ans_proto_reply *r)
{
    struct ans_completion c = done_with(status, dw0, 0);
    uint8_t *data = pattern(r->cmd.bytes, 9);

    proto_done(l, adapter, b, len, &c, data, r);
    free(data);
}

/* Runs a request of LUN l that takes one command and ends that without a completion. */
static bool reset_ends(uint32_t l, uint8_t *b, uint32_t len, uint8_t srb,
                       struct ans_proto_reply *r)
{
    proto_lun(l, b, len, r);
    if (r->complete)
        return false;
    proto_done(l, false, b, len, NULL, NULL, r);
    return r->complete && r->srb_status == srb;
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

static bool upper_is(const struct ans_proto_reply *r, uint32_t cdw12, uint32_t cdw13,
                     uint32_t cdw14, uint32_t cdw15)
{
    const struct ans_nvme_cmd *c = &r->cmd.cmd;

    return !r->complete && c->cdw12 == cdw12 && c->cdw13 == cdw13 && c->cdw14 == cdw14 &&
           c->cdw15 == cdw15;
}

/* A log page query of LUN l (or the adapter): the command's NSID, or 0 if none was sent. */
static bool log_query(uint32_t l, bool adapter, uint32_t lid, uint32_t dlen, uint32_t *nsid,
                      uint32_t *bytes, struct ans_proto_reply *r)
{
    uint32_t len;
    uint8_t *b = query(2, lid, 0, dlen, &len);

    if (adapter)
        proto_adapter(b, len, r);
    else
        proto_lun(l, b, len, r);
    free(b);
    if (r->complete)
        return false;
    *nsid = r->cmd.cmd.nsid;
    *bytes = r->cmd.bytes;
    return r->cmd.cmd.opcode == 0x02 && r->cmd.buf_offset == 0x50 && !r->cmd.to_device &&
           r->cmd.cmd.cdw10 == (lid | (((*bytes / 4 - 1) & 0xffff) << 16));
}

/* ------------------------------------------------------------------------------- */
/* IOCTL "PROTOCOL" (stornvme IoctlQueryProtocolInfoProcess 0x1b288)                  */

static void test_proto_query_checks(void)
{
    struct ans_proto_reply r;
    uint32_t len;
    uint8_t *b;

    fixture();
    /* the request: no buffer, no SRB_IO_CONTROL header, another signature or code */
    proto_lun(0, NULL, 0, &r);
    CHECK(answered(&r, ANS_SRB_BAD_SRB_BLOCK_LENGTH));
    b = ioctl_buf(0x1b, "PROTOCOL", QUERY_PROPERTY);
    proto_lun(0, b, 0x1b, &r);
    CHECK(answered(&r, ANS_SRB_BAD_SRB_BLOCK_LENGTH));
    free(b);
    b = query(1, 1, 0, 0x1000, &len);
    memcpy(b + 4, "PROTOCOX", 8);
    proto_lun(0, b, len, &r);
    CHECK(answered(&r, ANS_SRB_INVALID_REQUEST));
    memcpy(b + 4, "PROTOCOL", 8);
    set32(b + 0x10, QUERY_PROPERTY + 4);
    proto_lun(0, b, len, &r);
    CHECK(answered(&r, ANS_SRB_INVALID_REQUEST));
    free(b);

    /* 1: shorter than the descriptor */
    b = ioctl_buf(0x4b, "PROTOCOL", QUERY_PROPERTY);
    set32(b + 0x24, 3);
    set32(b + 0x28, 3);
    proto_lun(0, b, 0x4b, &r);
    CHECK(answered(&r, ANS_SRB_BAD_SRB_BLOCK_LENGTH));
    free(b);
    /* 2: the data past the buffer (and checked before the alignment) */
    b = query(1, 1, 0, 0x1000, &len);
    set32(b + 0x38, 0x1001);
    proto_lun(0, b, len, &r);
    CHECK(answered(&r, ANS_SRB_BAD_SRB_BLOCK_LENGTH));
    set32(b + 0x34, Q_DATA + 1);
    proto_lun(0, b, len, &r);
    CHECK(answered(&r, ANS_SRB_BAD_SRB_BLOCK_LENGTH));
    free(b);
    /* 3: the data not 8-byte aligned */
    b = protocol_buf("PROTOCOL", QUERY_PROPERTY, 1, 1, 0, 0x28, 0x1000, &len);
    proto_lun(0, b, len, &r);
    CHECK(answered(&r, ANS_SRB_INVALID_REQUEST));
    free(b);
    /* 4: another protocol; data type 0 */
    b = query(1, 1, 0, 0x1000, &len);
    set32(b + 0x24, 2);
    proto_lun(0, b, len, &r);
    CHECK(answered(&r, ANS_SRB_INVALID_REQUEST));
    set32(b + 0x24, 3);
    set32(b + 0x28, 0);
    proto_lun(0, b, len, &r);
    CHECK(answered(&r, ANS_SRB_INVALID_REQUEST));
    /* 7: data types other than 1-5 */
    set32(b + 0x28, 6);
    proto_lun(0, b, len, &r);
    CHECK(answered(&r, ANS_SRB_INVALID_REQUEST));
    set32(b + 0x28, 0x10);
    proto_lun(0, b, len, &r);
    CHECK(answered(&r, ANS_SRB_INVALID_REQUEST));
    free(b);
    /* 5: the data must end the buffer */
    b = query(1, 1, 0, 0x1000, &len);
    set32(b + 0x38, 0xff8);
    proto_lun(0, b, len, &r);
    CHECK(answered(&r, ANS_SRB_BAD_SRB_BLOCK_LENGTH));
    free(b);
    /* 6: room for the descriptor before the data: 28h, 40h for the "Ex" types */
    b = protocol_buf("PROTOCOL", QUERY_PROPERTY, 1, 1, 0, 0x1c, 0x1000, &len);
    proto_lun(0, b, len, &r);
    CHECK(answered(&r, ANS_SRB_BAD_SRB_BLOCK_LENGTH));
    free(b);
    b = protocol_buf("PROTOCOL", QUERY_PROPERTY, 4, 0x03ff00c0u, 0, Q_DATA, 0x1000, &len);
    proto_lun(0, b, len, &r);
    CHECK(answered(&r, ANS_SRB_BAD_SRB_BLOCK_LENGTH));
    free(b);
    /* DataOffset 0 with no data passes the checks */
    b = ioctl_buf(0x50, "PROTOCOL", QUERY_PROPERTY);
    set32(b + 0x24, 3);
    set32(b + 0x28, 3);
    set32(b + 0x2c, 0x06);
    proto_lun(0, b, 0x50, &r);
    CHECK(command_is(&r, 0x0a, 0xffffffffu, 0x06, 0, 0, 0x24, false));
    free(b);
}

static void test_proto_identify(void)
{
    static const uint32_t bad_cns[] = {0x04, 0x07, 0x10, 0x11, 0x17, 0xff};
    struct ans_proto_reply r;
    struct ans_completion c;
    uint32_t len;
    uint8_t *b, *d;

    fixture();
    /* CNS 01h: the controller; the data at the caller's offset, DataLength the bytes */
    b = query(1, 0x01, 0, 0x1000, &len);
    set32(b + 0x14, 0x77777777);
    proto_lun(0, b, len, &r);
    CHECK(command_is(&r, 0x06, 0, 0x01, 0, 0x1000, 0x50, false) && upper_is(&r, 0, 0, 0, 0));
    d = pattern(0x1000, 11);
    c = done_with(0, 0x1234, 0);
    proto_done(0, false, b, len, &c, d, &r);
    CHECK(answered(&r, ANS_SRB_SUCCESS) && memcmp(b + 0x50, d, 0x1000) == 0 &&
          get32(b + 0x38) == 0x1000 && get32(b + 0x3c) == FIXED_MARK);
    /* ReturnCode and Length are not written */
    CHECK(get32(b + 0x14) == 0x77777777 && get32(b + 0x18) == len - 0x1c);
    free(d);
    /* only the CNS byte of RequestValue */
    set32(b + 0x2c, 0x0101);
    proto_lun(0, b, len, &r);
    CHECK(command_is(&r, 0x06, 0, 0x01, 0, 0x1000, 0x50, false));
    free(b);
    /* CNS 00h and 03h: the LUN's namespace, or SubValue for the adapter (not 0) */
    for (uint32_t cns = 0; cns <= 3; cns += 3) {
        b = query(1, cns, 3, 0x1000, &len);
        proto_lun(1, b, len, &r);
        CHECK(command_is(&r, 0x06, 2, cns, 0, 0x1000, 0x50, false));
        proto_adapter(b, len, &r);
        CHECK(command_is(&r, 0x06, 3, cns, 0, 0x1000, 0x50, false));
        set32(b + 0x30, 0);
        proto_adapter(b, len, &r);
        CHECK(answered(&r, ANS_SRB_INVALID_REQUEST));
        free(b);
    }
    /* CNS 02h: the same, 0 allowed */
    b = query(1, 0x02, 0, 0x1000, &len);
    proto_adapter(b, len, &r);
    CHECK(command_is(&r, 0x06, 0, 0x02, 0, 0x1000, 0x50, false));
    proto_lun(2, b, len, &r);
    CHECK(command_is(&r, 0x06, 3, 0x02, 0, 0x1000, 0x50, false));
    free(b);
    /* CNS 05h and 06h: the command set from SubValue4's low byte */
    b = query(1, 0x05, 0, 0x1000, &len);
    set32(b + 0x48, 0x1234);
    proto_lun(0, b, len, &r);
    CHECK(command_is(&r, 0x06, 1, 0x05, 0x34000000u, 0x1000, 0x50, false));
    set32(b + 0x2c, 0x06);
    proto_lun(0, b, len, &r);
    CHECK(command_is(&r, 0x06, 0, 0x06, 0x34000000u, 0x1000, 0x50, false));
    free(b);
    /* others, 17h too: it needs CTRATT bit 9 */
    for (size_t i = 0; i < sizeof(bad_cns) / sizeof(bad_cns[0]); i++) {
        b = query(1, bad_cns[i], 1, 0x1000, &len);
        proto_adapter(b, len, &r);
        CHECK(answered(&r, ANS_SRB_INVALID_REQUEST));
        free(b);
    }
    /* the CNS and the namespace before the length (0x21700, RE-D 1.8) */
    b = query(1, 0x04, 1, 0xfff, &len);
    proto_lun(0, b, len, &r);
    CHECK(answered(&r, ANS_SRB_INVALID_REQUEST));
    set32(b + 0x2c, 0x00);
    set32(b + 0x30, 0);
    proto_adapter(b, len, &r);
    CHECK(answered(&r, ANS_SRB_INVALID_REQUEST));
    set32(b + 0x30, 1);
    proto_adapter(b, len, &r);
    CHECK(answered(&r, ANS_SRB_BAD_SRB_BLOCK_LENGTH));
    free(b);
    /* a LUN without a namespace sends NSID 0, only an adapter request is refused */
    for (uint32_t i = 0; i < 4; i++) {
        static const uint32_t cns[4] = {0x00, 0x02, 0x03, 0x05};

        b = query(1, cns[i], 3, 0x1000, &len);
        memset(&r, 0xa5, sizeof(r));
        ans_proto_ioctl(&g_ctrl, NULL, 4, false, b, len, &r);
        CHECK(command_is(&r, 0x06, 0, cns[i], 0, 0x1000, 0x50, false));
        set32(b + 0x30, 0);
        proto_adapter(b, len, &r);
        CHECK(cns[i] == 0x02 ? command_is(&r, 0x06, 0, 0x02, 0, 0x1000, 0x50, false)
                             : answered(&r, ANS_SRB_INVALID_REQUEST));
        free(b);
    }
    /* less than 4 KiB of room; more is fine */
    b = query(1, 0x01, 0, 0xfff, &len);
    proto_lun(0, b, len, &r);
    CHECK(answered(&r, ANS_SRB_BAD_SRB_BLOCK_LENGTH));
    free(b);
    b = query(1, 0x01, 0, 0x2000, &len);
    proto_lun(0, b, len, &r);
    CHECK(command_is(&r, 0x06, 0, 0x01, 0, 0x1000, 0x50, false));
    proto_end(0, false, b, len, 0, 0, &r);
    CHECK(answered(&r, ANS_SRB_SUCCESS) && get32(b + 0x38) == 0x1000);
    /* not run, or failed: DataLength 0, the mapped SRB status */
    set32(b + 0x38, 0x2000);
    proto_lun(0, b, len, &r);
    proto_done(0, false, b, len, NULL, NULL, &r);
    CHECK(answered(&r, ANS_SRB_ERROR) && get32(b + 0x38) == 0);
    set32(b + 0x38, 0x2000);
    proto_lun(0, b, len, &r);
    proto_end(0, false, b, len, 0x002, 0, &r);
    CHECK(answered(&r, ANS_SRB_ERROR) && get32(b + 0x38) == 0);
    set32(b + 0x38, 0x2000);
    proto_lun(0, b, len, &r);
    proto_end(0, false, b, len, 0x01d, 0, &r);
    CHECK(answered(&r, ANS_SRB_OPERATION_IN_PROGRESS));
    set32(b + 0x38, 0x2000);
    proto_lun(0, b, len, &r);
    proto_end(0, false, b, len, 0x023, 0, &r);
    CHECK(answered(&r, ANS_SRB_ACCESS_DENIED));
    free(b);
}

static void test_proto_log(void)
{
    static const uint32_t controller[] = {0x01, 0x03, 0x04, 0x09, 0x80, 0x81, 0xc0,
                                          0xc1, 0xc2, 0xc4, 0xc5, 0xc8, 0xc9};
    static const uint32_t per_lun[] = {0x0a, 0x10, 0x20, 0x7f, 0xc3, 0xc6, 0xca, 0xff};
    struct ans_proto_reply r;
    struct ans_completion c;
    uint32_t len, nsid = 0, bytes = 0;
    uint8_t *b, *d;

    fixture();
    /* the health log: 512 bytes, NSID FFFFFFFFh (LPA bit 0 clear) */
    b = query(2, 0x02, 0, 0x200, &len);
    proto_lun(0, b, len, &r);
    CHECK(command_is(&r, 0x02, 0xffffffffu, 0x007f0002u, 0, 0x200, 0x50, false) &&
          upper_is(&r, 0, 0, 0, 0));
    d = pattern(0x200, 13);
    c = done_with(0, 0x55, 0);
    proto_done(0, false, b, len, &c, d, &r);
    CHECK(answered(&r, ANS_SRB_SUCCESS) && memcmp(b + 0x50, d, 0x200) == 0 &&
          get32(b + 0x38) == 0x200 && get32(b + 0x3c) == FIXED_MARK);
    free(d);
    /* RAE from SubValue4 bit 0, LSP from its bits 4:1 */
    set32(b + 0x48, 1 | (0xa << 1));
    proto_lun(0, b, len, &r);
    CHECK(command_is(&r, 0x02, 0xffffffffu, 0x007f8a02u, 0, 0x200, 0x50, false));
    free(b);
    /* too little room, or none */
    b = query(2, 0x02, 0, 0x1ff, &len);
    proto_lun(0, b, len, &r);
    CHECK(answered(&r, ANS_SRB_BAD_SRB_BLOCK_LENGTH));
    free(b);
    b = query(2, 0xc0, 0, 0, &len);
    proto_lun(0, b, len, &r);
    CHECK(answered(&r, ANS_SRB_BAD_SRB_BLOCK_LENGTH));
    free(b);
    /* LPA bit 0: the health log per namespace for a LUN request */
    g_info.lpa = 1;
    CHECK(log_query(1, false, 0x02, 0x200, &nsid, &bytes, &r) && nsid == 2 && bytes == 0x200);
    CHECK(log_query(1, true, 0x02, 0x200, &nsid, &bytes, &r) && nsid == 0xffffffffu);
    fixture();
    /* fixed sizes */
    CHECK(log_query(0, false, 0x01, 0x40, &nsid, &bytes, &r) && bytes == 0x40);
    CHECK(log_query(0, false, 0x01, 0x100, &nsid, &bytes, &r) && bytes == 0x100);
    CHECK(!log_query(0, false, 0x01, 0x3f, &nsid, &bytes, &r) &&
          answered(&r, ANS_SRB_BAD_SRB_BLOCK_LENGTH));
    CHECK(log_query(0, false, 0x03, 0x200, &nsid, &bytes, &r) && bytes == 0x200);
    CHECK(log_query(0, false, 0x09, 0x400, &nsid, &bytes, &r) && bytes == 0x200);
    CHECK(log_query(0, false, 0x04, 0x1000, &nsid, &bytes, &r) && bytes == 0x1000);
    CHECK(!log_query(0, false, 0x04, 0xfff, &nsid, &bytes, &r) &&
          answered(&r, ANS_SRB_BAD_SRB_BLOCK_LENGTH));
    CHECK(log_query(0, false, 0x80, 0x40, &nsid, &bytes, &r) && bytes == 0x40);
    CHECK(log_query(0, false, 0x81, 0x200, &nsid, &bytes, &r) && bytes == 0x200);
    CHECK(log_query(0, true, 0x06, 0x234, &nsid, &bytes, &r) && bytes == 0x234 &&
          nsid == 0xffffffffu);
    /* NSID FFFFFFFFh for the controller's logs, also for a LUN request */
    for (size_t i = 0; i < sizeof(controller) / sizeof(controller[0]); i++)
        CHECK(log_query(2, false, controller[i], 0x1000, &nsid, &bytes, &r) &&
              nsid == 0xffffffffu);
    /* the LUN's for the others, FFFFFFFFh for the adapter */
    for (size_t i = 0; i < sizeof(per_lun) / sizeof(per_lun[0]); i++) {
        CHECK(log_query(2, false, per_lun[i], 0x200, &nsid, &bytes, &r) && nsid == 3 &&
              bytes == 0x200);
        CHECK(log_query(2, true, per_lun[i], 0x200, &nsid, &bytes, &r) && nsid == 0xffffffffu);
    }
    CHECK(log_query(0, false, 0xc0, 6, &nsid, &bytes, &r) && bytes == 6 &&
          ((r.cmd.cmd.cdw10 >> 16) & 0xfff) == 0); /* 6 bytes copied, NUMD 6/4 - 1 */
    DIFF(log_query(1, false, 0x06, 0x234, &nsid, &bytes, &r) && nsid == 0xffffffffu,
         "log page 06h for a LUN: stornvme reads it with NSID FFFFFFFFh (0x21a58), the code "
         "with the LUN's");

    /* the gates: 05h LPA bit 1, 07h/08h bit 3, 0Dh bit 4, 12h/13h bit 5, 00h NVMe 2.0 too */
    {
        static const uint32_t gated[] = {0x00, 0x05, 0x07, 0x08, 0x0d, 0x12, 0x13};
        for (size_t i = 0; i < sizeof(gated) / sizeof(gated[0]); i++) {
            CHECK(!log_query(0, false, gated[i], 0x1000, &nsid, &bytes, &r) &&
                  answered(&r, ANS_SRB_INVALID_REQUEST));
        }
    }
    g_info.lpa = 0x02;
    CHECK(log_query(0, false, 0x05, 0x1000, &nsid, &bytes, &r) && nsid == 0xffffffffu &&
          bytes == 0x1000);
    b = query(2, 0x05, 0, 0x2000, &len);
    proto_lun(0, b, len, &r);
    proto_end(0, false, b, len, 0, 0, &r);
    CHECK(answered(&r, ANS_SRB_SUCCESS));
    DIFF(get32(b + 0x38) == 0x2000,
         "log page 05h: stornvme copies it from its cache and leaves DataLength as the caller "
         "set it (0x21a58); the code reads it from the controller and sets DataLength to 4 KiB");
    free(b);
    g_info.lpa = 0x08;
    CHECK(log_query(0, false, 0x07, 0x200, &nsid, &bytes, &r) && nsid == 0xffffffffu);
    CHECK(log_query(0, false, 0x08, 0x400, &nsid, &bytes, &r) && bytes == 0x400);
    CHECK(!log_query(0, false, 0x08, 0x1fc, &nsid, &bytes, &r) &&
          answered(&r, ANS_SRB_BAD_SRB_BLOCK_LENGTH));
    g_info.lpa = 0x10;
    CHECK(log_query(0, true, 0x0d, 0x200, &nsid, &bytes, &r) && nsid == 0xffffffffu);
    DIFF(log_query(0, false, 0x0d, 0x200, &nsid, &bytes, &r) && nsid == 0xffffffffu,
         "log page 0Dh for a LUN: stornvme reads it with NSID FFFFFFFFh (0x21a58), the code "
         "with the LUN's");
    g_info.lpa = 0x20;
    CHECK(log_query(0, false, 0x12, 0x400, &nsid, &bytes, &r) && nsid == 0xffffffffu &&
          bytes == 0x400);
    CHECK(log_query(1, false, 0x13, 0x1000, &nsid, &bytes, &r) && nsid == 2);
    CHECK(log_query(1, true, 0x13, 0x1000, &nsid, &bytes, &r) && nsid == 0xffffffffu);
    CHECK(!log_query(1, false, 0x13, 0xffc, &nsid, &bytes, &r) &&
          answered(&r, ANS_SRB_BAD_SRB_BLOCK_LENGTH));
    CHECK(!log_query(0, false, 0x00, 0x400, &nsid, &bytes, &r) &&
          answered(&r, ANS_SRB_INVALID_REQUEST));
    g_info.version = 0x20000;
    CHECK(log_query(0, false, 0x00, 0x400, &nsid, &bytes, &r) && nsid == 0xffffffffu);
    fixture();

    /* LPA bit 2: NUMDU, LSI from SubValue3, the offset from SubValue and SubValue2 */
    g_info.lpa = 0x04;
    b = query(2, 0x02, 0x1006, 0x200, &len);
    set32(b + 0x40, 1);
    set32(b + 0x44, 0x55);
    proto_lun(0, b, len, &r);
    CHECK(command_is(&r, 0x02, 0xffffffffu, 0x007f0002u, 0x00550000u, 0x200, 0x50, false) &&
          upper_is(&r, 0x1004, 1, 0, 0));
    free(b);
    g_info.mdts_bytes = 0;
    g_ctrl.max_transfer = 4u << 20;
    b = query(2, 0xc0, 0, 2u << 20, &len);
    proto_lun(0, b, len, &r);
    CHECK(command_is(&r, 0x02, 0xffffffffu, 0xffff00c0u, 7, 2u << 20, 0x50, false));
    free(b);
    fixture();

    /*
     * Longer than one command, without LPA bit 2, as stornvme reads it (0x7ef0, 0x20e60):
     * in pieces all the same, the count in CDW10 bits 27:16 only, no offset.
     */
    b = query(2, 0xc0, 0x1000, 0x50000, &len);
    proto_lun(0, b, len, &r);
    CHECK(command_is(&r, 0x02, 0xffffffffu, 0xc0u | (((MAX_XFER / 4 - 1) & 0xfffu) << 16), 0,
                     MAX_XFER, 0x50, false) &&
          upper_is(&r, 0, 0, 0, 0));
    proto_end(0, false, b, len, 0, 0, &r);
    CHECK(command_is(&r, 0x02, 0xffffffffu,
                     0xc0u | ((((0x50000u - MAX_XFER) / 4 - 1) & 0xfffu) << 16), 0,
                     0x50000u - MAX_XFER, 0x50 + MAX_XFER, false) &&
          upper_is(&r, 0, 0, 0, 0));
    proto_end(0, false, b, len, 0, 0, &r);
    CHECK(answered(&r, ANS_SRB_SUCCESS) && get32(b + 0x38) == 0x50000);
    free(b);
    /* with LPA bit 2, as stornvme: the rest with more commands, offset and place moved on */
    g_info.lpa = 0x04;
    b = query(2, 0xc0, 0x1000, 0x50000, &len);
    proto_lun(0, b, len, &r);
    CHECK(command_is(&r, 0x02, 0xffffffffu, 0xc0u | ((MAX_XFER / 4 - 1) << 16), 0, MAX_XFER,
                     0x50, false) &&
          upper_is(&r, 0x1000, 0, 0, 0));
    proto_end(0, false, b, len, 0, 0, &r);
    CHECK(command_is(&r, 0x02, 0xffffffffu, 0xc0u | (((0x50000u - MAX_XFER) / 4 - 1) << 16), 0,
                     0x50000u - MAX_XFER, 0x50 + MAX_XFER, false) &&
          upper_is(&r, 0x1000 + MAX_XFER, 0, 0, 0));
    proto_end(0, false, b, len, 0, 0, &r);
    CHECK(answered(&r, ANS_SRB_SUCCESS) && get32(b + 0x38) == 0x50000);
    free(b);
    /* a later piece refused as an invalid field: what was read so far (stornvme 0x20e60) */
    b = query(2, 0xc0, 0, 0x50000, &len);
    proto_lun(0, b, len, &r);
    proto_end(0, false, b, len, 0, 0, &r);
    proto_end(0, false, b, len, 0x0002, 0, &r);
    CHECK(answered(&r, ANS_SRB_SUCCESS) && get32(b + 0x38) == MAX_XFER);
    free(b);
    for (uint32_t i = 0; i < 5; i++) { /* CRD, More, DNR not looked at (0x2122c, RE-D 1.8) */
        b = query(2, 0xc0, 0, 0x50000, &len);
        proto_lun(0, b, len, &r);
        proto_end(0, false, b, len, g_bits[i], 0, &r);
        CHECK(!r.complete);
        proto_end(0, false, b, len, 0x0002 | g_bits[i], 0, &r);
        CHECK(answered(&r, ANS_SRB_SUCCESS) && get32(b + 0x38) == MAX_XFER);
        free(b);
    }
    /* the type is: 1/02h fails; so does 0/02h of the first piece, and a reset */
    b = query(2, 0xc0, 0, 0x50000, &len);
    proto_lun(0, b, len, &r);
    proto_end(0, false, b, len, 0, 0, &r);
    proto_end(0, false, b, len, 0x0102, 0, &r);
    CHECK(answered(&r, ANS_SRB_ERROR) && get32(b + 0x38) == 0);
    set32(b + 0x38, 0x50000);
    proto_lun(0, b, len, &r);
    proto_end(0, false, b, len, 0x4002, 0, &r);
    CHECK(answered(&r, ANS_SRB_ERROR) && get32(b + 0x38) == 0);
    set32(b + 0x38, 0x50000);
    proto_lun(0, b, len, &r);
    proto_end(0, false, b, len, 0, 0, &r);
    proto_done(0, false, b, len, NULL, NULL, &r);
    CHECK(answered(&r, ANS_SRB_ERROR) && get32(b + 0x38) == 0);
    free(b);
    /* any other error of a later piece fails the request */
    b = query(2, 0xc0, 0, 0x50000, &len);
    proto_lun(0, b, len, &r);
    proto_end(0, false, b, len, 0, 0, &r);
    proto_end(0, false, b, len, 0x0281, 0, &r);
    CHECK(r.complete && r.srb_status != ANS_SRB_SUCCESS && get32(b + 0x38) == 0);
    free(b);
    fixture();
    /*
     * A log of 1 to 3 bytes, sent as stornvme sends it (0x7ef0): the count is 0 dwords
     * minus one, FFFh in CDW10 bits 27:16, or NUMDL and NUMDU FFFFh with LPA bit 2; the
     * bytes asked for are copied (user's decision, findings/0092)
     */
    b = query(2, 0xc0, 0, 2, &len);
    proto_lun(0, b, len, &r);
    CHECK(!r.complete && r.cmd.bytes == 2 && ((r.cmd.cmd.cdw10 >> 16) & 0xffff) == 0x0fff &&
          (r.cmd.cmd.cdw11 & 0xffff) == 0);
    proto_end(0, false, b, len, 0, 0, &r);
    CHECK(answered(&r, ANS_SRB_SUCCESS) && get32(b + 0x38) == 2);
    free(b);
    g_info.lpa = 0x04;
    b = query(2, 0xc0, 0, 2, &len);
    proto_lun(0, b, len, &r);
    CHECK(!r.complete && r.cmd.bytes == 2 && (r.cmd.cmd.cdw10 >> 16) == 0xffff &&
          (r.cmd.cmd.cdw11 & 0xffff) == 0xffff);
    free(b);
    fixture();

    /* "Ex": the caller's own dwords; NSID by SubValue5 */
    b = query(4, 0x03ff00c0u, 0, 0x1000, &len);
    set32(b + 0x40, 0x11);
    set32(b + 0x44, 0x22);
    set32(b + 0x48, 0x33);
    proto_lun(0, b, len, &r);
    CHECK(command_is(&r, 0x02, 1, 0x03ff00c0u, 0, 0x1000, 0x68, false) &&
          upper_is(&r, 0x11, 0x22, 0x33, 0));
    d = pattern(0x1000, 17);
    c = done_with(0, 0, 0);
    proto_done(0, false, b, len, &c, d, &r);
    CHECK(answered(&r, ANS_SRB_SUCCESS) && memcmp(b + 0x68, d, 0x1000) == 0 &&
          get32(b + 0x38) == 0x1000);
    free(d);
    set32(b + 0x38, 0x1000);
    set32(b + 0x4c, 1); /* a LUN request must leave SubValue5 0 */
    proto_lun(0, b, len, &r);
    CHECK(answered(&r, ANS_SRB_INVALID_REQUEST));
    set32(b + 0x4c, 0xffffffffu);
    proto_adapter(b, len, &r);
    CHECK(command_is(&r, 0x02, 0xffffffffu, 0x03ff00c0u, 0, 0x1000, 0x68, false));
    set32(b + 0x4c, 0xfffffffeu);
    proto_adapter(b, len, &r);
    CHECK(command_is(&r, 0x02, 0xfffffffeu, 0x03ff00c0u, 0, 0x1000, 0x68, false));
    set32(b + 0x4c, 0);
    proto_adapter(b, len, &r);
    CHECK(command_is(&r, 0x02, 0, 0x03ff00c0u, 0, 0x1000, 0x68, false));
    set32(b + 0x4c, 2);
    proto_adapter(b, len, &r);
    CHECK(answered(&r, ANS_SRB_INVALID_REQUEST));
    set32(b + 0x4c, 0);
    /* only vendor logs (C0h and up) */
    set32(b + 0x2c, 0x03ff0002u);
    proto_lun(0, b, len, &r);
    CHECK(answered(&r, ANS_SRB_INVALID_REQUEST));
    set32(b + 0x2c, 0x03ff00bfu);
    proto_lun(0, b, len, &r);
    CHECK(answered(&r, ANS_SRB_INVALID_REQUEST));
    /* less room than the dwords asked for */
    set32(b + 0x2c, 0x040000c0u);
    proto_lun(0, b, len, &r);
    CHECK(answered(&r, ANS_SRB_INVALID_REQUEST));
    set32(b + 0x2c, 0x03ff00c0u);
    /* SubValue4 bit 23 */
    set32(b + 0x48, 0x00800000u);
    proto_lun(0, b, len, &r);
    DIFF(answered(&r, ANS_SRB_INVALID_REQUEST),
         "a log page \"Ex\" query with SubValue4 bit 23: stornvme refuses it (06h, 0x21a58), "
         "the code sends it");
    free(b);
    /* more than one command */
    b = query(4, 0x03ff00c0u, 1, 0x41000, &len);
    proto_lun(0, b, len, &r);
    DIFF(!r.complete, "a log page \"Ex\" query longer than one command: stornvme reads it in "
                      "pieces (0x21a58), the code refuses it (15h)");
    free(b);
}

static void test_proto_feature(void)
{
    static const uint32_t none[] = {0x01, 0x02, 0x04, 0x05, 0x06, 0x08, 0x09,
                                    0x0a, 0x0b, 0x10, 0x11, 0x80};
    static const uint32_t lun_page[] = {0x00, 0x03, 0x0f, 0x12, 0x7c, 0x7f, 0x84, 0xc0, 0xff};
    struct ans_proto_reply r;
    struct ans_completion c;
    uint32_t len;
    uint8_t *b, *d;

    fixture();
    /* the volatile write cache: no data, the answer in FixedProtocolReturnData */
    b = query(3, 0x06, 0, 0, &len);
    proto_lun(0, b, len, &r);
    CHECK(command_is(&r, 0x0a, 0xffffffffu, 0x06, 0, 0, 0x50, false) && upper_is(&r, 0, 0, 0, 0));
    c = done_with(0, 1, 0);
    proto_done(0, false, b, len, &c, NULL, &r);
    CHECK(answered(&r, ANS_SRB_SUCCESS) && get32(b + 0x3c) == 1 && get32(b + 0x38) == 0);
    /* SEL passes; 800h and up do not */
    set32(b + 0x2c, 0x706);
    proto_lun(0, b, len, &r);
    CHECK(command_is(&r, 0x0a, 0xffffffffu, 0x706, 0, 0, 0x50, false));
    set32(b + 0x2c, 0x806);
    proto_lun(0, b, len, &r);
    CHECK(answered(&r, ANS_SRB_INVALID_REQUEST));
    free(b);
    for (size_t i = 0; i < sizeof(none) / sizeof(none[0]); i++) {
        b = query(3, none[i], 0, 0, &len);
        proto_lun(1, b, len, &r);
        CHECK(command_is(&r, 0x0a, 0xffffffffu, none[i], 0, 0, 0x50, false));
        free(b);
    }
    /* SubValue must be 0 for most; for 04h (temperature threshold) it is TMPSEL/THSEL */
    b = query(3, 0x02, 1, 0, &len);
    proto_lun(0, b, len, &r);
    CHECK(answered(&r, ANS_SRB_INVALID_REQUEST));
    free(b);
    b = query(3, 0x04, 0x00110000u, 0, &len);
    proto_lun(0, b, len, &r);
    CHECK(command_is(&r, 0x0a, 0xffffffffu, 0x04, 0x00110000u, 0, 0x50, false));
    free(b);
    b = query(3, 0x03, 1, 0x1000, &len);
    proto_lun(0, b, len, &r);
    CHECK(answered(&r, ANS_SRB_INVALID_REQUEST));
    free(b);
    /* 07h never */
    b = query(3, 0x07, 0, 0, &len);
    proto_adapter(b, len, &r);
    CHECK(answered(&r, ANS_SRB_INVALID_REQUEST));
    free(b);
    /* with data: 0Ch 100h bytes, 0Dh/7Dh/7Eh 1000h, 0Eh 8, 81h 10h */
    b = query(3, 0x0c, 0, 0x100, &len);
    proto_lun(0, b, len, &r);
    CHECK(command_is(&r, 0x0a, 0xffffffffu, 0x0c, 0, 0x100, 0x50, false));
    d = pattern(0x100, 19);
    c = done_with(0, 0x99, 0);
    proto_done(0, false, b, len, &c, d, &r);
    CHECK(answered(&r, ANS_SRB_SUCCESS) && memcmp(b + 0x50, d, 0x100) == 0 &&
          get32(b + 0x38) == 0x100 && get32(b + 0x3c) == 0x99);
    free(d);
    free(b);
    b = query(3, 0x0c, 0, 0xff, &len);
    proto_lun(0, b, len, &r);
    CHECK(answered(&r, ANS_SRB_BAD_SRB_BLOCK_LENGTH));
    free(b);
    {
        static const uint32_t fid[5] = {0x0d, 0x7d, 0x7e, 0x0e, 0x81};
        static const uint32_t size[5] = {0x1000, 0x1000, 0x1000, 8, 0x10};
        for (uint32_t i = 0; i < 5; i++) {
            b = query(3, fid[i], 0, size[i], &len);
            proto_lun(2, b, len, &r);
            CHECK(command_is(&r, 0x0a, 0xffffffffu, fid[i], 0, size[i], 0x50, false));
            free(b);
        }
    }
    /* 82h, 83h: the LUN's namespace, FFFFFFFFh for the adapter */
    b = query(3, 0x82, 0, 0, &len);
    proto_lun(2, b, len, &r);
    CHECK(command_is(&r, 0x0a, 3, 0x82, 0, 0, 0x50, false));
    proto_adapter(b, len, &r);
    CHECK(command_is(&r, 0x0a, 0xffffffffu, 0x82, 0, 0, 0x50, false));
    set32(b + 0x30, 1);
    proto_lun(2, b, len, &r);
    CHECK(answered(&r, ANS_SRB_INVALID_REQUEST));
    free(b);
    /* everything else: 4 KiB, per LUN */
    for (size_t i = 0; i < sizeof(lun_page) / sizeof(lun_page[0]); i++) {
        b = query(3, lun_page[i], 0, 0x1000, &len);
        proto_lun(1, b, len, &r);
        CHECK(command_is(&r, 0x0a, 2, lun_page[i], 0, 0x1000, 0x50, false));
        proto_adapter(b, len, &r);
        CHECK(command_is(&r, 0x0a, 0xffffffffu, lun_page[i], 0, 0x1000, 0x50, false));
        free(b);
    }
    /* "Ex": FID C0h and up, DataLength bytes, CDW12-15 from SubValue2-5 */
    b = query(5, 0xc1, 0x44, 0x200, &len);
    set32(b + 0x40, 0x11);
    set32(b + 0x44, 0x22);
    set32(b + 0x48, 0x33);
    proto_lun(0, b, len, &r);
    CHECK(command_is(&r, 0x0a, 1, 0xc1, 0x44, 0x200, 0x68, false) &&
          upper_is(&r, 0x11, 0x22, 0x33, 0));
    set32(b + 0x4c, 0xffffffffu);
    proto_adapter(b, len, &r);
    CHECK(command_is(&r, 0x0a, 0xffffffffu, 0xc1, 0x44, 0x200, 0x68, false) &&
          upper_is(&r, 0x11, 0x22, 0x33, 0xffffffffu));
    proto_lun(0, b, len, &r);
    CHECK(answered(&r, ANS_SRB_INVALID_REQUEST));
    set32(b + 0x4c, 0);
    set32(b + 0x2c, 0x10);
    proto_lun(0, b, len, &r);
    CHECK(answered(&r, ANS_SRB_INVALID_REQUEST));
    free(b);
    /*
     * No limit of its own: stornvme asks for a buffer that long and answers 04h, writing
     * nothing else, when it gets none (0x140021564); the miniport's is MAX_XFER long.
     */
    b = query(5, 0xc1, 0, MAX_XFER, &len);
    proto_lun(0, b, len, &r);
    CHECK(command_is(&r, 0x0a, 1, 0xc1, 0, MAX_XFER, 0x68, false));
    free(b);
    b = query(5, 0xc1, 0, MAX_XFER + 8, &len);
    proto_lun(0, b, len, &r);
    CHECK(answered(&r, ANS_SRB_ERROR) && get32(b + 0x38) == MAX_XFER + 8 &&
          get32(b + 0x3c) == FIXED_MARK);
    set32(b + 0x4c, 0xffffffffu); /* the namespace is looked at first */
    proto_lun(0, b, len, &r);
    CHECK(answered(&r, ANS_SRB_INVALID_REQUEST));
    free(b);
    /* not run, or failed */
    b = query(3, 0x0c, 0, 0x100, &len);
    proto_lun(0, b, len, &r);
    proto_done(0, false, b, len, NULL, NULL, &r);
    CHECK(answered(&r, ANS_SRB_ERROR) && get32(b + 0x38) == 0 && get32(b + 0x3c) == FIXED_MARK);
    set32(b + 0x38, 0x100);
    proto_lun(0, b, len, &r);
    proto_end(0, false, b, len, 0x002, 0, &r);
    CHECK(answered(&r, ANS_SRB_ERROR) && get32(b + 0x38) == 0);
    free(b);
}

/* ------------------------------------------------------------------------------- */
/* IOCTL "SETPROTO" (stornvme 0x1b808, SetProtocolInfoFeatureData 0x23458)            */

static uint8_t *setproto(uint32_t type, uint32_t req, uint32_t sub, uint32_t dlen, uint32_t *len)
{
    return protocol_buf("SETPROTO", SET_PROPERTY, type, req, sub, QX_DATA, dlen, len);
}

static void test_proto_setproto(void)
{
    static const uint32_t refused_fid[] = {0x01, 0x02, 0x04, 0x06, 0x07, 0x0c, 0x0e,
                                           0x11, 0x7f, 0x80, 0x84, 0xc0};
    struct ans_proto_reply r;
    struct ans_completion c;
    uint32_t len;
    uint8_t *b, *d;

    fixture();
    /* 10h: no data, NSID FFFFFFFFh, CDW10-15 from RequestValue and the SubValues */
    b = setproto(3, 0x10, 0x44, 0, &len);
    set32(b + 0x40, 0x11);
    set32(b + 0x44, 0x22);
    set32(b + 0x48, 0x33);
    set32(b + 0x4c, 0x66);
    proto_lun(0, b, len, &r);
    CHECK(command_is(&r, 0x09, 0xffffffffu, 0x10, 0x44, 0, 0x68, true) &&
          upper_is(&r, 0x11, 0x22, 0x33, 0x66));
    c = done_with(0, 7, 0);
    proto_done(0, false, b, len, &c, NULL, &r);
    CHECK(answered(&r, ANS_SRB_SUCCESS) && get32(b + 0x38) == 0 && get32(b + 0x3c) == FIXED_MARK);
    /* SV (bit 31) passes, other bits above the FID do not */
    set32(b + 0x2c, 0x80000010u);
    proto_lun(0, b, len, &r);
    CHECK(command_is(&r, 0x09, 0xffffffffu, 0x80000010u, 0x44, 0, 0x68, true));
    set32(b + 0x2c, 0x110);
    proto_lun(0, b, len, &r);
    CHECK(answered(&r, ANS_SRB_INVALID_REQUEST));
    set32(b + 0x2c, 0x40000010u);
    proto_lun(0, b, len, &r);
    CHECK(answered(&r, ANS_SRB_INVALID_REQUEST));
    free(b);
    /* 81h: 16 bytes to the controller, copied back afterwards */
    b = setproto(3, 0x81, 0, 0x10, &len);
    memset(b + 0x68, 0x3c, 0x10);
    proto_lun(0, b, len, &r);
    CHECK(command_is(&r, 0x09, 0xffffffffu, 0x81, 0, 0x10, 0x68, true));
    d = pattern(0x10, 23);
    proto_done(0, false, b, len, &c, d, &r);
    CHECK(answered(&r, ANS_SRB_SUCCESS) && memcmp(b + 0x68, d, 0x10) == 0 &&
          get32(b + 0x38) == 0x10 && get32(b + 0x3c) == FIXED_MARK);
    free(d);
    free(b);
    b = setproto(3, 0x81, 0, 8, &len);
    proto_lun(0, b, len, &r);
    CHECK(answered(&r, ANS_SRB_BAD_SRB_BLOCK_LENGTH));
    free(b);
    /* 82h, 83h: the LUN's namespace */
    b = setproto(3, 0x83, 0, 0, &len);
    proto_lun(1, b, len, &r);
    CHECK(command_is(&r, 0x09, 2, 0x83, 0, 0, 0x68, true));
    set32(b + 0x2c, 0x82);
    proto_lun(2, b, len, &r);
    CHECK(command_is(&r, 0x09, 3, 0x82, 0, 0, 0x68, true));
    free(b);
    /* every other FID */
    for (size_t i = 0; i < sizeof(refused_fid) / sizeof(refused_fid[0]); i++) {
        b = setproto(3, refused_fid[i], 0, 0x10, &len);
        proto_lun(0, b, len, &r);
        CHECK(answered(&r, ANS_SRB_INVALID_REQUEST));
        free(b);
    }
    /* data types 3 and 5 only */
    b = setproto(1, 0x10, 0, 0, &len);
    proto_lun(0, b, len, &r);
    CHECK(answered(&r, ANS_SRB_INVALID_REQUEST));
    set32(b + 0x28, 4);
    proto_lun(0, b, len, &r);
    CHECK(answered(&r, ANS_SRB_INVALID_REQUEST));
    free(b);
    /* "Ex": FID C0h and up, DataLength bytes */
    b = setproto(5, 0xc2, 0, 0x40, &len);
    proto_lun(2, b, len, &r);
    CHECK(command_is(&r, 0x09, 3, 0xc2, 0, 0x40, 0x68, true));
    set32(b + 0x2c, 0x10);
    proto_lun(2, b, len, &r);
    CHECK(answered(&r, ANS_SRB_INVALID_REQUEST));
    free(b);
    /* longer than the buffer there is: 04h, nothing else written, as in stornvme (0x1400236e4) */
    b = setproto(5, 0xc2, 0, MAX_XFER, &len);
    proto_lun(2, b, len, &r);
    CHECK(command_is(&r, 0x09, 3, 0xc2, 0, MAX_XFER, 0x68, true));
    free(b);
    b = setproto(5, 0xc2, 0, MAX_XFER + 8, &len);
    proto_lun(2, b, len, &r);
    CHECK(answered(&r, ANS_SRB_ERROR) && get32(b + 0x38) == MAX_XFER + 8 &&
          get32(b + 0x3c) == FIXED_MARK);
    set32(b + 0x4c, 1); /* the namespace is looked at first */
    proto_lun(2, b, len, &r);
    CHECK(answered(&r, ANS_SRB_INVALID_REQUEST));
    free(b);
    /* shorter than 64h; less than 40h before the data */
    b = ioctl_buf(0x63, "SETPROTO", SET_PROPERTY);
    proto_lun(0, b, 0x63, &r);
    CHECK(answered(&r, ANS_SRB_BAD_SRB_BLOCK_LENGTH));
    free(b);
    b = protocol_buf("SETPROTO", SET_PROPERTY, 3, 0x81, 0, 0x3c, 0x30, &len);
    proto_lun(0, b, len, &r);
    CHECK(answered(&r, ANS_SRB_BAD_SRB_BLOCK_LENGTH));
    free(b);
    /* not run, or failed: DataLength 0 */
    b = setproto(3, 0x81, 0, 0x10, &len);
    CHECK(reset_ends(0, b, len, RESET_STATUS, &r) && get32(b + 0x38) == 0);
    set32(b + 0x38, 0x10);
    proto_lun(0, b, len, &r);
    proto_end(0, false, b, len, 0x002, 0, &r);
    CHECK(answered(&r, ANS_SRB_ERROR) && get32(b + 0x38) == 0);
    free(b);
    /* the checks in stornvme's order: the alignment (06h) before the data's end (15h) */
    b = protocol_buf("SETPROTO", SET_PROPERTY, 3, 0x81, 0, 0x40, 0x18, &len);
    set32(b + 0x38, 0x10);
    proto_lun(0, b, len, &r);
    DIFF(answered(&r, ANS_SRB_INVALID_REQUEST),
         "SETPROTO with a misaligned DataOffset and data that does not end the buffer: "
         "stornvme answers 06h (alignment first), the code 15h");
    free(b);
}

/* ------------------------------------------------------------------------------- */
/* "TEMPERAT", "ENDURINF", "SETTEMPT" (stornvme 0x1b628, 0x1b070, 0x1b8e8)           */

static void test_proto_temperature(void)
{
    static const uint32_t seq[7][2] = {{0, 0}, {1, 0}, {1, 1}, {2, 0}, {2, 1}, {3, 0}, {3, 1}};
    static const uint32_t temps[4] = {38, 37, 0x8000, 32};
    struct ans_proto_reply r;
    struct ans_completion c;
    uint32_t len = 0x34 + 9 * 16;
    uint8_t *b, *h;

    fixture();
    b = ioctl_buf(0x43, "TEMPERAT", QUERY_PROPERTY);
    proto_lun(0, b, 0x43, &r);
    CHECK(answered(&r, ANS_SRB_BAD_SRB_BLOCK_LENGTH));
    free(b);

    /* the descriptor zeroed and started; the health log */
    b = ioctl_buf(len, "TEMPERAT", QUERY_PROPERTY);
    memset(b + 0x1c, 0xee, len - 0x1c);
    proto_lun(0, b, len, &r);
    CHECK(command_is(&r, 0x02, 0xffffffffu, 0x007f0002u, 0, 512, 0, false));
    CHECK(get32(b + 0x1c) == 0x28 && get32(b + 0x20) == 0x28 && get16(b + 0x24) == 0x8000 &&
          get16(b + 0x26) == 0x8000 && all_are(b + 0x28, len - 0x28, 0));
    /* the composite temperature and sensors 1 and 3: four entries */
    h = health_log(0, 311);
    set16(h + 0xc8, 310);
    set16(h + 0xcc, 305);
    c = done_with(0, 0, 0);
    proto_done(0, false, b, len, &c, h, &r);
    CHECK(get16(b + 0x28) == 4 && get32(b + 0x20) == 0x18 + 4 * 16);
    for (uint32_t i = 0; i < 4; i++) {
        const uint8_t *e = b + 0x34 + 16 * i;
        CHECK(get16(e) == i && get16(e + 2) == temps[i] && get16(e + 4) == 0x8000 &&
              get16(e + 6) == 0x8000 && all_are(e + 8, 8, 0));
    }
    CHECK(all_are(b + 0x34 + 4 * 16, 5 * 16, 0));
    /* the thresholds: sensor 0 over (no WCTEMP: not under), then every sensor over and under */
    for (uint32_t k = 0; k < 7; k++) {
        uint32_t s = seq[k][0], under = seq[k][1];
        CHECK(command_is(&r, 0x0a, 0, 0x04, (s << 16) | (under << 20), 0, 0, false));
        c = done_with(0, under ? 263 + s : 343 + s, 0);
        proto_done(0, false, b, len, &c, NULL, &r);
    }
    CHECK(answered(&r, ANS_SRB_SUCCESS));
    for (uint32_t s = 0; s < 4; s++) {
        const uint8_t *e = b + 0x34 + 16 * s;
        CHECK(get16(e + 4) == 70 + s && e[8] == 1 && e[10] == 1); /* EventGenerated too */
        if (s == 0)
            CHECK(get16(e + 6) == 0x8000 && e[9] == 0);
        else
            CHECK(get16(e + 6) == ((0x10000u + s - 10u) & 0xffffu) && e[9] == 1);
    }
    free(b);

    /* WCTEMP and CCTEMP; sensor 0's under-temperature threshold when there is a WCTEMP */
    g_info.wctemp = 358;
    g_info.cctemp = 373;
    b = ioctl_buf(0x44, "TEMPERAT", QUERY_PROPERTY);
    proto_lun(0, b, 0x44, &r);
    CHECK(get16(b + 0x24) == 100 && get16(b + 0x26) == 85);
    memset(h + 0xc8, 0, 16);
    proto_done(0, false, b, 0x44, &c, h, &r);
    CHECK(get16(b + 0x28) == 1 && get32(b + 0x20) == 0x28);
    CHECK(command_is(&r, 0x0a, 0, 0x04, 0, 0, 0, false));
    proto_done(0, false, b, 0x44, &c, h, &r);
    CHECK(command_is(&r, 0x0a, 0, 0x04, 1u << 20, 0, 0, false));
    proto_done(0, false, b, 0x44, &c, h, &r);
    CHECK(answered(&r, ANS_SRB_SUCCESS));
    free(b);
    fixture();

    /*
     * Room for entry 0 only, the count says four: as stornvme, entry 1 is written too
     * (28h + 16 fits 44h) and ends 10h bytes past the buffer; entry 2 is not (48h does
     * not fit); the thresholds of entries 0 and 1 follow, entry 1's past the buffer. No
     * WCTEMP here: sensor 0's under-temperature threshold is not read.
     */
    g_slack = SLACK;
    b = ioctl_buf(0x44, "TEMPERAT", QUERY_PROPERTY);
    proto_lun(0, b, 0x44, &r);
    set16(h + 0xc8, 310);
    set16(h + 0xcc, 305);
    c = done_with(0, 0, 0);
    proto_done(0, false, b, 0x44, &c, h, &r);
    CHECK(get16(b + 0x28) == 4 && get32(b + 0x20) == 0x58 && get16(b + 0x36) == 38);
    CHECK(get16(b + 0x44) == 1 && get16(b + 0x46) == 37 && get32(b + 0x48) == 0x80008000u &&
          all_are(b + 0x4c, 8, SLACK_FILL) && all_are(b + 0x54, 0x20, SLACK_FILL));
    {
        uint32_t steps = 0;
        for (; steps < 7 && !r.complete; steps++) {
            c = done_with(0, 0x150 + steps, 0);
            proto_done(0, false, b, 0x44, &c, h, &r);
        }
        CHECK(answered(&r, ANS_SRB_SUCCESS) && steps == 3);
    }
    /* entry 1: over 151h, under 152h, both changeable, EventGenerated; entry 2 untouched */
    CHECK(get16(b + 0x48) == 0x151 - 273 && get16(b + 0x4a) == 0x152 - 273 && b[0x4c] == 1 &&
          b[0x4d] == 1 && b[0x4e] == 1 && b[0x4f] == SLACK_FILL &&
          all_are(b + 0x54, 0x20, SLACK_FILL));
    free(b);
    g_slack = 0;
    /* sensor 8: nine entries */
    b = ioctl_buf(len, "TEMPERAT", QUERY_PROPERTY);
    proto_lun(0, b, len, &r);
    set16(h + 0xd6, 300);
    proto_done(0, false, b, len, &c, h, &r);
    CHECK(get16(b + 0x28) == 9 && get32(b + 0x20) == 0x18 + 9 * 16 &&
          get16(b + 0x34 + 8 * 16) == 8 && get16(b + 0x34 + 8 * 16 + 2) == 27);
    /* a threshold not read (04 after a reset): what was written before stays */
    proto_done(0, false, b, len, NULL, NULL, &r);
    CHECK(answered(&r, ANS_SRB_ERROR) && get16(b + 0x28) == 9 &&
          get32(b + 0x20) == 0x18 + 9 * 16 && get16(b + 0x34 + 8 * 16 + 2) == 27);
    /* the log not read: the header, the rest zero; the mapped status, or the reset's */
    memset(b + 0x1c, 0xee, len - 0x1c);
    proto_lun(0, b, len, &r);
    c = done_with(0x002, 0, 0);
    proto_done(0, false, b, len, &c, h, &r);
    CHECK(answered(&r, ANS_SRB_ERROR) && get32(b + 0x1c) == 0x28 && get32(b + 0x20) == 0x28 &&
          get16(b + 0x24) == 0x8000 && get16(b + 0x26) == 0x8000 &&
          all_are(b + 0x28, len - 0x28, 0));
    memset(b + 0x1c, 0xee, len - 0x1c);
    CHECK(reset_ends(0, b, len, RESET_STATUS, &r));
    CHECK(get32(b + 0x1c) == 0x28 && get32(b + 0x20) == 0x28 && all_are(b + 0x28, len - 0x28, 0));
    proto_lun(0, b, len, &r);
    c = done_with(0, 0, 0);
    proto_done(0, false, b, len, &c, h, &r);
    c = done_with(0x01d, 0, 0);
    proto_done(0, false, b, len, &c, h, &r);
    CHECK(answered(&r, ANS_SRB_OPERATION_IN_PROGRESS));
    free(b);
    free(h);
}

static void test_proto_endurance(void)
{
    struct ans_proto_reply r;
    struct ans_completion c = done_with(0, 0, 0);
    uint8_t *b, *d;

    fixture();
    b = ioctl_buf(0x23, "ENDURINF", QUERY_PROPERTY);
    proto_lun(0, b, 0x23, &r);
    CHECK(answered(&r, ANS_SRB_INVALID_REQUEST));
    free(b);
    /* a caller that asks how big the answer is */
    for (uint32_t len = 0x24; len < 0x54; len += 0x2f) {
        b = ioctl_buf(len, "ENDURINF", QUERY_PROPERTY);
        proto_lun(0, b, len, &r);
        CHECK(answered(&r, ANS_SRB_SUCCESS) && get32(b + 0x18) == 8 && get32(b + 0x1c) == 0x38 &&
              get32(b + 0x20) == 0x38);
        free(b);
    }
    /* the endurance group log */
    b = ioctl_buf(0x54, "ENDURINF", QUERY_PROPERTY);
    memset(b + 0x1c, 0xee, 0x38);
    proto_lun(0, b, 0x54, &r);
    CHECK(command_is(&r, 0x02, 0xffffffffu, 0x007f0009u, 0, 512, 0, false));
    /* zeroed and filled in as the command goes out (0x1b250, RE-D 1.4) */
    CHECK(get32(b + 0x18) == 0 && get32(b + 0x1c) == 0x38 && get32(b + 0x20) == 0x38 &&
          all_are(b + 0x24, 0x30, 0));
    d = pattern(512, 0);
    d[5] = 7;
    proto_done(0, false, b, 0x54, &c, d, &r);
    CHECK(answered(&r, ANS_SRB_SUCCESS) && get32(b + 0x24) == 0x1d && get32(b + 0x28) == 0 &&
          get32(b + 0x30) == 7 && memcmp(b + 0x34, d + 0x30, 16) == 0 &&
          memcmp(b + 0x44, d + 0x40, 16) == 0 && get32(b + 0x18) == 0x38);
    /* a namespace in endurance group 0x0304 and NVM set 0x0102 (stornvme 0x14001b208,
       0x140020dc4); bytes 0x31-0x33 and 0x2a-0x2b written too */
    g_ns[1].endgid = 0x0304;
    g_ns[1].nvmsetid = 0x0102;
    memset(b + 0x24, 0xee, 0x30);
    proto_lun(1, b, 0x54, &r);
    CHECK(command_is(&r, 0x02, 0xffffffffu, 0x007f0009u, 0x03040000u, 512, 0, false));
    proto_done(1, false, b, 0x54, &c, d, &r);
    CHECK(answered(&r, ANS_SRB_SUCCESS) && get32(b + 0x28) == 0x0102 && get32(b + 0x30) == 7);
    g_ns[1].endgid = 0;
    g_ns[1].nvmsetid = 0;
    free(b);
    /* failed: Length 38h all the same (0x20e40), nothing of the log; all of a longer buffer
       is zeroed */
    b = ioctl_buf(0x80, "ENDURINF", QUERY_PROPERTY);
    memset(b + 0x18, 0xee, 0x68);
    CHECK(reset_ends(0, b, 0x80, RESET_STATUS, &r));
    CHECK(get32(b + 0x18) == 0x38 && get32(b + 0x1c) == 0x38 && get32(b + 0x20) == 0x38 &&
          all_are(b + 0x24, 0x5c, 0));
    memset(b + 0x18, 0xee, 0x68);
    proto_lun(0, b, 0x80, &r);
    c = done_with(0x002, 0, 0);
    proto_done(0, false, b, 0x80, &c, d, &r);
    CHECK(answered(&r, ANS_SRB_ERROR) && get32(b + 0x18) == 0x38 && get32(b + 0x1c) == 0x38 &&
          get32(b + 0x20) == 0x38 && all_are(b + 0x24, 0x5c, 0));
    c = done_with(0, 0, 0);
    memset(b + 0x18, 0xee, 0x68);
    proto_lun(0, b, 0x80, &r);
    proto_done(0, false, b, 0x80, &c, d, &r);
    CHECK(answered(&r, ANS_SRB_SUCCESS) && get32(b + 0x18) == 0x38 && get32(b + 0x30) == 7 &&
          all_are(b + 0x54, 0x2c, 0));
    free(d);
    free(b);
}

static uint8_t *settemp(uint32_t flags, uint32_t index, int threshold, uint8_t over)
{
    uint8_t *b = ioctl_buf(0x2c, "SETTEMPT", SET_TEMPERATURE);

    set32(b + 0x1c, 1);
    set32(b + 0x20, 0x10);
    set16(b + 0x24, flags);
    set16(b + 0x26, index);
    set16(b + 0x28, (uint16_t)threshold);
    b[0x2a] = over;
    return b;
}

static void test_proto_set_temperature(void)
{
    struct ans_proto_reply r;
    struct ans_completion c;
    uint8_t *b;

    fixture();
    b = ioctl_buf(0x2b, "SETTEMPT", SET_TEMPERATURE);
    proto_lun(0, b, 0x2b, &r);
    CHECK(answered(&r, ANS_SRB_BAD_SRB_BLOCK_LENGTH));
    free(b);
    /* Set Features 04h: threshold in kelvin, the sensor, under-temperature in bit 20 */
    b = settemp(1, 0, 85, 1);
    proto_lun(0, b, 0x2c, &r);
    CHECK(command_is(&r, 0x09, 0, 0x04, 358, 0, 0, false));
    c = done_with(0, 0, 0);
    proto_done(0, false, b, 0x2c, &c, NULL, &r);
    CHECK(answered(&r, ANS_SRB_SUCCESS));
    CHECK(reset_ends(0, b, 0x2c, RESET_STATUS, &r));
    proto_lun(0, b, 0x2c, &r);
    c = done_with(0x002, 0, 0);
    proto_done(0, false, b, 0x2c, &c, NULL, &r);
    CHECK(answered(&r, ANS_SRB_ERROR));
    free(b);
    b = settemp(1, 2, -10, 0);
    proto_lun(0, b, 0x2c, &r);
    CHECK(command_is(&r, 0x09, 0, 0x04, 263u | (2u << 16) | (1u << 20), 0, 0, false));
    free(b);
    b = settemp(1, 8, -273, 1);
    proto_lun(0, b, 0x2c, &r);
    CHECK(command_is(&r, 0x09, 0, 0x04, 8u << 16, 0, 0, false));
    free(b);
    /* refused: no flag, sensor 9, under-temperature of sensor 0 without WCTEMP, below 0 K */
    b = settemp(0, 0, 85, 1);
    proto_lun(0, b, 0x2c, &r);
    CHECK(answered(&r, ANS_SRB_INVALID_REQUEST));
    free(b);
    b = settemp(1, 9, 85, 1);
    proto_lun(0, b, 0x2c, &r);
    CHECK(answered(&r, ANS_SRB_INVALID_REQUEST));
    free(b);
    b = settemp(1, 0, 5, 0);
    proto_lun(0, b, 0x2c, &r);
    CHECK(answered(&r, ANS_SRB_INVALID_REQUEST));
    g_info.wctemp = 358;
    proto_lun(0, b, 0x2c, &r);
    CHECK(command_is(&r, 0x09, 0, 0x04, 278u | (1u << 20), 0, 0, false));
    fixture();
    free(b);
    b = settemp(1, 1, -274, 1);
    proto_lun(0, b, 0x2c, &r);
    CHECK(answered(&r, ANS_SRB_INVALID_REQUEST));
    free(b);
}

/* ------------------------------------------------------------------------------- */
/* "QUEUEINF", "CREATEQU", "DELETEQU", the streams (stornvme 0x8688, RE-D 1.2, 1.5)   */

#define STREAMS_OPEN 0x2d2828u
#define STREAMS_QUERY 0x2d282cu
#define STREAMS_PARAMS 0x2d2830u

/* Sends a request to LUN l, with its namespace or without: the SRB status, 0 for a command. */
static uint8_t ioctl_status(uint32_t l, bool has_ns, uint8_t *b, uint32_t len)
{
    struct ans_proto_reply r;

    memset(&r, 0xa5, sizeof(r));
    ans_proto_ioctl(&g_ctrl, has_ns ? &g_ns[l] : NULL, l + 1, false, b, len, &r);
    return r.complete ? r.srb_status : 0;
}

static void test_proto_queues(void)
{
    static const uint32_t lens[] = {0x1c, 0x20, 0x40, 0x100};
    static const struct {
        const char *signature;
        uint32_t code;
        uint8_t srb;
    } calls[] = {
        {"QUEUEINF", QUERY_PROPERTY, ANS_SRB_SUCCESS}, /* no reserved queues to tell of */
        {"QUEUEINF", SET_PROPERTY, ANS_SRB_INVALID_REQUEST},
        {"QUEUEINF", SET_TEMPERATURE, ANS_SRB_INVALID_REQUEST},
        {"QUEUEINX", QUERY_PROPERTY, ANS_SRB_INVALID_REQUEST},
        {"CREATEQU", SET_PROPERTY, ANS_SRB_INVALID_REQUEST},
        {"DELETEQU", SET_PROPERTY, ANS_SRB_INVALID_REQUEST},
        {"PROTOCOL", SET_PROPERTY, ANS_SRB_INVALID_REQUEST},
        {"PROTOCOL", 0x2d2824u, ANS_SRB_INVALID_REQUEST},
        {"PROTOCOL", 0x2d2834u, ANS_SRB_INVALID_REQUEST},
    };

    fixture();
    for (size_t i = 0; i < sizeof(calls) / sizeof(calls[0]); i++) {
        for (size_t k = 0; k < sizeof(lens) / sizeof(lens[0]); k++) {
            uint8_t *b = ioctl_buf(lens[k], calls[i].signature, calls[i].code);
            uint8_t *before = mem(lens[k], 0);

            memset(b + 0x1c, 0xee, lens[k] - 0x1c);
            memcpy(before, b, lens[k]);
            CHECK(ioctl_status(0, true, b, lens[k]) == calls[i].srb &&
                  memcmp(b, before, lens[k]) == 0);
            free(before);
            free(b);
        }
    }
}

/* Without directives (OACS bit 5 clear, as the M4), LUN FFh has no namespace either. */
static void test_proto_streams(void)
{
    uint8_t *b;

    for (uint32_t rich = 0; rich < 2; rich++) {
        if (rich)
            fixture_rich();
        else
            fixture();
        /* open: LUN FFh or no namespace before the length; the signature is not looked at */
        b = ioctl_buf(0x4c, "XXXXXXXX", STREAMS_OPEN);
        set32(b + 0x1c, 1);
        CHECK(ioctl_status(0xff, false, b, 0x4c) == ANS_SRB_INVALID_LUN);
        CHECK(ioctl_status(0xff, false, b, 0x20) == ANS_SRB_INVALID_LUN);
        CHECK(ioctl_status(3, false, b, 0x4c) == ANS_SRB_INVALID_LUN);
        CHECK(ioctl_status(3, false, b, 0x1c) == ANS_SRB_INVALID_LUN);
        CHECK(ioctl_status(0, true, b, 0x1c) == ANS_SRB_INVALID_REQUEST);
        CHECK(ioctl_status(0, true, b, 0x23) == ANS_SRB_INVALID_REQUEST);
        CHECK(ioctl_status(0, true, b, 0x4c) == ANS_SRB_ERROR);
        set32(b + 0x1c, 2);
        CHECK(ioctl_status(0, true, b, 0x4c) == ANS_SRB_INVALID_REQUEST);
        free(b);
        for (uint32_t len = 0x24; len < 0x4c; len++) { /* how big the answer is */
            b = ioctl_buf(len, "XXXXXXXX", STREAMS_OPEN);
            memset(b + 0x1c, 0xee, len - 0x1c);
            CHECK(ioctl_status(1, true, b, len) == ANS_SRB_DATA_OVERRUN && get32(b + 0x18) == 8 &&
                  get32(b + 0x1c) == 1 && get32(b + 0x20) == 0x30 &&
                  all_are(b + 0x24, len - 0x24, 0xee));
            free(b);
        }
        /* query: 24h bytes, then LUN FFh; else refused with Length 0, a namespace or not */
        b = ioctl_buf(0x24, "XXXXXXXX", STREAMS_QUERY);
        CHECK(ioctl_status(0xff, false, b, 0x23) == ANS_SRB_BAD_SRB_BLOCK_LENGTH);
        CHECK(ioctl_status(0, true, b, 0x23) == ANS_SRB_BAD_SRB_BLOCK_LENGTH);
        CHECK(ioctl_status(0xff, false, b, 0x24) == ANS_SRB_INVALID_LUN);
        CHECK(get32(b + 0x18) == 8);
        CHECK(ioctl_status(0, true, b, 0x24) == ANS_SRB_INVALID_REQUEST && get32(b + 0x18) == 0);
        set32(b + 0x18, 8);
        CHECK(ioctl_status(3, false, b, 0x24) == ANS_SRB_INVALID_REQUEST && get32(b + 0x18) == 0);
        free(b);
        /* parameters: 28h bytes, the header, then LUN FFh; else refused with Length 0 */
        b = ioctl_buf(0x28, "XXXXXXXX", STREAMS_PARAMS);
        set32(b + 0x1c, 1);
        set32(b + 0x20, 0x0c);
        CHECK(ioctl_status(0xff, false, b, 0x27) == ANS_SRB_BAD_SRB_BLOCK_LENGTH);
        CHECK(ioctl_status(0, true, b, 0x27) == ANS_SRB_BAD_SRB_BLOCK_LENGTH);
        CHECK(ioctl_status(0xff, false, b, 0x28) == ANS_SRB_INVALID_LUN);
        CHECK(ioctl_status(0, true, b, 0x28) == ANS_SRB_INVALID_REQUEST && get32(b + 0x18) == 0);
        set32(b + 0x20, 0x0b);
        CHECK(ioctl_status(0xff, false, b, 0x28) == ANS_SRB_INVALID_REQUEST);
        set32(b + 0x20, 0x0c);
        set32(b + 0x1c, 0);
        CHECK(ioctl_status(0xff, false, b, 0x28) == ANS_SRB_INVALID_REQUEST);
        CHECK(ioctl_status(2, true, b, 0x28) == ANS_SRB_INVALID_REQUEST);
        free(b);
    }
    fixture();
}

/* ------------------------------------------------------------------------------- */
/* "FIRMWARE" (stornvme IoctlFirmwareProcess 0x1ae78)                                 */

#define FW_DATA 0x38u /* DataBufferOffset */
#define RC_MARK 0xdeadbeefu

static uint8_t *firmware_buf(uint32_t function, uint32_t flags, uint32_t dlen, uint32_t *len)
{
    uint32_t n = FW_DATA + dlen;
    uint8_t *b = ioctl_buf(n, "FIRMWARE", MINIPORT_FIRMWARE);

    set32(b + 0x14, RC_MARK);
    set32(b + 0x1c, 1);
    set32(b + 0x20, 0x18);
    set32(b + 0x24, function);
    set32(b + 0x28, flags);
    set32(b + 0x2c, FW_DATA);
    set32(b + 0x30, dlen);
    *len = n;
    return b;
}

static bool fw_answered(const struct ans_proto_reply *r, const uint8_t *b, uint8_t srb, uint32_t rc)
{
    return answered(r, srb) && get32(b + 0x14) == rc;
}

/* GET_INFO into dlen bytes, header version and size; ended with the slot log. */
static uint8_t *get_info(uint32_t version, uint32_t size, uint32_t dlen, const uint8_t *log,
                         struct ans_proto_reply *r, uint32_t *len)
{
    uint8_t *b = firmware_buf(1, 1, dlen, len);
    struct ans_completion c = done_with(0, 0, 0);

    set32(b + FW_DATA, version);
    set32(b + FW_DATA + 4, size);
    proto_lun(0, b, *len, r);
    if (!r->complete)
        proto_done(0, false, b, *len, &c, log, r);
    return b;
}

static void test_proto_firmware_info(void)
{
    struct ans_proto_reply r;
    uint8_t *b, *log = mem(512, 0);
    const uint8_t *o;
    uint32_t len;

    fixture();
    log[0] = 0x01;
    memcpy(log + 8, "2000.1.0", 8);
    memcpy(log + 16, "1999.9.9", 8);
    memcpy(log + 24, "1234.5.6", 8);
    /* the request block's own checks */
    b = ioctl_buf(0x33, "FIRMWARE", MINIPORT_FIRMWARE);
    set32(b + 0x14, RC_MARK);
    proto_lun(0, b, 0x33, &r);
    CHECK(fw_answered(&r, b, ANS_SRB_BAD_SRB_BLOCK_LENGTH, RC_MARK));
    free(b);
    b = firmware_buf(1, 1, 0x20, &len);
    set32(b + 0x30, 0x21);
    proto_lun(0, b, len, &r);
    CHECK(fw_answered(&r, b, ANS_SRB_BAD_SRB_BLOCK_LENGTH, 3));
    set32(b + 0x30, 0x20);
    set32(b + 0x14, RC_MARK);
    set32(b + 0x1c, 0);
    proto_lun(0, b, len, &r);
    CHECK(fw_answered(&r, b, ANS_SRB_BAD_SRB_BLOCK_LENGTH, 3));
    set32(b + 0x1c, 1);
    set32(b + 0x14, RC_MARK);
    set32(b + 0x28, 0x40000000u); /* no FIRMWARE_REQUEST_FLAG_CONTROLLER */
    proto_lun(0, b, len, &r);
    CHECK(fw_answered(&r, b, ANS_SRB_BAD_SRB_BLOCK_LENGTH, 3));
    set32(b + 0x28, 1);
    set32(b + 0x14, RC_MARK);
    set32(b + 0x2c, 0x30);
    proto_lun(0, b, len, &r);
    CHECK(fw_answered(&r, b, ANS_SRB_BAD_SRB_BLOCK_LENGTH, 3));
    set32(b + 0x14, RC_MARK);
    set32(b + 0x2c, 0x3a);
    set32(b + 0x30, 0x1c);
    proto_lun(0, b, len, &r);
    CHECK(fw_answered(&r, b, ANS_SRB_BAD_SRB_BLOCK_LENGTH, 3));
    set32(b + 0x2c, FW_DATA);
    set32(b + 0x30, 0x20);
    set32(b + 0x14, RC_MARK);
    /* functions other than 1-3: 15h, ReturnCode left alone */
    set32(b + 0x24, 0);
    proto_lun(0, b, len, &r);
    CHECK(fw_answered(&r, b, ANS_SRB_BAD_SRB_BLOCK_LENGTH, RC_MARK));
    set32(b + 0x24, 4);
    proto_lun(0, b, len, &r);
    CHECK(fw_answered(&r, b, ANS_SRB_BAD_SRB_BLOCK_LENGTH, RC_MARK));
    /* the signature is not looked at */
    set32(b + 0x24, 1);
    memcpy(b + 4, "XXXXXXXX", 8);
    set32(b + FW_DATA, 1);
    set32(b + FW_DATA + 4, 0x10);
    proto_lun(0, b, len, &r);
    CHECK(command_is(&r, 0x02, 0xffffffffu, 0x007f0003u, 0, 512, 0, false));
    free(b);

    /* version 1: 16-byte header, 16-byte slots */
    b = get_info(1, 0x10, 0x20, log, &r, &len);
    o = b + FW_DATA;
    CHECK(fw_answered(&r, b, ANS_SRB_SUCCESS, 0));
    CHECK(get32(o) == 1 && get32(o + 4) == 0x10 && o[8] == 1 && o[9] == 1 && o[10] == 1 &&
          o[11] == 0xff && all_are(o + 12, 4, 0));
    CHECK(o[16] == 1 && o[17] == 0 && all_are(o + 18, 6, 0) && memcmp(o + 24, "2000.1.0", 8) == 0);
    free(b);
    /* a pending slot; slot 1 read only (FRMW bit 0); no download (OACS bit 2) */
    log[0] = 0x21;
    g_info.frmw = 3;
    g_info.oacs = 0;
    b = get_info(1, 0x10, 0x20, log, &r, &len);
    o = b + FW_DATA;
    CHECK(fw_answered(&r, b, ANS_SRB_SUCCESS, 0) && o[8] == 0 && o[10] == 1 && o[11] == 2 &&
          o[17] == 1);
    free(b);
    log[0] = 0x01;
    fixture();
    /* three slots */
    g_info.frmw = 6;
    b = get_info(1, 0x10, 0x40, log, &r, &len);
    o = b + FW_DATA;
    CHECK(fw_answered(&r, b, ANS_SRB_SUCCESS, 0) && o[9] == 3 && o[16 + 16] == 2 &&
          o[16 + 32] == 3 && memcmp(o + 16 + 16 + 8, "1999.9.9", 8) == 0 &&
          memcmp(o + 16 + 32 + 8, "1234.5.6", 8) == 0 && o[16 + 17] == 0);
    free(b);
    fixture();
    /* too small for the slots: OUTPUT_TOO_SMALL, the size needed, SUCCESS */
    b = get_info(1, 0x10, 0x1c, log, &r, &len);
    CHECK(fw_answered(&r, b, ANS_SRB_SUCCESS, 5) && get32(b + 0x30) == 0x20 &&
          get32(b + FW_DATA) == 1);
    free(b);
    /* less than 16 bytes */
    b = get_info(1, 0x10, 0x0c, log, &r, &len);
    CHECK(fw_answered(&r, b, ANS_SRB_BAD_SRB_BLOCK_LENGTH, 3));
    free(b);

    /* version 2: 24-byte header and slots, the alignment and largest image */
    b = get_info(2, 0x18, 0x30, log, &r, &len);
    o = b + FW_DATA;
    CHECK(fw_answered(&r, b, ANS_SRB_SUCCESS, 0));
    CHECK(get32(o) == 2 && get32(o + 4) == 0x18 && o[8] == 1 && o[9] == 1 && o[10] == 1 &&
          o[11] == 0xff && o[12] == 1 && all_are(o + 13, 3, 0) && get32(o + 16) == 4 &&
          get32(o + 20) == MAX_XFER);
    CHECK(o[24] == 1 && o[25] == 0 && memcmp(o + 32, "2000.1.0", 8) == 0 && all_are(o + 40, 8, 0));
    free(b);
    g_info.fwug = 2;
    b = get_info(2, 0x18, 0x30, log, &r, &len);
    o = b + FW_DATA;
    CHECK(fw_answered(&r, b, ANS_SRB_SUCCESS, 0) && get32(o + 16) == 0x2000 &&
          get32(o + 20) == 0x3e000);
    free(b);
    g_info.fwug = 0xff;
    b = get_info(2, 0x18, 0x30, log, &r, &len);
    CHECK(fw_answered(&r, b, ANS_SRB_SUCCESS, 0) && get32(b + FW_DATA + 16) == 4);
    free(b);
    fixture();
    /*
     * stornvme asks 16 x (i + 2) bytes for slot i in both layouts, so a version 2 slot
     * (24 bytes) is written past the buffer; the code does the same.
     */
    g_slack = SLACK;
    b = get_info(2, 0x18, 0x20, log, &r, &len);
    o = b + FW_DATA;
    CHECK(fw_answered(&r, b, ANS_SRB_SUCCESS, 0) && get32(b + 0x30) == 0x20 && o[24] == 1 &&
          o[25] == 0 && memcmp(o + 32, "2000.1.0", 8) == 0 && o[40] == SLACK_FILL);
    free(b);
    /* three slots in 30h bytes: slot 1 asks 30h, slot 2 40h: RC 5, room for 16 x 4 */
    g_info.frmw = 6;
    b = get_info(2, 0x18, 0x30, log, &r, &len);
    o = b + FW_DATA;
    CHECK(fw_answered(&r, b, ANS_SRB_SUCCESS, 5) && get32(b + 0x30) == 0x40 && o[9] == 3 &&
          o[24] == 1 && o[48] == 2 && memcmp(o + 56, "1999.9.9", 8) == 0 &&
          o[64] == SLACK_FILL);
    free(b);
    /* the same in version 1: slots of 16 bytes, so nothing past the buffer */
    b = get_info(1, 0x10, 0x30, log, &r, &len);
    o = b + FW_DATA;
    CHECK(fw_answered(&r, b, ANS_SRB_SUCCESS, 5) && get32(b + 0x30) == 0x40 && o[16] == 1 &&
          o[32] == 2 && o[48] == SLACK_FILL);
    free(b);
    fixture();
    g_slack = 0;
    /* version 2 with a small size, or less than 24 bytes */
    b = get_info(2, 0x17, 0x30, log, &r, &len);
    CHECK(fw_answered(&r, b, ANS_SRB_BAD_SRB_BLOCK_LENGTH, 3));
    free(b);
    b = get_info(2, 0x18, 0x14, log, &r, &len);
    CHECK(fw_answered(&r, b, ANS_SRB_BAD_SRB_BLOCK_LENGTH, 3));
    free(b);
    /* another version: the version 1 layout */
    b = get_info(3, 0x18, 0x20, log, &r, &len);
    CHECK(fw_answered(&r, b, ANS_SRB_SUCCESS, 0) && get32(b + FW_DATA) == 1 &&
          get32(b + FW_DATA + 4) == 0x10);
    free(b);
    /* the slot log not read */
    b = firmware_buf(1, 1, 0x20, &len);
    set32(b + FW_DATA, 1);
    set32(b + FW_DATA + 4, 0x10);
    proto_lun(0, b, len, &r);
    proto_done(0, false, b, len, NULL, NULL, &r);
    CHECK(fw_answered(&r, b, ANS_SRB_ERROR, 1));
    proto_lun(0, b, len, &r);
    proto_end(0, false, b, len, 0x002, 0, &r);
    CHECK(fw_answered(&r, b, ANS_SRB_ERROR, 1));
    free(b);
    free(log);
}

/* A DOWNLOAD request: the header (version, size), offset, image size, room for the image. */
static uint8_t *download(uint32_t version, uint32_t size, uint64_t offset, uint64_t bytes,
                         uint32_t room, uint32_t *len)
{
    uint32_t head = version == 2 && size >= 0x20 ? 0x20u : 0x18u;
    uint8_t *b = firmware_buf(2, 1, head + room, len);
    uint8_t *o = b + FW_DATA;

    set32(o, version);
    set32(o + 4, size);
    set64(o + 8, offset);
    set64(o + 16, bytes);
    for (uint32_t i = 0; i < room; i++)
        o[head + i] = (uint8_t)(i * 3u);
    return b;
}

static void test_proto_firmware_download(void)
{
    struct ans_proto_reply r;
    uint32_t len;
    uint8_t *b;

    fixture();
    /* version 1: the image at 18h */
    b = download(1, 0x18, 0x2000, 0x1000, 0x1000, &len);
    proto_lun(0, b, len, &r);
    CHECK(command_is(&r, 0x11, 0, 0x3ff, 0x800, 0x1000, FW_DATA + 0x18, true));
    proto_end(0, false, b, len, 0, 0, &r);
    CHECK(fw_answered(&r, b, ANS_SRB_SUCCESS, 0));
    free(b);
    /* version 2 (size 20h and more): at 20h; the slot is not looked at */
    b = download(2, 0x20, 0, 0x1000, 0x1000, &len);
    b[FW_DATA + 0x18] = 7;
    proto_lun(0, b, len, &r);
    CHECK(command_is(&r, 0x11, 0, 0x3ff, 0, 0x1000, FW_DATA + 0x20, true));
    free(b);
    b = download(2, 0x1c, 0, 0x1000, 0x1000, &len);
    proto_lun(0, b, len, &r);
    CHECK(command_is(&r, 0x11, 0, 0x3ff, 0, 0x1000, FW_DATA + 0x18, true));
    free(b);
    /* a version 2 header that does not fit */
    b = firmware_buf(2, 1, 0x18, &len);
    set32(b + FW_DATA, 2);
    set32(b + FW_DATA + 4, 0x20);
    set64(b + FW_DATA + 16, 4);
    proto_lun(0, b, len, &r);
    CHECK(fw_answered(&r, b, ANS_SRB_BAD_SRB_BLOCK_LENGTH, 3));
    free(b);
    /* no image, more than the buffer holds, not in dwords */
    b = download(1, 0x18, 0, 0, 0x1000, &len);
    proto_lun(0, b, len, &r);
    CHECK(fw_answered(&r, b, ANS_SRB_BAD_SRB_BLOCK_LENGTH, 3));
    free(b);
    b = download(1, 0x18, 0, 0x1004, 0x1000, &len);
    proto_lun(0, b, len, &r);
    CHECK(fw_answered(&r, b, ANS_SRB_BAD_SRB_BLOCK_LENGTH, 3));
    free(b);
    b = download(1, 0x18, 0x2002, 0x1000, 0x1000, &len);
    proto_lun(0, b, len, &r);
    CHECK(fw_answered(&r, b, ANS_SRB_BAD_SRB_BLOCK_LENGTH, 3));
    free(b);
    b = download(1, 0x18, 0, 0x1002, 0x1002, &len);
    proto_lun(0, b, len, &r);
    CHECK(fw_answered(&r, b, ANS_SRB_BAD_SRB_BLOCK_LENGTH, 3));
    free(b);
    /* more than one command: INVALID_PARAMETER */
    b = download(1, 0x18, 0, MAX_XFER + 4, MAX_XFER + 4, &len);
    proto_lun(0, b, len, &r);
    CHECK(fw_answered(&r, b, ANS_SRB_BAD_SRB_BLOCK_LENGTH, 4));
    free(b);
    b = download(1, 0x18, 0, MAX_XFER, MAX_XFER, &len);
    proto_lun(0, b, len, &r);
    CHECK(command_is(&r, 0x11, 0, MAX_XFER / 4 - 1, 0, MAX_XFER, FW_DATA + 0x18, true));
    free(b);
    /* the update granularity (FWUG x 4 KiB) for the size, not the offset */
    g_info.fwug = 1;
    b = download(1, 0x18, 0x800, 0x800, 0x800, &len);
    proto_lun(0, b, len, &r);
    CHECK(fw_answered(&r, b, ANS_SRB_BAD_SRB_BLOCK_LENGTH, 3));
    free(b);
    b = download(1, 0x18, 0x800, 0x1000, 0x1000, &len);
    proto_lun(0, b, len, &r);
    CHECK(command_is(&r, 0x11, 0, 0x3ff, 0x200, 0x1000, FW_DATA + 0x18, true));
    free(b);
    fixture();
    /* how it ended: 6 for SC 06h, 7 for 07h, else 10h, whatever the type */
    b = download(1, 0x18, 0, 0x1000, 0x1000, &len);
    proto_lun(0, b, len, &r);
    proto_done(0, false, b, len, NULL, NULL, &r);
    CHECK(fw_answered(&r, b, ANS_SRB_ERROR, 0x10));
    proto_lun(0, b, len, &r);
    proto_end(0, false, b, len, 0x106, 0, &r);
    CHECK(fw_answered(&r, b, ANS_SRB_ERROR, 6));
    proto_lun(0, b, len, &r);
    proto_end(0, false, b, len, 0x107, 0, &r);
    CHECK(fw_answered(&r, b, ANS_SRB_ERROR, 7));
    proto_lun(0, b, len, &r);
    proto_end(0, false, b, len, 0x206, 0, &r);
    CHECK(fw_answered(&r, b, ANS_SRB_ERROR, 6));
    proto_lun(0, b, len, &r);
    proto_end(0, false, b, len, 0x002, 0, &r);
    CHECK(fw_answered(&r, b, ANS_SRB_ERROR, 0x10));
    free(b);
}

/* An ACTIVATE request for slot with flags (FIRMWARE_REQUEST_FLAG_CONTROLLER added). */
static uint8_t *activate(uint32_t flags, uint8_t slot, uint32_t dlen, uint32_t *len)
{
    uint8_t *b = firmware_buf(3, 1 | flags, dlen, len);

    set32(b + FW_DATA, 1);
    set32(b + FW_DATA + 4, 0x0c);
    if (dlen > 8)
        b[FW_DATA + 8] = slot;
    return b;
}

/* ACTIVATE of slot 1 with flags, ended with status (and a retry, if any, with status2). */
static uint8_t *activated(uint32_t flags, int status, int status2, struct ans_proto_reply *r,
                          uint32_t *len)
{
    uint8_t *b = activate(flags, 1, 0x0c, len);

    proto_lun(0, b, *len, r);
    proto_end(0, false, b, *len, status, 0, r);
    if (!r->complete)
        proto_end(0, false, b, *len, status2, 0, r);
    return b;
}

static void test_proto_firmware_activate(void)
{
    static const uint32_t flags[5] = {0, 0x40000000u, 0x80000000u, 0xc0000000u, 0x10000000u};
    static const uint32_t ca[5] = {1, 0, 2, 0, 3};
    struct ans_proto_reply r;
    uint32_t len;
    uint8_t *b;

    fixture();
    /* the commit action from the flags: 30 replace only, 31 switch, 28 at once */
    for (uint32_t i = 0; i < 5; i++) {
        b = activate(flags[i], 1, 0x0c, &len);
        proto_lun(0, b, len, &r);
        CHECK(command_is(&r, 0x10, 0, 1 | (ca[i] << 3), 0, 0, 0, false));
        free(b);
    }
    g_info.frmw = 0x12; /* FRMW bit 4: at once if it can */
    b = activate(0, 1, 0x0c, &len);
    proto_lun(0, b, len, &r);
    CHECK(command_is(&r, 0x10, 0, 0x19, 0, 0, 0, false));
    free(b);
    fixture();
    b = activate(0, 0, 0x0c, &len);
    proto_lun(0, b, len, &r);
    CHECK(command_is(&r, 0x10, 0, 0x08, 0, 0, 0, false));
    free(b);
    /* a slot the controller does not have: INVALID_PARAMETER (28h) */
    b = activate(0, 2, 0x0c, &len);
    proto_lun(0, b, len, &r);
    CHECK(fw_answered(&r, b, 0x28, 3));
    free(b);
    b = activate(0, 1, 0x0b, &len);
    proto_lun(0, b, len, &r);
    CHECK(fw_answered(&r, b, ANS_SRB_BAD_SRB_BLOCK_LENGTH, 3));
    free(b);

    /* how it ended */
    b = activate(0, 1, 0x0c, &len);
    proto_lun(0, b, len, &r);
    proto_done(0, false, b, len, NULL, NULL, &r);
    CHECK(fw_answered(&r, b, ANS_SRB_ERROR, 0x10) && !r.reset_controller);
    free(b);
    b = activated(0, 0, 0, &r, &len); /* CA 1 */
    CHECK(fw_answered(&r, b, ANS_SRB_SUCCESS, 0) && r.reset_controller);
    free(b);
    b = activated(0x80000000u, 0, 0, &r, &len); /* CA 2 */
    CHECK(fw_answered(&r, b, ANS_SRB_SUCCESS, 0) && r.reset_controller);
    free(b);
    b = activated(0x40000000u, 0, 0, &r, &len); /* CA 0 */
    CHECK(fw_answered(&r, b, ANS_SRB_SUCCESS, 0) && !r.reset_controller);
    free(b);
    /* CA 3, asked for by flag bit 28: reset all the same without FRMW bit 4 (RE-B 1.13) */
    b = activated(0x10000000u, 0, 0, &r, &len);
    CHECK(fw_answered(&r, b, ANS_SRB_SUCCESS, 0) && r.reset_controller);
    /* the reset did not bring the controller up (0x1ce50) */
    ans_proto_reset_failed(b, len);
    CHECK(get32(b + 0x14) == 0x20);
    free(b);
    b = ioctl_buf(0x34, "FIRMWARE", MINIPORT_FIRMWARE);
    set32(b + 0x14, RC_MARK);
    ans_proto_reset_failed(b, 0x33); /* no firmware request */
    CHECK(get32(b + 0x14) == RC_MARK);
    ans_proto_reset_failed(b, 0x34);
    CHECK(get32(b + 0x14) == 0x20);
    ans_proto_reset_failed(NULL, 0);
    free(b);
    g_info.frmw = 0x12; /* with it no reset after a success, whatever CA was ... */
    for (uint32_t i = 0; i < 5; i++) {
        b = activated(flags[i], 0, 0, &r, &len);
        CHECK(fw_answered(&r, b, ANS_SRB_SUCCESS, 0) && !r.reset_controller);
        free(b);
    }
    b = activated(0, 0x109, 0, &r, &len); /* ... but the second try's */
    CHECK(fw_answered(&r, b, ANS_SRB_SUCCESS, 0) && r.reset_controller);
    free(b);
    b = activated(0, 0x111, 0, &r, &len);
    CHECK(fw_answered(&r, b, ANS_SRB_SUCCESS, 0) && r.reset_controller);
    free(b);
    fixture();
    b = activated(0, 0x107, 0, &r, &len);
    CHECK(fw_answered(&r, b, ANS_SRB_ERROR, 7) && !r.reset_controller);
    free(b);
    b = activated(0, 0x10b, 0, &r, &len);
    CHECK(fw_answered(&r, b, ANS_SRB_SUCCESS, 0x20) && !r.reset_controller);
    free(b);
    /* a subsystem reset: without CAP.NSSRS that fails at once (RE-B 1.3) */
    b = activated(0, 0x110, 0, &r, &len);
    CHECK(fw_answered(&r, b, ANS_SRB_SUCCESS, 0x20) && !r.reset_controller);
    free(b);
    b = activated(0, 0x4110, 0, &r, &len);
    CHECK(fw_answered(&r, b, ANS_SRB_SUCCESS, 0x20) && !r.reset_controller);
    free(b);
    g_info.cap = ~(1ull << 36);
    b = activated(0, 0x110, 0, &r, &len);
    CHECK(fw_answered(&r, b, ANS_SRB_SUCCESS, 0x20) && !r.reset_controller);
    free(b);
    g_info.cap = 1ull << 36;
    b = activated(0, 0x110, 0, &r, &len);
    CHECK(fw_answered(&r, b, ANS_SRB_SUCCESS, 0) && r.reset_controller);
    free(b);
    g_info.cap = 0;
    /* a controller reset needs nothing */
    b = activated(0, 0x111, 0, &r, &len);
    CHECK(fw_answered(&r, b, ANS_SRB_SUCCESS, 0) && r.reset_controller);
    free(b);
    b = activated(0, 0x7911, 0, &r, &len); /* with CRD, More and DNR */
    CHECK(fw_answered(&r, b, ANS_SRB_SUCCESS, 0) && r.reset_controller);
    free(b);
    b = activated(0, 0x106, 0, &r, &len);
    CHECK(fw_answered(&r, b, ANS_SRB_ERROR, 6));
    free(b);
    b = activated(0, 0x109, 0, &r, &len);
    CHECK(fw_answered(&r, b, ANS_SRB_ERROR, 0x10));
    free(b);
    b = activated(0, 0x206, 0, &r, &len);
    CHECK(fw_answered(&r, b, ANS_SRB_ERROR, 0x10));
    free(b);
    b = activated(0, 0x002, 0, &r, &len);
    CHECK(fw_answered(&r, b, ANS_SRB_ERROR, 0x10));
    free(b);
    /* CA 3 failing with another SCT 1 status: once more with CA 1 */
    b = activate(0x10000000u, 1, 0x0c, &len);
    proto_lun(0, b, len, &r);
    proto_end(0, false, b, len, 0x106, 0, &r);
    CHECK(command_is(&r, 0x10, 0, 0x09, 0, 0, 0, false));
    proto_end(0, false, b, len, 0x106, 0, &r);
    CHECK(fw_answered(&r, b, ANS_SRB_ERROR, 6));
    free(b);
    b = activated(0x10000000u, 0x109, 0, &r, &len);
    CHECK(fw_answered(&r, b, ANS_SRB_SUCCESS, 0) && r.reset_controller);
    free(b);
    b = activated(0x10000000u, 0x109, 0x109, &r, &len);
    CHECK(fw_answered(&r, b, ANS_SRB_ERROR, 0x10));
    free(b);
    b = activated(0x10000000u, 0x107, 0, &r, &len);
    CHECK(fw_answered(&r, b, ANS_SRB_ERROR, 7));
    free(b);
    b = activated(0x10000000u, 0x206, 0, &r, &len);
    CHECK(fw_answered(&r, b, ANS_SRB_ERROR, 0x10));
    free(b);
}

/* ------------------------------------------------------------------------------- */
/* SRB_FUNCTION_PROTOCOL_COMMAND (stornvme 0x1fee8, 0x20a68, 0x208a0)                 */

#define PC_DATA 0x90u

static uint8_t *pc_buf(uint32_t room, uint8_t opcode, uint32_t specific, uint32_t *len)
{
    uint32_t n = PC_DATA + room;
    uint8_t *b = mem(n, 0);

    set32(b + 0x00, 1);
    set32(b + 0x04, 0x54);
    set32(b + 0x08, 3);
    set32(b + 0x10, 0xff); /* ReturnStatus: Storport presets FFh */
    set32(b + 0x18, 0x40);
    set32(b + 0x38, specific);
    b[0x50] = opcode;
    set32(b + 0x54, 0x77); /* the command's NSID: used only with the adapter flag */
    for (uint32_t i = 0; i < 6; i++)
        set32(b + 0x78 + 4 * i, 0x10 + i);
    *len = n;
    return b;
}

static void pc_parts(uint8_t *b, uint32_t errlen, uint32_t erroff, uint32_t tolen, uint32_t tooff,
                     uint32_t fromlen, uint32_t fromoff)
{
    set32(b + 0x1c, errlen);
    set32(b + 0x2c, erroff);
    set32(b + 0x20, tolen);
    set32(b + 0x30, tooff);
    set32(b + 0x24, fromlen);
    set32(b + 0x34, fromoff);
}

static void pc_run(const struct ans_ns *ns, uint32_t nsid, uint8_t *b, uint32_t len,
                   struct ans_proto_reply *r)
{
    memset(r, 0xa5, sizeof(*r));
    ans_proto_command(&g_ctrl, ns, nsid, false, b, len, r);
}

static void pc_done(uint8_t *b, uint32_t len, const struct ans_completion *cqe,
                    const uint8_t *data, struct ans_proto_reply *r)
{
    ans_proto_done(&g_ctrl, &g_ns[0], 1, false, b, len, cqe, data, r);
}

/* Answered with SRB_STATUS_SUCCESS: the result is in ReturnStatus. */
static bool pc_status(const struct ans_proto_reply *r, const uint8_t *b, uint32_t rs)
{
    return answered(r, ANS_SRB_SUCCESS) && get32(b + 0x10) == rs;
}

/* A command built with pc_buf()/pc_parts(), run on LUN 0: refused with ReturnStatus 3? */
static bool pc_refused(uint8_t *b, uint32_t len)
{
    struct ans_proto_reply r;

    set32(b + 0x10, 0xff);
    pc_run(&g_ns[0], 1, b, len, &r);
    return pc_status(&r, b, 3);
}

static bool pc_taken(uint8_t *b, uint32_t len)
{
    struct ans_proto_reply r;

    set32(b + 0x10, 0xff);
    pc_run(&g_ns[0], 1, b, len, &r);
    return !r.complete && get32(b + 0x10) == 0;
}

static void test_proto_command(void)
{
    struct ans_proto_reply r;
    struct ans_completion c;
    uint32_t len;
    uint8_t *b, *d;

    fixture();
    /* an admin command from the device: Identify into the caller's buffer */
    b = pc_buf(0x1000, 0x06, 1, &len);
    pc_parts(b, 0, 0, 0, 0, 0x1000, PC_DATA);
    pc_run(&g_ns[0], 1, b, len, &r);
    CHECK(!r.complete && !r.io_queue && r.cmd.cmd.opcode == 0x06 && r.cmd.cmd.flags == 0 &&
          r.cmd.cmd.nsid == 1 && r.cmd.cmd.cdw10 == 0x10 && r.cmd.cmd.cdw11 == 0x11 &&
          r.cmd.cmd.cdw12 == 0x12 && r.cmd.cmd.cdw13 == 0x13 && r.cmd.cmd.cdw14 == 0x14 &&
          r.cmd.cmd.cdw15 == 0x15 && r.cmd.bytes == 0x1000 && r.cmd.buf_offset == PC_DATA &&
          !r.cmd.to_device && get32(b + 0x10) == 0);
    d = pattern(0x1000, 29);
    c = done_with(0, 0x1234, 0x5678);
    set32(b + 0x14, RC_MARK); /* ErrorCode: 0 with the success (0x20938, RE-D 1.6) */
    pc_done(b, len, &c, d, &r);
    CHECK(pc_status(&r, b, 1) && get32(b + 0x40) == 0x1234 && get32(b + 0x44) == 0x5678 &&
          memcmp(b + PC_DATA, d, 0x1000) == 0 && get32(b + 0x14) == 0);
    free(d);
    /* the NSID: the command's with the adapter flag, else the LUN's, 0 without a namespace */
    set32(b + 0x0c, 0x80000000u);
    pc_run(&g_ns[0], 1, b, len, &r);
    CHECK(!r.complete && r.cmd.cmd.nsid == 0x77);
    set32(b + 0x0c, 0);
    pc_run(NULL, 5, b, len, &r);
    CHECK(!r.complete && r.cmd.cmd.nsid == 0);
    pc_run(&g_ns[2], 3, b, len, &r);
    CHECK(!r.complete && r.cmd.cmd.nsid == 3);
    /* FUSE from CDW0 bits 9:8, nothing else of byte 1 */
    b[0x51] = 0x41;
    pc_run(&g_ns[0], 1, b, len, &r);
    CHECK(!r.complete && r.cmd.cmd.flags == 1);
    b[0x51] = 0;
    /* not run: SRB_STATUS_ERROR, ReturnStatus stays 0 */
    pc_run(&g_ns[0], 1, b, len, &r);
    pc_done(b, len, NULL, NULL, &r);
    CHECK(answered(&r, ANS_SRB_ERROR) && get32(b + 0x10) == 0);
    free(b);

    /* an I/O command to the device: on the I/O queue, nothing copied back */
    b = pc_buf(0x1000, 0x01, 2, &len);
    pc_parts(b, 0, 0, 0x1000, PC_DATA, 0, 0);
    memset(b + PC_DATA, 0x3c, 0x1000);
    pc_run(&g_ns[0], 1, b, len, &r);
    CHECK(!r.complete && r.io_queue && r.cmd.cmd.opcode == 0x01 && r.cmd.bytes == 0x1000 &&
          r.cmd.buf_offset == PC_DATA && r.cmd.to_device);
    d = pattern(0x1000, 31);
    c = done_with(0, 0, 0);
    pc_done(b, len, &c, d, &r);
    CHECK(pc_status(&r, b, 1) && all_are(b + PC_DATA, 0x1000, 0x3c));
    free(d);
    free(b);
    /* no data (Flush) */
    b = pc_buf(0, 0x00, 2, &len);
    pc_run(&g_ns[0], 1, b, len, &r);
    CHECK(!r.complete && r.io_queue && r.cmd.bytes == 0);
    pc_done(b, len, &c, NULL, &r);
    CHECK(pc_status(&r, b, 1));
    free(b);

    /* an NVMe error: ReturnStatus 2, ErrorCode DW3[31:16] with the phase tag, SUCCESS */
    b = pc_buf(0x200, 0x02, 2, &len);
    pc_parts(b, 0, 0, 0, 0, 0x200, PC_DATA);
    pc_run(&g_ns[0], 1, b, len, &r);
    c = done_with(0x281, 7, 9);
    d = pattern(0x200, 37);
    pc_done(b, len, &c, d, &r);
    CHECK(pc_status(&r, b, 2) && get32(b + 0x40) == 7 && get32(b + 0x44) == 9 &&
          get32(b + 0x14) == 0x502);
    pc_run(&g_ns[0], 1, b, len, &r);
    c.phase = 1;
    pc_done(b, len, &c, d, &r);
    CHECK(pc_status(&r, b, 2) && get32(b + 0x14) == 0x503);
    c.phase = 0;
    /* CRD, More and DNR alone are none (0xc3fc) */
    for (uint32_t i = 0; i < 5; i++) {
        struct ans_completion s = done_with(g_bits[i], 0, 0);

        set32(b + 0x14, RC_MARK);
        pc_run(&g_ns[0], 1, b, len, &r);
        pc_done(b, len, &s, d, &r);
        CHECK(pc_status(&r, b, 1) && get32(b + 0x14) == 0 && memcmp(b + PC_DATA, d, 0x200) == 0);
    }
    free(b);
    /* ... and the error information log when there is room for it */
    b = pc_buf(0x240, 0x02, 2, &len);
    pc_parts(b, 0x40, PC_DATA, 0, 0, 0x200, PC_DATA + 0x40);
    pc_run(&g_ns[0], 1, b, len, &r);
    pc_done(b, len, &c, d, &r);
    CHECK(get32(b + 0x10) == 2 && !r.complete && !r.io_queue && r.cmd.cmd.opcode == 0x02 &&
          r.cmd.cmd.nsid == 0xffffffffu && r.cmd.cmd.cdw10 == 0x000f0001u && r.cmd.bytes == 64 &&
          r.cmd.buf_offset == PC_DATA && !r.cmd.to_device);
    {
        uint8_t *e = pattern(64, 41);
        struct ans_completion ok = done_with(0, 0, 0);
        pc_done(b, len, &ok, e, &r);
        CHECK(pc_status(&r, b, 2) && memcmp(b + PC_DATA, e, 64) == 0);
        /* with DNR it was read (0xc3fc) */
        memset(b + PC_DATA, 0, 64);
        pc_run(&g_ns[0], 1, b, len, &r);
        pc_done(b, len, &c, d, &r);
        ok.status = 0x4000;
        pc_done(b, len, &ok, e, &r);
        CHECK(pc_status(&r, b, 2) && memcmp(b + PC_DATA, e, 64) == 0);
        /* the log not read: still SUCCESS, nothing copied */
        memset(b + PC_DATA, 0, 64);
        pc_run(&g_ns[0], 1, b, len, &r);
        pc_done(b, len, &c, d, &r);
        pc_done(b, len, NULL, NULL, &r);
        CHECK(pc_status(&r, b, 2) && all_are(b + PC_DATA, 64, 0));
        free(e);
    }
    free(b);
    /* 16 bytes of room: 16 bytes of the log */
    b = pc_buf(0x210, 0x02, 2, &len);
    pc_parts(b, 0x10, PC_DATA, 0, 0, 0x200, PC_DATA + 0x10);
    pc_run(&g_ns[0], 1, b, len, &r);
    pc_done(b, len, &c, d, &r);
    {
        uint8_t *e = pattern(64, 43);
        struct ans_completion ok = done_with(0, 0, 0);
        pc_done(b, len, &ok, e, &r);
        CHECK(pc_status(&r, b, 2) && memcmp(b + PC_DATA, e, 16) == 0);
        free(e);
    }
    free(b);
    free(d);

    /* checks that end with ReturnStatus not written */
    b = pc_buf(0, 0x00, 1, &len);
    set32(b + 0x08, 2);
    pc_run(&g_ns[0], 1, b, len, &r);
    CHECK(pc_status(&r, b, 0xff));
    free(b);
    b = mem(0x13, 0);
    pc_run(&g_ns[0], 1, b, 0x13, &r);
    CHECK(answered(&r, ANS_SRB_SUCCESS));
    free(b);
    pc_run(&g_ns[0], 1, NULL, 0, &r);
    CHECK(answered(&r, ANS_SRB_SUCCESS));
    /* ReturnStatus 3, SRB SUCCESS: the header */
    b = mem(0x53, 0);
    set32(b + 0x08, 3);
    pc_run(&g_ns[0], 1, b, 0x53, &r);
    CHECK(pc_status(&r, b, 3));
    free(b);
    b = pc_buf(0, 0x00, 1, &len);
    set32(b, 2);
    CHECK(pc_refused(b, len));
    set32(b, 1);
    set32(b + 0x04, 0x50);
    CHECK(pc_refused(b, len));
    set32(b + 0x04, 0x54);
    set32(b + 0x18, 0x20);
    CHECK(pc_refused(b, len));
    set32(b + 0x18, 0x40);
    CHECK(pc_taken(b, len));
    /* the command read past a buffer of 54h-8Fh bytes, as stornvme reads it (0x14001ff30) */
    CHECK(pc_taken(b, 0x60) && pc_taken(b, 0x54) && pc_refused(b, 0x53));
    pc_run(&g_ns[0], 1, b, 0x54, &r);
    CHECK(!r.complete && r.cmd.cmd.cdw10 == 0x10 && r.cmd.cmd.cdw15 == 0x15);
    /* CommandSpecific 1 or 2 */
    set32(b + 0x38, 0);
    CHECK(pc_refused(b, len));
    set32(b + 0x38, 3);
    CHECK(pc_refused(b, len));
    free(b);
    /* each part: after the header, 8-aligned, inside the buffer */
    b = pc_buf(0x100, 0x02, 1, &len);
    pc_parts(b, 0, 0, 0, 0, 0x100, 0x88);
    CHECK(pc_refused(b, len));
    pc_parts(b, 0, 0, 0, 0, 0x80, 0x94);
    CHECK(pc_refused(b, len));
    pc_parts(b, 0, 0, 0, 0, 0x101, PC_DATA);
    CHECK(pc_refused(b, len));
    pc_parts(b, 0, 0, 0, 0, 0x100, PC_DATA);
    CHECK(pc_taken(b, len));
    pc_parts(b, 0x10, 0x88, 0, 0, 0x80, 0xa0);
    CHECK(pc_refused(b, len));
    pc_parts(b, 0x10, 0x94, 0, 0, 0x80, 0xa0);
    CHECK(pc_refused(b, len));
    pc_parts(b, 0x10, 0x188, 0, 0, 0x80, 0xa0);
    CHECK(pc_refused(b, len));
    pc_parts(b, 0x10, PC_DATA, 0, 0, 0x80, 0xa0);
    CHECK(pc_taken(b, len));
    /* in order: error information, to the device, from the device */
    pc_parts(b, 0x10, PC_DATA, 0, 0, 0x80, 0x98);
    CHECK(pc_refused(b, len));
    b[0x50] = 0x01;
    pc_parts(b, 0x10, PC_DATA, 0x10, 0x98, 0, 0);
    CHECK(pc_refused(b, len));
    pc_parts(b, 0x10, PC_DATA, 0x10, 0xa0, 0, 0);
    CHECK(pc_taken(b, len));
    pc_parts(b, 0, 0, 0x10, 0x188, 0, 0);
    CHECK(pc_refused(b, len));
    b[0x50] = 0x03;
    pc_parts(b, 0, 0, 0x10, PC_DATA, 0x10, 0x98);
    CHECK(pc_refused(b, len));
    pc_parts(b, 0, 0, 0x10, PC_DATA, 0x10, 0xa0);
    CHECK(pc_taken(b, len));
    /* the data transfer bits of the opcode against the parts */
    b[0x50] = 0x00;
    pc_parts(b, 0, 0, 0, 0, 0x10, PC_DATA);
    CHECK(pc_refused(b, len));
    pc_parts(b, 0, 0, 0x10, PC_DATA, 0, 0);
    CHECK(pc_refused(b, len));
    b[0x50] = 0xc1;
    pc_parts(b, 0, 0, 0, 0, 0, 0);
    CHECK(pc_refused(b, len));
    pc_parts(b, 0, 0, 0x10, PC_DATA, 0x10, 0xa0);
    CHECK(pc_refused(b, len));
    pc_parts(b, 0, 0, 0x10, PC_DATA, 0, 0);
    CHECK(pc_taken(b, len));
    b[0x50] = 0xc2;
    pc_parts(b, 0, 0, 0x10, PC_DATA, 0, 0);
    CHECK(pc_refused(b, len));
    pc_parts(b, 0, 0, 0x10, PC_DATA, 0x10, 0xa0);
    CHECK(pc_refused(b, len));
    pc_parts(b, 0, 0, 0, 0, 0x10, PC_DATA);
    CHECK(pc_taken(b, len));
    b[0x50] = 0xc3;
    pc_parts(b, 0, 0, 0, 0, 0, 0);
    CHECK(pc_taken(b, len));
    free(b);
    /* more than one command carries: ReturnStatus 3, SRB 15h */
    b = pc_buf(MAX_XFER + 8, 0x02, 2, &len);
    pc_parts(b, 0, 0, 0, 0, MAX_XFER + 4, PC_DATA);
    pc_run(&g_ns[0], 1, b, len, &r);
    CHECK(answered(&r, ANS_SRB_BAD_SRB_BLOCK_LENGTH) && get32(b + 0x10) == 3);
    pc_parts(b, 0, 0, 0, 0, MAX_XFER, PC_DATA);
    CHECK(pc_taken(b, len));
    free(b);

    /* both ways (opcode bits 11): the data area is the "from device" part */
    b = pc_buf(0x20, 0x03, 2, &len);
    pc_parts(b, 0, 0, 0x10, PC_DATA, 0x10, PC_DATA + 0x10);
    memset(b + PC_DATA, 0x3c, 0x20);
    pc_run(&g_ns[0], 1, b, len, &r);
    CHECK(!r.complete && r.cmd.bytes == 0x10 && r.cmd.buf_offset == PC_DATA + 0x10);
    d = pattern(0x10, 47);
    c = done_with(0, 0, 0);
    pc_done(b, len, &c, d, &r);
    CHECK(pc_status(&r, b, 1));
    DIFF(memcmp(b + PC_DATA + 0x10, d, 0x10) == 0,
         "a command with data both ways: stornvme lets the controller use the \"from device\" "
         "part (0x20a68), so what it writes arrives there; the code sends that part to the "
         "device and never copies the answer back");
    free(d);
    free(b);
}

/* The request in b on LUN 0, every command of it ended with status: SUCCESS at the end? */
static bool proto_good(uint8_t *b, uint32_t len, int status)
{
    struct ans_proto_reply r;
    uint32_t steps = 0;

    proto_lun(0, b, len, &r);
    for (; !r.complete && steps < 24; steps++)
        proto_end(0, false, b, len, status, 0, &r);
    return steps > 0 && r.srb_status == ANS_SRB_SUCCESS;
}

/* Success: SCT 0 and SC 0, whatever CRD, More and DNR say (stornvme 0xc3fc, RE-D 2.2). */
static void test_proto_status_bits(void)
{
    uint32_t len;
    uint8_t *b;

    fixture();
    for (uint32_t i = 0; i < 5; i++) {
        b = query(1, 0x01, 0, 0x1000, &len);
        CHECK(proto_good(b, len, g_bits[i]) && get32(b + 0x38) == 0x1000);
        free(b);
        b = query(2, 0x02, 0, 0x200, &len);
        CHECK(proto_good(b, len, g_bits[i]) && get32(b + 0x38) == 0x200);
        free(b);
        b = query(3, 0x06, 0, 0, &len);
        CHECK(proto_good(b, len, g_bits[i]) && get32(b + 0x3c) == 0);
        free(b);
        b = setproto(3, 0x81, 0, 0x10, &len);
        CHECK(proto_good(b, len, g_bits[i]) && get32(b + 0x38) == 0x10);
        free(b);
        b = ioctl_buf(0x34 + 9 * 16, "TEMPERAT", QUERY_PROPERTY);
        CHECK(proto_good(b, 0x34 + 9 * 16, g_bits[i]));
        free(b);
        b = ioctl_buf(0x54, "ENDURINF", QUERY_PROPERTY);
        CHECK(proto_good(b, 0x54, g_bits[i]) && get32(b + 0x24) == 0x1d);
        free(b);
        b = settemp(1, 0, 85, 1);
        CHECK(proto_good(b, 0x2c, g_bits[i]));
        free(b);
        b = firmware_buf(1, 1, 0x20, &len);
        set32(b + FW_DATA, 1);
        set32(b + FW_DATA + 4, 0x10);
        CHECK(proto_good(b, len, g_bits[i]) && get32(b + 0x14) == 0);
        free(b);
        b = download(1, 0x18, 0, 0x1000, 0x1000, &len);
        CHECK(proto_good(b, len, g_bits[i]) && get32(b + 0x14) == 0);
        free(b);
        b = activate(0, 1, 0x0c, &len);
        CHECK(proto_good(b, len, g_bits[i]) && get32(b + 0x14) == 0);
        free(b);
    }
}

/* Random requests built mostly right, then damaged here and there. */
static void test_proto_fuzz(void)
{
    static const int statuses[9] = {0, 0, 0, 0x002, 0x106, 0x10b, 0x110, 0x206, 0x6000};

    g_slack = SLACK;
    for (uint32_t it = 0; it < 30000; it++) {
        static const uint32_t codes[4] = {QUERY_PROPERTY, STREAMS_OPEN, STREAMS_QUERY,
                                          STREAMS_PARAMS};
        uint32_t kind = rnd() % 9, len = 0, room = 0;
        uint32_t l = rnd() % 3;
        bool adapter = (rnd() & 3) == 0;
        struct ans_proto_reply r;
        const char *p = NULL;
        uint8_t *b = NULL;
        bool reset = false; /* the last command ended without a completion */

        if (rnd() & 1)
            fixture_rich();
        else
            fixture();
        switch (kind) {
            case 0: case 1: { /* PROTOCOL / SETPROTO */
                static const uint32_t dl[] = {0, 4, 8, 0x10, 0x40, 0x100, 0x200, 0x234, 0x1000};
                uint32_t type = 1 + rnd() % 5;
                uint32_t req = (rnd() & 1) ? rnd() % 0x100 : rnd();
                b = protocol_buf(kind ? "SETPROTO" : "PROTOCOL",
                                 kind ? SET_PROPERTY : QUERY_PROPERTY, type, req, rnd() % 4, (rnd() & 1) ? QX_DATA : Q_DATA,
                                 dl[rnd() % (sizeof(dl) / sizeof(dl[0]))], &len);
                set32(b + 0x48, rnd() % 4);
                if (len >= 0x50)
                    set32(b + 0x4c, (rnd() & 1) ? 0 : rnd());
                break;
            }
            case 2:
                len = 0x34 + 16 * (rnd() % 10);
                b = ioctl_buf(len, "TEMPERAT", QUERY_PROPERTY);
                break;
            case 3:
                len = 0x20 + rnd() % 0x40;
                b = ioctl_buf(len, "ENDURINF", QUERY_PROPERTY);
                break;
            case 4:
                b = settemp(rnd() % 2, rnd() % 10, (int)(rnd() % 400) - 300, (uint8_t)(rnd() % 2));
                len = 0x2c;
                break;
            case 5: { /* FIRMWARE, with room for the headers its functions read first */
                uint32_t function = 1 + rnd() % 3;
                room = 0x18 + 4 * (rnd() % 0x20);
                b = firmware_buf(function, 1 | (rnd() & 0xd0000000u), room, &len);
                set32(b + FW_DATA, 1 + rnd() % 2);
                set32(b + FW_DATA + 4, 0x10 + 4 * (rnd() % 6));
                set64(b + FW_DATA + 8, 4 * (uint64_t)(rnd() % 4));
                set64(b + FW_DATA + 16, 4 * (uint64_t)(rnd() % 0x10));
                b[FW_DATA + 8] = (uint8_t)(rnd() % 3);
                break;
            }
            case 8: /* QUEUEINF and the streams */
                len = 0x1c + rnd() % 0x40;
                b = ioctl_buf(len, "QUEUEINF", codes[rnd() % 4]);
                for (uint32_t at = 0x1c; at + 4 <= len && at < 0x24; at += 4)
                    set32(b + at, rnd() % 3 ? 1 : rnd() % 0x20);
                break;
            default: { /* PROTOCOL_COMMAND */
                uint32_t parts = rnd() % 4;
                b = pc_buf(0x100, (uint8_t)rnd(), 1 + rnd() % 2, &len);
                pc_parts(b, parts & 1 ? 0x10 * (rnd() % 5) : 0, PC_DATA + 8 * (rnd() % 4),
                         parts & 2 ? 0x10 * (rnd() % 5) : 0, PC_DATA + 0x20 + 8 * (rnd() % 4),
                         rnd() & 1 ? 0x10 * (rnd() % 5) : 0, PC_DATA + 0x80 + 8 * (rnd() % 4));
                if (rnd() & 1)
                    set32(b + 0x0c, 0x80000000u);
                break;
            }
        }
        /*
         * Damage a few bytes of the header; not a firmware request's DataBufferOffset and
         * DataBufferLength, which GET_INFO and DOWNLOAD read past (a reported bug).
         */
        for (uint32_t k = rnd() % 3; k > 0; k--) {
            uint32_t at = rnd() % (len < 0x50 ? len : 0x50);
            if (kind == 5 && at >= 0x2c && at < 0x34)
                continue;
            b[at] = (uint8_t)rnd();
        }
        memset(&r, 0xa5, sizeof(r));
        if (kind == 6 || kind == 7)
            ans_proto_command(&g_ctrl, &g_ns[l], l + 1, adapter, b, len, &r);
        else
            ans_proto_ioctl(&g_ctrl, &g_ns[l], l + 1, adapter, b, len, &r);
        for (uint32_t step = 0; !r.complete; step++) {
            struct ans_completion c = done_with(statuses[rnd() % 9], rnd() % 400, rnd());
            uint8_t *data;

            if (step == 24) {
                p = "more than 24 commands";
                break;
            }
            if (r.cmd.bytes > 2u * 1024u * 1024u) {
                p = "a command larger than 2 MiB";
                break;
            }
            if (r.cmd.to_device && (uint64_t)r.cmd.buf_offset + r.cmd.bytes > len) {
                p = "data taken from past the buffer";
                break;
            }
            data = pattern(r.cmd.bytes, rnd());
            reset = rnd() % 6 == 0;
            ans_proto_done(&g_ctrl, &g_ns[l], l + 1, adapter, b, len, reset ? NULL : &c, data,
                           &r);
            free(data);
        }
        if (!p && r.complete) {
            switch (r.srb_status) {
                case ANS_SRB_SUCCESS: case ANS_SRB_ERROR: case ANS_SRB_INVALID_REQUEST:
                case ANS_SRB_BAD_SRB_BLOCK_LENGTH: case ANS_SRB_ACCESS_DENIED:
                case ANS_SRB_OPERATION_IN_PROGRESS: case 0x28:
                    break;
                case RESET_STATUS: /* SETPROTO, TEMPERAT, ENDURINF, SETTEMPT */
                    if (!reset || kind < 1 || kind > 4)
                        p = "BUS_RESET without a reset, or where stornvme says 04";
                    break;
                case ANS_SRB_DATA_OVERRUN: case ANS_SRB_INVALID_LUN:
                    if (kind != 8)
                        p = "a streams answer from another request";
                    break;
                default:
                    p = "an SRB status stornvme does not answer with";
                    break;
            }
        }
        g_checks++;
        if (p) {
            g_failures++;
            if (g_prints > 0) {
                g_prints--;
                printf("    FAIL request kind %u, %u bytes: %s\n", kind, len, p);
            }
        }
        free(b);
    }
    fixture();
}

/* ------------------------------------------------------------------------------- */
/* Resource requirements                                                             */

struct res_desc {
    uint8_t option, type, id;
};

#define R_MEM(id) {0, 3, id}
#define R_INT(id) {0, ANS_RES_TYPE_INTERRUPT, id}
#define R_ALT(id) {ANS_RES_ALTERNATIVE, ANS_RES_TYPE_INTERRUPT, id}
#define R_PORT(id) {0, 1, id}

/* An IO_RESOURCE_REQUIREMENTS_LIST: lists alternative lists of counts[i] descriptors. */
static uint8_t *res_list(uint32_t lists, const uint32_t *counts, const struct res_desc *d,
                         uint32_t *len)
{
    uint32_t n = ANS_RES_HEADER, off = ANS_RES_HEADER, k = 0;
    uint8_t *b;

    for (uint32_t l = 0; l < lists; l++)
        n += ANS_RES_LIST_HEADER + counts[l] * ANS_RES_DESCRIPTOR;
    b = mem(n, 0);
    set32(b, n);
    set32(b + 4, 0xf); /* InterfaceType */
    set32(b + 28, lists);
    for (uint32_t l = 0; l < lists; l++) {
        set16(b + off, 1);
        set16(b + off + 2, 1);
        set32(b + off + 4, counts[l]);
        off += ANS_RES_LIST_HEADER;
        for (uint32_t i = 0; i < counts[l]; i++, k++) {
            uint8_t *e = b + off;
            for (uint32_t j = 2; j < ANS_RES_DESCRIPTOR; j++)
                e[j] = (uint8_t)(d[k].id * 31u + j);
            e[0] = d[k].option;
            e[1] = d[k].type;
            off += ANS_RES_DESCRIPTOR;
        }
    }
    *len = n;
    return b;
}

/* Filters have (keep interrupts) and compares it with want byte for byte. */
static bool res_case(uint32_t lists, const uint32_t *have_counts, const struct res_desc *have,
                     const uint32_t *want_counts, const struct res_desc *want, uint32_t keep,
                     uint32_t kept, uint32_t removed)
{
    uint32_t hlen, wlen;
    uint8_t *h = res_list(lists, have_counts, have, &hlen);
    uint8_t *w = res_list(lists, want_counts, want, &wlen);
    struct ans_res_result res;
    bool ok;

    memset(&res, 0xa5, sizeof(res));
    ok = ans_res_filter(h, hlen, keep, &res) && get32(h) == wlen && memcmp(h, w, wlen) == 0 &&
         res.lists == lists && res.kept == kept && res.removed == removed;
    free(h);
    free(w);
    return ok;
}

/* Must be refused, the buffer unchanged. */
static bool res_refused(uint8_t *b, uint32_t len)
{
    struct ans_res_result res;
    uint8_t *copy = mem(len, 0);
    bool ok;

    if (len)
        memcpy(copy, b, len);
    memset(&res, 0xa5, sizeof(res));
    ok = !ans_res_filter(b, len, ANS_RES_KEEP_INTERRUPTS, &res) &&
         (len == 0 || memcmp(b, copy, len) == 0) && res.lists == 0 && res.kept == 0 &&
         res.removed == 0;
    free(copy);
    return ok;
}

static void test_resfilter(void)
{
    /* the controller's node: four memory ranges, five interrupts */
    static const struct res_desc m4[9] = {R_MEM(1), R_MEM(2), R_MEM(3), R_MEM(4), R_INT(5),
                                          R_INT(6), R_INT(7), R_INT(8), R_INT(9)};
    static const struct res_desc m4_kept[6] = {R_MEM(1), R_MEM(2), R_MEM(3),
                                               R_MEM(4), R_INT(5), R_INT(6)};
    static const struct res_desc m4_none[4] = {R_MEM(1), R_MEM(2), R_MEM(3), R_MEM(4)};
    /* interrupts with alternatives */
    static const struct res_desc alts[8] = {R_INT(1), R_ALT(2), R_INT(3), R_ALT(4),
                                            R_INT(5), R_ALT(6), R_ALT(7), R_MEM(8)};
    static const struct res_desc alts_kept[5] = {R_INT(1), R_ALT(2), R_INT(3), R_ALT(4), R_MEM(8)};
    /* other descriptors between the interrupts */
    static const struct res_desc mixed[7] = {R_INT(1), R_MEM(2), R_INT(3), R_PORT(4),
                                             R_INT(5), R_MEM(6), R_INT(7)};
    static const struct res_desc mixed_kept[5] = {R_INT(1), R_MEM(2), R_INT(3), R_PORT(4),
                                                  R_MEM(6)};
    /* a memory descriptor marked as an alternative after a dropped interrupt stays */
    static const struct res_desc odd[4] = {R_INT(1), R_INT(2), R_INT(3),
                                           {ANS_RES_ALTERNATIVE, 3, 4}};
    static const struct res_desc odd_kept[3] = {R_INT(1), R_INT(2), {ANS_RES_ALTERNATIVE, 3, 4}};
    /* two alternative lists */
    static const struct res_desc two[9] = {R_MEM(1), R_INT(2), R_INT(3), R_INT(4),
                                           R_INT(5), R_INT(6), R_INT(7), R_INT(8), R_MEM(9)};
    static const struct res_desc two_kept[6] = {R_MEM(1), R_INT(2), R_INT(3),
                                                R_INT(5), R_INT(6), R_MEM(9)};
    static const uint32_t c9[1] = {9}, c6[1] = {6}, c4[1] = {4}, c8[1] = {8}, c5[1] = {5};
    static const uint32_t c7[1] = {7}, c3[1] = {3};
    static const uint32_t two_c[2] = {4, 5}, two_kc[2] = {3, 3};
    struct ans_res_result res;
    uint32_t len;
    uint8_t *b;

    CHECK(res_case(1, c9, m4, c6, m4_kept, ANS_RES_KEEP_INTERRUPTS, 2, 3));
    CHECK(res_case(1, c9, m4, c4, m4_none, 0, 0, 5));
    CHECK(res_case(1, c9, m4, c9, m4, 9, 5, 0));
    CHECK(res_case(1, c8, alts, c5, alts_kept, 2, 2, 3));
    CHECK(res_case(1, c7, mixed, c5, mixed_kept, 2, 2, 2));
    CHECK(res_case(1, c4, odd, c3, odd_kept, 2, 2, 1));
    CHECK(res_case(2, two_c, two, two_kc, two_kept, 2, 4, 3));
    CHECK(res_case(2, two_kc, two_kept, two_kc, two_kept, 2, 4, 0));

    /* a buffer larger than the list: the rest is not touched */
    b = res_list(1, c9, m4, &len);
    {
        uint8_t *big = mem(len + 64, 0x77);
        memcpy(big, b, len);
        CHECK(ans_res_filter(big, len + 64, 2, &res) && get32(big) == len - 96 &&
              all_are(big + len, 64, 0x77) && res.removed == 3);
        free(big);
    }
    /* malformed: false, nothing changed */
    CHECK(res_refused(b, len - 1));     /* ListSize larger than the buffer */
    CHECK(res_refused(NULL, 0));
    CHECK(res_refused(b, 31));
    set32(b, 31);                       /* ListSize smaller than the header */
    CHECK(res_refused(b, len));
    set32(b, len - 16);                 /* ends inside a descriptor */
    CHECK(res_refused(b, len));
    set32(b, len);
    set32(b + 36, 10);                  /* Count past the list */
    CHECK(res_refused(b, len));
    set32(b + 36, 0x08000000u);         /* Count x 32 wraps */
    CHECK(res_refused(b, len));
    set32(b + 36, 0xffffffffu);
    CHECK(res_refused(b, len));
    set32(b + 36, 9);
    set32(b + 28, 2);                   /* a second list that is not there */
    CHECK(res_refused(b, len));
    set32(b + 28, 0xffffffffu);
    CHECK(res_refused(b, len));
    free(b);
    /* no alternative lists: nothing to do */
    b = res_list(0, c9, m4, &len);
    {
        uint8_t copy[32];
        memcpy(copy, b, 32);
        memset(&res, 0xa5, sizeof(res));
        CHECK(len == 32 && ans_res_filter(b, len, 2, &res) && memcmp(b, copy, 32) == 0 &&
              res.lists == 0 && res.kept == 0 && res.removed == 0);
    }
    free(b);
}

/* ------------------------------------------------------------------------------- */
/* _DSD                                                                              */

#define ACPI_BUF (80u * 1024u)

struct acpi_buf {
    uint8_t b[ACPI_BUF];
    uint32_t n;
};

static void put16(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
}

static void put32(uint8_t *p, uint32_t v)
{
    put16(p, v);
    put16(p + 2, v >> 16);
}

/* Appends an argument; returns where its data starts (for packages, filled after). */
static uint32_t arg(struct acpi_buf *a, uint16_t type, const void *data, uint16_t len)
{
    uint32_t at = a->n;
    uint32_t size = 4 + (len > 4 ? len : 4u);

    put16(a->b + at, type);
    put16(a->b + at + 2, len);
    memset(a->b + at + 4, 0, size - 4);
    if (data)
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
    uint32_t len = a->n - at - 4;
    put16(a->b + at, 3);
    put16(a->b + at + 2, len);
}

static void prop(struct acpi_buf *a, const char *key, uint32_t value, uint16_t int_len)
{
    uint32_t p = begin_package(a);
    uint8_t v[8] = {0};

    put32(v, value);
    arg(a, 1, key, (uint16_t)(strlen(key) + 1));
    arg(a, 0, v, int_len);
    end_package(a, p);
}

static const uint8_t uuid[16] = {0x14, 0xd8, 0xff, 0xda, 0xba, 0x6e, 0x8c, 0x4d,
                                 0x8a, 0x91, 0xbc, 0x9b, 0xbf, 0x4a, 0xa3, 0x01};

static void prop_str(struct acpi_buf *a, const char *key, const char *s)
{
    uint32_t p = begin_package(a);

    arg(a, 1, key, (uint16_t)(strlen(key) + 1));
    arg(a, 1, s, (uint16_t)(strlen(s) + 1));
    end_package(a, p);
}

static void prop_ints(struct acpi_buf *a, const char *key, const uint32_t *v, uint32_t n)
{
    uint32_t p = begin_package(a), q;

    arg(a, 1, key, (uint16_t)(strlen(key) + 1));
    q = begin_package(a);
    for (uint32_t i = 0; i < n; i++) {
        uint8_t w[4];
        put32(w, v[i]);
        arg(a, 0, w, 4);
    }
    end_package(a, q);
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

static void dsd_begin(struct acpi_buf *a, uint32_t *props)
{
    memset(a, 0, sizeof(*a));
    a->n = 12;
    arg(a, 2, uuid, 16);
    *props = begin_package(a);
}

static void dsd_end(struct acpi_buf *a, uint32_t props)
{
    end_package(a, props);
    put32(a->b, 0x426f6541);
    put32(a->b + 4, a->n);
    put32(a->b + 8, 2);
}

/*
 * The _DSD of SLNT0001 for the M4 MacBook Pro as ACPI hands it back: since plan 0014's group 9
 * every property of the hardware the device tree has (tree true; the firmware's host test,
 * AnsNode.asl at 12c49b6, measured 1813 bytes), before only the first four (366 bytes,
 * findings/0086).
 */
static void build_m4_dsd_whole(struct acpi_buf *a, bool tree)
{
    static const char *const mem[] = {"ans-9", "ans-0", "sart-ans-0", "ans-pmgr", "ans-1",
                                      "ans-3", "ans-4", "ans-5", "ans-6", "ans-7", "ans-8",
                                      "ans-10", "ans-11", "ans-12", "sart-ans-1"};
    static const char *const irq[] = {"ans-4", "ans-2", "ans-0", "ans-1", "ans-3"};
    static const char *const ans_compat[] = {"iop,ascwrap-v6"};
    static const char *const nub_compat[] = {"iop-nub,rtbuddy-v2"};
    static const char *const sart_compat[] = {"sart,coastguard"};
    static const uint32_t clocks[] = {0x15f, 0x15e, 0x160};
    static const uint32_t namespaces[] = {1, 1, 0, 2, 8, 0x300, 3, 0xd, 0x8000};
    static const uint32_t nand_debug[] = {1, 0};
    static const uint32_t bfh[] = {
        0x10001, 0xdeadbeef, 2, 0x68, 0xffffffff, 0x2a0001, 0x8c00, 0x8e087802, 0x368819,
        0x6b398e7c, 0x9048000d, 0, 0x9054, 0x90500000, 0xf000, 0xf000905c, 0x20000, 0x8900018,
        0x402000, 0x106108a8, 0x8900400, 0x1402000, 0x106108a8, 0x30400, 0x614d0010,
        0x6f6f4263, 0x6736316b, 0x4d5f345f, 0x4424c, 0x10004, 0};
    static const char *const nub_flags[] = {
        "iop-ans-nub/pre-loaded",         "iop-ans-nub/running",
        "iop-ans-nub/power-managed",      "iop-ans-nub/shutdown-sleep",
        "iop-ans-nub/quiesced",           "iop-ans-nub/continuous-time",
        "iop-ans-nub/no-hibernate-sleep", "iop-ans-nub/cold-boot-after-hibernate",
        "iop-ans-nub/crashlog-non-fatal"};
    uint32_t props;

    dsd_begin(a, &props);
    prop_strs(a, "memory-names", mem, 15);
    prop_strs(a, "interrupt-names", irq, 5);
    prop(a, "nvme-secure-bar", 1, 4);
    prop(a, "sart-version", 3, 4);
    if (!tree) {
        dsd_end(a, props);
        return;
    }
    prop_strs(a, "ans/compatible", ans_compat, 1);
    prop(a, "ans/iop-version", 1, 4);
    prop_str(a, "ans/iommu-parent", "sart-ans");
    prop_ints(a, "ans/clock-ids", clocks, 3);
    prop(a, "ans/ignore-gating", 1, 4);
    prop(a, "ans/nvme-interrupt-idx", 4, 4);
    prop(a, "ans/nvme-queue-entries", 64, 4);
    prop(a, "ans/nvme-linear-sq", 1, 4);
    prop(a, "ans/nvme-num-sl", 3, 4);
    prop_ints(a, "ans/namespaces", namespaces, 9);
    prop_ints(a, "ans/nand-debug", nand_debug, 2);
    prop_ints(a, "ans/msp-bfh-params", bfh, 31);
    prop_str(a, "ans/tunable-table-bundle", "pgibdglt");
    prop_strs(a, "iop-ans-nub/compatible", nub_compat, 1);
    for (uint32_t i = 0; i < 9; i++)
        prop(a, nub_flags[i], 1, 4);
    prop_strs(a, "sart-ans/compatible", sart_compat, 1);
    prop(a, "sart-ans/sart-power-managed", 1, 4);
    prop(a, "sart-ans/sart-power-reg-offset", 0x13e8, 4);
    prop(a, "sart-ans/power-canary-offset", 0, 4);
    dsd_end(a, props);
}

/*
 * Keys this driver does not know, of every kind of value, n of them, the two it knows after
 * them: tens of KiB, as a node with more of the tree's properties could have.
 */
static void build_big_dsd(struct acpi_buf *a, uint32_t n)
{
    static const char *const names[] = {"one", "two", "three"};
    uint32_t words[255];
    uint32_t props;
    char key[40];

    for (uint32_t i = 0; i < 255; i++)
        words[i] = 0x01010101u * i;
    dsd_begin(a, &props);
    for (uint32_t i = 0; i < n; i++) {
        snprintf(key, sizeof(key), "node-%u/property-%u", i / 7, i);
        switch (i % 5) {
            case 0: prop(a, key, i, 4); break;
            case 1: prop(a, key, i, 8); break;
            case 2: prop_str(a, key, "a string value of some length"); break;
            case 3: prop_ints(a, key, words, i % 2 ? 255 : 17); break;
            default: prop_strs(a, key, names, 3); break;
        }
    }
    prop(a, "nvme-secure-bar", 1, 4);
    prop(a, "sart-version", 4, 4);
    dsd_end(a, props);
}

/* The two properties the driver reads, as the firmware first wrote them (findings/0062). */
static void build_m4_dsd(struct acpi_buf *a, bool secure_bar, uint32_t sart)
{
    uint32_t props;

    memset(a, 0, sizeof(*a));
    a->n = 12;
    arg(a, 2, uuid, 16);
    props = begin_package(a);
    if (secure_bar)
        prop(a, "nvme-secure-bar", 1, 4);
    prop(a, "sart-version", sart, 4);
    end_package(a, props);
    put32(a->b, 0x426f6541);
    put32(a->b + 4, a->n);
    put32(a->b + 8, 2);
}

/*
 * Every length short of the whole must fail cleanly, never read past it: each copy is
 * exactly that long, so AddressSanitizer sees a read beyond it.
 */
static void check_dsd_truncated(const struct acpi_buf *a)
{
    struct ans_dsd d;

    for (uint32_t n = 8; n < a->n; n++) {
        uint8_t *copy = malloc(n);

        if (!copy)
            exit(2);
        memcpy(copy, a->b, n);
        put32(copy + 4, n); /* the buffer claims to be this long */
        CHECK(ans_dsd_parse(copy, n, &d) != ANS_DSD_OK || !d.has_sart_version);
        free(copy);
    }
}

/*
 * The sizes the miniport tries (eval_dsd()) for a _DSD of need bytes: ACPI says how large in
 * the header it hands back when told is true (findings/0095 conclusion 11), else not at all.
 * Returns the last size, 0 when the miniport gives up; *calls how many evaluations it took.
 */
static uint32_t dsd_sizes(uint32_t need, bool told, uint32_t *calls)
{
    static uint8_t out[ANS_DSD_MAX_SIZE];
    uint32_t size = ANS_DSD_FIRST_SIZE;

    *calls = 0;
    while (size) {
        ++*calls;
        if (size >= need)
            return size;
        memset(out, 0, size);
        if (told) {
            put32(out, 0x426f6541);
            put32(out + 4, need);
            put32(out + 8, 2);
        }
        size = ans_dsd_next_size(out, size);
    }
    return 0;
}

static void test_dsd(void)
{
    static struct acpi_buf a;
    struct ans_dsd d;
    uint32_t calls;

    build_m4_dsd(&a, true, 3);
    CHECK(ans_dsd_parse(a.b, a.n, &d) == ANS_DSD_OK);
    CHECK(d.has_sart_version && d.sart_version == 3 && d.has_secure_bar && d.secure_bar == 1);

    build_m4_dsd(&a, false, 2);
    CHECK(ans_dsd_parse(a.b, a.n, &d) == ANS_DSD_OK);
    CHECK(d.has_sart_version && d.sart_version == 2 && !d.has_secure_bar);

    build_m4_dsd(&a, true, 3);
    check_dsd_truncated(&a);
    /* a Length beyond what was returned */
    CHECK(ans_dsd_parse(a.b, a.n - 1, &d) == ANS_DSD_BAD_BUFFER);

    /* wrong signature */
    build_m4_dsd(&a, true, 3);
    a.b[0] ^= 1;
    CHECK(ans_dsd_parse(a.b, a.n, &d) == ANS_DSD_BAD_BUFFER);

    /* another UUID only */
    build_m4_dsd(&a, true, 3);
    a.b[12 + 4] ^= 0xff;
    CHECK(ans_dsd_parse(a.b, a.n, &d) == ANS_DSD_NO_UUID);

    /* 8-byte integers, as ACPI 2.0 integers may come */
    {
        uint32_t props;
        memset(&a, 0, sizeof(a));
        a.n = 12;
        arg(&a, 2, uuid, 16);
        props = begin_package(&a);
        prop(&a, "sart-version", 4, 8);
        prop(&a, "something-else", 7, 4);
        end_package(&a, props);
        put32(a.b, 0x426f6541);
        put32(a.b + 4, a.n);
        put32(a.b + 8, 2);
        CHECK(ans_dsd_parse(a.b, a.n, &d) == ANS_DSD_OK && d.sart_version == 4 &&
              !d.has_secure_bar);
    }

    /* the whole package as one argument */
    {
        uint32_t whole, props;
        memset(&a, 0, sizeof(a));
        a.n = 12;
        whole = begin_package(&a);
        arg(&a, 2, uuid, 16);
        props = begin_package(&a);
        prop(&a, "sart-version", 3, 4);
        end_package(&a, props);
        end_package(&a, whole);
        put32(a.b, 0x426f6541);
        put32(a.b + 4, a.n);
        put32(a.b + 8, 1);
        CHECK(ans_dsd_parse(a.b, a.n, &d) == ANS_DSD_OK && d.sart_version == 3);
    }

    /* a value that is a string, not an integer */
    {
        uint32_t props, p;
        memset(&a, 0, sizeof(a));
        a.n = 12;
        arg(&a, 2, uuid, 16);
        props = begin_package(&a);
        p = begin_package(&a);
        arg(&a, 1, "sart-version", 13);
        arg(&a, 1, "3", 2);
        end_package(&a, p);
        end_package(&a, props);
        put32(a.b, 0x426f6541);
        put32(a.b + 4, a.n);
        put32(a.b + 8, 2);
        CHECK(ans_dsd_parse(a.b, a.n, &d) == ANS_DSD_BAD_PROPERTY);
    }

    /* a key that only starts the same */
    {
        uint32_t props;
        memset(&a, 0, sizeof(a));
        a.n = 12;
        arg(&a, 2, uuid, 16);
        props = begin_package(&a);
        prop(&a, "sart-versionX", 3, 4);
        end_package(&a, props);
        put32(a.b, 0x426f6541);
        put32(a.b + 4, a.n);
        put32(a.b + 8, 2);
        CHECK(ans_dsd_parse(a.b, a.n, &d) == ANS_DSD_OK && !d.has_sart_version);
    }

    /* the node with its first four properties: 366 bytes, as the firmware's host test has it */
    build_m4_dsd_whole(&a, false);
    CHECK(a.n == 366);
    CHECK(ans_dsd_parse(a.b, a.n, &d) == ANS_DSD_OK && d.sart_version == 3 && d.secure_bar == 1);

    /* the node since group 9: 1813 bytes, as the firmware's host test has it; one evaluation */
    build_m4_dsd_whole(&a, true);
    CHECK(a.n == 1813);
    CHECK(ans_dsd_parse(a.b, a.n, &d) == ANS_DSD_OK && d.has_sart_version &&
          d.sart_version == 3 && d.has_secure_bar && d.secure_bar == 1);
    check_dsd_truncated(&a);
    CHECK(dsd_sizes(a.n, true, &calls) == ANS_DSD_FIRST_SIZE && calls == 1);

    /* tens of KiB of keys nobody knows, the known ones last: a second evaluation, as large */
    build_big_dsd(&a, 150);
    CHECK(a.n > 32u * 1024u && a.n < 64u * 1024u);
    CHECK(ans_dsd_parse(a.b, a.n, &d) == ANS_DSD_OK && d.sart_version == 4 && d.secure_bar == 1);
    CHECK(dsd_sizes(a.n, true, &calls) == a.n && calls == 2);
    build_big_dsd(&a, 14);
    CHECK(a.n > ANS_DSD_FIRST_SIZE);
    check_dsd_truncated(&a);

    /* ACPI does not say how much: twice as much each time, up to the limit */
    CHECK(dsd_sizes(6000, false, &calls) == 8192 && calls == 2);
    CHECK(dsd_sizes(ANS_DSD_MAX_SIZE, false, &calls) == ANS_DSD_MAX_SIZE && calls == 6);
    /* more than the limit: given up, with the error eval_dsd() logs */
    CHECK(dsd_sizes(ANS_DSD_MAX_SIZE + 1, true, &calls) == 0 && calls == 1);
    CHECK(dsd_sizes(ANS_DSD_MAX_SIZE + 1, false, &calls) == 0 && calls == 6);
    CHECK(dsd_sizes(0xffffffffu, true, &calls) == 0);
    /* a header that says it fits after all, or nothing of one: twice as much */
    memset(a.b, 0, 64);
    CHECK(ans_dsd_next_size(a.b, 4096) == 8192);
    put32(a.b, 0x426f6541);
    put32(a.b + 4, 100);
    CHECK(ans_dsd_next_size(a.b, 4096) == 8192);
    put32(a.b + 4, 5000);
    CHECK(ans_dsd_next_size(a.b, 4096) == 5000);
    CHECK(ans_dsd_next_size(a.b, 8) == 16); /* too short to hold a header */
    a.b[0] ^= 1;
    CHECK(ans_dsd_next_size(a.b, 4096) == 8192);
}

/* ------------------------------------------------------------------------------- */
/* Formatter                                                                         */

static void test_format(void)
{
    char buf[128];
    size_t n;

    n = ans_format(buf, sizeof(buf), "%s %d %u %x %02x %08x %llu %llx %016llx", "ab", -5, 7u,
                   0xbeefu, 3u, 0x1234u, 18446744073709551615ull, 0x123456789abcdefull,
                   0x42ull);
    CHECK(strcmp(buf, "ab -5 7 beef 03 00001234 18446744073709551615 123456789abcdef "
                      "0000000000000042") == 0);
    CHECK(n == strlen(buf));
    ans_format(buf, sizeof(buf), "[%5llu.%06llu] %s", 12ull, 345ull, "x");
    CHECK(strcmp(buf, "[   12.000345] x") == 0);
    ans_format(buf, sizeof(buf), "%s|%-4s|%c|%%|%X", (const char *)NULL, "a", 'z', 0xabu);
    CHECK(strcmp(buf, "(null)|a   |z|%|AB") == 0);
    /* cut off, always terminated */
    n = ans_format(buf, 6, "%s", "abcdefgh");
    CHECK(n == 5 && strcmp(buf, "abcde") == 0);
    n = ans_format(buf, 1, "%d", 123);
    CHECK(n == 0 && buf[0] == '\0');
    /* a lone % at the end, and an unknown conversion */
    ans_format(buf, sizeof(buf), "a%q b%");
    CHECK(strcmp(buf, "a%q b") == 0);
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
    {"scsi_reserve_in", test_scsi_reserve_in},
    {"scsi_reserve_out", test_scsi_reserve_out},
    {"scsi_read_buffer", test_scsi_read_buffer},
    {"scsi_mode_sense", test_scsi_mode_sense},
    {"scsi_mode_select", test_scsi_mode_select},
    {"scsi_log_sense", test_scsi_log_sense},
    {"scsi_write_buffer", test_scsi_write_buffer},
    {"scsi_sanitize", test_scsi_sanitize},
    {"scsi_security", test_scsi_security},
    {"scsi_status_bits", test_scsi_status_bits},
    {"scsi_no_namespace", test_scsi_no_namespace},
    {"scsi_sweep", test_scsi_sweep},
    {"scsi_fuzz", test_scsi_fuzz},
    {"proto_query_checks", test_proto_query_checks},
    {"proto_identify", test_proto_identify},
    {"proto_log", test_proto_log},
    {"proto_feature", test_proto_feature},
    {"proto_setproto", test_proto_setproto},
    {"proto_temperature", test_proto_temperature},
    {"proto_endurance", test_proto_endurance},
    {"proto_set_temperature", test_proto_set_temperature},
    {"proto_queues", test_proto_queues},
    {"proto_streams", test_proto_streams},
    {"proto_firmware_info", test_proto_firmware_info},
    {"proto_firmware_download", test_proto_firmware_download},
    {"proto_firmware_activate", test_proto_firmware_activate},
    {"proto_command", test_proto_command},
    {"proto_status_bits", test_proto_status_bits},
    {"proto_fuzz", test_proto_fuzz},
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
        g_slack = 0;
        g_tests[i].fn();
        ran++;
        printf("%s %s\n", g_failures == before ? "ok  " : "FAIL", g_tests[i].name);
    }
    printf("host test: %d tests, %d checks, %d failed; %d differ from stornvme, %d known bugs\n",
           ran, g_checks, g_failures, g_diffs, g_bugs);
    return g_failures ? 1 : 0;
}
