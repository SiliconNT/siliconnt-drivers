/* SPDX-License-Identifier: MIT */
/*
 * The model test of the core: the core runs against the fake controller (fake_ans.c)
 * through the model environment (env_model.c). Each test starts from a fresh fake,
 * environment and core. After every test the fake must have seen no violation, the
 * environment must have refused no access, and a stopped core must have given back
 * all memory and every SART entry it added.
 *
 * Where the reset goes is R40's answer: before the coprocessor is started, and after
 * RUN is cleared whenever the controller is brought down; never with RUN set. That a
 * coprocessor stopped while it runs never starts again in this boot is R47's.
 *
 *   model_test            run everything
 *   model_test -v         also print the core's log
 *   model_test <name>     run the tests whose name contains <name>
 */

#include "../ans_internal.h"
#include "env_model.h"

#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#if defined(__SANITIZE_ADDRESS__)
#include <sanitizer/asan_interface.h>
#endif

static int g_failures;
static int g_checks;
static bool g_verbose;
static bool g_test_failed;

#define CHECK(cond)                                                                    \
    do {                                                                               \
        g_checks++;                                                                    \
        if (!(cond)) {                                                                 \
            g_failures++;                                                              \
            g_test_failed = true;                                                      \
            printf("    FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);                 \
        }                                                                              \
    } while (0)

static void fail_here(const char *file, int line, const char *what)
{
    g_checks++;
    g_failures++;
    g_test_failed = true;
    printf("    FAIL %s:%d: %s\n", file, line, what);
}

#define FAIL(what) fail_here(__FILE__, __LINE__, (what))

#define KIB 1024u
#define MAX_XFER (252u * KIB) /* the Windows miniport's MaximumTransferLength */

/* ------------------------------------------------------------------------------- */

struct rig {
    struct fake f;
    struct ans_env env;
    struct ans_core core;
    struct ans_config cfg;
    uint32_t expected_violations;
};

struct done_rec {
    uint32_t count;
    bool done[64];
    int status[64];
};

static void on_done(void *ctx, uint16_t tag, int status)
{
    struct done_rec *d = ctx;
    if (tag < 64) {
        if (d->done[tag])
            printf("    tag %u completed twice\n", tag);
        d->done[tag] = true;
        d->status[tag] = status;
    }
    d->count++;
}

static struct rig *rig_new(uint32_t sart_version, bool interrupts)
{
    struct rig *r = calloc(1, sizeof(*r));
    if (!r) {
        printf("out of memory\n");
        exit(2);
    }
    fake_init(&r->f, sart_version);
    env_init(&r->env, &r->f, &r->core);
    r->env.verbose = g_verbose;
    r->env.interrupts = interrupts;
    r->cfg.ioq_registers = true;
    r->cfg.sart_version = sart_version;
    r->cfg.io_depth = ANS_MAX_IO_DEPTH;
    r->cfg.max_transfer = MAX_XFER;
    return r;
}

static void rig_finish(struct rig *r)
{
    struct fake *f = &r->f;

    CHECK(f->violations == r->expected_violations);
    if (f->violations != r->expected_violations)
        printf("    fake saw %u violations, expected %u; first: %s\n", f->violations,
               r->expected_violations, f->first_violation);
    CHECK(r->env.refused == 0);
    CHECK(r->env.contract_broken == 0);

    enum ans_state s = ans_get_state(&r->core);
    if (s == ANS_OFF || s == ANS_FAILED || s == ANS_CRASHED) {
        CHECK(fake_live_env_blocks(f) == 0);
        CHECK(fake_sart_unchanged_iboot(f));
        CHECK((f->cpu_control & 0x10) == 0);
    }

    for (uint32_t i = 0; i < f->nblocks; i++)
        if (f->blocks[i].live)
            free(f->blocks[i].va);
    free(r);
}

/* The calls that must not wait, allocate or free: the environment checks. */
static bool t_isr(struct rig *r, ans_done_fn *done, void *ctx)
{
    r->env.no_wait++;
    bool ret = ans_isr(&r->core, done, ctx);
    r->env.no_wait--;
    return ret;
}

static void t_mbox(struct rig *r)
{
    r->env.no_wait++;
    ans_mbox_service(&r->core);
    r->env.no_wait--;
}

static int t_read(struct rig *r, uint16_t tag, uint64_t lba, uint32_t blocks,
                  const struct ans_segment *segs, uint32_t nsegs)
{
    r->env.no_wait++;
    int ret = ans_read(&r->core, tag, lba, blocks, segs, nsegs);
    r->env.no_wait--;
    return ret;
}

static void t_halt(struct rig *r)
{
    r->env.no_wait++;
    ans_halt(&r->core);
    r->env.no_wait--;
}

static int t_probe(struct rig *r)
{
    r->env.no_wait++;
    int ret = ans_probe(&r->core, &r->env);
    r->env.no_wait--;
    return ret;
}

/* What happens outside the core between calls: time passes, the device works. */
static void poll(struct rig *r, struct done_rec *d)
{
    fake_advance(&r->f, 10);
    fake_tick(&r->f);
    t_isr(r, on_done, d);
    t_mbox(r);
}

static int start(struct rig *r)
{
    struct done_rec dummy;
    memset(&dummy, 0, sizeof(dummy));
    r->env.done = on_done;
    r->env.done_ctx = &dummy;
    int ret = ans_start(&r->core, &r->env, &r->cfg);
    r->env.done = NULL;
    r->env.done_ctx = NULL;
    return ret;
}

static void stop(struct rig *r)
{
    ans_stop(&r->core);
}

/* Memory a read goes to, as the environment would hand it over. */
struct buf {
    void *va;
    uint64_t dva;
    size_t size;
};

static struct buf buf_new(struct rig *r, size_t size)
{
    struct buf b;
    if (!fake_mem_alloc(&r->f, size, false, &b.va, &b.dva)) {
        printf("out of fake memory\n");
        exit(2);
    }
    b.size = size;
    return b;
}

static bool data_ok(const uint8_t *p, uint64_t lba, uint32_t bytes, uint32_t bs)
{
    for (uint32_t i = 0; i < bytes; i++)
        if (p[i] != fake_disk_byte(lba + i / bs, bs, i % bs))
            return false;
    return true;
}

#define count_cmds fake_count_cmds

/* ------------------------------------------------------------------------------- */
/* Bring-up, identify, bring-down                                                    */

static void check_start_stop(bool interrupts)
{
    struct rig *r = rig_new(3, interrupts);
    struct fake *f = &r->f;

    CHECK(t_probe(r) == ANS_OK);
    CHECK(start(r) == ANS_OK);
    CHECK(ans_get_state(&r->core) == ANS_READY);
    CHECK(f->cp == CP_RUNNING);
    CHECK(f->iocq_made && f->iosq_made);
    CHECK(fake_sart_entries_in_use(f) == 2 + 3);

    const struct ans_info *info = ans_get_info(&r->core);
    CHECK(info->blocks == f->nsze);
    CHECK(info->block_size == 4096);
    CHECK(info->mdts_bytes == 1024 * KIB);
    CHECK(strcmp(info->serial, "FAKE0123456789ABCDEF") == 0);
    CHECK(strncmp(info->model, "APPLE SSD AP0512Z   ", 20) == 0 && strlen(info->model) == 40);
    CHECK(strcmp(info->firmware, "2000.1.0") == 0);
    /* the serial number is answered to Windows but never logged: logs leave the machine */
    CHECK(env_logged(&r->env, "APPLE SSD AP0512Z"));
    CHECK(!env_logged(&r->env, "FAKE0123456789ABCDEF"));

    /* the fields of the identify controller data (R47's values) */
    CHECK(info->vid == 0x106b && info->ssvid == 0x106b);
    CHECK(info->nn == 3 && info->vwc == 1 && info->oncs == 4 && info->oacs == 4);
    CHECK(info->frmw == 2 && info->sanicap == 4 && info->lpa == 0 && info->npss == 0);

    /* identify controller, namespaces 1 to 3 one by one, create CQ, create SQ, in order */
    CHECK(f->ncmds == 6);
    CHECK(f->cmds[0].opcode == 0x06 && f->cmds[0].cdw10 == 1 && f->cmds[0].nsid == 0);
    for (uint32_t n = 1; n <= 3; n++)
        CHECK(f->cmds[n].opcode == 0x06 && f->cmds[n].cdw10 == 0 && f->cmds[n].nsid == n);
    CHECK(f->cmds[4].opcode == 0x05);
    CHECK(f->cmds[5].opcode == 0x01);
    CHECK(f->resets == 1u);
    /* admin commands are slot 0 */
    for (uint32_t n = 0; n < f->ncmds; n++)
        CHECK(f->cmds[n].slot == 0);

    stop(r);
    CHECK(ans_get_state(&r->core) == ANS_OFF);
    CHECK(f->cp == CP_OFF);
    CHECK((f->cpu_control & 0x10) == 0);
    CHECK(f->ncmds == 8);
    CHECK(f->cmds[6].opcode == 0x00 && f->cmds[7].opcode == 0x04);
    /* the NVMe shutdown: what the volatile cache holds reaches the medium */
    CHECK(f->shutdown_done);
    CHECK(!f->iocq_made && !f->iosq_made);
    CHECK(fake_sart_entries_in_use(f) == 2);
    CHECK(fake_live_env_blocks(f) == 0);
    CHECK(f->resets == 1u + 1u);
    /* m1n1's own driver does not reset before it starts: it needs us to have reset */
    CHECK(!f->needs_reset);

    /* stopping again does nothing */
    uint32_t writes = f->reg_writes;
    stop(r);
    CHECK(f->reg_writes == writes);
    rig_finish(r);
}

static void test_start_stop_polling(void)
{
    check_start_stop(false);
}

static void test_start_stop_interrupts(void)
{
    check_start_stop(true);
}

static void test_sart_versions(void)
{
    static const uint32_t versions[] = {0, 2, 3, 4};
    for (unsigned i = 0; i < 4; i++) {
        struct rig *r = rig_new(versions[i], false);
        CHECK(start(r) == ANS_OK);
        CHECK(fake_sart_entries_in_use(&r->f) == 2 + 3);
        stop(r);
        CHECK(ans_get_state(&r->core) == ANS_OFF);
        CHECK(fake_sart_entries_in_use(&r->f) == 2);
        rig_finish(r);
    }
}

static void test_without_secure_bar(void)
{
    struct rig *r = rig_new(2, false);
    r->f.secure_bar = false;
    r->cfg.ioq_registers = false;
    CHECK(start(r) == ANS_OK);
    CHECK(r->f.ioq_cmds == 0 && r->f.ioq_cqes == 0);
    struct buf b = buf_new(r, 4096);
    struct ans_segment seg = {b.dva, 4096};
    struct done_rec d;
    memset(&d, 0, sizeof(d));
    CHECK(t_read(r, 0, 0, 1, &seg, 1) == ANS_OK);
    poll(r, &d);
    CHECK(d.done[0] && d.status[0] == 0);
    stop(r);
    rig_finish(r);
}

/* R32: brought down and up again in the same boot, twice. */
static void test_restart_same_boot(void)
{
    struct rig *r = rig_new(3, false);
    for (int round = 0; round < 3; round++) {
        CHECK(start(r) == ANS_OK);
        struct buf b = buf_new(r, 4096);
        struct ans_segment seg = {b.dva, 4096};
        struct done_rec d;
        memset(&d, 0, sizeof(d));
        CHECK(t_read(r, 5, 1, 1, &seg, 1) == ANS_OK);
        poll(r, &d);
        CHECK(d.done[5] && d.status[5] == 0 && data_ok(b.va, 1, 4096, 4096));
        stop(r);
        CHECK(ans_get_state(&r->core) == ANS_OFF);
    }
    CHECK(r->f.resets == 6u);
    rig_finish(r);
}

/* The owner before us stopped the controller without the reset (R32 round 3). */
static void test_previous_owner_did_not_reset(void)
{
    struct rig *r = rig_new(3, false);
    r->f.needs_reset = true;

    /* R40: the reset before the start brings it back */
    CHECK(start(r) == ANS_OK);
    CHECK(ans_get_state(&r->core) == ANS_READY);
    stop(r);
    CHECK(ans_get_state(&r->core) == ANS_OFF);
    rig_finish(r);
}

/* ------------------------------------------------------------------------------- */
/* Reads                                                                             */

static void check_one_read(struct rig *r, uint16_t tag, uint64_t lba, uint32_t blocks,
                           struct ans_segment *segs, uint32_t nsegs, uint8_t **vas)
{
    struct done_rec d;
    uint32_t bs = 4096;

    memset(&d, 0, sizeof(d));
    CHECK(t_read(r, tag, lba, blocks, segs, nsegs) == ANS_OK);
    poll(r, &d);
    CHECK(d.count == 1 && d.done[tag] && d.status[tag] == 0);

    /* the data, piece by piece, in order */
    uint64_t off = 0;
    for (uint32_t i = 0; i < nsegs; i++) {
        for (uint32_t j = 0; j < segs[i].len; j++) {
            uint64_t o = off + j;
            if (vas[i][j] != fake_disk_byte(lba + o / bs, bs, (uint32_t)(o % bs))) {
                FAIL("read data differs");
                return;
            }
        }
        off += segs[i].len;
    }
}

static void check_reads(bool interrupts)
{
    struct rig *r = rig_new(3, interrupts);
    CHECK(start(r) == ANS_OK);

    /* one page */
    struct buf b1 = buf_new(r, 4096);
    struct ans_segment s1 = {b1.dva, 4096};
    uint8_t *v1[] = {b1.va};
    check_one_read(r, 0, 0, 1, &s1, 1, v1);

    /* two pages: PRP2 is the second page */
    struct buf b2 = buf_new(r, 8192);
    struct ans_segment s2 = {b2.dva, 8192};
    uint8_t *v2[] = {b2.va};
    check_one_read(r, 1, 100, 2, &s2, 1, v2);

    /* starting in the middle of a page: three pages, PRP list */
    struct buf b3 = buf_new(r, 3 * 4096);
    struct ans_segment s3 = {b3.dva + 0x10, 8192};
    uint8_t *v3[] = {(uint8_t *)b3.va + 0x10};
    check_one_read(r, 2, 7, 2, &s3, 1, v3);

    /* three pieces: ends on a page boundary, whole pages, ends in a page */
    struct buf b4a = buf_new(r, 4096), b4b = buf_new(r, 3 * 4096), b4c = buf_new(r, 4096);
    struct ans_segment s4[] = {{b4a.dva + 0x800, 0x800}, {b4b.dva, 0x3000}, {b4c.dva, 0x800}};
    uint8_t *v4[] = {(uint8_t *)b4a.va + 0x800, b4b.va, b4c.va};
    check_one_read(r, 3, 1000, 4, s4, 3, v4);

    /* the largest read, 252 KiB, from an odd place: 64 pages; the highest tag */
    struct buf b5 = buf_new(r, MAX_XFER + 4096);
    struct ans_segment s5 = {b5.dva + 0x204, MAX_XFER};
    uint8_t *v5[] = {(uint8_t *)b5.va + 0x204};
    check_one_read(r, ANS_MAX_IO_DEPTH - 1, 5000, MAX_XFER / 4096, &s5, 1, v5);
    /* tag 61 is slot 62, the highest Linux uses */
    CHECK(r->f.last_doorbell[1] == 62);

    /* the last block */
    struct ans_segment s6 = {b1.dva, 4096};
    uint8_t *v6[] = {b1.va};
    check_one_read(r, 4, r->f.nsze - 1, 1, &s6, 1, v6);

    stop(r);
    rig_finish(r);
}

static void test_reads_polling(void)
{
    check_reads(false);
}

static void test_reads_interrupts(void)
{
    check_reads(true);
}

/* All 62 tags in flight at once, completed in one go: the completion doorbell rung once. */
static void test_reads_in_flight(void)
{
    struct rig *r = rig_new(3, false);
    struct buf bufs[ANS_MAX_IO_DEPTH];
    struct done_rec d;

    CHECK(start(r) == ANS_OK);
    memset(&d, 0, sizeof(d));
    for (uint16_t t = 0; t < ANS_MAX_IO_DEPTH; t++) {
        bufs[t] = buf_new(r, 2 * 4096);
        struct ans_segment s = {bufs[t].dva, 2 * 4096};
        CHECK(t_read(r, t, 3000u + 17u * t, 2, &s, 1) == ANS_OK);
    }
    /* a tag in flight cannot be used again */
    struct ans_segment s = {bufs[0].dva, 4096};
    CHECK(t_read(r, 0, 0, 1, &s, 1) == ANS_ERR_BUSY);

    uint32_t cq_bells = r->f.cq_doorbells[1];
    for (int i = 0; i < 3 && d.count < ANS_MAX_IO_DEPTH; i++)
        poll(r, &d);
    CHECK(d.count == ANS_MAX_IO_DEPTH);
    CHECK(r->f.cq_doorbells[1] == cq_bells + 1);
    for (uint16_t t = 0; t < ANS_MAX_IO_DEPTH; t++)
        CHECK(d.done[t] && d.status[t] == 0 && data_ok(bufs[t].va, 3000u + 17u * t, 8192, 4096));

    /* the completion queue wraps: 64 entries, so do it again */
    memset(&d, 0, sizeof(d));
    for (uint16_t t = 0; t < ANS_MAX_IO_DEPTH; t++) {
        struct ans_segment s2 = {bufs[t].dva, 4096};
        CHECK(t_read(r, t, t, 1, &s2, 1) == ANS_OK);
    }
    poll(r, &d);
    CHECK(d.count == ANS_MAX_IO_DEPTH);
    for (uint16_t t = 0; t < ANS_MAX_IO_DEPTH; t++)
        CHECK(d.done[t] && data_ok(bufs[t].va, t, 4096, 4096));

    stop(r);
    rig_finish(r);
}

/* Reads beyond block 2^32 put the high half of the LBA into CDW11. */
static void test_read_high_lba(void)
{
    struct rig *r = rig_new(3, false);
    r->f.nsze = 1ull << 33;
    CHECK(start(r) == ANS_OK);
    struct buf b = buf_new(r, 4096);
    struct ans_segment s = {b.dva, 4096};
    uint8_t *v[] = {b.va};
    check_one_read(r, 9, (1ull << 32) + 5, 1, &s, 1, v);
    stop(r);
    rig_finish(r);
}

static void test_read_error_status(void)
{
    struct rig *r = rig_new(3, false);
    struct done_rec d;
    CHECK(start(r) == ANS_OK);
    r->f.fail_read_status = 0x281; /* media error: unrecovered read */
    struct buf b = buf_new(r, 4096);
    struct ans_segment s = {b.dva, 4096};
    memset(&d, 0, sizeof(d));
    CHECK(t_read(r, 1, 10, 1, &s, 1) == ANS_OK);
    poll(r, &d);
    CHECK(d.done[1] && d.status[1] == 0x281);
    CHECK(ans_get_state(&r->core) == ANS_READY);
    stop(r);
    rig_finish(r);
}

static void test_read_refused(void)
{
    struct rig *r = rig_new(3, false);
    struct buf b = buf_new(r, 4 * 4096);
    struct ans_segment one = {b.dva, 4096};

    /* not started */
    CHECK(t_read(r, 0, 0, 1, &one, 1) == ANS_ERR_STATE);
    CHECK(start(r) == ANS_OK);
    uint32_t bells = r->f.doorbells;

    CHECK(t_read(r, ANS_MAX_IO_DEPTH, 0, 1, &one, 1) == ANS_ERR_INVALID); /* tag */
    CHECK(t_read(r, 0, 0, 0, &one, 1) == ANS_ERR_INVALID);                /* 0 blocks */
    CHECK(t_read(r, 0, 0, 2, &one, 1) == ANS_ERR_INVALID); /* memory too short */
    CHECK(t_read(r, 0, 0, 1, NULL, 0) == ANS_ERR_INVALID);

    /* longer than max_transfer */
    struct buf big = buf_new(r, 256 * KIB);
    struct ans_segment s_big = {big.dva, 256 * KIB};
    CHECK(t_read(r, 0, 0, 64, &s_big, 1) == ANS_ERR_INVALID);

    /* PRP rules */
    struct ans_segment odd = {b.dva + 2, 4096};
    CHECK(t_read(r, 0, 0, 1, &odd, 1) == ANS_ERR_PRP);
    struct ans_segment mid_start[] = {{b.dva, 4096}, {b.dva + 0x1800, 4096}};
    CHECK(t_read(r, 0, 0, 2, mid_start, 2) == ANS_ERR_PRP);
    struct ans_segment mid_end[] = {{b.dva, 0x800}, {b.dva + 0x2000, 0x1800}};
    CHECK(t_read(r, 0, 0, 1, mid_end, 2) == ANS_ERR_PRP);
    struct ans_segment empty[] = {{b.dva, 0}, {b.dva + 0x1000, 0x1000}};
    CHECK(t_read(r, 0, 0, 1, empty, 2) == ANS_ERR_PRP);

    CHECK(r->f.doorbells == bells);
    CHECK(r->core.nvme.inflight == 0);
    stop(r);
    rig_finish(r);
}

/* ------------------------------------------------------------------------------- */
/* Writes, flushes, deallocation, any command, admin commands, namespaces            */

static int t_rw(struct rig *r, uint16_t tag, bool write, bool fua, uint32_t nsid, uint64_t lba,
                uint32_t blocks, const struct ans_segment *segs, uint32_t nsegs)
{
    struct ans_rw rw;

    rw.write = write;
    rw.fua = fua;
    rw.nsid = nsid;
    rw.lba = lba;
    rw.blocks = blocks;
    rw.segs = segs;
    rw.nsegs = nsegs;
    r->env.no_wait++;
    int ret = ans_rw(&r->core, tag, &rw);
    r->env.no_wait--;
    return ret;
}

/* Written blocks come back, on the disk and through reads; FUA only where asked. */
static void test_writes(void)
{
    struct rig *r = rig_new(3, true);
    struct done_rec d;
    CHECK(start(r) == ANS_OK);

    /* three pages from an odd place, in two pieces */
    struct buf a = buf_new(r, 2 * 4096), b = buf_new(r, 2 * 4096);
    for (uint32_t i = 0; i < 2 * 4096; i++) {
        ((uint8_t *)a.va)[i] = (uint8_t)(i * 7 + 1);
        ((uint8_t *)b.va)[i] = (uint8_t)(i * 13 + 5);
    }
    struct ans_segment w[] = {{a.dva + 0x1000, 0x1000}, {b.dva, 0x2000}};
    memset(&d, 0, sizeof(d));
    CHECK(t_rw(r, 3, true, false, 1, 777, 3, w, 2) == ANS_OK);
    poll(r, &d);
    CHECK(d.done[3] && d.status[3] == 0);
    for (uint32_t i = 0; i < 4096; i++) {
        if (fake_ns_byte(&r->f, 1, 777, i) != ((uint8_t *)a.va)[0x1000 + i] ||
            fake_ns_byte(&r->f, 1, 778, i) != ((uint8_t *)b.va)[i] ||
            fake_ns_byte(&r->f, 1, 779, i) != ((uint8_t *)b.va)[0x1000 + i]) {
            FAIL("written data differs");
            break;
        }
    }
    const struct fake_cmd_record *c = fake_last_cmd(&r->f, 1, 0x01);
    CHECK(c && c->nsid == 1 && c->cdw10 == 777 && c->cdw11 == 0 && c->cdw12 == 2);
    CHECK(r->f.fua_writes == 0);

    /* read back what was written */
    struct buf rb = buf_new(r, 3 * 4096);
    struct ans_segment rs = {rb.dva, 3 * 4096};
    memset(&d, 0, sizeof(d));
    CHECK(t_rw(r, 0, false, true, 1, 777, 3, &rs, 1) == ANS_OK); /* a read with FUA */
    poll(r, &d);
    CHECK(d.done[0] && d.status[0] == 0);
    CHECK(memcmp(rb.va, (uint8_t *)a.va + 0x1000, 0x1000) == 0);
    CHECK(memcmp((uint8_t *)rb.va + 0x1000, b.va, 0x2000) == 0);
    c = fake_last_cmd(&r->f, 1, 0x02);
    CHECK(c && c->cdw12 == (2u | (1u << 30)));

    /* FUA: cdw12 bit 30 */
    struct ans_segment one = {a.dva, 4096};
    memset(&d, 0, sizeof(d));
    CHECK(t_rw(r, 61, true, true, 1, r->f.nsze - 1, 1, &one, 1) == ANS_OK);
    poll(r, &d);
    CHECK(d.done[61] && d.status[61] == 0);
    CHECK(r->f.fua_writes == 1);
    c = fake_last_cmd(&r->f, 1, 0x01);
    CHECK(c && c->cdw12 == (1u << 30) && c->slot == 62);

    /* namespace 2 and 3: their own block numbers */
    memset(&d, 0, sizeof(d));
    CHECK(t_rw(r, 4, true, false, 2, 0, 1, &one, 1) == ANS_OK);
    CHECK(t_rw(r, 5, true, false, 3, 0x7fff, 1, &one, 1) == ANS_OK);
    poll(r, &d);
    CHECK(d.done[4] && d.done[5] && d.status[4] == 0 && d.status[5] == 0);
    CHECK(fake_ns_byte(&r->f, 2, 0, 10) == ((uint8_t *)a.va)[10]);
    CHECK(fake_ns_byte(&r->f, 3, 0x7fff, 10) == ((uint8_t *)a.va)[10]);
    CHECK(fake_ns_byte(&r->f, 1, 0, 10) == fake_disk_byte(0, 4096, 10)); /* not namespace 1 */

    /* refused without touching the controller */
    uint32_t bells = r->f.doorbells;
    CHECK(t_rw(r, 6, true, false, 4, 0, 1, &one, 1) == ANS_ERR_INVALID);      /* no such */
    CHECK(t_rw(r, 6, true, false, 0, 0, 1, &one, 1) == ANS_ERR_INVALID);
    CHECK(t_rw(r, 6, true, false, 1, 0, 2, &one, 1) == ANS_ERR_INVALID);      /* short */
    struct ans_segment odd = {a.dva + 2, 4096};
    CHECK(t_rw(r, 6, true, false, 1, 0, 1, &odd, 1) == ANS_ERR_PRP);
    CHECK(r->f.doorbells == bells && r->core.nvme.inflight == 0);

    stop(r);
    rig_finish(r);
}

static void test_flush(void)
{
    struct rig *r = rig_new(3, false);
    struct done_rec d;
    CHECK(start(r) == ANS_OK);
    memset(&d, 0, sizeof(d));
    r->env.no_wait++;
    CHECK(ans_flush(&r->core, 7, 1) == ANS_OK);
    CHECK(ans_flush(&r->core, 8, 0xffffffffu) == ANS_OK);
    CHECK(ans_flush(&r->core, 9, 5) == ANS_ERR_INVALID);
    CHECK(ans_flush(&r->core, 7, 1) == ANS_ERR_BUSY);
    r->env.no_wait--;
    poll(r, &d);
    CHECK(d.done[7] && d.done[8] && d.status[7] == 0 && d.status[8] == 0);
    CHECK(r->f.flushes == 2);
    const struct fake_cmd_record *c = fake_last_cmd(&r->f, 1, 0x00);
    CHECK(c && c->nsid == 0xffffffffu && c->slot == 9);
    stop(r);
    rig_finish(r);
}

static void test_deallocate(void)
{
    struct rig *r = rig_new(3, false);
    struct done_rec d;
    struct ans_range ranges[ANS_MAX_RANGES + 1];
    CHECK(start(r) == ANS_OK);

    for (uint32_t i = 0; i <= ANS_MAX_RANGES; i++) {
        ranges[i].lba = 1000u + 100u * i;
        ranges[i].blocks = 8 + i;
    }
    ranges[0].lba = (1ull << 33) + 3; /* beyond 2^32 in a big namespace */
    r->f.nsze = 1ull << 34;
    stop(r);
    CHECK(start(r) == ANS_OK);

    memset(&d, 0, sizeof(d));
    r->env.no_wait++;
    CHECK(ans_deallocate(&r->core, 2, 1, ranges, ANS_MAX_RANGES) == ANS_OK);
    r->env.no_wait--;
    poll(r, &d);
    CHECK(d.done[2] && d.status[2] == 0);
    CHECK(r->f.nranges == ANS_MAX_RANGES);
    bool same = true;
    for (uint32_t i = 0; i < ANS_MAX_RANGES && i < r->f.nranges; i++)
        if (r->f.ranges[i].lba != ranges[i].lba || r->f.ranges[i].blocks != ranges[i].blocks ||
            r->f.ranges[i].cattr != 0 || r->f.ranges[i].nsid != 1)
            same = false;
    CHECK(same);
    const struct fake_cmd_record *c = fake_last_cmd(&r->f, 1, 0x09);
    CHECK(c && c->cdw10 == ANS_MAX_RANGES - 1 && c->cdw11 == 4);

    /* namespace 3; then too many, and no such namespace: refused */
    memset(&d, 0, sizeof(d));
    struct ans_range end = {0x8000 - 4, 4};
    r->env.no_wait++;
    CHECK(ans_deallocate(&r->core, 3, 3, &end, 1) == ANS_OK);
    uint32_t bells = r->f.doorbells;
    CHECK(ans_deallocate(&r->core, 4, 1, ranges, ANS_MAX_RANGES + 1) == ANS_ERR_INVALID);
    CHECK(ans_deallocate(&r->core, 4, 6, &end, 1) == ANS_ERR_INVALID);
    CHECK(r->f.doorbells == bells);
    r->env.no_wait--;
    poll(r, &d);
    CHECK(d.done[3] && d.status[3] == 0);

    /*
     * As stornvme: past the end is sent and the controller answers LBA Out of Range (80h);
     * none is sent with NR FFh, 256 ranges of nothing, the stale page zeroed first
     */
    memset(&d, 0, sizeof(d));
    struct ans_range past = {0x8000 - 4, 5};
    r->env.no_wait++;
    CHECK(ans_deallocate(&r->core, 4, 3, &past, 1) == ANS_OK);
    r->env.no_wait--;
    poll(r, &d);
    CHECK(d.done[4] && d.status[4] == 0x80);
    memset(&d, 0, sizeof(d));
    r->f.nranges = 0; /* the fake keeps FAKE_RANGES of them */
    uint32_t before = r->f.nranges;
    r->env.no_wait++;
    CHECK(ans_deallocate(&r->core, 2, 1, NULL, 0) == ANS_OK);
    r->env.no_wait--;
    poll(r, &d);
    CHECK(d.done[2] && d.status[2] == 0);
    c = fake_last_cmd(&r->f, 1, 0x09);
    CHECK(c && c->cdw10 == 0xff && c->cdw11 == 4);
    CHECK(r->f.nranges == before + ANS_MAX_RANGES);
    bool zero = true;
    for (uint32_t i = before; i < r->f.nranges; i++)
        if (r->f.ranges[i].lba || r->f.ranges[i].blocks || r->f.ranges[i].cattr)
            zero = false;
    CHECK(zero);
    stop(r);
    rig_finish(r);
}

struct result_rec {
    struct ans_core *core;
    uint32_t result[64];
    int status[64];
    uint8_t phase[64];
    uint32_t count;
};

static void on_done_result(void *ctx, uint16_t tag, int status)
{
    struct result_rec *rr = ctx;
    if (tag < 64) {
        struct ans_completion cqe;
        ans_completion_read(rr->core, status, &cqe);
        rr->status[tag] = cqe.status;
        rr->result[tag] = cqe.result;
        rr->phase[tag] = cqe.phase;
    }
    rr->count++;
}

/* Any I/O command reaches the controller, whatever its opcode: no list. */
static void test_any_command(void)
{
    struct rig *r = rig_new(3, false);
    struct ans_nvme_cmd cmd;
    struct result_rec rr;
    CHECK(start(r) == ANS_OK);
    memset(&rr, 0, sizeof(rr));
    rr.core = &r->core;

    uint32_t before = r->f.ncmds;
    uint32_t phases[2] = {0, 0};
    for (uint32_t op = 0; op < 256; op++) {
        memset(&cmd, 0, sizeof(cmd));
        cmd.opcode = (uint8_t)op;
        cmd.nsid = 1;
        cmd.cdw13 = 0x1234 + op;
        if (op == 0x00 || op == 0x01 || op == 0x02 || op == 0x09)
            continue; /* the fake carries those out: tested above */
        uint32_t want = r->f.cq_phase[1];
        r->env.no_wait++;
        CHECK(ans_command(&r->core, 0, &cmd, NULL, 0) == ANS_OK);
        r->env.no_wait--;
        fake_advance(&r->f, 10);
        fake_tick(&r->f);
        r->env.no_wait++;
        ans_isr(&r->core, on_done_result, &rr);
        r->env.no_wait--;
        CHECK(rr.phase[0] == want); /* the entry's phase tag, read with its result */
        phases[want & 1]++;
    }
    CHECK(rr.count == 252);
    CHECK(phases[0] > 0 && phases[1] > 0);
    CHECK(rr.status[0] == 0x1); /* the fake knows none of them: invalid opcode */
    CHECK(r->f.ncmds == before + 252);
    const struct fake_cmd_record *c = fake_last_cmd(&r->f, 1, 0xff);
    CHECK(c && c->cdw13 == 0x1234 + 0xff && c->nsid == 1 && c->slot == 1);

    /* FUSE and PSDT go to the controller as the caller wrote them (stornvme passes FUSE) */
    for (uint8_t fl = 0x01; fl; fl = fl == 0x01 ? 0x40 : 0) {
        memset(&cmd, 0, sizeof(cmd));
        cmd.opcode = 0x05;
        cmd.flags = fl;
        before = r->f.ncmds;
        r->env.no_wait++;
        CHECK(ans_command(&r->core, 0, &cmd, NULL, 0) == ANS_OK);
        r->env.no_wait--;
        fake_advance(&r->f, 10);
        fake_tick(&r->f);
        r->env.no_wait++;
        ans_isr(&r->core, on_done_result, &rr);
        r->env.no_wait--;
        CHECK(r->f.ncmds == before + 1);
        c = fake_last_cmd(&r->f, 1, 0x05);
        CHECK(c && c->flags == fl);
    }

    /* with memory: the PRPs, and the MDTS */
    struct buf b = buf_new(r, 2 * 1024 * KIB);
    struct ans_segment s1 = {b.dva, 1024 * KIB}, s2 = {b.dva, 1024 * KIB + 4096};
    memset(&cmd, 0, sizeof(cmd));
    cmd.opcode = 0x80;
    r->env.no_wait++;
    CHECK(ans_command(&r->core, 1, &cmd, &s1, 1) == ANS_OK);
    CHECK(ans_command(&r->core, 2, &cmd, &s2, 1) == ANS_ERR_INVALID);
    r->env.no_wait--;
    struct done_rec d;
    memset(&d, 0, sizeof(d));
    poll(r, &d);
    CHECK(d.done[1] && d.status[1] == 0x1);
    stop(r);
    rig_finish(r);
}

/* Admin commands while the controller runs: they wait; I/O goes on meanwhile. */
static void test_admin_commands(void)
{
    struct rig *r = rig_new(3, true);
    struct ans_nvme_cmd cmd;
    struct ans_completion cqe;
    struct done_rec d;
    CHECK(start(r) == ANS_OK);

    /* get log page 2, 512 bytes, into a buffer of the caller's */
    struct buf b = buf_new(r, 4096);
    struct ans_segment s = {b.dva, 512};
    memset(&cmd, 0, sizeof(cmd));
    cmd.opcode = 0x02;
    cmd.nsid = 0xffffffffu;
    cmd.cdw10 = 0x02 | (127u << 16);
    memset(&cqe, 0xff, sizeof(cqe));
    CHECK(ans_admin(&r->core, &cmd, &s, 1, 1000000, &cqe) == ANS_OK);
    CHECK(cqe.status == 0);
    CHECK(((uint8_t *)b.va)[0] == 2 && ((uint8_t *)b.va)[511] == 2 && ((uint8_t *)b.va)[512] == 0);

    /* set and get features: dword 0 of the completion */
    memset(&cmd, 0, sizeof(cmd));
    cmd.opcode = 0x09;
    cmd.cdw10 = 0x06;
    cmd.cdw11 = 1;
    CHECK(ans_admin(&r->core, &cmd, NULL, 0, 1000000, &cqe) == ANS_OK && cqe.status == 0);
    cmd.opcode = 0x0a;
    cmd.cdw11 = 0;
    CHECK(ans_admin(&r->core, &cmd, NULL, 0, 1000000, &cqe) == ANS_OK);
    CHECK(cqe.status == 0 && cqe.result == 1 && cqe.result1 == ~1u);

    /* the phase tag of the entry, through a wrap of the queue (stornvme's ErrorCode bit 0) */
    uint32_t phases[2] = {0, 0};
    for (int i = 0; i < 70; i++) {
        uint32_t want = r->f.cq_phase[0];
        memset(&cqe, 0xff, sizeof(cqe));
        CHECK(ans_admin(&r->core, &cmd, NULL, 0, 1000000, &cqe) == ANS_OK);
        CHECK(cqe.phase == want);
        phases[want & 1]++;
    }
    CHECK(phases[0] > 0 && phases[1] > 0);

    /* a command the controller does not know: its status, not a failure of the call */
    cmd.opcode = 0xc5;
    CHECK(ans_admin(&r->core, &cmd, NULL, 0, 1000000, &cqe) == ANS_OK && cqe.status == 0x1);

    /* Apple's 0xd8 cannot be described by PRPs: not sent */
    uint32_t bells = r->f.doorbells;
    cmd.opcode = 0xd8;
    CHECK(ans_admin(&r->core, &cmd, NULL, 0, 1000000, &cqe) == ANS_ERR_DENIED);
    CHECK(r->f.doorbells == bells);

    /* a read while an admin command waits: the interrupt handler completes it */
    struct ans_segment rs = {b.dva, 4096};
    memset(&d, 0, sizeof(d));
    r->env.done = on_done;
    r->env.done_ctx = &d;
    CHECK(t_read(r, 10, 42, 1, &rs, 1) == ANS_OK);
    r->f.hang_admin_opcode = 0x0a;
    cmd.opcode = 0x0a;
    CHECK(ans_admin(&r->core, &cmd, NULL, 0, 2000, &cqe) == ANS_ERR_TIMEOUT);
    CHECK(d.done[10] && data_ok(b.va, 42, 4096, 4096));
    r->env.done = NULL;
    r->env.done_ctx = NULL;
    /* the timed-out one may still come: no more admin commands until a new start */
    r->f.hang_admin_opcode = -1;
    CHECK(ans_admin(&r->core, &cmd, NULL, 0, 1000000, &cqe) == ANS_ERR_DEVICE);
    CHECK(ans_get_state(&r->core) == ANS_READY); /* I/O goes on */

    /* the stop cannot delete the queues: it still shuts the controller down and sleeps */
    stop(r);
    CHECK(ans_get_state(&r->core) == ANS_FAILED);
    CHECK(r->f.shutdown_done && r->f.cp == CP_OFF && !r->f.wedged);
    CHECK(ans_can_start(&r->core));
    CHECK(start(r) == ANS_OK); /* and comes back */
    memset(&cmd, 0, sizeof(cmd));
    cmd.opcode = 0x0a;
    cmd.cdw10 = 0x06;
    CHECK(ans_admin(&r->core, &cmd, NULL, 0, 1000000, &cqe) == ANS_OK);
    stop(r);
    CHECK(ans_get_state(&r->core) == ANS_OFF);
    rig_finish(r);
}

/* ans_cancel_admin(): a waiting admin command gives up at once. */
static void test_admin_cancelled(void)
{
    struct rig *r = rig_new(3, false);
    struct ans_nvme_cmd cmd;
    struct ans_completion cqe;
    CHECK(start(r) == ANS_OK);
    r->f.hang_admin_opcode = 0x0a;
    memset(&cmd, 0, sizeof(cmd));
    cmd.opcode = 0x0a;
    ans_cancel_admin(&r->core); /* before: does not count */
    r->env.cancel_at_wait = r->env.waits + 3;
    CHECK(ans_admin(&r->core, &cmd, NULL, 0, 1000000, &cqe) == ANS_ERR_STATE);
    CHECK(r->f.now_us < 1000);
    CHECK(env_logged(&r->env, "cancelled"));
    stop(r);
    rig_finish(r);
}

/* Namespaces: each identified; one that cannot be used, an inactive one, a failing one. */
static void test_namespaces(void)
{
    struct rig *r = rig_new(3, false);
    r->f.nn = 6;
    r->f.ns_blocks[4] = 0;       /* inactive */
    r->f.ns_blocks[5] = 100;
    r->f.ns_metadata[5] = 8;     /* metadata: not usable */
    r->f.ns_blocks[6] = 100;
    r->f.ns_status[6] = 0x0b;    /* identify fails */
    r->f.ns_nvmsetid[2] = 0x0102;
    r->f.ns_endgid[2] = 0x0304;
    CHECK(start(r) == ANS_OK);

    const struct ans_ns *ns1 = ans_get_ns(&r->core, 1), *ns2 = ans_get_ns(&r->core, 2),
                        *ns3 = ans_get_ns(&r->core, 3);
    CHECK(ns1 && ns1->blocks == r->f.nsze && ns1->block_size == 4096 && ns1->usable);
    CHECK(ns2 && ns2->blocks == 0x300 && ns2->usable);
    CHECK(ns3 && ns3->blocks == 0x8000 && ns3->usable && ns3->nguid[0] == 0x33);
    CHECK(ns2->nguid[0] == 0);
    CHECK(ns2->nvmsetid == 0x0102 && ns2->endgid == 0x0304);
    CHECK(ns1->nvmsetid == 0 && ns1->endgid == 0 && ns3->nvmsetid == 0 && ns3->endgid == 0);
    CHECK(ans_get_ns(&r->core, 4) == NULL);
    const struct ans_ns *ns5 = ans_get_ns(&r->core, 5);
    CHECK(ns5 && !ns5->usable && ns5->metadata == 8);
    CHECK(ans_get_ns(&r->core, 6) == NULL);
    CHECK(ans_get_ns(&r->core, 0) == NULL && ans_get_ns(&r->core, 7) == NULL);
    CHECK(count_cmds(&r->f, 0, 0x06) == 7);

    struct buf b = buf_new(r, 4096);
    struct ans_segment s = {b.dva, 4096};
    CHECK(t_rw(r, 0, false, false, 5, 0, 1, &s, 1) == ANS_ERR_INVALID);
    stop(r);

    /* namespace 1 that cannot be used fails the start */
    r->f.ns_status[6] = 0;
    r->f.lbads = 13;
    CHECK(start(r) == ANS_ERR_DEVICE);
    CHECK(env_logged(&r->env, "namespace 1 cannot be used"));

    /* not on the Windows side: stornvme starts with any namespaces, or none */
    r->cfg.steps = ANS_START_STORNVME;
    CHECK(start(r) == ANS_OK);
    CHECK(ans_get_ns(&r->core, 1) && !ans_get_ns(&r->core, 1)->usable);
    CHECK(ans_get_ns(&r->core, 2) && !ans_get_ns(&r->core, 2)->usable);
    stop(r);
    r->f.lbads = 12;
    r->f.ns_status[1] = 0x0b; /* identify namespace 1 fails */
    CHECK(start(r) == ANS_OK);
    CHECK(ans_get_ns(&r->core, 1) == NULL && ans_get_ns(&r->core, 2)->usable);
    CHECK(ans_get_info(&r->core)->blocks == 0);
    stop(r);
    r->f.nn = 0;
    CHECK(start(r) == ANS_OK);
    CHECK(ans_get_ns(&r->core, 1) == NULL && ans_get_ns(&r->core, 2) == NULL);
    stop(r);
    rig_finish(r);
}

/* ------------------------------------------------------------------------------- */
/* Start again after a failure; recover a controller that stopped answering           */

/* E1a (R47): the first start gets no HELLO; the core brings it down and tries again. */
static void test_start_retried(void)
{
    struct rig *r = rig_new(3, false);
    r->f.silent_starts = 1;
    CHECK(start(r) == ANS_OK);
    CHECK(r->f.run_sets == 2);
    CHECK(r->f.resets == 3); /* before, after the failure, before again */
    CHECK(env_logged(&r->env, "trying again (1 of 2)"));
    CHECK(r->f.now_us >= 1000000 && r->f.now_us < 1200000);
    stop(r);
    CHECK(ans_get_state(&r->core) == ANS_OFF);

    /* two failures: the third try works */
    r->f.silent_starts = 2;
    CHECK(start(r) == ANS_OK);
    stop(r);
    /* three: given up, but may be started again later */
    r->f.silent_starts = 3;
    CHECK(start(r) == ANS_ERR_TIMEOUT);
    CHECK(ans_get_state(&r->core) == ANS_FAILED && ans_can_start(&r->core));
    CHECK(start(r) == ANS_OK);
    stop(r);
    rig_finish(r);
}

/* A read never completes: brought down the normal way, started again, the read sent again. */
static void check_recover(bool interrupts, int how)
{
    struct rig *r = rig_new(3, interrupts);
    struct done_rec d;
    CHECK(start(r) == ANS_OK);
    struct buf b = buf_new(r, 4096);
    struct ans_segment s = {b.dva, 4096};
    memset(&d, 0, sizeof(d));
    r->f.hang_reads = true;
    CHECK(t_read(r, 2, 9, 1, &s, 1) == ANS_OK);
    for (int i = 0; i < 10; i++)
        poll(r, &d);
    CHECK(d.count == 0);

    if (how == 1)
        r->f.nvme_dead = true;          /* the controller is gone, the coprocessor is not */
    if (how == 2)
        r->f.hang_admin_opcode = 0x00;  /* deleting the queue never ends */
    uint64_t t0 = r->f.now_us;
    stop(r);
    CHECK(ans_get_state(&r->core) == (how == 0 ? ANS_OFF : ANS_FAILED));
    CHECK(r->f.cp == CP_OFF && !r->f.wedged);
    CHECK(how == 1 || r->f.shutdown_done);
    CHECK(fake_live_env_blocks(&r->f) == 0);
    /* bounded: delete 1 s, shutdown 5 s, disable 1 s, sleep 1 s at most */
    CHECK(r->f.now_us - t0 < 9000000);
    if (how == 1)
        CHECK(count_cmds(&r->f, 0, 0x00) == 0); /* no commands to a dead controller */

    r->f.hang_reads = false;
    r->f.hang_admin_opcode = -1;
    CHECK(ans_can_start(&r->core));
    CHECK(start(r) == ANS_OK);
    memset(&d, 0, sizeof(d));
    CHECK(t_read(r, 2, 9, 1, &s, 1) == ANS_OK);
    poll(r, &d);
    CHECK(d.done[2] && d.status[2] == 0 && data_ok(b.va, 9, 4096, 4096));
    stop(r);
    CHECK(ans_get_state(&r->core) == ANS_OFF);
    rig_finish(r);
}

static void test_recover_read_hangs(void)
{
    check_recover(false, 0);
    check_recover(true, 0);
}

static void test_recover_controller_dead(void)
{
    check_recover(false, 1);
}

static void test_recover_admin_hangs(void)
{
    check_recover(true, 2);
}

/*
 * Past the namespace's end: sent, and the controller answers LBA Out of Range (80h), as
 * stornvme leaves it to the controller (findings/0092). Nothing is written.
 */
static void test_past_end_sent(void)
{
    struct rig *r = rig_new(3, false);
    struct buf b = buf_new(r, 2 * 4096);
    struct ans_segment one = {b.dva, 4096}, two = {b.dva, 2 * 4096};
    struct done_rec d;

    CHECK(start(r) == ANS_OK);
    memset(&d, 0, sizeof(d));
    CHECK(t_read(r, 0, r->f.nsze, 1, &one, 1) == ANS_OK);
    CHECK(t_read(r, 1, r->f.nsze - 1, 2, &two, 1) == ANS_OK);
    CHECK(t_rw(r, 2, true, false, 2, 0x300, 1, &one, 1) == ANS_OK);
    CHECK(t_rw(r, 3, true, false, 3, 0x7fff, 2, &two, 1) == ANS_OK);
    poll(r, &d);
    for (int t = 0; t < 4; t++)
        CHECK(d.done[t] && d.status[t] == 0x80);
    for (int i = 0; i < FAKE_WBLOCKS; i++)
        CHECK(!r->f.wblocks[i].used); /* nothing written */
    stop(r);
    CHECK(ans_get_state(&r->core) == ANS_OFF);
    rig_finish(r);
}

/* R47 E1b: a coprocessor stopped while it runs never starts again in this boot. */
static void test_no_restart_after_halt(void)
{
    struct rig *r = rig_new(3, false);
    CHECK(start(r) == ANS_OK);
    t_halt(r);
    stop(r);
    CHECK(!ans_can_start(&r->core));
    uint32_t writes = r->f.reg_writes;
    CHECK(start(r) == ANS_ERR_STATE);
    CHECK(r->f.reg_writes == writes);
    CHECK(env_logged(&r->env, "cannot be started again in this boot"));
    rig_finish(r);
}

/* ------------------------------------------------------------------------------- */
/* Timeouts and a coprocessor that does not answer                                  */

/*
 * A start that fails: tried `tries` times in all, each time brought down cleanly (RUN
 * cleared, then the reset), and the controller left so it may be started again.
 */
static void check_failed_start(struct rig *r, int want, const char *log, uint32_t tries)
{
    CHECK(start(r) == want);
    CHECK(log == NULL || env_log_count(&r->env, log) == tries);
    CHECK(r->f.run_sets == tries);
    CHECK((r->f.cpu_control & 0x10) == 0);
    CHECK(fake_live_env_blocks(&r->f) == 0);
    CHECK(fake_sart_entries_in_use(&r->f) == 2);
    CHECK(!r->f.needs_reset);
    CHECK(!r->f.wedged);
    CHECK(ans_get_state(&r->core) == ANS_FAILED);
    CHECK(ans_can_start(&r->core));
}

/*
 * Whether the write cache setting can be saved: asked at every start, only as stornvme
 * asks (NVMeControllerGetFeaturesSupportedCacheCapabilities), Get Features 06h with SEL 3.
 */
/* Get or Set Features of one feature, admin queue. */
static const struct fake_cmd_record *last_feature(struct rig *r, uint8_t opcode, uint32_t fid)
{
    const struct fake_cmd_record *c = NULL;

    for (uint32_t i = 0; i < r->f.ncmds; i++)
        if (r->f.cmds[i].queue == 0 && r->f.cmds[i].opcode == opcode &&
            (r->f.cmds[i].cdw10 & 0xff) == fid)
            c = &r->f.cmds[i];
    return c;
}

static uint32_t count_feature(struct rig *r, uint8_t opcode, uint32_t fid)
{
    uint32_t n = 0;

    for (uint32_t i = 0; i < r->f.ncmds; i++)
        if (r->f.cmds[i].queue == 0 && r->f.cmds[i].opcode == opcode &&
            (r->f.cmds[i].cdw10 & 0xff) == fid)
            n++;
    return n;
}

static void test_write_cache_saveable(void)
{
    struct rig *r = rig_new(3, false);
    const struct ans_info *info = ans_get_info(&r->core);

    /* the firmware's start (ANS_START_PLAIN): never asked, whatever the controller says */
    r->f.oncs = 4 | 0x10;
    r->f.feature_caps[6] = 0x1;
    CHECK(start(r) == ANS_OK);
    CHECK(count_feature(r, 0x0a, 6) == 0);
    CHECK(!info->wc_saveable);
    stop(r);
    r->f.oncs = 4;
    r->f.feature_caps[6] = 0;

    /* the Windows miniport's (ANS_START_STORNVME) from here on */
    r->cfg.steps = ANS_START_STORNVME;

    /* the M4 (R47): ONCS 4, no Select field: not asked */
    CHECK(start(r) == ANS_OK);
    CHECK(count_feature(r, 0x0a, 6) == 0);
    CHECK(!info->wc_saveable && info->vs == 0x00010400);
    stop(r);

    /* a Select field, version 1.4, saveable: asked once, no namespace, no data */
    r->f.oncs = 4 | 0x10;
    r->f.feature_caps[6] = 0x1;
    CHECK(start(r) == ANS_OK);
    CHECK(count_feature(r, 0x0a, 6) == 1);
    const struct fake_cmd_record *c = last_feature(r, 0x0a, 6);
    CHECK(c && c->cdw10 == 0x306 && c->nsid == 0 && c->cdw11 == 0 && c->flags == 0);
    CHECK(info->wc_saveable);
    stop(r);

    /* changeable and per namespace, not saveable */
    r->f.feature_caps[6] = 0x6;
    CHECK(start(r) == ANS_OK);
    CHECK(!info->wc_saveable);
    stop(r);

    /* answered with an error: cannot be saved, and the start goes on */
    r->f.feature_caps[6] = 0x1;
    r->f.fail_admin_opcode = 0x0a;
    CHECK(start(r) == ANS_OK);
    CHECK(!info->wc_saveable);
    CHECK(env_logged(&r->env, "write cache capabilities: status"));
    stop(r);
    r->f.fail_admin_opcode = -1;

    /* stornvme's version test: major above 1, or a minor that is not 0 */
    static const struct {
        uint32_t vs;
        uint8_t vwc;
        uint32_t asked;
    } v[] = {
        {0x00010000, 1, 0}, {0x00010100, 1, 1}, {0x00010200, 1, 1}, {0x00020000, 1, 1},
        {0x00000100, 1, 1}, {0x00000000, 1, 0}, {0x00010400, 0, 0},
    };
    for (unsigned i = 0; i < sizeof(v) / sizeof(v[0]); i++) {
        uint32_t asked = count_feature(r, 0x0a, 6);
        r->f.vs = v[i].vs;
        r->f.vwc = v[i].vwc;
        CHECK(start(r) == ANS_OK);
        CHECK(count_feature(r, 0x0a, 6) - asked == v[i].asked);
        CHECK(info->wc_saveable == (v[i].asked != 0));
        stop(r);
    }
    rig_finish(r);

    /* no answer: it cannot be saved, and the start goes on without the question */
    r = rig_new(3, false);
    r->cfg.steps = ANS_START_STORNVME;
    r->f.oncs = 4 | 0x10;
    r->f.hang_feature = 6;
    CHECK(start(r) == ANS_OK);
    CHECK(count_feature(r, 0x0a, 6) == 1); /* asked once */
    CHECK(!ans_get_info(&r->core)->wc_saveable);
    CHECK(env_logged(&r->env, "timeout while waiting for write cache capabilities"));
    CHECK(env_logged(&r->env, "trying again without it"));
    stop(r);
    rig_finish(r);
}

/* Every admin command the core sent in the last start, as opcode, then cdw10 and cdw11. */
static uint32_t admin_log(struct rig *r, struct fake_cmd_record *out, uint32_t max)
{
    uint32_t n = 0;

    for (uint32_t i = 0; i < r->f.ncmds && n < max; i++)
        if (r->f.cmds[i].queue == 0)
            out[n++] = r->f.cmds[i];
    return n;
}

static void test_stornvme_start(void)
{
    struct fake_cmd_record c[32];
    struct rig *r = rig_new(3, false);
    const struct ans_info *info = ans_get_info(&r->core);
    uint32_t n;

    /* the firmware's start: identify, the queues, nothing else; CC as it found it */
    r->f.rab = 3;
    r->f.cntlid = 0xa15c;
    CHECK(start(r) == ANS_OK);
    CHECK(info->cntlid == 0xa15c && info->rab == 3);
    CHECK(count_cmds(&r->f, 0, 0x09) == 0 && count_cmds(&r->f, 0, 0x0a) == 0);
    n = admin_log(r, c, 32);
    CHECK(n == 6 && c[0].cdw10 == 1 && c[1].opcode == 6 && c[1].cdw10 == 0 && c[4].opcode == 5 &&
          c[5].opcode == 1 && c[5].cdw11 == (1u | (1u << 16)));
    CHECK(info->cap == 0 && info->temp_threshold == 0xffff);
    stop(r);
    r->f.ncmds = 0;

    /* stornvme's, in its order */
    r->cfg.steps = ANS_START_STORNVME;
    r->f.features[4] = 353; /* the over temperature threshold, kelvin */
    memcpy(r->f.cs_data, "\x01\x02\x03\x80\x00\x10\x00\x00\x00\x00\x00\x00\x01\x00\x00\x00", 16);
    r->f.cs_status = 0;
    CHECK(start(r) == ANS_OK);
    n = admin_log(r, c, 32);
    CHECK(n == 11);
    CHECK(c[0].opcode == 6 && c[0].cdw10 == 1);                              /* controller */
    CHECK(c[1].opcode == 6 && c[1].cdw10 == 6 && c[1].nsid == 0xffffffffu && c[1].cdw11 == 0);
    CHECK(c[2].opcode == 6 && c[2].cdw10 == 0 && c[2].nsid == 1);
    CHECK(c[5].opcode == 9 && c[5].cdw10 == 7 && c[5].cdw11 == 0);           /* queues */
    CHECK(c[6].opcode == 9 && c[6].cdw10 == 8 && c[6].cdw11 == 0);           /* coalescing */
    CHECK(c[7].opcode == 9 && c[7].cdw10 == 1 && c[7].cdw11 == 3);           /* arbitration */
    CHECK(c[8].opcode == 5 && c[9].opcode == 1 && c[9].cdw11 == (1u | (2u << 1) | (1u << 16)));
    CHECK(c[10].opcode == 0x0a && c[10].cdw10 == 4 && c[10].cdw11 == 0);     /* temperature */
    CHECK(info->temp_threshold == 353);
    CHECK(info->vsl == 1 && info->wzsl == 2 && info->wusl == 3 && info->dmrl == 0x80 &&
          info->dmrsl == 0x1000 && info->dmsl == 1ull << 32);
    CHECK(info->cap == r->f.cap);
    CHECK((r->f.nvme_cc & 0xffffffu & ~1u) == 0x460000u);
    stop(r);

    /* the arbitration burst is at most 7; CAP bit 43 asks for the I/O command sets */
    r->f.rab = 200;
    r->f.cap |= 1ull << 43;
    CHECK(start(r) == ANS_OK);
    CHECK(fake_last_cmd(&r->f, 0, 0x09)->cdw11 == 7);
    CHECK((r->f.nvme_cc & 0x70) == 0x60);
    stop(r);
    rig_finish(r);

    /* a command set answer with an error changes no limit, the start goes on */
    r = rig_new(3, false);
    r->cfg.steps = ANS_START_STORNVME;
    CHECK(start(r) == ANS_OK);
    CHECK(ans_get_info(&r->core)->dmrl == 0 && ans_get_info(&r->core)->dmsl == 0);
    CHECK(env_logged(&r->env, "identify command set: status 0x2"));
    stop(r);
    rig_finish(r);

    /* the optional ones failing one by one, and the temperature then unknown */
    static const int opt[] = {8, 1, 4};
    for (unsigned i = 0; i < 3; i++) {
        r = rig_new(3, false);
        r->cfg.steps = ANS_START_STORNVME;
        r->f.fail_feature = opt[i];
        CHECK(start(r) == ANS_OK);
        CHECK(opt[i] != 4 || ans_get_info(&r->core)->temp_threshold == 0xffff);
        stop(r);
        rig_finish(r);
    }
    /* the number of queues must be granted */
    r = rig_new(3, false);
    r->cfg.steps = ANS_START_STORNVME;
    r->f.fail_feature = 7;
    check_failed_start(r, ANS_ERR_DEVICE, "set number of queues command failed with", 1);
    rig_finish(r);
}

/*
 * An optional command that is never answered: the start runs again without it; the next
 * ans_start() asks again, as stornvme does at every start.
 */
static void test_optional_not_answered(void)
{
    static const struct {
        int feature; /* -1: CNS 06h */
        uint8_t opcode;
    } t[] = {{8, 0x09}, {1, 0x09}, {4, 0x0a}, {-1, 0x06}};

    for (unsigned i = 0; i < 4; i++) {
        struct rig *r = rig_new(3, false);

        r->cfg.steps = ANS_START_STORNVME;
        r->f.hang_feature = t[i].feature;
        r->f.hang_cs = t[i].feature < 0;
        CHECK(start(r) == ANS_OK);
        CHECK(env_logged(&r->env, "trying again without it"));
        uint32_t sent = t[i].feature < 0 ? 1 : 0;
        for (uint32_t k = 0; k < r->f.ncmds; k++)
            if (r->f.cmds[k].queue == 0 && r->f.cmds[k].opcode == t[i].opcode && t[i].feature >= 0 &&
                (r->f.cmds[k].cdw10 & 0xff) == (uint32_t)t[i].feature)
                sent++;
        CHECK(sent == 1); /* once; not at the try that worked */
        stop(r);
        /* the next start: sent again, and answered now */
        r->f.ncmds = 0;
        r->f.hang_feature = -1;
        r->f.hang_cs = false;
        r->f.cs_status = 0;
        r->f.cs_data[3] = 9;
        CHECK(start(r) == ANS_OK);
        CHECK(t[i].feature < 0 ? ans_get_info(&r->core)->dmrl == 9
                               : count_feature(r, t[i].opcode, (uint32_t)t[i].feature) == 1);
        stop(r);
        rig_finish(r);
    }
    /* the number of queues is not optional */
    struct rig *r = rig_new(3, false);
    r->cfg.steps = ANS_START_STORNVME;
    r->f.hang_feature = 7;
    check_failed_start(r, ANS_ERR_TIMEOUT, "timeout while waiting for set number of queues", 3);
    rig_finish(r);
}

/* The write cache setting the owner made, set again when the controller cannot save it. */
static void test_write_cache_kept(void)
{
    static const struct {
        enum ans_write_cache wc;
        uint8_t vwc;
        uint32_t caps; /* of feature 6, asked when ONCS says so */
        uint16_t oncs;
        int sent;      /* -1: not; else what it sets */
    } t[] = {
        {ANS_WC_LEAVE, 1, 0, 4, -1},       {ANS_WC_OFF, 1, 0, 4, 0}, {ANS_WC_ON, 1, 0, 4, 1},
        {ANS_WC_OFF, 0, 0, 4, -1},         {ANS_WC_OFF, 1, 0, 0x14, 0},
        {ANS_WC_OFF, 1, 1, 0x14, -1},      {ANS_WC_ON, 1, 1, 4, 1},
    };

    for (unsigned i = 0; i < sizeof(t) / sizeof(t[0]); i++) {
        struct rig *r = rig_new(3, false);
        uint32_t n = 0;

        r->cfg.steps = ANS_START_STORNVME;
        r->cfg.write_cache = t[i].wc;
        r->f.vwc = t[i].vwc;
        r->f.oncs = t[i].oncs;
        r->f.feature_caps[6] = t[i].caps;
        CHECK(start(r) == ANS_OK);
        for (uint32_t k = 0; k < r->f.ncmds; k++)
            if (r->f.cmds[k].queue == 0 && r->f.cmds[k].opcode == 0x09 && r->f.cmds[k].cdw10 == 6) {
                n++;
                CHECK(t[i].sent == (int)r->f.cmds[k].cdw11); /* no SV */
            }
        CHECK(n == (t[i].sent >= 0 ? 1u : 0u));
        stop(r);
        rig_finish(r);
    }
    /* not answered once: the start works without it, and the next one sets it again */
    struct rig *r = rig_new(3, false);
    r->cfg.steps = ANS_START_STORNVME;
    r->cfg.write_cache = ANS_WC_OFF;
    r->f.features[6] = 1;
    r->f.hang_feature = 6;
    CHECK(start(r) == ANS_OK);
    CHECK(env_logged(&r->env, "timeout while waiting for set the write cache again"));
    CHECK(count_feature(r, 0x09, 6) == 1 && r->f.features[6] == 1);
    stop(r);
    r->f.hang_feature = -1;
    CHECK(start(r) == ANS_OK);
    CHECK(count_feature(r, 0x09, 6) == 2 && r->f.features[6] == 0);
    stop(r);
    rig_finish(r);

    /* a start without stornvme's steps leaves it alone */
    r = rig_new(3, false);
    r->cfg.write_cache = ANS_WC_OFF;
    CHECK(start(r) == ANS_OK);
    CHECK(count_cmds(&r->f, 0, 0x09) == 0);
    stop(r);
    rig_finish(r);
}

/*
 * What a recovery identifies (enum ans_identify): nothing, or the controller only after a
 * new firmware; the namespaces stay either way. A start of the device asks everything.
 */
static void test_identify_again(void)
{
    struct rig *r = rig_new(3, false);
    const struct ans_info *info = ans_get_info(&r->core);
    struct buf b = buf_new(r, 4096);
    struct ans_segment s = {b.dva, 4096};
    struct done_rec d;

    r->cfg.steps = ANS_START_STORNVME;
    r->f.cs_status = 0;
    memcpy(r->f.cs_data, "\x01\x02\x03\x80\x00\x10\x00\x00\x00\x00\x00\x00\x01\x00\x00\x00", 16);

    /* nothing identified yet: everything is, whatever is asked for */
    r->cfg.identify = ANS_IDENTIFY_NONE;
    CHECK(start(r) == ANS_OK);
    CHECK(count_cmds(&r->f, 0, 0x06) == 5);
    CHECK(ans_get_ns(&r->core, 3) && info->nn == 3 && info->dmrl == 0x80);
    stop(r);

    /* a recovery: no identify at all, so one the controller would answer wrong hurts nothing */
    r->f.ns_status[1] = 0x0b;
    r->f.cs_status = 0x02;
    r->f.mdts = 7;
    r->f.ncmds = 0;
    CHECK(start(r) == ANS_OK);
    CHECK(count_cmds(&r->f, 0, 0x06) == 0);
    CHECK(env_logged(&r->env, "what was identified before stays"));
    CHECK(count_cmds(&r->f, 0, 0x05) == 1 && count_cmds(&r->f, 0, 0x01) == 1);
    CHECK(count_feature(r, 0x09, 7) == 1 && count_feature(r, 0x0a, 4) == 1);
    CHECK(info->nn == 3 && info->mdts_bytes == 1024 * KIB && info->max_transfer == MAX_XFER &&
          info->cap == r->f.cap && info->dmrl == 0x80 && info->dmsl == 1ull << 32);
    CHECK(ans_get_ns(&r->core, 1) && ans_get_ns(&r->core, 1)->usable &&
          info->blocks == r->f.nsze && info->block_size == 4096);
    memset(&d, 0, sizeof(d));
    CHECK(t_read(r, 2, 9, 1, &s, 1) == ANS_OK);
    poll(r, &d);
    CHECK(d.done[2] && d.status[2] == 0 && data_ok(b.va, 9, 4096, 4096));
    stop(r);

    /* a new firmware: the controller and the command set again, no namespace */
    r->cfg.identify = ANS_IDENTIFY_CONTROLLER;
    r->f.ncmds = 0;
    CHECK(start(r) == ANS_OK);
    CHECK(count_cmds(&r->f, 0, 0x06) == 2 && r->f.cmds[0].cdw10 == 1 && r->f.cmds[1].cdw10 == 6);
    CHECK(info->mdts_bytes == 512 * KIB && info->max_transfer == MAX_XFER);
    CHECK(info->dmrl == 0x80 && info->dmsl == 1ull << 32); /* not answered: as it was */
    CHECK(ans_get_ns(&r->core, 1) && ans_get_ns(&r->core, 1)->usable && ans_get_ns(&r->core, 3));
    stop(r);

    /* the controller's own identify is not optional; what was known stays for the next try */
    r->f.fail_admin_opcode = 0x06;
    CHECK(start(r) == ANS_ERR_DEVICE);
    r->f.fail_admin_opcode = -1;
    r->cfg.identify = ANS_IDENTIFY_NONE;
    CHECK(start(r) == ANS_OK);
    CHECK(ans_get_ns(&r->core, 1) != NULL && info->nn == 3 && info->mdts_bytes == 512 * KIB &&
          info->dmrl == 0x80 && strncmp(info->model, "APPLE SSD", 9) == 0);
    stop(r);

    /* tried again inside one ans_start() (no HELLO the first time): still nothing identified */
    r->f.silent_starts = 1;
    r->f.ncmds = 0;
    CHECK(start(r) == ANS_OK);
    CHECK(env_logged(&r->env, "trying again (1 of 2)"));
    CHECK(count_cmds(&r->f, 0, 0x06) == 0 && ans_get_ns(&r->core, 3) && info->nn == 3);
    stop(r);

    /* the device starts again: everything is asked, and only what is answered now counts */
    r->cfg.identify = ANS_IDENTIFY_ALL;
    r->f.ncmds = 0;
    CHECK(start(r) == ANS_OK);
    CHECK(count_cmds(&r->f, 0, 0x06) == 5);
    CHECK(ans_get_ns(&r->core, 1) == NULL && ans_get_ns(&r->core, 2) != NULL);
    CHECK(info->vsl == 0 && info->wzsl == 0 && info->wusl == 0 && info->dmrl == 0 &&
          info->dmrsl == 0 && info->dmsl == 0);
    stop(r);
    r->f.ns_status[1] = 0;

    /* a start that failed while identifying leaves nothing: the next asks everything again */
    r->f.fail_admin_opcode = 0x06;
    CHECK(start(r) == ANS_ERR_DEVICE);
    CHECK(ans_get_ns(&r->core, 2) == NULL);
    r->f.fail_admin_opcode = -1;
    r->cfg.identify = ANS_IDENTIFY_NONE;
    r->f.ncmds = 0;
    CHECK(start(r) == ANS_OK);
    CHECK(count_cmds(&r->f, 0, 0x06) == 5 && ans_get_ns(&r->core, 1) != NULL);
    stop(r);

    /* the firmware's start always asks everything */
    r->cfg.steps = ANS_START_PLAIN;
    r->f.ncmds = 0;
    CHECK(start(r) == ANS_OK);
    CHECK(count_cmds(&r->f, 0, 0x06) == 4);
    stop(r);
    rig_finish(r);

    /* the controller only, asked of a core that has identified nothing: everything */
    r = rig_new(3, false);
    r->cfg.steps = ANS_START_STORNVME;
    r->cfg.identify = ANS_IDENTIFY_CONTROLLER;
    CHECK(start(r) == ANS_OK);
    CHECK(count_cmds(&r->f, 0, 0x06) == 5 && ans_get_ns(&r->core, 1) && ans_get_ns(&r->core, 3));
    stop(r);
    rig_finish(r);
}

static void test_fatal(void)
{
    struct rig *r = rig_new(3, false);
    CHECK(!ans_fatal(&r->core));
    CHECK(start(r) == ANS_OK);
    CHECK(!ans_fatal(&r->core));
    r->f.nvme_csts |= 2;
    CHECK(ans_fatal(&r->core));
    r->f.nvme_csts &= ~2u;
    stop(r);
    CHECK(!ans_fatal(&r->core));
    rig_finish(r);
}

static void test_coprocessor_silent(void)
{
    struct rig *r = rig_new(3, false);
    r->f.silent = true;
    check_failed_start(r, ANS_ERR_TIMEOUT, "timeout while waiting for HELLO", 3);
    CHECK(r->f.now_us >= 3000000 && r->f.now_us < 3300000);
    rig_finish(r);
}

static void test_coprocessor_silent_interrupts(void)
{
    struct rig *r = rig_new(3, true);
    r->f.silent = true;
    check_failed_start(r, ANS_ERR_TIMEOUT, "timeout while waiting for HELLO", 3);
    rig_finish(r);
}

static void test_controller_never_ready(void)
{
    struct rig *r = rig_new(3, false);
    r->f.never_ready = true;
    check_failed_start(r, ANS_ERR_TIMEOUT, "timeout while waiting for CSTS.RDY to be set", 3);
    CHECK(r->f.now_us >= 15000000 && r->f.now_us < 15600000);
    CHECK(r->f.cp == CP_OFF);
    rig_finish(r);
}

static void test_boot_status_never_ok(void)
{
    struct rig *r = rig_new(3, false);
    r->f.never_boot_status = true;
    check_failed_start(r, ANS_ERR_TIMEOUT, "ANS did not boot correctly", 3);
    CHECK(r->f.ncmds == 0);
    rig_finish(r);
}

static void test_admin_command_hangs(void)
{
    struct rig *r = rig_new(3, false);
    r->f.hang_admin_opcode = 0x06;
    check_failed_start(r, ANS_ERR_TIMEOUT, "timeout while waiting for identify controller", 3);
    rig_finish(r);
}

static void test_admin_command_fails(void)
{
    struct rig *r = rig_new(3, false);
    r->f.fail_admin_opcode = 0x01; /* create SQ */
    check_failed_start(r, ANS_ERR_DEVICE, "create sq command failed with status", 1);
    /* the completion queue that was made is deleted again */
    CHECK(count_cmds(&r->f, 0, 0x04) == 1);
    CHECK(!r->f.iocq_made);
    rig_finish(r);
}

static void test_mdts_too_small(void)
{
    struct rig *r = rig_new(3, false);
    r->f.mdts = 5; /* 128 KiB */
    check_failed_start(r, ANS_ERR_DEVICE, "takes at most 131072 bytes", 1);
    CHECK(count_cmds(&r->f, 0, 0x05) == 0);
    rig_finish(r);
}

/* max_transfer 0: what the controller takes, at most ANS_MAX_TRANSFER. */
static void test_max_transfer_from_mdts(void)
{
    static const struct {
        uint8_t mdts;
        uint32_t bytes;
    } t[] = {
        {5, 128 * KIB},         /* less than the miniport's 252 KiB */
        {8, 1024 * KIB},        /* the M4's */
        {0, ANS_MAX_TRANSFER},  /* no limit */
        {9, 2048 * KIB},        /* exactly ANS_MAX_TRANSFER */
        {10, ANS_MAX_TRANSFER}, /* 4 MiB */
        {31, ANS_MAX_TRANSFER}, /* more than 32 bits hold: no limit */
    };

    for (unsigned i = 0; i < sizeof(t) / sizeof(t[0]); i++) {
        struct rig *r = rig_new(3, false);
        const struct ans_info *info = ans_get_info(&r->core);

        r->cfg.max_transfer = 0;
        r->f.mdts = t[i].mdts;
        CHECK(start(r) == ANS_OK);
        CHECK(info->max_transfer == t[i].bytes);
        /* the largest read goes through, one block more is not sent */
        struct buf b = buf_new(r, (size_t)t[i].bytes + 4096);
        struct ans_segment seg = {b.dva, t[i].bytes};
        struct done_rec d = {0};
        CHECK(t_read(r, 0, 5, t[i].bytes / 4096, &seg, 1) == ANS_OK);
        poll(r, &d);
        CHECK(d.count == 1 && d.status[0] == 0);
        CHECK(data_ok(b.va, 5, t[i].bytes, 4096));
        seg.len = t[i].bytes + 4096;
        CHECK(t_read(r, 0, 5, t[i].bytes / 4096 + 1, &seg, 1) == ANS_ERR_INVALID);
        CHECK(count_cmds(&r->f, 1, 0x02) == 1);
        stop(r);
        CHECK(start(r) == ANS_OK); /* read again at each start */
        CHECK(info->max_transfer == t[i].bytes);
        stop(r);
        rig_finish(r);
    }

    /* a value of the caller's own is kept, as before */
    struct rig *r = rig_new(3, false);
    CHECK(start(r) == ANS_OK);
    CHECK(ans_get_info(&r->core)->max_transfer == MAX_XFER);
    stop(r);
    rig_finish(r);
}

static void test_sleep_never_acked(void)
{
    struct rig *r = rig_new(3, false);
    CHECK(start(r) == ANS_OK);
    r->f.no_sleep = true;
    stop(r);
    CHECK(env_logged(&r->env, "timeout while waiting for IOP sleep"));
    CHECK(ans_get_state(&r->core) == ANS_FAILED);
    CHECK((r->f.cpu_control & 0x10) == 0);
    CHECK(!r->f.needs_reset);
    /* it did not go to sleep: stopped while it ran (R47) */
    CHECK(!ans_can_start(&r->core) && r->f.wedged);
    rig_finish(r);
}

/* A read never completes: Storport would reset the bus; the miniport halts the core. */
static void test_read_hangs_then_halt(void)
{
    struct rig *r = rig_new(3, false);
    struct done_rec d;
    CHECK(start(r) == ANS_OK);
    r->f.hang_reads = true;
    struct buf b = buf_new(r, 4096);
    struct ans_segment s = {b.dva, 4096};
    memset(&d, 0, sizeof(d));
    CHECK(t_read(r, 2, 0, 1, &s, 1) == ANS_OK);
    for (int i = 0; i < 100; i++)
        poll(r, &d);
    CHECK(d.count == 0);

    uint32_t bells = r->f.doorbells;
    t_halt(r);
    CHECK(ans_get_state(&r->core) == ANS_FAILED);
    CHECK((r->f.nvme_cc & 1) == 0);
    CHECK((r->f.cpu_control & 0x10) == 0);
    CHECK(!r->f.needs_reset);
    for (int i = 0; i < 10; i++)
        poll(r, &d);
    CHECK(d.count == 0);
    CHECK(t_read(r, 3, 0, 1, &s, 1) == ANS_ERR_STATE);
    CHECK(r->f.doorbells == bells);

    stop(r);
    CHECK(ans_get_state(&r->core) == ANS_FAILED);
    CHECK(fake_live_env_blocks(&r->f) == 0);
    CHECK(fake_sart_entries_in_use(&r->f) == 2);
    CHECK(ans_start(&r->core, &r->env, &r->cfg) == ANS_ERR_STATE); /* no second chance */
    rig_finish(r);
}

/* ScsiStopAdapter arrives while the core waits for the coprocessor during start. */
static void test_halt_during_start(void)
{
    struct rig *r = rig_new(3, true);
    r->env.halt_at_wait = 3;
    CHECK(start(r) == ANS_ERR_STATE);
    CHECK(env_logged(&r->env, "the core was halted"));
    CHECK(ans_get_state(&r->core) == ANS_FAILED);
    CHECK((r->f.cpu_control & 0x10) == 0);
    CHECK(fake_live_env_blocks(&r->f) == 0);
    rig_finish(r);
}

/*
 * The halt in every one of the waits of stornvme's start: nothing is written to the
 * controller after it (a write to one that is off would be a violation).
 */
static void test_halt_anywhere(void)
{
    uint32_t k, halted = 0;

    for (k = 1; k < 200; k++) {
        struct rig *r = rig_new(3, (k & 1) != 0);
        int ret;

        r->cfg.steps = ANS_START_STORNVME;
        r->env.halt_at_wait = k;
        ret = start(r);
        if (ret == ANS_OK) { /* there are fewer waits than k */
            stop(r);
            rig_finish(r);
            break;
        }
        halted++;
        CHECK(ret == ANS_ERR_STATE);
        CHECK(ans_get_state(&r->core) == ANS_FAILED);
        CHECK((r->f.nvme_cc & 1) == 0 && (r->f.cpu_control & 0x10) == 0);
        CHECK(fake_live_env_blocks(&r->f) == 0);
        rig_finish(r);
    }
    CHECK(halted > 5 && k < 200);
}

/* The halt before the RTKit handshake is through: RUN and the reset only, no NVMe. */
static void test_halt_before_handshake(void)
{
    struct rig *r = rig_new(3, false);
    r->env.halt_at_wait = 1; /* while waiting for HELLO */
    CHECK(start(r) == ANS_ERR_STATE);
    CHECK(ans_get_state(&r->core) == ANS_FAILED);
    CHECK((r->f.cpu_control & 0x10) == 0);
    CHECK(r->f.resets == 2); /* before the start, and in the halt */
    CHECK(!r->f.needs_reset);
    CHECK(fake_live_env_blocks(&r->f) == 0);
    rig_finish(r); /* an NVMe access would be a violation */
}

/* Halting a core that is off, ready, or failed already. */
static void test_halt_states(void)
{
    struct rig *r = rig_new(3, false);
    uint32_t writes = r->f.reg_writes;
    t_halt(r); /* off: nothing */
    CHECK(r->f.reg_writes == writes);
    CHECK(start(r) == ANS_OK);
    t_halt(r);
    CHECK(ans_get_state(&r->core) == ANS_FAILED);
    CHECK((r->f.nvme_cc & 1) == 0 && (r->f.cpu_control & 0x10) == 0);
    CHECK(r->f.resets == 2);
    t_halt(r); /* again: RUN is clear already, no second reset */
    CHECK(r->f.resets == 2);
    stop(r);
    CHECK(ans_get_state(&r->core) == ANS_FAILED);
    rig_finish(r);
}

/*
 * An environment whose ans_env_wait() always returns 0: every wait is taken as 1 us,
 * so every wait loop still ends.
 */
static void test_wait_returns_zero(void)
{
    static const char *const what[] = {"silent", "boot status", "identify hangs", "never ready", "no sleep"};
    for (int i = 0; i < 5; i++) {
        struct rig *r = rig_new(3, false);
        r->env.wait_returns_zero = true;
        if (i == 0)
            r->f.silent = true;
        if (i == 1)
            r->f.never_boot_status = true;
        if (i == 2)
            r->f.hang_admin_opcode = 0x06;
        if (i == 3)
            r->f.never_ready = true;
        int ret = start(r);
        if (i < 4) {
            CHECK(ret == ANS_ERR_TIMEOUT);
            CHECK(ans_get_state(&r->core) == ANS_FAILED);
        } else {
            CHECK(ret == ANS_OK);
            r->f.no_sleep = true;
            stop(r);
            CHECK(ans_get_state(&r->core) == ANS_FAILED);
        }
        CHECK((r->f.cpu_control & 0x10) == 0);
        /* each wait counted as 1 us: at least a full timeout of waits */
        CHECK(r->env.waits >= 1000000);
        if (g_test_failed)
            printf("    case %s\n", what[i]);
        rig_finish(r);
    }
}

/* The coprocessor asks for a buffer while the core is running: it cannot allocate. */
static void test_buffer_request_while_running(void)
{
    struct rig *r = rig_new(3, false);
    struct done_rec d;
    r->f.no_ioreport_buffer = true;
    CHECK(start(r) == ANS_OK);
    memset(&d, 0, sizeof(d));
    for (int i = 0; i < 3; i++)
        poll(r, &d);
    r->f.i2a[(r->f.i2a_head + r->f.i2a_n) % FAKE_FIFO].msg0 = (1ull << 52) | (1ull << 44);
    r->f.i2a[(r->f.i2a_head + r->f.i2a_n) % FAKE_FIFO].msg1 = 4;
    r->f.i2a_n++;
    uint32_t cpu = r->f.cpu_control;
    poll(r, &d);
    CHECK(ans_get_state(&r->core) == ANS_FAILED);
    CHECK(ans_get_stats(&r->core)->msgs_refused == 1);
    CHECK(env_logged(&r->env, "a buffer while running"));
    /* no more commands, but not stopped on the spot: that would end it for this boot */
    CHECK(r->f.cpu_control == cpu && (r->f.nvme_cc & 1) && r->f.resets == 1);
    struct buf b = buf_new(r, 4096);
    struct ans_segment s = {b.dva, 4096};
    CHECK(t_read(r, 0, 0, 1, &s, 1) == ANS_ERR_STATE);
    /* brought down the normal way, the coprocessor asleep first: it starts again (E1d) */
    stop(r);
    CHECK(env_logged(&r->env, "bringing the failed controller down"));
    CHECK(r->f.shutdown_done && r->f.cp == CP_OFF && !r->f.wedged);
    CHECK((r->f.cpu_control & 0x10) == 0 && r->f.resets == 2);
    CHECK(fake_live_env_blocks(&r->f) == 0);
    CHECK(ans_can_start(&r->core));
    CHECK(start(r) == ANS_OK);
    memset(&d, 0, sizeof(d));
    CHECK(t_read(r, 0, 3, 1, &s, 1) == ANS_OK);
    poll(r, &d);
    CHECK(d.done[0] && d.status[0] == 0 && data_ok(b.va, 3, 4096, 4096));
    stop(r);
    CHECK(ans_get_state(&r->core) == ANS_OFF);
    rig_finish(r);
}

/* A second buffer for an endpoint that has one: refused the same way. */
static void test_second_buffer_request(void)
{
    struct rig *r = rig_new(3, false);
    struct done_rec d;
    CHECK(start(r) == ANS_OK);
    memset(&d, 0, sizeof(d));
    for (int i = 0; i < 3; i++)
        poll(r, &d);
    r->f.i2a[(r->f.i2a_head + r->f.i2a_n) % FAKE_FIFO].msg0 = (1ull << 52) | (4ull << 44);
    r->f.i2a[(r->f.i2a_head + r->f.i2a_n) % FAKE_FIFO].msg1 = 2;
    r->f.i2a_n++;
    poll(r, &d);
    CHECK(ans_get_state(&r->core) == ANS_FAILED);
    CHECK(ans_get_stats(&r->core)->msgs_refused == 1);
    stop(r);
    rig_finish(r);
}

/* ScsiStopAdapter comes while the start allocates memory, before anything is touched. */
static void test_halt_during_allocation(void)
{
    struct rig *r = rig_new(3, false);
    r->env.halt_at_alloc = 2;
    CHECK(start(r) == ANS_ERR_STATE);
    CHECK(ans_get_state(&r->core) == ANS_FAILED);
    CHECK(r->f.run_sets == 0); /* the coprocessor was never started */
    CHECK(r->f.resets == 0);
    CHECK(fake_live_env_blocks(&r->f) == 0);
    rig_finish(r);
}

/* Interrupts while the stop gives the memory back: the queues are out of the record first. */
static void test_interrupts_while_freeing(void)
{
    struct rig *r = rig_new(3, true);
    struct done_rec d;
    CHECK(start(r) == ANS_OK);
    /* wrap the completion queue once, so a zeroed entry would look like a new one */
    struct buf b = buf_new(r, 4096);
    struct ans_segment s = {b.dva, 4096};
    for (int i = 0; i < 64; i++) {
        memset(&d, 0, sizeof(d));
        CHECK(t_read(r, 0, (uint64_t)i, 1, &s, 1) == ANS_OK);
        poll(r, &d);
        CHECK(d.done[0]);
    }
    memset(&d, 0, sizeof(d));
    r->env.done = on_done;
    r->env.done_ctx = &d;
    stop(r);
    CHECK(d.count == 0);
    CHECK(ans_get_state(&r->core) == ANS_OFF);
    CHECK(ans_get_stats(&r->core)->stray_completions == 0);
    rig_finish(r);
}

/* An admin command that never completes: no further admin command goes out. */
static void test_admin_command_lost_at_stop(void)
{
    struct rig *r = rig_new(3, false);
    CHECK(start(r) == ANS_OK);
    r->f.hang_admin_opcode = 0x00; /* delete SQ */
    stop(r);
    CHECK(count_cmds(&r->f, 0, 0x00) == 1);
    CHECK(count_cmds(&r->f, 0, 0x04) == 0); /* delete CQ not sent */
    CHECK(env_logged(&r->env, "an earlier one never completed"));
    CHECK(ans_get_state(&r->core) == ANS_FAILED);
    CHECK((r->f.cpu_control & 0x10) == 0);
    CHECK(!r->f.needs_reset);
    rig_finish(r);
}

/* After a crash, completions are taken off the queue (the line drops) but not reported. */
static void test_completions_after_crash(void)
{
    struct rig *r = rig_new(3, false);
    struct done_rec d;
    CHECK(start(r) == ANS_OK);
    r->f.crash_now = true;
    memset(&d, 0, sizeof(d));
    poll(r, &d);
    CHECK(ans_get_state(&r->core) == ANS_CRASHED);
    /* stopped on the spot: RUN cleared, then the reset; nothing of the NVMe range touched */
    CHECK((r->f.cpu_control & 0x10) == 0);
    CHECK(r->f.resets == 2);
    CHECK(r->core.hw == ANS_HW_MEMORY);
    /* a completion entry appearing afterwards is left alone; the fake assumes the
       stopped controller holds its line low (unconfirmed, R38) */
    fake_post_cqe(&r->f, 1, 5, 0);
    CHECK(!t_isr(r, on_done, &d));
    CHECK(d.count == 0);
    CHECK(r->core.nvme.q[ANS_NVME_IOQ].cq_head == 0);
    stop(r);
    rig_finish(r);
}

/* The power state register reads as all ones: no reset, nothing written back. */
static void test_pmgr_all_ones(void)
{
    struct rig *r = rig_new(3, false);
    r->f.pmgr_all_ones = true;
    CHECK(start(r) == ANS_ERR_DEVICE);
    CHECK(r->f.reg_writes == 0);
    CHECK(env_logged(&r->env, "will not reset ANS"));
    CHECK(ans_get_state(&r->core) == ANS_FAILED);
    rig_finish(r);
}

/* ------------------------------------------------------------------------------- */
/* The coprocessor's side                                                            */

static void test_bad_rtkit_version(void)
{
    struct rig *r = rig_new(3, false);
    r->f.bad_version = true;
    check_failed_start(r, ANS_ERR_DEVICE, "must overlap versions [13,14]", 3);
    rig_finish(r);
}

static void test_buffer_at_own_address(void)
{
    struct rig *r = rig_new(3, false);
    r->f.buffer_at_own_addr = true;
    check_failed_start(r, ANS_ERR_DEVICE, "asked for a buffer at its own address", 3);
    rig_finish(r);
}

static void test_crash_at_boot(void)
{
    struct rig *r = rig_new(3, false);
    r->f.crash_at_boot = true;
    CHECK(start(r) == ANS_ERR_CRASHED);
    CHECK(ans_get_state(&r->core) == ANS_CRASHED);
    CHECK(env_logged(&r->env, "IOP crashed!"));
    CHECK(env_logged(&r->env, "Message 7: fake crash test"));
    CHECK((r->f.cpu_control & 0x10) == 0);
    CHECK(fake_live_env_blocks(&r->f) == 0);
    CHECK(!r->f.needs_reset);
    CHECK(ans_start(&r->core, &r->env, &r->cfg) == ANS_ERR_STATE);
    rig_finish(r);
}

static void test_crash_while_running(void)
{
    struct rig *r = rig_new(3, false);
    struct done_rec d;
    CHECK(start(r) == ANS_OK);
    r->f.crash_now = true;
    memset(&d, 0, sizeof(d));
    poll(r, &d);
    CHECK(ans_get_state(&r->core) == ANS_CRASHED);
    CHECK(env_logged(&r->env, "Message 7: fake crash test"));
    struct buf b = buf_new(r, 4096);
    struct ans_segment s = {b.dva, 4096};
    uint32_t bells = r->f.doorbells;
    CHECK(t_read(r, 0, 0, 1, &s, 1) == ANS_ERR_CRASHED);
    CHECK(r->f.doorbells == bells);
    uint32_t ncmds = r->f.ncmds;
    stop(r);
    CHECK(ans_get_state(&r->core) == ANS_CRASHED);
    CHECK(r->f.ncmds == ncmds); /* no commands to a crashed coprocessor */
    CHECK((r->f.cpu_control & 0x10) == 0);
    CHECK(fake_live_env_blocks(&r->f) == 0);
    CHECK(r->f.resets == 1u + 1u);
    rig_finish(r);
}

/* Syslog and ioreport messages are acknowledged; the controller's own endpoint is logged. */
static void test_messages_acknowledged(void)
{
    struct rig *r = rig_new(3, false);
    r->f.extra_messages = true;
    CHECK(start(r) == ANS_OK);
    CHECK(r->f.acks_expected == 2 && r->f.acks_seen == 2);
    CHECK(ans_get_stats(&r->core)->msgs_ignored == 1); /* endpoint 0x20 */
    CHECK(ans_get_stats(&r->core)->msgs_refused == 0);
    CHECK(env_logged(&r->env, "non-system endpoint 0x20"));
    stop(r);
    rig_finish(r);
}

/* The host-to-coprocessor FIFO holds one message: the rest wait in the send ring. */
static void test_mailbox_full(void)
{
    struct rig *r = rig_new(3, false);
    r->f.a2i_capacity = 1;
    CHECK(start(r) == ANS_OK);
    stop(r);
    CHECK(ans_get_state(&r->core) == ANS_OFF);
    rig_finish(r);
}

static void test_receive_ring_overflow(void)
{
    struct rig *r = rig_new(3, false);
    struct done_rec d;
    CHECK(start(r) == ANS_OK);
    memset(&d, 0, sizeof(d));
    for (int i = 0; i < 5; i++)
        poll(r, &d);
    CHECK(r->f.i2a_n == 0 && r->core.asc.rx_head == r->core.asc.rx_tail);
    /* 64 syslog messages fill the ring; 10 more are dropped */
    for (int i = 0; i < 64; i++) {
        r->f.i2a[(r->f.i2a_head + r->f.i2a_n) % FAKE_FIFO].msg0 = (5ull << 52) | (uint64_t)i;
        r->f.i2a[(r->f.i2a_head + r->f.i2a_n) % FAKE_FIFO].msg1 = 2;
        r->f.i2a_n++;
    }
    t_isr(r, on_done, &d);
    for (int i = 0; i < 10; i++) {
        r->f.i2a[(r->f.i2a_head + r->f.i2a_n) % FAKE_FIFO].msg0 = (5ull << 52) | 100;
        r->f.i2a[(r->f.i2a_head + r->f.i2a_n) % FAKE_FIFO].msg1 = 2;
        r->f.i2a_n++;
    }
    CHECK(t_isr(r, on_done, &d));
    CHECK(r->f.i2a_n == 0);
    CHECK(ans_get_stats(&r->core)->msgs_lost == 10);
    CHECK(env_logged(&r->env, "receive ring full"));
    /* a lost message may have needed an answer: the core takes no more commands ... */
    uint32_t cpu = r->f.cpu_control;
    t_mbox(r);
    CHECK(ans_get_state(&r->core) == ANS_FAILED);
    CHECK(r->f.cpu_control == cpu); /* ... but does not stop the coprocessor on the spot */
    struct buf b = buf_new(r, 4096);
    struct ans_segment s = {b.dva, 4096};
    CHECK(t_read(r, 0, 0, 1, &s, 1) == ANS_ERR_STATE);
    /*
     * Brought down the normal way. Here the sleep request does not get through: the 64
     * syslog messages still to be acknowledged fill the send side too, so the coprocessor
     * is stopped without sleeping and cannot be started again (findings/0092).
     */
    stop(r);
    CHECK(env_logged(&r->env, "bringing the failed controller down"));
    CHECK(ans_get_state(&r->core) == ANS_FAILED);
    CHECK((r->f.cpu_control & 0x10) == 0);
    CHECK(!r->f.needs_reset);
    CHECK(fake_live_env_blocks(&r->f) == 0);
    CHECK(!ans_can_start(&r->core));
    rig_finish(r);
}

/* ------------------------------------------------------------------------------- */
/* Hand-over, configuration, power manager, registers                               */

static void test_running_not_taken_over(void)
{
    struct rig *r = rig_new(3, false);
    r->f.cpu_control = 0x10; /* left running by whoever had it before */
    r->f.cp = CP_DEAD;
    CHECK(t_probe(r) == ANS_ERR_RUNNING);
    CHECK(start(r) == ANS_ERR_RUNNING);
    CHECK(r->f.reg_writes == 0);
    CHECK(ans_get_state(&r->core) == ANS_OFF);
    CHECK(env_logged(&r->env, "not taking it over"));
    r->f.cpu_control = 0; /* so rig_finish's check of RUN does not apply */
    rig_finish(r);
}

static void test_probe_discards_stale_messages(void)
{
    struct rig *r = rig_new(3, false);
    for (int i = 0; i < 3; i++) {
        r->f.i2a[i].msg0 = (0xbull << 52) | 0x10;
        r->f.i2a[i].msg1 = 0;
    }
    r->f.i2a_n = 3;
    CHECK(t_probe(r) == ANS_OK);
    CHECK(r->f.i2a_n == 0);
    CHECK(r->f.reg_writes == 0);
    CHECK(env_logged(&r->env, "discarded 3 stale mailbox messages"));
    CHECK(start(r) == ANS_OK);
    stop(r);
    rig_finish(r);
}

/* Without ans_probe(), ans_start() itself throws away what the previous owner left. */
static void test_start_discards_stale_messages(void)
{
    struct rig *r = rig_new(3, false);
    r->f.i2a[0].msg0 = (7ull << 52) | 0x1; /* an old "IOP asleep" */
    r->f.i2a[0].msg1 = 0;
    r->f.i2a_n = 1;
    CHECK(start(r) == ANS_OK);
    CHECK(env_logged(&r->env, "discarded 1 stale mailbox messages"));
    stop(r);
    rig_finish(r);
}

static void test_bad_configuration(void)
{
    struct rig *r = rig_new(3, false);
    struct ans_config good = r->cfg;
    struct ans_config bad[8];
    for (int i = 0; i < 8; i++)
        bad[i] = good;
    bad[0].io_depth = 0;
    bad[1].io_depth = ANS_MAX_IO_DEPTH + 1;
    bad[2].sart_version = 1;
    bad[3].sart_version = 5;
    bad[4].io_depth = 0xffffffffu;
    bad[5].max_transfer = ANS_MAX_TRANSFER + 4096;
    bad[6].steps = (enum ans_start_steps)(ANS_START_STORNVME_DUMP + 1);
    bad[7].identify = (enum ans_identify)(ANS_IDENTIFY_CONTROLLER + 1);
    for (int i = 0; i < 8; i++)
        CHECK(ans_start(&r->core, &r->env, &bad[i]) == ANS_ERR_INVALID);
    CHECK(r->f.reg_writes == 0);
    CHECK(ans_get_state(&r->core) == ANS_OFF);
    rig_finish(r);
}

static void test_pmgr_not_active(void)
{
    struct rig *r = rig_new(3, false);
    r->f.pmgr_inactive = true;
    /* the reset before the start is refused: the start fails before RUN is set */
    CHECK(start(r) == ANS_ERR_DEVICE);
    CHECK(r->f.reg_writes == 0);
    CHECK(ans_get_state(&r->core) == ANS_FAILED);
    CHECK(env_logged(&r->env, "will not reset ANS"));
    CHECK(r->f.resets == 0);
    rig_finish(r);
}

static void test_forbidden_register(void)
{
    struct rig *r = rig_new(3, false);
    CHECK(start(r) == ANS_OK);
    CHECK(ans_read32(&r->core, ANS_RGN_NVME, 0x24008) == 0xffffffffu);
    ans_write32(&r->core, ANS_RGN_NVME, 0x24008, 1);
    CHECK(ans_read64(&r->core, ANS_RGN_NVME, 0x24008) == ~0ull);
    ans_write64(&r->core, ANS_RGN_NVME, 0x24004, 1); /* overlaps it */
    CHECK(env_log_count(&r->env, "forbidden register") == 4);
    stop(r);
    rig_finish(r); /* the fake would have counted a violation */
}

static void test_tcb_invalidation_failure_logged(void)
{
    struct rig *r = rig_new(3, false);
    struct done_rec d;
    CHECK(start(r) == ANS_OK);
    r->f.tcb_stat = 1;
    struct buf b = buf_new(r, 4096);
    struct ans_segment s = {b.dva, 4096};
    memset(&d, 0, sizeof(d));
    CHECK(t_read(r, 4, 4, 1, &s, 1) == ANS_OK);
    poll(r, &d);
    CHECK(d.done[4] && d.status[4] == 0 && data_ok(b.va, 4, 4096, 4096));
    CHECK(env_logged(&r->env, "NVMMU invalidation for slot 5 failed"));
    CHECK(r->f.last_inval == 5);
    CHECK(ans_get_stats(&r->core)->nvmmu_inval_failed == 1);
    stop(r);
    rig_finish(r);
}

/* ------------------------------------------------------------------------------- */
/* The crash dump's copy of the driver (findings/0093)                              */

/*
 * What the crash dump's copy of the Windows driver has: a core of its own and an
 * environment that polls, on the same controller. The normal copy's core stays as the
 * crash left it.
 */
struct dump {
    struct ans_env env;
    struct ans_core core;
    struct ans_config cfg;
    struct done_rec d;
};

static struct dump *dump_new(struct rig *r)
{
    struct dump *x = calloc(1, sizeof(*x));

    if (!x) {
        printf("out of memory\n");
        exit(2);
    }
    env_init(&x->env, &r->f, &x->core);
    x->env.verbose = g_verbose;
    x->cfg = r->cfg;
    x->cfg.steps = ANS_START_STORNVME_DUMP;
    x->cfg.write_cache = ANS_WC_LEAVE;
    x->cfg.identify = ANS_IDENTIFY_ALL;
    return x;
}

/* The dump's HwFindAdapter: take over, bring the controller down the normal way, and up. */
static int dump_bring_up(struct rig *r, struct dump *x)
{
    ans_takeover(&x->core, &r->core, &x->env);
    ans_stop(&x->core);
    return ans_start(&x->core, &x->env, &x->cfg);
}

/*
 * diskdump: HwStartIo hands one command over (ret is what the core said), then HwInterrupt
 * comes every 5 us until the command ends. The NVMe status, or a core error.
 */
static int dump_wait(struct rig *r, struct dump *x, int ret)
{
    for (int i = 0; ret == ANS_OK && i < 1000 && !x->d.done[0]; i++) {
        fake_advance(&r->f, 5);
        fake_tick(&r->f);
        x->env.no_wait++;
        ans_isr(&x->core, on_done, &x->d);
        ans_mbox_service(&x->core);
        x->env.no_wait--;
    }
    if (ret != ANS_OK)
        return ret;
    return x->d.done[0] ? x->d.status[0] : ANS_ERR_TIMEOUT;
}

static int dump_write(struct rig *r, struct dump *x, uint64_t lba, const struct buf *b,
                      uint32_t blocks)
{
    struct ans_segment seg;
    struct ans_rw rw;
    int ret;

    seg.addr = b->dva;
    seg.len = blocks * 4096;
    rw.write = true;
    rw.fua = false;
    rw.nsid = 1;
    rw.lba = lba;
    rw.blocks = blocks;
    rw.segs = &seg;
    rw.nsegs = 1;
    memset(&x->d, 0, sizeof(x->d));
    x->env.no_wait++;
    ret = ans_rw(&x->core, 0, &rw);
    x->env.no_wait--;
    return dump_wait(r, x, ret);
}

static int dump_flush(struct rig *r, struct dump *x)
{
    int ret;

    memset(&x->d, 0, sizeof(x->d));
    x->env.no_wait++;
    ret = ans_flush(&x->core, 0, 1);
    x->env.no_wait--;
    return dump_wait(r, x, ret);
}

/*
 * What every dump test checks at the end. The memory stays with the dump's core, as it does
 * when the machine restarts after the dump.
 */
static void dump_finish(struct rig *r, struct dump *x)
{
    CHECK(r->f.violations == r->expected_violations);
    if (r->f.violations != r->expected_violations)
        printf("    fake saw %u violations, expected %u; first: %s\n", r->f.violations,
               r->expected_violations, r->f.first_violation);
    CHECK(r->env.refused == 0 && x->env.refused == 0);
    CHECK(r->env.contract_broken == 0 && x->env.contract_broken == 0);
    /* the dump's copy never asks its environment for device memory, nor gives any back */
    CHECK(x->env.allocs == 0 && x->env.frees == 0);
    for (uint32_t i = 0; i < r->f.nblocks; i++)
        if (r->f.blocks[i].live)
            free(r->f.blocks[i].va);
    free(x);
    free(r);
}

/* Data a test writes: different in every byte. */
static void fill(const struct buf *b, uint32_t seed)
{
    for (size_t i = 0; i < b->size; i++)
        ((uint8_t *)b->va)[i] = (uint8_t)(i * 31 + seed);
}

static bool on_disk(struct rig *r, uint64_t lba, const struct buf *b, uint32_t blocks)
{
    for (uint32_t i = 0; i < blocks * 4096; i++)
        if (fake_ns_byte(&r->f, 1, lba + i / 4096, i % 4096) != ((uint8_t *)b->va)[i])
            return false;
    return true;
}

/* The admin commands the fake saw from its from-th command on. */
static uint32_t admin_since(struct rig *r, uint32_t from, struct fake_cmd_record *out,
                            uint32_t max)
{
    uint32_t n = 0;

    for (uint32_t i = from; i < r->f.ncmds && n < max; i++)
        if (r->f.cmds[i].queue == 0)
            out[n++] = r->f.cmds[i];
    return n;
}

/*
 * The crash comes while the controller runs. The dump's copy brings it down the normal way
 * (queues deleted, NVMe shutdown, the coprocessor asleep), up again with what stornvme sends
 * in its crash dump mode, writes, flushes, and brings it down at the end
 * (SRB_FUNCTION_SHUTDOWN); all in the normal copy's memory, whose core it never writes.
 */
static void test_dump_while_running(void)
{
    struct rig *r = rig_new(3, true);
    struct fake *f = &r->f;
    struct fake_cmd_record c[32];
    struct done_rec d;
    struct dump *x;
    uint32_t live, n0, n;

    r->cfg.steps = ANS_START_STORNVME;
    CHECK(start(r) == ANS_OK);
    struct buf a = buf_new(r, 2 * 4096);
    struct ans_segment s = {a.dva, 2 * 4096};
    fill(&a, 1);
    memset(&d, 0, sizeof(d));
    CHECK(t_rw(r, 7, true, false, 1, 50, 2, &s, 1) == ANS_OK);
    poll(r, &d);
    CHECK(d.done[7] && d.status[7] == 0);

    /* the crash: the normal copy stops where it is */
    struct ans_core *frozen = malloc(sizeof(r->core));
    if (!frozen)
        exit(2);
    memcpy(frozen, &r->core, sizeof(r->core));
    live = fake_live_env_blocks(f);
    x = dump_new(r);

    n0 = f->ncmds;
    ans_takeover(&x->core, &r->core, &x->env);
    CHECK(ans_get_state(&x->core) == ANS_READY);
    ans_stop(&x->core);
    CHECK(ans_get_state(&x->core) == ANS_OFF && ans_can_start(&x->core));
    CHECK(f->shutdown_done && f->cp == CP_OFF && !f->wedged);
    CHECK((f->cpu_control & 0x10) == 0 && f->resets == 2);
    CHECK(fake_sart_entries_in_use(f) == 2);
    n = admin_since(r, n0, c, 32);
    CHECK(n == 2 && c[0].opcode == 0x00 && c[1].opcode == 0x04);

    n0 = f->ncmds;
    CHECK(ans_start(&x->core, &x->env, &x->cfg) == ANS_OK);
    CHECK(ans_get_state(&x->core) == ANS_READY && f->cp == CP_RUNNING);
    CHECK(f->run_sets == 2 && f->resets == 3);
    CHECK(fake_sart_entries_in_use(f) == 2 + 3);
    /* what stornvme sends in its crash dump mode: no coalescing, arbitration, temperature */
    n = admin_since(r, n0, c, 32);
    CHECK(n == 8);
    CHECK(c[0].opcode == 0x06 && c[0].cdw10 == 1);
    CHECK(c[1].opcode == 0x06 && c[1].cdw10 == 6 && c[1].nsid == 0xffffffffu);
    for (uint32_t i = 2; i < 5; i++)
        CHECK(c[i].opcode == 0x06 && c[i].cdw10 == 0 && c[i].nsid == i - 1);
    CHECK(c[5].opcode == 0x09 && c[5].cdw10 == 7);
    CHECK(c[6].opcode == 0x05);
    CHECK(c[7].opcode == 0x01 && c[7].cdw11 == (1u | (2u << 1) | (1u << 16)));
    CHECK((f->nvme_cc & 0xffffffu & ~1u) == 0x460000u);
    CHECK(ans_get_info(&x->core)->blocks == f->nsze);
    /* the normal copy's memory: nothing new from the environment, its core not written */
    CHECK(fake_live_env_blocks(f) == live);
    CHECK(memcmp(frozen, &r->core, sizeof(r->core)) == 0);

    /* the dump: a 32 KiB write, then SYNCHRONIZE CACHE */
    struct buf b = buf_new(r, 8 * 4096);
    fill(&b, 9);
    CHECK(dump_write(r, x, 1000, &b, 8) == 0);
    CHECK(on_disk(r, 1000, &b, 8));
    CHECK(on_disk(r, 50, &a, 2)); /* what the normal copy wrote is still there */
    uint32_t flushes = f->flushes;
    CHECK(dump_flush(r, x) == 0 && f->flushes == flushes + 1);

    /* SRB_FUNCTION_SHUTDOWN: brought down the normal way again */
    ans_stop(&x->core);
    CHECK(ans_get_state(&x->core) == ANS_OFF);
    CHECK(f->shutdown_done && f->cp == CP_OFF && !f->wedged && (f->cpu_control & 0x10) == 0);
    CHECK(fake_live_env_blocks(f) == live);
    CHECK(memcmp(frozen, &r->core, sizeof(r->core)) == 0);
    free(frozen);
    dump_finish(r, x);
}

/* Reads in flight at the crash: brought down with them; none reaches the dump's copy. */
static void test_dump_io_in_flight(void)
{
    struct rig *r = rig_new(3, true);
    struct fake *f = &r->f;
    struct done_rec d;
    struct dump *x;

    r->cfg.steps = ANS_START_STORNVME;
    CHECK(start(r) == ANS_OK);
    struct buf rb = buf_new(r, 4 * 4096);
    f->hang_reads = true;
    memset(&d, 0, sizeof(d));
    for (uint16_t t = 0; t < 4; t++) {
        struct ans_segment rs = {rb.dva + t * 4096u, 4096};
        CHECK(t_rw(r, t, false, false, 1, t, 1, &rs, 1) == ANS_OK);
    }
    poll(r, &d);
    CHECK(d.count == 0);

    x = dump_new(r);
    CHECK(dump_bring_up(r, x) == ANS_OK);
    CHECK(env_logged(&x->env, "stop with commands in flight"));
    f->hang_reads = false;
    struct buf b = buf_new(r, 4096);
    fill(&b, 3);
    CHECK(dump_write(r, x, 7, &b, 1) == 0 && on_disk(r, 7, &b, 1));
    CHECK(ans_get_stats(&x->core)->stray_completions == 0);
    CHECK(d.count == 0);
    ans_stop(&x->core);
    CHECK(ans_get_state(&x->core) == ANS_OFF);
    dump_finish(r, x);
}

/*
 * The controller was down before the crash (a shutdown, or a start that failed): its memory
 * went back to Windows, so the dump's copy has none. No dump, and nothing is started.
 */
static void test_dump_controller_stopped(void)
{
    for (int how = 0; how < 2; how++) {
        struct rig *r = rig_new(3, true);
        struct dump *x;

        r->cfg.steps = ANS_START_STORNVME;
        if (how == 0) {
            CHECK(start(r) == ANS_OK);
            stop(r);
            CHECK(ans_get_state(&r->core) == ANS_OFF);
        } else {
            r->f.silent = true;
            CHECK(start(r) == ANS_ERR_TIMEOUT);
            CHECK(ans_get_state(&r->core) == ANS_FAILED);
        }
        uint32_t runs = r->f.run_sets;
        x = dump_new(r);
        CHECK(dump_bring_up(r, x) == ANS_ERR_NOMEM);
        CHECK(env_logged(&x->env, "no device memory"));
        CHECK(r->f.run_sets == runs && (r->f.cpu_control & 0x10) == 0);
        CHECK(fake_sart_unchanged_iboot(&r->f));
        dump_finish(r, x);
    }
}

/*
 * The coprocessor does not go to sleep, or crashed (seen first by the dump's copy, or by the
 * normal copy before the crash): it would never start again (R47). No dump, nothing started.
 */
static void test_dump_coprocessor_not_answering(void)
{
    for (int how = 0; how < 3; how++) {
        struct rig *r = rig_new(3, true);
        struct done_rec d;
        struct dump *x;

        r->cfg.steps = ANS_START_STORNVME;
        CHECK(start(r) == ANS_OK);
        if (how == 0)
            r->f.no_sleep = true;
        else
            r->f.crash_now = true;
        memset(&d, 0, sizeof(d));
        for (int i = 0; how == 2 && i < 10 && ans_get_state(&r->core) != ANS_CRASHED; i++)
            poll(r, &d);
        CHECK(how != 2 || ans_get_state(&r->core) == ANS_CRASHED);
        uint32_t runs = r->f.run_sets;
        x = dump_new(r);
        CHECK(dump_bring_up(r, x) == ANS_ERR_STATE);
        CHECK(!ans_can_start(&x->core));
        CHECK(env_logged(&x->env, "cannot be started again in this boot"));
        CHECK(r->f.run_sets == runs && (r->f.cpu_control & 0x10) == 0);
        dump_finish(r, x);
    }
}

static jmp_buf g_freeze;

/* Where the crash stops the normal copy: it never comes back. */
static void freeze_here(struct ans_env *env)
{
    (void)env;
#if defined(__SANITIZE_ADDRESS__)
    __asan_handle_no_return();
#endif
    longjmp(g_freeze, 1);
}

enum normal_call { CALL_START, CALL_ADMIN, CALL_STOP };

/* One call of the normal copy, stopped in its n-th wait; false when it ended before. */
static bool frozen_in(struct rig *r, enum normal_call call, uint32_t n)
{
    struct ans_nvme_cmd cmd;
    struct ans_completion cqe;

    r->env.freeze = freeze_here;
    r->env.freeze_at_wait = r->env.waits + n;
    if (setjmp(g_freeze)) {
        r->env.done = NULL;
        r->env.done_ctx = NULL;
        return true;
    }
    switch (call) {
        case CALL_START:
            (void)start(r);
            break;
        case CALL_ADMIN:
            memset(&cmd, 0, sizeof(cmd));
            cmd.opcode = 0x0a; /* get features: the volatile write cache */
            cmd.cdw10 = 6;
            (void)ans_admin(&r->core, &cmd, NULL, 0, 1000000, &cqe);
            break;
        case CALL_STOP:
            stop(r);
            break;
    }
    r->env.freeze_at_wait = 0;
    return false;
}

/*
 * The crash may stop the normal copy anywhere: in every wait of stornvme's start, of an admin
 * command, of a stop. The dump's copy brings the controller down from there and up again,
 * and writes. Only in a start, before the coprocessor says it runs, there may be no dump:
 * its buffers may not have been allocated yet (the dump's copy has only what the normal copy
 * had), or it is stopped half way through its own start (the fake takes it for wedged, R47).
 * Then nothing is left running.
 */
static void test_dump_anywhere(void)
{
    static const enum normal_call calls[] = {CALL_START, CALL_ADMIN, CALL_STOP};

    for (unsigned c = 0; c < 3; c++) {
        uint32_t k, frozen = 0, lost = 0;

        for (k = 1; k < 400; k++) {
            struct rig *r = rig_new(3, (k & 1) != 0);
            struct ans_core *was = malloc(sizeof(r->core));
            struct dump *x;
            bool early;
            int ret;

            if (!was)
                exit(2);
            r->cfg.steps = ANS_START_STORNVME;
            if (calls[c] != CALL_START)
                CHECK(start(r) == ANS_OK);
            if (!frozen_in(r, calls[c], k)) { /* fewer waits than k */
                if (calls[c] != CALL_STOP)
                    stop(r);
                free(was);
                rig_finish(r);
                break;
            }
            frozen++;
            memcpy(was, &r->core, sizeof(r->core));
            early = ans_get_state(&r->core) == ANS_STARTING && !r->core.rtkit.booted;
            x = dump_new(r);
            ret = dump_bring_up(r, x);
            if (ret != ANS_OK) {
                lost++;
                if (!early)
                    printf("    call %u, wait %u: dump %d; frozen while state %d, hardware %d, "
                           "rtkit %d, admin %d\n",
                           c, k, ret, (int)r->core.state, (int)r->core.hw,
                           (int)r->core.rtkit.phase, (int)r->core.nvme.admin);
                CHECK(early);
                CHECK(ans_get_state(&x->core) != ANS_READY);
                CHECK((r->f.cpu_control & 0x10) == 0);
            } else {
                struct buf b = buf_new(r, 4096);
                fill(&b, k);
                CHECK(dump_write(r, x, 3, &b, 1) == 0 && on_disk(r, 3, &b, 1));
                ans_stop(&x->core);
                CHECK(ans_get_state(&x->core) == ANS_OFF && !r->f.wedged);
            }
            CHECK(memcmp(was, &r->core, sizeof(r->core)) == 0);
            free(was);
            dump_finish(r, x);
        }
        CHECK(frozen >= 1 && k < 400);
        if (g_verbose)
            printf("    call %u: frozen in %u waits, %u without a dump\n", c, frozen, lost);
    }
}

/* ------------------------------------------------------------------------------- */

struct test {
    const char *name;
    void (*fn)(void);
};

static const struct test tests[] = {
    {"start_stop_polling", test_start_stop_polling},
    {"start_stop_interrupts", test_start_stop_interrupts},
    {"sart_versions", test_sart_versions},
    {"without_secure_bar", test_without_secure_bar},
    {"restart_same_boot", test_restart_same_boot},
    {"previous_owner_did_not_reset", test_previous_owner_did_not_reset},
    {"reads_polling", test_reads_polling},
    {"reads_interrupts", test_reads_interrupts},
    {"reads_in_flight", test_reads_in_flight},
    {"read_high_lba", test_read_high_lba},
    {"read_error_status", test_read_error_status},
    {"read_refused", test_read_refused},
    {"writes", test_writes},
    {"flush", test_flush},
    {"deallocate", test_deallocate},
    {"any_command", test_any_command},
    {"admin_commands", test_admin_commands},
    {"admin_cancelled", test_admin_cancelled},
    {"namespaces", test_namespaces},
    {"write_cache_saveable", test_write_cache_saveable},
    {"stornvme_start", test_stornvme_start},
    {"optional_not_answered", test_optional_not_answered},
    {"write_cache_kept", test_write_cache_kept},
    {"identify_again", test_identify_again},
    {"fatal", test_fatal},
    {"start_retried", test_start_retried},
    {"recover_read_hangs", test_recover_read_hangs},
    {"recover_controller_dead", test_recover_controller_dead},
    {"recover_admin_hangs", test_recover_admin_hangs},
    {"no_restart_after_halt", test_no_restart_after_halt},
    {"past_end_sent", test_past_end_sent},
    {"coprocessor_silent", test_coprocessor_silent},
    {"coprocessor_silent_interrupts", test_coprocessor_silent_interrupts},
    {"controller_never_ready", test_controller_never_ready},
    {"boot_status_never_ok", test_boot_status_never_ok},
    {"admin_command_hangs", test_admin_command_hangs},
    {"admin_command_fails", test_admin_command_fails},
    {"mdts_too_small", test_mdts_too_small},
    {"max_transfer_from_mdts", test_max_transfer_from_mdts},
    {"sleep_never_acked", test_sleep_never_acked},
    {"read_hangs_then_halt", test_read_hangs_then_halt},
    {"halt_during_start", test_halt_during_start},
    {"halt_anywhere", test_halt_anywhere},
    {"halt_before_handshake", test_halt_before_handshake},
    {"halt_states", test_halt_states},
    {"halt_during_allocation", test_halt_during_allocation},
    {"interrupts_while_freeing", test_interrupts_while_freeing},
    {"admin_command_lost_at_stop", test_admin_command_lost_at_stop},
    {"completions_after_crash", test_completions_after_crash},
    {"pmgr_all_ones", test_pmgr_all_ones},
    {"wait_returns_zero", test_wait_returns_zero},
    {"buffer_request_while_running", test_buffer_request_while_running},
    {"second_buffer_request", test_second_buffer_request},
    {"bad_rtkit_version", test_bad_rtkit_version},
    {"buffer_at_own_address", test_buffer_at_own_address},
    {"crash_at_boot", test_crash_at_boot},
    {"crash_while_running", test_crash_while_running},
    {"messages_acknowledged", test_messages_acknowledged},
    {"mailbox_full", test_mailbox_full},
    {"receive_ring_overflow", test_receive_ring_overflow},
    {"running_not_taken_over", test_running_not_taken_over},
    {"probe_discards_stale_messages", test_probe_discards_stale_messages},
    {"start_discards_stale_messages", test_start_discards_stale_messages},
    {"bad_configuration", test_bad_configuration},
    {"pmgr_not_active", test_pmgr_not_active},
    {"forbidden_register", test_forbidden_register},
    {"tcb_invalidation_failure_logged", test_tcb_invalidation_failure_logged},
    {"dump_while_running", test_dump_while_running},
    {"dump_io_in_flight", test_dump_io_in_flight},
    {"dump_controller_stopped", test_dump_controller_stopped},
    {"dump_coprocessor_not_answering", test_dump_coprocessor_not_answering},
    {"dump_anywhere", test_dump_anywhere},
};

int main(int argc, char **argv)
{
    const char *filter = NULL;
    int run = 0, failed = 0;

    setvbuf(stdout, NULL, _IONBF, 0); /* nothing lost if a test crashes */

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-v") == 0)
            g_verbose = true;
        else
            filter = argv[i];
    }

    printf("model test of the disk controller core\n");
    for (unsigned i = 0; i < sizeof(tests) / sizeof(tests[0]); i++) {
        if (filter && !strstr(tests[i].name, filter))
            continue;
        g_test_failed = false;
        tests[i].fn();
        run++;
        if (g_test_failed)
            failed++;
        printf("  %-34s %s\n", tests[i].name, g_test_failed ? "FAIL" : "ok");
    }
    printf("%d tests, %d failed, %d checks, %d failed checks\n", run, failed, g_checks,
           g_failures);
    return (failed || run == 0) ? 1 : 0;
}
