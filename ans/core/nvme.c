/* SPDX-License-Identifier: MIT */
/*
 * Taken from m1n1 v1.9.9 (809541515659) src/nvme.c; see LICENSE.m1n1.
 * Changed for SiliconNT: no device tree and no heap, registers and memory through the
 * environment, many commands in flight completed from an interrupt handler, identify of
 * every namespace, PRP lists, writes, flushes and any other command, the reset in one
 * place, and the interface in ans_core.h. The differences and why are in SiliconNT
 * findings/0072 and findings/0092.
 */

#include "ans_internal.h"

/* Timeouts in microseconds, as m1n1 has them. */
#define NVME_TIMEOUT          1000000
#define NVME_ENABLE_TIMEOUT   5000000
#define NVME_SHUTDOWN_TIMEOUT 5000000
#define NVME_CAP_TO_STEP 500000 /* microseconds per unit of CAP.TO */
#define RTKIT_TIMEOUT         1000000 /* m1n1: USEC_PER_SEC for HELLO and the endpoint map */
#define BOOT_STATUS_TIMEOUT   1000000

/* How long one wait for the coprocessor or the controller lasts. */
#define ANS_WAIT_STEP 50

/* What stornvme waits for an admin command while it starts (findings/0092 conclusion 5). */
#define NVME_TIMEOUT_STORNVME 10000000
#define NVME_CC_STALL         5000 /* between writing CC and setting EN (0x140003a40) */

#define NVME_QUEUE_SIZE 64

#define NVME_CAP 0x00 /* 64 bits: timeouts and capabilities */
#define NVME_CAP_TO GENMASK(31, 24)  /* bits of the low half: worst case of CSTS.RDY, 500 ms */
#define NVME_CAP_HI_CSI BIT(43 - 32) /* bits of the high half: the I/O command sets */
#define NVME_VS 0x08

#define NVME_CC            0x14
#define NVME_CC_SHN        GENMASK(15, 14)
#define NVME_CC_SHN_NORMAL 1
#define NVME_CC_EN         BIT(0)
#define NVME_CC_STORNVME   0x460000u /* IOCQES 4 (16 B), IOSQES 6 (64 B), 4 KiB pages */
#define NVME_CC_CSS_CSI    (6u << 4) /* CC.CSS 110b: the I/O command sets of CAP bit 43 */

#define NVME_CSTS             0x1c
#define NVME_CSTS_SHST        GENMASK(3, 2)
#define NVME_CSTS_SHST_DONE   2
#define NVME_CSTS_CFS         BIT(1)
#define NVME_CSTS_RDY         BIT(0)

#define NVME_AQA 0x24
#define NVME_ASQ 0x28
#define NVME_ACQ 0x30

#define NVME_DB_ACQ  0x1004
#define NVME_DB_IOCQ 0x100c

#define NVME_BOOT_STATUS    0x1300
#define NVME_BOOT_STATUS_OK 0xde71ce55

#define NVME_LINEAR_SQ_CTRL    0x24908
#define NVME_LINEAR_SQ_CTRL_EN BIT(0)

#define NVME_IOQ_CMDS           0x1200
#define NVME_IOQ_CQES           0x1208
#define NVME_MAX_PEND_CMDS_CTRL 0x1210
#define NVME_DB_LINEAR_ASQ      0x2490c
#define NVME_DB_LINEAR_IOSQ     0x24910

#define NVMMU_NUM       0x28100
#define NVMMU_ASQ_BASE  0x28108
#define NVMMU_IOSQ_BASE 0x28110
#define NVMMU_TCB_INVAL 0x28118
#define NVMMU_TCB_STAT  0x28120 /* m1n1: 0x29120; Linux, OpenBSD, U-Boot: 0x28120 */

#define NVME_ADMIN_CMD_DELETE_SQ 0x00
#define NVME_ADMIN_CMD_CREATE_SQ 0x01
#define NVME_ADMIN_CMD_DELETE_CQ 0x04
#define NVME_ADMIN_CMD_CREATE_CQ 0x05
#define NVME_ADMIN_CMD_IDENTIFY  0x06
#define NVME_QUEUE_CONTIGUOUS    BIT(0)
#define NVME_CQ_IRQ_ENABLED      BIT(1)
#define NVME_QUEUE_PRIO_MEDIUM   (2u << 1)

#define NVME_ID_CNS_NS   0x00
#define NVME_ID_CNS_CTRL 0x01

#define NVME_ADMIN_CMD_SET_FEATURES 0x09
#define NVME_ADMIN_CMD_GET_FEATURES 0x0a
#define NVME_ID_CNS_CMD_SET         0x06 /* identify for an I/O command set */
#define NVME_FEAT_ARBITRATION       0x01
#define NVME_FEAT_TEMPERATURE       0x04
#define NVME_FEAT_QUEUES            0x07
#define NVME_FEAT_COALESCING        0x08
#define NVME_FEAT_VWC               0x06
#define NVME_FEAT_SEL_SUPPORTED     (3u << 8) /* SEL: the supported capabilities */
#define NVME_FEAT_CAP_SAVEABLE      BIT(0)
#define NVME_ONCS_SAVE_SELECT       BIT(4)    /* Save field and Select field supported */

#define NVME_CMD_FLUSH 0x00
#define NVME_CMD_WRITE 0x01
#define NVME_CMD_READ  0x02
#define NVME_CMD_DSM   0x09

#define NVME_RW_FUA       BIT(30) /* dword 12 of a read or write */
#define NVME_DSM_AD       BIT(2)  /* dword 11 of a dataset management command: deallocate */
#define NVME_DSM_RANGE    16      /* bytes per range: attributes, blocks, first block (u64) */
#define NVME_NSID_ALL     0xffffffffu

/*
 * Apple's own admin command, whose buffer the NVMMU cannot describe with PRPs: it would
 * have to be let through the SART first (Linux apple.c, above struct apple_nvmmu_tcb).
 */
#define NVME_ADMIN_CMD_APPLE_SART 0xd8

#define NVMMU_TCB_DMA_FROM_DEVICE BIT(0)
#define NVMMU_TCB_DMA_TO_DEVICE   BIT(1)

/* Sizes and offsets of the structures the controller reads and writes. */
#define NVME_CMD_SIZE      64
#define NVME_CQE_SIZE      16
#define NVMMU_TCB_SIZE     128
#define NVME_PAGE          4096u
#define NVME_PRP_LIST_ENTS (NVME_PAGE / 8)

/* struct nvme_command: opcode, flags, tag (u8; normal NVMe has a u16), rsvd, ... */
#define CMD_DW0   0x00 /* with the namespace number at 0x04 */
#define CMD_PRP1  0x18
#define CMD_PRP2  0x20
#define CMD_CDW10 0x28

/* struct nvme_completion: result (u64), rsvd (u32), tag (u16), status (u16) */
#define CQE_RESULT     0x00
#define CQE_RESULT1    0x04
#define CQE_TAG_STATUS 0x0c

/* struct apple_nvmmu_tcb: opcode, dma_flags, slot_id, unk0, length (u16), ..., prp1, prp2 */
#define TCB_HEAD 0x00
#define TCB_PRP1 0x18
#define TCB_PRP2 0x20

/* ----------------------------------------------------------------------------- */
/* Device memory                                                                   */

/*
 * A core that was taken over hands out again what it gave back: the smallest block that
 * is large enough, zeroed as the environment's would be (ans_env.h).
 */
static bool pool_take(struct ans_core *core, size_t size, struct ans_dma *dma)
{
    struct ans_pooled *best = NULL;

    for (uint32_t i = 0; i < ANS_POOL_BLOCKS; i++) {
        struct ans_pooled *p = &core->pool[i];

        if (p->dma.va && !p->in_use && p->dma.size >= size &&
            (!best || p->dma.size < best->dma.size))
            best = p;
    }
    if (!best)
        return false;
    best->in_use = true;
    for (size_t off = 0; off + 8 <= best->dma.size && off < size; off += 8)
        ans_dma_write64(core, &best->dma, off, 0);
    *dma = best->dma;
    dma->size = size;
    return true;
}

static void pool_give(struct ans_core *core, const struct ans_dma *dma)
{
    struct ans_pooled *empty = NULL;

    for (uint32_t i = 0; i < ANS_POOL_BLOCKS; i++) {
        struct ans_pooled *p = &core->pool[i];

        if (p->dma.va == dma->va) {
            p->in_use = false;
            return;
        }
        if (!p->dma.va && !empty)
            empty = p;
    }
    if (!empty) {
        ans_log(core, "nvme: no room to keep 0x%llx bytes of device memory, not used again",
                (unsigned long long)dma->size);
        return;
    }
    empty->dma = *dma;
    empty->in_use = false;
}

/*
 * The environment may give up its lock inside ans_env_dma_alloc() and _free(), and
 * the interrupt handler may then run: the core's own record changes only before or
 * after, never half way.
 */
bool ans_dma_alloc(struct ans_core *core, size_t size, struct ans_dma *dma)
{
    struct ans_dma tmp;

    dma->va = NULL;
    if (core->reuse_memory) {
        if (pool_take(core, size, dma))
            return true;
        ans_log(core, "nvme: no device memory of 0x%llx bytes left to use again",
                (unsigned long long)size);
        return false;
    }
    if (!ans_env_dma_alloc(core->env, size, &tmp)) {
        ans_log(core, "nvme: cannot allocate 0x%llx bytes of device memory",
                (unsigned long long)size);
        return false;
    }
    if (!tmp.va || (tmp.dva & 0x3fff) || tmp.size < size) {
        ans_log(core, "nvme: environment gave device memory at %016llx that breaks the rules",
                (unsigned long long)tmp.dva);
        ans_env_dma_free(core->env, &tmp);
        return false;
    }
    *dma = tmp;
    return true;
}

void ans_dma_free(struct ans_core *core, struct ans_dma *dma)
{
    struct ans_dma tmp = *dma;

    if (!tmp.va)
        return;
    dma->va = NULL;
    if (core->reuse_memory)
        pool_give(core, &tmp);
    else
        ans_env_dma_free(core->env, &tmp);
}

static bool alloc_queue(struct ans_core *core, struct ans_nvme_queue_mem *q)
{
    q->cq_head = 0;
    q->cq_phase = 1;
    return ans_dma_alloc(core, NVME_QUEUE_SIZE * NVMMU_TCB_SIZE, &q->tcbs) &&
           ans_dma_alloc(core, NVME_QUEUE_SIZE * NVME_CMD_SIZE, &q->cmds) &&
           ans_dma_alloc(core, NVME_QUEUE_SIZE * NVME_CQE_SIZE, &q->cqes);
}

static void free_queue(struct ans_core *core, struct ans_nvme_queue_mem *q)
{
    ans_dma_free(core, &q->cmds);
    ans_dma_free(core, &q->tcbs);
    ans_dma_free(core, &q->cqes);
}

static void free_all_memory(struct ans_core *core)
{
    struct ans_nvme *nvme = &core->nvme;

    ans_rtkit_free(core);
    ans_sart_remove_all(core);
    free_queue(core, &nvme->q[ANS_NVME_IOQ]);
    free_queue(core, &nvme->q[ANS_NVME_ADMINQ]);
    ans_dma_free(core, &nvme->prp);
    ans_dma_free(core, &nvme->identify);
}

/* ----------------------------------------------------------------------------- */
/* Submitting commands                                                             */

int ans_nvme_submit(struct ans_core *core, enum ans_nvme_queue queue, uint32_t slot,
                    const struct ans_nvme_cmd *cmd)
{
    if (core->hw < ANS_HW_MEMORY) {
        ans_log(core, "nvme: no queues to submit to");
        return ANS_ERR_STATE;
    }
    if ((queue == ANS_NVME_ADMINQ && slot != 0) ||
        (queue == ANS_NVME_IOQ && (slot == 0 || slot > core->config.io_depth))) {
        ans_log(core, "nvme: slot %u out of range", slot);
        return ANS_ERR_INVALID;
    }
    if (queue == ANS_NVME_ADMINQ && cmd->opcode == NVME_ADMIN_CMD_APPLE_SART) {
        ans_log(core, "nvme: admin command 0xd8 needs its buffer in the SART, not sent");
        return ANS_ERR_DENIED;
    }
    struct ans_nvme_queue_mem *q = &core->nvme.q[queue];
    size_t c = (size_t)slot * NVME_CMD_SIZE;
    size_t t = (size_t)slot * NVMMU_TCB_SIZE;
    uint32_t dma_flags;

    /*
     * Dwords 2, 3 and the metadata pointer (0x08-0x17) are never used: they stay zero, as
     * the memory came.
     */
    ans_dma_write64(core, &q->cmds, c + CMD_DW0,
                    cmd->opcode | ((uint64_t)cmd->flags << 8) | ((uint64_t)slot << 16) |
                        ((uint64_t)cmd->nsid << 32));
    ans_dma_write64(core, &q->cmds, c + CMD_PRP1, cmd->prp1);
    ans_dma_write64(core, &q->cmds, c + CMD_PRP2, cmd->prp2);
    ans_dma_write64(core, &q->cmds, c + CMD_CDW10,
                    cmd->cdw10 | ((uint64_t)cmd->cdw11 << 32));
    ans_dma_write64(core, &q->cmds, c + CMD_CDW10 + 0x08,
                    cmd->cdw12 | ((uint64_t)cmd->cdw13 << 32));
    ans_dma_write64(core, &q->cmds, c + CMD_CDW10 + 0x10,
                    cmd->cdw14 | ((uint64_t)cmd->cdw15 << 32));

    if (!cmd->prp1)
        dma_flags = 0;
    else if (cmd->opcode & 1)
        dma_flags = NVMMU_TCB_DMA_TO_DEVICE;
    else
        dma_flags = NVMMU_TCB_DMA_FROM_DEVICE;

    /*
     * opcode 0 (as m1n1 and Linux), dma_flags, slot_id, length = blocks - 1 (16 bits), the
     * PRPs. Linux writes these fields and leaves the rest of the 128 bytes as they are,
     * zero since the memory came (apple_nvme_submit_cmd_t8103()).
     */
    ans_dma_write64(core, &q->tcbs, t + TCB_HEAD,
                    ((uint64_t)dma_flags << 8) | ((uint64_t)slot << 16) |
                        ((uint64_t)(cmd->cdw12 & 0xffff) << 32));
    ans_dma_write64(core, &q->tcbs, t + TCB_PRP1, cmd->prp1);
    ans_dma_write64(core, &q->tcbs, t + TCB_PRP2, cmd->prp2);

    /* make sure ANS2 can see the command and tcb before triggering it */
    ans_env_wmb(core->env);

    if (queue == ANS_NVME_ADMINQ)
        ans_write32(core, ANS_RGN_NVME, NVME_DB_LINEAR_ASQ, slot);
    else
        ans_write32(core, ANS_RGN_NVME, NVME_DB_LINEAR_IOSQ, slot);
    return ANS_OK;
}

/* ----------------------------------------------------------------------------- */
/* Completions                                                                     */

static void admin_completed(struct ans_core *core, uint32_t entry, uint32_t slot, int status)
{
    struct ans_nvme *nvme = &core->nvme;

    if (slot != 0 || nvme->admin != ANS_ADMIN_WAITING) {
        core->stats.stray_completions++;
        ans_log(core, "nvme: unexpected admin completion, slot %u status 0x%x", slot, status);
        return;
    }
    nvme->admin_status = status;
    nvme->admin_result = ans_dma_read32(core, &nvme->q[ANS_NVME_ADMINQ].cqes,
                                        (size_t)entry * NVME_CQE_SIZE + CQE_RESULT);
    nvme->admin_result1 = ans_dma_read32(core, &nvme->q[ANS_NVME_ADMINQ].cqes,
                                         (size_t)entry * NVME_CQE_SIZE + CQE_RESULT1);
    nvme->admin_phase = (uint8_t)((ans_dma_read32(core, &nvme->q[ANS_NVME_ADMINQ].cqes,
                                                  (size_t)entry * NVME_CQE_SIZE +
                                                      CQE_TAG_STATUS) >>
                                   16) &
                                  1);
    nvme->admin = ANS_ADMIN_DONE;
}

static void io_completed(struct ans_core *core, uint32_t entry, uint32_t slot, int status,
                         ans_done_fn *done, void *ctx)
{
    struct ans_nvme *nvme = &core->nvme;
    uint32_t tag = slot - 1;

    if (slot == 0 || tag >= core->config.io_depth || !(nvme->inflight & BIT(tag))) {
        core->stats.stray_completions++;
        ans_log(core, "nvme: completion for slot %u, which is not in flight", slot);
        return;
    }
    nvme->inflight &= ~BIT(tag);
    nvme->cqe = entry;
    if (status)
        ans_log(core, "nvme: command in slot %u failed with status 0x%x", slot, status);
    if (done)
        done(ctx, (uint16_t)tag, status);
}

/*
 * Takes every new entry off one completion queue: for each, invalidate the slot in the
 * NVMMU and check, move the head, hand the result on; then tell the controller how far
 * the head got, once, as Linux does (apple_nvme_poll_cq()). Never waits.
 */
static bool nvme_handle_cq(struct ans_core *core, enum ans_nvme_queue queue, ans_done_fn *done,
                           void *ctx)
{
    struct ans_nvme_queue_mem *q = &core->nvme.q[queue];
    bool handled = false;

    for (int n = 0; n < NVME_QUEUE_SIZE; n++) {
        /* we need a DMA read barrier here since the CQ will be updated using DMA */
        ans_env_rmb(core->env);
        uint32_t entry = q->cq_head;
        uint32_t dw =
            ans_dma_read32(core, &q->cqes, (size_t)entry * NVME_CQE_SIZE + CQE_TAG_STATUS);
        if (((dw >> 16) & 1) != q->cq_phase)
            break;
        /* the rest of the entry (dword 0) only after its phase: Linux's dma_rmb() */
        ans_env_rmb(core->env);

        uint32_t slot = dw & 0xffff;
        int status = (int)((dw >> 17) & 0x7fff);
        handled = true;

        ans_write32(core, ANS_RGN_NVME, NVMMU_TCB_INVAL, slot);
        if (ans_read32(core, ANS_RGN_NVME, NVMMU_TCB_STAT)) {
            core->stats.nvmmu_inval_failed++;
            ans_log(core, "nvme: NVMMU invalidation for slot %u failed", slot);
        }

        /* increment head and switch phase once the end of the queue has been reached */
        q->cq_head++;
        if (q->cq_head == NVME_QUEUE_SIZE) {
            q->cq_head = 0;
            q->cq_phase ^= 1;
        }

        if (queue == ANS_NVME_ADMINQ)
            admin_completed(core, entry, slot, status);
        else
            io_completed(core, entry, slot, status, done, ctx);
    }
    if (handled)
        ans_write32(core, ANS_RGN_NVME, queue == ANS_NVME_ADMINQ ? NVME_DB_ACQ : NVME_DB_IOCQ,
                    q->cq_head);
    return handled;
}

/* ----------------------------------------------------------------------------- */
/* Waiting                                                                         */

static bool rtkit_crashed(struct ans_core *core)
{
    return core->rtkit.phase == RTKIT_CRASHED;
}

/*
 * What a waiting call does: move messages and completions. A buffer for the coprocessor
 * is only allocated while it is being started or stopped (ans_env.h).
 */
static void ans_pump(struct ans_core *core)
{
    ans_asc_flush(core);
    ans_asc_drain(core);
    ans_rtkit_service(core, core->state != ANS_READY);
    ans_asc_flush(core);
    if (core->hw >= ANS_HW_NVME_EN && !rtkit_crashed(core))
        nvme_handle_cq(core, ANS_NVME_ADMINQ, NULL, NULL);
}

typedef bool ans_cond_fn(struct ans_core *core);

/*
 * Waits until cond() holds, for at most timeout_us as the environment counts time.
 * Gives up at once when the coprocessor crashes, when ans_halt() ran meanwhile, or (an
 * admin command of the caller's) when ans_cancel_admin() did.
 */
static int ans_wait_or_cancel(struct ans_core *core, ans_cond_fn *cond, uint32_t timeout_us,
                              const char *what, bool cancellable)
{
    uint32_t halts = core->halts;
    uint32_t cancels = core->admin_cancels;
    uint32_t left = timeout_us;

    for (;;) {
        ans_pump(core);
        if (rtkit_crashed(core)) {
            ans_log(core, "nvme: coprocessor crashed while waiting for %s", what);
            core->state = ANS_CRASHED;
            return ANS_ERR_CRASHED;
        }
        if (core->halts != halts) {
            ans_log(core, "nvme: stopped waiting for %s, the core was halted", what);
            return ANS_ERR_STATE;
        }
        if (cond(core))
            return ANS_OK;
        if (cancellable && core->admin_cancels != cancels) {
            ans_log(core, "nvme: stopped waiting for %s, cancelled", what);
            return ANS_ERR_STATE;
        }
        if (left == 0) {
            ans_log(core, "nvme: timeout while waiting for %s", what);
            return ANS_ERR_TIMEOUT;
        }

        uint32_t spent = ans_env_wait(core->env, left < ANS_WAIT_STEP ? left : ANS_WAIT_STEP);
        if (spent == 0)
            spent = 1;
        left = spent >= left ? 0 : left - spent;
    }
}

static int ans_wait(struct ans_core *core, ans_cond_fn *cond, uint32_t timeout_us,
                    const char *what)
{
    return ans_wait_or_cancel(core, cond, timeout_us, what, false);
}

static bool rtkit_past_hello(struct ans_core *core)
{
    return core->rtkit.phase != RTKIT_WAIT_HELLO;
}

static bool rtkit_past_epmap(struct ans_core *core)
{
    return core->rtkit.phase != RTKIT_WAIT_EPMAP;
}

static bool rtkit_running(struct ans_core *core)
{
    return core->rtkit.phase != RTKIT_WAIT_POWER_ON;
}

static bool rtkit_asleep(struct ans_core *core)
{
    return core->rtkit.phase != RTKIT_WAIT_QUIESCED && core->rtkit.phase != RTKIT_WAIT_SLEEP;
}

/* Waits for the coprocessor to leave a step; fails unless it reached want. */
static int rtkit_wait(struct ans_core *core, ans_cond_fn *cond, enum rtkit_phase want,
                      const char *what)
{
    int r = ans_wait(core, cond, RTKIT_TIMEOUT, what);
    if (r)
        return r;
    if (core->rtkit.phase == RTKIT_FAILED || core->rtkit.phase < want) {
        ans_log(core, "nvme: coprocessor failed while waiting for %s", what);
        return ANS_ERR_DEVICE;
    }
    return ANS_OK;
}

static bool boot_status_ok(struct ans_core *core)
{
    return ans_read32(core, ANS_RGN_NVME, NVME_BOOT_STATUS) == NVME_BOOT_STATUS_OK;
}

static bool csts_ready(struct ans_core *core)
{
    return (ans_read32(core, ANS_RGN_NVME, NVME_CSTS) & NVME_CSTS_RDY) != 0;
}

static bool csts_not_ready(struct ans_core *core)
{
    return !csts_ready(core);
}

static bool csts_shutdown_done(struct ans_core *core)
{
    return FIELD_GET(NVME_CSTS_SHST, ans_read32(core, ANS_RGN_NVME, NVME_CSTS)) ==
           NVME_CSTS_SHST_DONE;
}

static bool admin_done(struct ans_core *core)
{
    return core->nvme.admin == ANS_ADMIN_DONE;
}

/* ----------------------------------------------------------------------------- */
/* Controller steps                                                                */

/* ANS_START_STORNVME or _DUMP: stornvme's commands and its time limits. */
static bool stornvme_steps(const struct ans_core *core)
{
    return core->config.steps != ANS_START_PLAIN;
}

/* stornvme loaded for a crash dump leaves out what its start sends "not in dump mode". */
static bool dump_steps(const struct ans_core *core)
{
    return core->config.steps == ANS_START_STORNVME_DUMP;
}

/*
 * How long the core waits, at least as long as it always did (the first is of a stop, the
 * second of a start): what stornvme waits at a start where that is longer (findings/0092
 * conclusion 5). The limits of a stop stay.
 */
static uint32_t admin_timeout(const struct ans_core *core)
{
    return stornvme_steps(core) && !core->teardown ? NVME_TIMEOUT_STORNVME : NVME_TIMEOUT;
}

static uint32_t rdy_timeout(const struct ans_core *core, uint32_t floor)
{
    uint32_t to = 0;

    /* stornvme waits CAP.TO; the controller's own worst case, no shorter than ours was */
    if (stornvme_steps(core) && !core->teardown)
        to = (uint32_t)FIELD_GET(NVME_CAP_TO, core->info.cap) * NVME_CAP_TO_STEP;
    return to > floor ? to : floor;
}

static uint32_t shutdown_timeout(const struct ans_core *core)
{
    /* RTD3E, how long the controller says shutting down takes; stornvme waits that long */
    if (stornvme_steps(core) && core->info.rtd3e > NVME_SHUTDOWN_TIMEOUT)
        return core->info.rtd3e;
    return NVME_SHUTDOWN_TIMEOUT;
}

/* Lets usec pass. Gives up as ans_wait() does, for nothing is written after ans_halt(). */
static int nvme_stall(struct ans_core *core, uint32_t usec)
{
    uint32_t halts = core->halts;

    while (usec) {
        uint32_t spent = ans_env_wait(core->env, usec);

        ans_pump(core);
        if (rtkit_crashed(core)) {
            ans_log(core, "nvme: coprocessor crashed before CC.EN");
            core->state = ANS_CRASHED;
            return ANS_ERR_CRASHED;
        }
        if (core->halts != halts) {
            ans_log(core, "nvme: the core was halted before CC.EN");
            return ANS_ERR_STATE;
        }
        if (spent == 0)
            spent = 1;
        usec = spent >= usec ? 0 : usec - spent;
    }
    return ANS_OK;
}

static int nvme_ctrl_disable(struct ans_core *core)
{
    ans_clear32(core, ANS_RGN_NVME, NVME_CC, NVME_CC_EN);
    return ans_wait(core, csts_not_ready, rdy_timeout(core, NVME_TIMEOUT), "CSTS.RDY to clear");
}

/* stornvme writes CC whole, then stalls, then sets EN (0x140003a40); so does Linux. */
static int nvme_ctrl_enable(struct ans_core *core)
{
    if (stornvme_steps(core)) {
        uint32_t cc = NVME_CC_STORNVME;
        int r;

        if ((core->info.cap >> 43) & 1) /* the I/O command sets: as stornvme, as Linux */
            cc |= NVME_CC_CSS_CSI;
        ans_write32(core, ANS_RGN_NVME, NVME_CC, cc);
        r = nvme_stall(core, NVME_CC_STALL);
        if (r)
            return r;
        ans_write32(core, ANS_RGN_NVME, NVME_CC, cc | (uint32_t)NVME_CC_EN);
    } else {
        ans_mask32(core, ANS_RGN_NVME, NVME_CC, NVME_CC_SHN, NVME_CC_EN);
    }
    return ans_wait(core, csts_ready, rdy_timeout(core, NVME_ENABLE_TIMEOUT),
                    "CSTS.RDY to be set");
}

static int nvme_ctrl_shutdown(struct ans_core *core)
{
    ans_mask32(core, ANS_RGN_NVME, NVME_CC, NVME_CC_SHN,
               FIELD_PREP(NVME_CC_SHN, NVME_CC_SHN_NORMAL));
    return ans_wait(core, csts_shutdown_done, shutdown_timeout(core), "controller shutdown");
}

/*
 * Runs one admin command and waits for it. Every admin command is slot 0. Once one went
 * out and no completion came back, a late completion could not be told apart from the next
 * command's, and slot 0 might still be in the controller's hands: no further admin command
 * is sent until the controller is started again.
 */
static int nvme_run_admin(struct ans_core *core, const struct ans_nvme_cmd *cmd,
                          uint32_t timeout_us, const char *what, bool cancellable)
{
    struct ans_nvme *nvme = &core->nvme;
    int r;

    if (nvme->admin == ANS_ADMIN_LOST) {
        ans_log(core, "nvme: %s command not sent, an earlier one never completed", what);
        return ANS_ERR_DEVICE;
    }
    if (nvme->admin != ANS_ADMIN_IDLE) {
        ans_log(core, "nvme: %s command not sent, another one is running", what);
        return ANS_ERR_BUSY;
    }
    nvme->admin = ANS_ADMIN_WAITING;
    r = ans_nvme_submit(core, ANS_NVME_ADMINQ, 0, cmd);
    if (r) {
        nvme->admin = ANS_ADMIN_IDLE;
        return r;
    }
    r = ans_wait_or_cancel(core, admin_done, timeout_us, what, cancellable);
    nvme->admin = r ? ANS_ADMIN_LOST : ANS_ADMIN_IDLE;
    return r;
}

/* An admin command of ans_start()'s or ans_stop()'s own: an error status is a failure. */
static int nvme_admin(struct ans_core *core, const struct ans_nvme_cmd *cmd, const char *what)
{
    int r = nvme_run_admin(core, cmd, admin_timeout(core), what, false);

    if (r == ANS_OK && core->nvme.admin_status) {
        ans_log(core, "nvme: %s command failed with status 0x%x", what,
                (unsigned)core->nvme.admin_status);
        r = ANS_ERR_DEVICE;
    }
    if (r)
        ans_log(core, "nvme: %s command failed", what);
    return r;
}

/*
 * One of the commands whose failure stornvme does not mind (findings/0092 conclusion 7):
 * an error is noted, *ok tells of it. One that is not answered at all cannot be waited out
 * here, the single admin slot being still with the controller: the start fails, and
 * ans_start() runs it again without it. stornvme goes on. The next ans_start() sends it
 * again, as stornvme does at every start that gets there (ANS_IDENTIFY_NONE sends no
 * identify, so no CNS 06h either).
 */
static int nvme_optional(struct ans_core *core, enum ans_optional_step step,
                         const struct ans_nvme_cmd *cmd, const char *what, bool *ok)
{
    int r;

    *ok = false;
    if (core->skip_steps & (uint32_t)step) {
        ans_log(core, "nvme: %s left out, it was not answered before", what);
        return ANS_OK;
    }
    r = nvme_run_admin(core, cmd, admin_timeout(core), what, false);
    if (r == ANS_ERR_TIMEOUT)
        core->no_answer = (uint32_t)step;
    if (r)
        return r;
    if (core->nvme.admin_status)
        ans_log(core, "nvme: %s: status 0x%x", what, (unsigned)core->nvme.admin_status);
    *ok = core->nvme.admin_status == 0;
    return ANS_OK;
}

static void nvme_cmd_zero(struct ans_nvme_cmd *cmd)
{
    cmd->opcode = 0;
    cmd->flags = 0;
    cmd->nsid = 0;
    cmd->prp1 = cmd->prp2 = 0;
    cmd->cdw10 = cmd->cdw11 = cmd->cdw12 = cmd->cdw13 = cmd->cdw14 = cmd->cdw15 = 0;
}

static int nvme_delete_queue(struct ans_core *core, uint8_t opcode, const char *what)
{
    struct ans_nvme_cmd cmd;

    nvme_cmd_zero(&cmd);
    cmd.opcode = opcode;
    cmd.cdw10 = 1; /* queue id */
    return nvme_admin(core, &cmd, what);
}

/* Copies an identify string out of device memory, printable ASCII only. */
static void identify_string(struct ans_core *core, size_t off, size_t len, char *out)
{
    for (size_t i = 0; i < len; i++) {
        uint8_t c = ans_dma_read8(core, &core->nvme.identify, off + i);
        out[i] = (c >= 0x20 && c < 0x7f) ? (char)c : ' ';
    }
    out[len] = '\0';
}

static uint16_t identify16(struct ans_core *core, size_t off)
{
    return (uint16_t)(ans_dma_read8(core, &core->nvme.identify, off) |
                      (ans_dma_read8(core, &core->nvme.identify, off + 1) << 8));
}

static int identify_page(struct ans_core *core, uint32_t cns, uint32_t nsid, const char *what)
{
    struct ans_nvme_cmd cmd;

    nvme_cmd_zero(&cmd);
    cmd.opcode = NVME_ADMIN_CMD_IDENTIFY;
    cmd.nsid = nsid;
    cmd.prp1 = core->nvme.identify.dva;
    cmd.cdw10 = cns;
    return nvme_admin(core, &cmd, what);
}

/* Offsets as in Linux's struct nvme_id_ctrl (include/linux/nvme.h). */
static int identify_controller(struct ans_core *core)
{
    const struct ans_dma *page = &core->nvme.identify;
    struct ans_info *info = &core->info;
    int r = identify_page(core, NVME_ID_CNS_CTRL, 0, "identify controller");

    if (r)
        return r;
    /* stornvme keeps the register's value (NVMeHwFindAdapter); Linux reads it too */
    info->vs = ans_read32(core, ANS_RGN_NVME, NVME_VS);
    info->vid = identify16(core, 0);
    info->ssvid = identify16(core, 2);
    identify_string(core, 4, 20, info->serial);
    identify_string(core, 24, 40, info->model);
    identify_string(core, 64, 8, info->firmware);
    uint8_t mdts = ans_dma_read8(core, page, 77);
    /* MDTS is a power of two in units of the minimum page size, 4 KiB here */
    info->mdts_bytes = (mdts == 0 || mdts > 19) ? 0 : (NVME_PAGE << mdts);
    info->version = ans_dma_read32(core, page, 80);
    info->rtd3e = ans_dma_read32(core, page, 88);
    info->rab = ans_dma_read8(core, page, 72);
    info->cntlid = identify16(core, 78);
    info->oacs = identify16(core, 256);
    info->frmw = ans_dma_read8(core, page, 260);
    info->lpa = ans_dma_read8(core, page, 261);
    info->npss = ans_dma_read8(core, page, 263);
    info->fwug = ans_dma_read8(core, page, 319);
    info->wctemp = identify16(core, 266);
    info->cctemp = identify16(core, 268);
    info->sanicap = ans_dma_read32(core, page, 328);
    info->nn = ans_dma_read32(core, page, 516);
    info->oncs = identify16(core, 520);
    info->fna = ans_dma_read8(core, page, 524);
    info->vwc = ans_dma_read8(core, page, 525);

    /* not the serial number: logs leave the machine (SiliconNT plan 0009, R38) */
    ans_log(core, "nvme: model \"%s\" firmware \"%s\"", info->model, info->firmware);
    ans_log(core, "nvme: %u namespaces, MDTS %u bytes, VWC %u, ONCS 0x%x, OACS 0x%x", info->nn,
            info->mdts_bytes, info->vwc, info->oncs, info->oacs);
    ans_log(core, "nvme: LPA 0x%x, FRMW 0x%x, SANICAP 0x%x, FNA 0x%x, NPSS %u", info->lpa,
            info->frmw, info->sanicap, info->fna, info->npss);
    ans_log(core, "nvme: VS 0x%x, VER 0x%x, CAP 0x%llx, RTD3E %u us, RAB %u", info->vs,
            info->version, (unsigned long long)info->cap, info->rtd3e, info->rab);
    return ANS_OK;
}

/*
 * The NVM command set's identify data (CNS 06h), as stornvme asks for it whenever it
 * identifies the controller: after the controller's, for the namespace number FFFFFFFFh and
 * command set 0 (NVMeGetControllerIoCommandSetIdentify 0x140026908). Without an answer what
 * was there stays: 0 after ANS_IDENTIFY_ALL cleared it, the last answer after
 * ANS_IDENTIFY_CONTROLLER. The page is cleared, so that a success without data reads as
 * none said.
 */
static int identify_command_set(struct ans_core *core)
{
    const struct ans_dma *page = &core->nvme.identify;
    struct ans_info *info = &core->info;
    struct ans_nvme_cmd cmd;
    bool ok;
    int r;

    ans_dma_write64(core, page, 0, 0);
    ans_dma_write64(core, page, 8, 0);
    nvme_cmd_zero(&cmd);
    cmd.opcode = NVME_ADMIN_CMD_IDENTIFY;
    cmd.nsid = NVME_NSID_ALL;
    cmd.prp1 = page->dva;
    cmd.cdw10 = NVME_ID_CNS_CMD_SET;
    r = nvme_optional(core, ANS_STEP_COMMAND_SET, &cmd, "identify command set", &ok);
    if (r || !ok)
        return r;
    info->vsl = ans_dma_read8(core, page, 0);
    info->wzsl = ans_dma_read8(core, page, 1);
    info->wusl = ans_dma_read8(core, page, 2);
    info->dmrl = ans_dma_read8(core, page, 3);
    info->dmrsl = ans_dma_read32(core, page, 4);
    info->dmsl = ans_dma_read64(core, page, 8);
    ans_log(core, "nvme: command set limits: DMRL %u, DMRSL 0x%x, DMSL 0x%llx", info->dmrl,
            info->dmrsl, (unsigned long long)info->dmsl);
    return ANS_OK;
}

/*
 * One namespace; offsets as in Linux's struct nvme_id_ns. A namespace without blocks is
 * inactive: its slot in core->ns stays empty.
 */
static int identify_namespace(struct ans_core *core, uint32_t nsid)
{
    const struct ans_dma *page = &core->nvme.identify;
    struct ans_ns *ns = &core->ns[nsid - 1];
    int r = identify_page(core, NVME_ID_CNS_NS, nsid, "identify namespace");

    if (r)
        return r;
    uint64_t nsze = ans_dma_read64(core, page, 0);
    if (nsze == 0) {
        ans_log(core, "nvme: namespace %u: inactive", nsid);
        return ANS_OK;
    }
    /* NLBAF 25, FLBAS 26, LBA formats from 128: metadata bytes, then log2 of the block size */
    uint8_t nlbaf = ans_dma_read8(core, page, 25);
    uint8_t format = ans_dma_read8(core, page, 26) & 0xf;
    uint32_t lbaf = format <= nlbaf ? ans_dma_read32(core, page, 128 + 4 * (size_t)format) : 0;
    uint32_t lbads = (lbaf >> 16) & 0xff;

    ns->nsfeat = ans_dma_read8(core, page, 24);
    ns->lbaf = format;
    ns->dps = ans_dma_read8(core, page, 29) & 7;
    ns->rescap = ans_dma_read8(core, page, 31);
    ns->npwg = identify16(core, 64);
    ns->npwa = identify16(core, 66);
    ns->npdg = identify16(core, 68);
    ns->npda = identify16(core, 70);
    ns->nows = identify16(core, 72);
    ns->nvmsetid = identify16(core, 100);
    ns->endgid = identify16(core, 102);
    for (size_t i = 0; i < sizeof(ns->nguid); i++)
        ns->nguid[i] = ans_dma_read8(core, page, 104 + i);
    for (size_t i = 0; i < sizeof(ns->eui64); i++)
        ns->eui64[i] = ans_dma_read8(core, page, 120 + i);
    ns->metadata = (uint16_t)lbaf;
    ns->block_size = lbads >= 9 && lbads < 32 ? 1u << lbads : 0;
    ns->usable = lbads >= 9 && lbads <= 12 && ns->metadata == 0 && ns->dps == 0;
    ns->blocks = nsze;
    ans_log(core, "nvme: namespace %u: %llu blocks of %u bytes%s", nsid,
            (unsigned long long)nsze, ns->block_size, ns->usable ? "" : ", not usable");
    return ANS_OK;
}

/*
 * Every namespace up to NN, one by one: Linux does not ask Apple's controllers for the list
 * of active ones either (findings/0090 conclusion 2). One that cannot be identified is left
 * out. The first is the disk: without it the start fails, except with ANS_START_STORNVME and
 * _DUMP (stornvme starts with any namespaces or none).
 */
static int identify_namespaces(struct ans_core *core)
{
    struct ans_info *info = &core->info;
    bool need_first = core->config.steps == ANS_START_PLAIN;

    if (info->nn > ANS_MAX_NAMESPACES)
        ans_log(core, "nvme: namespaces above %u are left out", ANS_MAX_NAMESPACES);
    for (uint32_t nsid = 1; nsid <= info->nn && nsid <= ANS_MAX_NAMESPACES; nsid++) {
        int r = identify_namespace(core, nsid);
        if (r && ((nsid == 1 && need_first) || core->nvme.admin == ANS_ADMIN_LOST ||
                  core->state != ANS_STARTING))
            return r;
    }
    if (!core->ns[0].usable) {
        ans_log(core, "nvme: namespace 1 cannot be used");
        if (need_first)
            return ANS_ERR_DEVICE;
    }
    info->blocks = core->ns[0].blocks;
    info->block_size = core->ns[0].block_size;
    return ANS_OK;
}

/*
 * The controller and its namespaces, or what of them this start asks for (enum
 * ans_identify). stornvme: NVMeControllerInitPart1 0x140004cd8-0x140004d74.
 */
static int nvme_identify(struct ans_core *core)
{
    struct ans_info *info = &core->info;
    int r;

    if (core->config.identify == ANS_IDENTIFY_NONE) {
        ans_log(core, "nvme: what was identified before stays");
        return ANS_OK;
    }
    r = identify_controller(core);
    if (r == ANS_OK && stornvme_steps(core))
        r = identify_command_set(core);
    if (r == ANS_OK && core->config.identify == ANS_IDENTIFY_ALL)
        r = identify_namespaces(core);
    if (r)
        return r;

    if (info->mdts_bytes && info->mdts_bytes < core->config.max_transfer) {
        ans_log(core, "nvme: controller takes at most %u bytes per command, %u wanted",
                info->mdts_bytes, core->config.max_transfer);
        return ANS_ERR_DEVICE;
    }
    if (core->config.max_transfer)
        info->max_transfer = core->config.max_transfer;
    else if (info->mdts_bytes && info->mdts_bytes < ANS_MAX_TRANSFER)
        info->max_transfer = info->mdts_bytes;
    else
        info->max_transfer = ANS_MAX_TRANSFER;
    core->identified = true;
    return ANS_OK;
}

/*
 * Whether the volatile write cache feature can be saved, asked as stornvme asks
 * (NVMeControllerGetFeaturesSupportedCacheCapabilities): only with a volatile write cache,
 * a version register above 1.0 and ONCS saying Get Features takes a Select field; Get
 * Features 06h with SEL 3, no namespace, no data. Answered with an error, or not at all, it
 * cannot.
 */
static int nvme_wc_saveable(struct ans_core *core)
{
    struct ans_info *info = &core->info;
    struct ans_nvme_cmd cmd;
    uint32_t major = info->vs >> 16;
    uint32_t minor = (info->vs >> 8) & 0xff;
    bool ok;
    int r;

    info->wc_saveable = false;
    if (!(info->vwc & 1) || (major <= 1 && minor == 0) || !(info->oncs & NVME_ONCS_SAVE_SELECT))
        return ANS_OK;
    nvme_cmd_zero(&cmd);
    cmd.opcode = NVME_ADMIN_CMD_GET_FEATURES;
    cmd.cdw10 = NVME_FEAT_VWC | NVME_FEAT_SEL_SUPPORTED;
    r = nvme_optional(core, ANS_STEP_SAVEABLE, &cmd, "write cache capabilities", &ok);
    if (r)
        return r;
    if (ok)
        info->wc_saveable = (core->nvme.admin_result & NVME_FEAT_CAP_SAVEABLE) != 0;
    ans_log(core, "nvme: write cache setting %s be saved", info->wc_saveable ? "can" : "cannot");
    return ANS_OK;
}

static void feature_cmd(struct ans_nvme_cmd *cmd, uint8_t opcode, uint32_t feature,
                        uint32_t cdw11)
{
    nvme_cmd_zero(cmd);
    cmd->opcode = opcode;
    cmd->cdw10 = feature;
    cmd->cdw11 = cdw11;
}

/*
 * What stornvme sends between the identification and the I/O queues
 * (NVMeControllerInitPart2 0x140004db0): the number of I/O queues, which must be granted;
 * interrupt coalescing (none) and the arbitration burst, whose outcome does not matter, but
 * not in its crash dump mode (findings/0093). One queue pair only, all Apple's controllers
 * have.
 */
static int nvme_before_queues(struct ans_core *core)
{
    struct ans_nvme_cmd cmd;
    uint32_t burst = core->info.rab < 7 ? core->info.rab : 7;
    bool ok;
    int r;

    feature_cmd(&cmd, NVME_ADMIN_CMD_SET_FEATURES, NVME_FEAT_QUEUES, 0);
    r = nvme_admin(core, &cmd, "set number of queues");
    if (r || dump_steps(core))
        return r;
    feature_cmd(&cmd, NVME_ADMIN_CMD_SET_FEATURES, NVME_FEAT_COALESCING, 0);
    r = nvme_optional(core, ANS_STEP_COALESCING, &cmd, "set interrupt coalescing", &ok);
    if (r)
        return r;
    feature_cmd(&cmd, NVME_ADMIN_CMD_SET_FEATURES, NVME_FEAT_ARBITRATION, burst);
    return nvme_optional(core, ANS_STEP_ARBITRATION, &cmd, "set arbitration", &ok);
}

/*
 * What it sends once the I/O queues are made (the end of NVMeControllerInitPart2 and
 * NVMeControllerInitPart3 0x140005110): whether the write cache setting can be saved, the
 * over temperature threshold (not in its crash dump mode, findings/0093), and the write cache
 * setting again when it cannot be saved and the owner made one. Skipped here, with the
 * reasons in findings/0092: log pages C0h, C1h, feature D0h and the asynchronous event
 * configuration.
 */
static int nvme_after_queues(struct ans_core *core)
{
    struct ans_info *info = &core->info;
    struct ans_nvme_cmd cmd;
    bool ok;
    int r = nvme_wc_saveable(core);

    if (r)
        return r;
    if (!dump_steps(core)) {
        feature_cmd(&cmd, NVME_ADMIN_CMD_GET_FEATURES, NVME_FEAT_TEMPERATURE, 0);
        r = nvme_optional(core, ANS_STEP_TEMPERATURE, &cmd, "get temperature threshold", &ok);
        if (r)
            return r;
        if (ok)
            info->temp_threshold = (uint16_t)core->nvme.admin_result;
    }
    if (core->config.write_cache != ANS_WC_LEAVE && (info->vwc & 1) && !info->wc_saveable) {
        feature_cmd(&cmd, NVME_ADMIN_CMD_SET_FEATURES, NVME_FEAT_VWC,
                    core->config.write_cache == ANS_WC_ON ? 1 : 0);
        r = nvme_optional(core, ANS_STEP_WRITE_CACHE, &cmd, "set the write cache again", &ok);
    }
    return r;
}

/* ----------------------------------------------------------------------------- */
/* Bringing the controller up and down                                             */

/*
 * The reset through the power manager goes in two places, both with the RUN bit clear
 * (R40, SiliconNT lab record 2026-11-22-nvme-reset-before-bringup-plan): here, right
 * after the coprocessor is taken out of RUN, whenever the controller is brought down
 * (ans_stop(), a failed ans_start(), ans_halt()); and in start_steps() before RUN is
 * set.
 */
static int ans_hw_off(struct ans_core *core)
{
    /* R47: a coprocessor stopped while it runs does not answer again in this boot */
    if (core->rtkit.booted && core->rtkit.phase != RTKIT_ASLEEP)
        core->no_restart = true;
    core->rtkit.booted = false;
    ans_asc_cpu_stop(core);
    return ans_pmgr_reset(core);
}

/* What an earlier start identified is asked again. */
static void forget_identity(struct ans_core *core)
{
    struct ans_info *info = &core->info;

    core->identified = false;
    info->blocks = 0;
    info->block_size = 0;
    info->mdts_bytes = 0;
    info->max_transfer = 0;
    info->serial[0] = info->model[0] = info->firmware[0] = '\0';
    info->nn = 0;
    info->cap = 0;
    info->rtd3e = 0;
    info->rab = 0;
    info->dmrl = info->vsl = info->wzsl = info->wusl = 0;
    info->dmrsl = 0;
    info->dmsl = 0;
    for (uint32_t i = 0; i < ANS_MAX_NAMESPACES; i++) {
        core->ns[i].blocks = 0;
        core->ns[i].usable = false;
    }
}

static void reset_state(struct ans_core *core)
{
    struct ans_nvme *nvme = &core->nvme;

    ans_asc_init(core);
    ans_rtkit_init(core);
    core->sart.protected_mask = 0;
    core->sart.added_mask = 0;
    nvme->inflight = 0;
    nvme->admin = ANS_ADMIN_IDLE;
    nvme->admin_status = 0;
    /* asked at every start, as stornvme does */
    core->info.temp_threshold = 0xffff;
    core->info.wc_saveable = false;
    if (core->config.identify == ANS_IDENTIFY_ALL)
        forget_identity(core);
}

/* The capabilities register: the controller's own time limits, and the command sets. */
static void info_cap(struct ans_core *core)
{
    if (stornvme_steps(core))
        core->info.cap = ans_read32(core, ANS_RGN_NVME, NVME_CAP) |
                         ((uint64_t)ans_read32(core, ANS_RGN_NVME, NVME_CAP + 4) << 32);
}

static int start_steps(struct ans_core *core)
{
    struct ans_nvme *nvme = &core->nvme;
    struct ans_nvme_cmd cmd;
    uint32_t halts = core->halts;
    int r;

    if (!alloc_queue(core, &nvme->q[ANS_NVME_ADMINQ]) ||
        !alloc_queue(core, &nvme->q[ANS_NVME_IOQ]) ||
        !ans_dma_alloc(core, ((size_t)core->config.io_depth + 1) * NVME_PAGE, &nvme->prp) ||
        !ans_dma_alloc(core, NVME_PAGE, &nvme->identify)) {
        core->hw = ANS_HW_MEMORY;
        return ANS_ERR_NOMEM;
    }
    core->hw = ANS_HW_MEMORY;
    /* the environment may have given up its lock while allocating: was the core halted? */
    if (core->halts != halts) {
        ans_log(core, "nvme: halted while allocating, not starting");
        return ANS_ERR_STATE;
    }

    r = ans_sart_init(core, core->config.sart_version);
    if (r)
        return r;

    /* RUN is clear here (ans_start() checked); a reset the controller refuses fails the start */
    r = ans_pmgr_reset(core);
    if (r) {
        ans_log(core, "nvme: reset before start failed");
        return r;
    }

    core->hw = ANS_HW_CPU_RUN;
    if (!ans_rtkit_boot(core))
        return ANS_ERR_DEVICE;
    r = rtkit_wait(core, rtkit_past_hello, RTKIT_WAIT_EPMAP, "HELLO");
    if (r)
        return r;
    r = rtkit_wait(core, rtkit_past_epmap, RTKIT_WAIT_POWER_ON, "endpoint map");
    if (r)
        return r;
    r = rtkit_wait(core, rtkit_running, RTKIT_RUNNING, "IOP power on");
    if (r)
        return r;
    core->hw = ANS_HW_RTKIT;

    r = ans_wait(core, boot_status_ok, BOOT_STATUS_TIMEOUT, "ANS boot status");
    if (r) {
        ans_log(core, "nvme: ANS did not boot correctly.");
        return r;
    }

    info_cap(core);

    /* setup controller and NVMMU for linear submission queue */
    ans_set32(core, ANS_RGN_NVME, NVME_LINEAR_SQ_CTRL, NVME_LINEAR_SQ_CTRL_EN);
    ans_write32(core, ANS_RGN_NVME, NVME_MAX_PEND_CMDS_CTRL,
                ((NVME_QUEUE_SIZE - 1) << 16) | (NVME_QUEUE_SIZE - 1));
    ans_write32(core, ANS_RGN_NVME, NVMMU_NUM, NVME_QUEUE_SIZE - 1);
    ans_write64_lo_hi(core, ANS_RGN_NVME, NVMMU_ASQ_BASE, nvme->q[ANS_NVME_ADMINQ].tcbs.dva);
    ans_write64_lo_hi(core, ANS_RGN_NVME, NVMMU_IOSQ_BASE, nvme->q[ANS_NVME_IOQ].tcbs.dva);

    /* setup admin queue */
    r = nvme_ctrl_disable(core);
    if (r)
        return r;
    ans_write64_lo_hi(core, ANS_RGN_NVME, NVME_ASQ, nvme->q[ANS_NVME_ADMINQ].cmds.dva);
    ans_write64_lo_hi(core, ANS_RGN_NVME, NVME_ACQ, nvme->q[ANS_NVME_ADMINQ].cqes.dva);
    ans_write32(core, ANS_RGN_NVME, NVME_AQA,
                ((NVME_QUEUE_SIZE - 1) << 16) | (NVME_QUEUE_SIZE - 1));
    core->hw = ANS_HW_NVME_EN;
    r = nvme_ctrl_enable(core);
    if (r)
        return r;

    r = nvme_identify(core);
    if (r)
        return r;
    if (stornvme_steps(core)) {
        r = nvme_before_queues(core);
        if (r)
            return r;
    }

    /* setup IO queue */
    nvme_cmd_zero(&cmd);
    cmd.opcode = NVME_ADMIN_CMD_CREATE_CQ;
    cmd.prp1 = nvme->q[ANS_NVME_IOQ].cqes.dva;
    cmd.cdw10 = 1; /* cq id */
    cmd.cdw10 |= (NVME_QUEUE_SIZE - 1) << 16;
    cmd.cdw11 = NVME_QUEUE_CONTIGUOUS | NVME_CQ_IRQ_ENABLED; /* vector 0 */
    r = nvme_admin(core, &cmd, "create cq");
    if (r)
        return r;
    core->hw = ANS_HW_IOCQ;

    nvme_cmd_zero(&cmd);
    cmd.opcode = NVME_ADMIN_CMD_CREATE_SQ;
    cmd.prp1 = nvme->q[ANS_NVME_IOQ].cmds.dva;
    cmd.cdw10 = 1; /* sq id */
    cmd.cdw10 |= (NVME_QUEUE_SIZE - 1) << 16;
    cmd.cdw11 = NVME_QUEUE_CONTIGUOUS;
    if (stornvme_steps(core))
        cmd.cdw11 |= NVME_QUEUE_PRIO_MEDIUM; /* as stornvme; no controller with one queue cares */
    cmd.cdw11 |= 1 << 16; /* cq id for this sq */
    r = nvme_admin(core, &cmd, "create sq");
    if (r)
        return r;
    core->hw = ANS_HW_IOSQ;

    if (core->config.ioq_registers) {
        /*
         * Extra write required to set up the IO queues on M4+. Otherwise, the ANS
         * crashes and the crashlog says `I/O SQ  : 0x000000000` / `I/O CQ  : 0x000000000`.
         */
        ans_write64_lo_hi(core, ANS_RGN_NVME, NVME_IOQ_CQES, nvme->q[ANS_NVME_IOQ].cqes.dva);
        ans_write64_lo_hi(core, ANS_RGN_NVME, NVME_IOQ_CMDS, nvme->q[ANS_NVME_IOQ].cmds.dva);
    }
    if (stornvme_steps(core))
        return nvme_after_queues(core);
    return ANS_OK;
}

/*
 * The controller answers no NVMe commands any more: Linux's apple_nvme_disable(). Or it
 * was disabled already, by a stop that a core taken over was half way through
 * (ans_takeover()): CSTS.RDY may not have caught up yet.
 */
static bool nvme_dead(struct ans_core *core)
{
    uint32_t csts = ans_read32(core, ANS_RGN_NVME, NVME_CSTS);

    if (!(ans_read32(core, ANS_RGN_NVME, NVME_CC) & NVME_CC_EN)) {
        ans_log(core, "nvme: controller disabled already, its queues are left as they are");
        return true;
    }
    if ((csts & NVME_CSTS_RDY) && !(csts & NVME_CSTS_CFS))
        return false;
    ans_log(core, "nvme: controller not ready (CSTS 0x%x), its queues are left as they are",
            csts);
    return true;
}

/*
 * Brings down whatever start_steps() brought up, step by step from where the hardware
 * is, and gives back all memory. Steps that need the coprocessor are skipped once it
 * has crashed, those that need the controller when it is dead; RUN is cleared and the
 * reset done whenever RUN may have been set.
 * Leaves the state ANS_OFF when every step worked, ANS_FAILED when one did not (or the
 * core was halted, or had failed before), ANS_CRASHED after a crash.
 */
static void ans_teardown(struct ans_core *core)
{
    struct ans_nvme *nvme = &core->nvme;
    bool clean = core->state != ANS_FAILED;

    core->teardown = true;
    if (core->hw >= ANS_HW_NVME_EN && !rtkit_crashed(core) && nvme_dead(core)) {
        clean = false;
        ans_clear32(core, ANS_RGN_NVME, NVME_CC, NVME_CC_EN);
    } else if (core->hw >= ANS_HW_NVME_EN) {
        if (core->hw >= ANS_HW_IOSQ && !rtkit_crashed(core) &&
            nvme_delete_queue(core, NVME_ADMIN_CMD_DELETE_SQ, "delete sq"))
            clean = false;
        if (core->hw >= ANS_HW_IOCQ && !rtkit_crashed(core) &&
            nvme_delete_queue(core, NVME_ADMIN_CMD_DELETE_CQ, "delete cq"))
            clean = false;
        /* hw again each time: ans_halt() may have reset the controller meanwhile */
        if (core->hw >= ANS_HW_NVME_EN && !rtkit_crashed(core) && nvme_ctrl_shutdown(core))
            clean = false;
        if (core->hw >= ANS_HW_NVME_EN && !rtkit_crashed(core) && nvme_ctrl_disable(core))
            clean = false;
    }
    if (core->hw >= ANS_HW_RTKIT && !rtkit_crashed(core) && core->rtkit.phase != RTKIT_ASLEEP) {
        /* asked for already: a core taken over half way through a stop (ans_takeover()) */
        bool asked = core->rtkit.phase == RTKIT_WAIT_QUIESCED ||
                     core->rtkit.phase == RTKIT_WAIT_SLEEP;

        if ((!asked && !ans_rtkit_sleep(core)) ||
            rtkit_wait(core, rtkit_asleep, RTKIT_ASLEEP, "IOP sleep"))
            clean = false;
    }
    if (core->hw >= ANS_HW_CPU_RUN) {
        if (ans_hw_off(core))
            clean = false;
        if (!rtkit_crashed(core))
            core->rtkit.phase = RTKIT_OFF;
    }
    /*
     * The queues are gone from the core's record before their memory is: the interrupt
     * handler may run while the environment frees it.
     */
    if (core->hw >= ANS_HW_MEMORY) {
        core->hw = ANS_HW_MEMORY;
        nvme->inflight = 0;
        free_all_memory(core);
    }

    core->hw = ANS_HW_NONE;
    nvme->inflight = 0;
    ans_asc_init(core);
    core->teardown = false;

    if (rtkit_crashed(core) || core->state == ANS_CRASHED)
        core->state = ANS_CRASHED;
    else if (!clean || core->state == ANS_FAILED)
        core->state = ANS_FAILED;
    else
        core->state = ANS_OFF;
}

static const char *state_name(enum ans_state state)
{
    switch (state) {
        case ANS_OFF:
            return "off";
        case ANS_STARTING:
            return "starting";
        case ANS_READY:
            return "ready";
        case ANS_STOPPING:
            return "stopping";
        case ANS_FAILED:
            return "failed";
        case ANS_CRASHED:
            return "crashed";
    }
    return "?";
}

/* ----------------------------------------------------------------------------- */
/* The interface                                                                   */

bool ans_can_start(const struct ans_core *core)
{
    return (core->state == ANS_OFF || core->state == ANS_FAILED) && core->hw == ANS_HW_NONE &&
           !core->no_restart;
}

int ans_probe(struct ans_core *core, struct ans_env *env)
{
    if (core->state != ANS_OFF && core->state != ANS_FAILED) {
        ans_env_log(env, "ans: probe while %s", state_name(core->state));
        return ANS_ERR_STATE;
    }
    core->env = env;

    if (ans_asc_cpu_running(core)) {
        ans_log(core, "ans: coprocessor is running: the previous owner did not stop the "
                      "controller, not taking it over");
        return ANS_ERR_RUNNING;
    }
    uint32_t n = ans_asc_discard(core);
    if (n)
        ans_log(core, "ans: discarded %u stale mailbox messages", n);
    return ANS_OK;
}

/*
 * Whether another try may help: nobody answered in time, or what the coprocessor said
 * made no sense. R47: after the first, RUN cleared and the reset done, the next try works.
 */
static bool start_retryable(const struct ans_core *core, int r, enum ans_hw reached)
{
    if (core->state == ANS_CRASHED || core->no_restart)
        return false;
    return r == ANS_ERR_TIMEOUT || (r == ANS_ERR_DEVICE && reached == ANS_HW_CPU_RUN);
}

int ans_start(struct ans_core *core, struct ans_env *env, const struct ans_config *config)
{
    if (!ans_can_start(core)) {
        ans_env_log(env, "ans: start while %s%s", state_name(core->state),
                    core->no_restart ? ", the coprocessor was stopped while it was running and "
                                       "cannot be started again in this boot"
                    : core->hw != ANS_HW_NONE ? ", not stopped"
                                              : "");
        return ANS_ERR_STATE;
    }
    core->env = env;

    if (config->io_depth < 1 || config->io_depth > ANS_MAX_IO_DEPTH ||
        config->max_transfer > ANS_MAX_TRANSFER ||
        (config->sart_version != 0 && config->sart_version != 2 && config->sart_version != 3 &&
         config->sart_version != 4) ||
        (config->steps != ANS_START_PLAIN && config->steps != ANS_START_STORNVME &&
         config->steps != ANS_START_STORNVME_DUMP) ||
        (config->identify != ANS_IDENTIFY_ALL && config->identify != ANS_IDENTIFY_NONE &&
         config->identify != ANS_IDENTIFY_CONTROLLER)) {
        ans_log(core, "ans: bad configuration: io_depth %u max_transfer %u sart_version %u steps %u "
                      "identify %u",
                config->io_depth, config->max_transfer, config->sart_version,
                (unsigned)config->steps, (unsigned)config->identify);
        return ANS_ERR_INVALID;
    }
    core->config = *config;
    if (core->config.steps == ANS_START_PLAIN || !core->identified)
        core->config.identify = ANS_IDENTIFY_ALL;
    core->skip_steps = 0;

    /* findings/0071 conclusion 30: a running coprocessor is not taken over */
    if (ans_asc_cpu_running(core)) {
        ans_log(core, "ans: coprocessor is running: the previous owner did not stop the "
                      "controller, not taking it over");
        return ANS_ERR_RUNNING;
    }

    for (uint32_t tries = 0;;) {
        reset_state(core);
        /* what the previous owner left in the mailbox would be taken for the answer to HELLO */
        uint32_t stale = ans_asc_discard(core);
        if (stale)
            ans_log(core, "ans: discarded %u stale mailbox messages", stale);

        core->state = ANS_STARTING;
        core->no_answer = 0;
        int r = start_steps(core);
        if (r == ANS_OK && core->state == ANS_STARTING) {
            core->state = ANS_READY;
            ans_log(core, "ans: ready");
            return ANS_OK;
        }
        if (r == ANS_OK)
            r = ANS_ERR_STATE;

        /* brought down before it is tried again or given up: RUN cleared, then the reset */
        enum ans_hw reached = core->hw;
        ans_log(core, "ans: start failed (%d), bringing the controller down again", r);
        uint32_t unanswered = core->no_answer;
        ans_teardown(core);
        if (unanswered && core->state != ANS_CRASHED && !core->no_restart) {
            /* a command nobody minds, not answered: the next try goes without it */
            core->skip_steps |= unanswered;
            ans_log(core, "ans: trying again without it");
            continue;
        }
        if (tries < ANS_START_RETRIES && start_retryable(core, r, reached)) {
            tries++;
            ans_log(core, "ans: trying again (%u of %u)", tries, ANS_START_RETRIES);
            continue;
        }
        if (core->state != ANS_CRASHED)
            core->state = ANS_FAILED;
        ans_log(core, "ans: controller %s", state_name(core->state));
        return r;
    }
}

void ans_stop(struct ans_core *core)
{
    switch (core->state) {
        case ANS_OFF:
            return;
        case ANS_STARTING:
        case ANS_STOPPING:
            ans_log(core, "ans: stop while %s, ignored", state_name(core->state));
            return;
        case ANS_READY:
            if (core->nvme.inflight)
                ans_log(core, "ans: stop with commands in flight (%016llx)",
                        (unsigned long long)core->nvme.inflight);
            core->state = ANS_STOPPING;
            break;
        case ANS_FAILED:
            /*
             * The conversation with the coprocessor failed while the controller was up
             * (check_rtkit()), and nothing stopped it: brought down the normal way, the
             * coprocessor put to sleep first, so that it can be started again (R47 E1d).
             * While ANS_FAILED, ans_isr() throws the coprocessor's messages away; while
             * stopping it keeps them for the answer to the sleep request.
             */
            if (core->hw > ANS_HW_MEMORY && !rtkit_crashed(core)) {
                ans_log(core, "ans: bringing the failed controller down");
                core->state = ANS_STOPPING;
            }
            break;
        case ANS_CRASHED:
            break;
    }

    ans_teardown(core);
    ans_log(core, "ans: controller %s", state_name(core->state));
}

/*
 * Stops the controller's DMA now, without the coprocessor's help: CC.EN off, RUN off,
 * then the reset. For when nothing else is left: ScsiStopAdapter at DIRQL when the worker
 * did not bring the controller down (findings/0071 conclusion 26), a crash of the
 * coprocessor. Never waits, allocates or frees, so it may be called at any IRQL with the lock
 * held, also while another call is waiting. Commands in flight never complete; the
 * caller completes them. ans_stop() afterwards gives back the memory. The coprocessor did
 * not go to sleep, so the controller cannot be started again in this boot (R47).
 */
void ans_halt(struct ans_core *core)
{
    if (core->state == ANS_OFF)
        return;

    ans_log(core, "ans: halt while %s", state_name(core->state));
    core->halts++; /* a start or stop that is waiting gives up */
    /*
     * The NVMe registers only once the RTKit handshake is through and the admin queue
     * was set up; before that the coprocessor has not brought them up.
     */
    if (core->hw >= ANS_HW_NVME_EN && !rtkit_crashed(core))
        ans_clear32(core, ANS_RGN_NVME, NVME_CC, NVME_CC_EN);
    if (core->hw >= ANS_HW_CPU_RUN) {
        if (ans_hw_off(core))
            ans_log(core, "ans: reset during halt failed");
        if (!rtkit_crashed(core))
            core->rtkit.phase = RTKIT_OFF;
    }
    if (core->hw > ANS_HW_MEMORY)
        core->hw = ANS_HW_MEMORY;
    core->nvme.inflight = 0;
    if (core->state != ANS_CRASHED)
        core->state = ANS_FAILED;
}

/* ans_takeover() copies the core in 64-bit words. */
typedef char ans_core_size_check[sizeof(struct ans_core) % 8 == 0 ? 1 : -1];

/*
 * The other copy stopped wherever it was and never runs again (findings/0093): nothing of
 * what it was doing is waited for. What it left half done that ans_stop() would trip over is
 * put right here; the rest ans_stop() brings down step by step from where the hardware is.
 */
void ans_takeover(struct ans_core *core, const struct ans_core *from, struct ans_env *env)
{
    /* plain stores: a structure copy could become a memcpy() call, which the core avoids */
    const volatile uint64_t *src = (const volatile uint64_t *)from;
    volatile uint64_t *dst = (volatile uint64_t *)core;
    enum ans_state was;

    for (size_t i = 0; i < sizeof(*core) / 8; i++)
        dst[i] = src[i];
    core->env = env;
    core->reuse_memory = true;
    was = core->state;

    /* the call it was inside will not return: it failed */
    if (core->state == ANS_STARTING || core->state == ANS_STOPPING)
        core->state = ANS_FAILED;
    core->teardown = false;
    core->skip_steps = 0;
    core->no_answer = 0;
    /* an admin command nobody waits for any more: slot 0 may still be the controller's */
    if (core->nvme.admin == ANS_ADMIN_WAITING)
        core->nvme.admin = ANS_ADMIN_LOST;
    else if (core->nvme.admin == ANS_ADMIN_DONE)
        core->nvme.admin = ANS_ADMIN_IDLE;
    /* a completion queue head moved past the end and not yet wrapped (nvme_handle_cq()) */
    for (int q = 0; q < ANS_NVME_QUEUES; q++) {
        if (core->nvme.q[q].cq_head >= NVME_QUEUE_SIZE) {
            core->nvme.q[q].cq_head = 0;
            core->nvme.q[q].cq_phase ^= 1;
        }
    }
    ans_log(core, "ans: taken over while %s (hardware step %u), state now %s", state_name(was),
            (unsigned)core->hw, state_name(core->state));
}

/*
 * When the coprocessor crashed while the controller was up: stops the controller on the
 * spot. When the conversation with it failed (a message lost, one that made no sense):
 * takes no more commands, and leaves the controller as it is for ans_stop() to bring it
 * down the normal way; stopped on the spot, it could not be started again (R47).
 */
static void check_rtkit(struct ans_core *core)
{
    if (core->state == ANS_READY && core->rtkit.phase == RTKIT_FAILED) {
        ans_log(core, "ans: coprocessor protocol failed while running: no more commands "
                      "until the controller is stopped");
        core->state = ANS_FAILED;
    } else if (rtkit_crashed(core) && core->hw > ANS_HW_MEMORY &&
               (core->state == ANS_READY || core->state == ANS_CRASHED)) {
        ans_log(core, "ans: coprocessor crashed, stopping the controller");
        core->state = ANS_CRASHED;
        ans_halt(core);
    }
}

/*
 * Describes a command's memory with PRPs. The first piece may start anywhere 4-byte
 * aligned; every other piece starts on a 4 KiB boundary, and every piece but the last
 * ends on one (findings/0071 conclusion 20). One PRP list page per slot, not chained.
 */
static int nvme_build_prp(struct ans_core *core, uint32_t slot, const struct ans_segment *segs,
                          uint32_t nsegs, uint64_t *bytes, uint64_t *prp1, uint64_t *prp2)
{
    const struct ans_dma *list = &core->nvme.prp;
    size_t list_off = (size_t)slot * NVME_PAGE;
    uint64_t total = 0, second = 0;
    uint32_t pages = 0;

    if (!segs || nsegs == 0) {
        ans_log(core, "nvme: command without memory");
        return ANS_ERR_INVALID;
    }

    for (uint32_t i = 0; i < nsegs; i++) {
        uint64_t addr = segs[i].addr;
        uint64_t end = addr + segs[i].len;

        if (segs[i].len == 0 || end < addr || (i == 0 && (addr & 3)) ||
            (i > 0 && (addr & (NVME_PAGE - 1))) ||
            (i + 1 < nsegs && (end & (NVME_PAGE - 1)))) {
            ans_log(core, "nvme: piece %u for slot %u (%016llx, 0x%x) breaks the PRP rules", i,
                    slot, (unsigned long long)addr, segs[i].len);
            return ANS_ERR_PRP;
        }
        total += segs[i].len;

        for (uint64_t page = addr & ~(uint64_t)(NVME_PAGE - 1); page < end; page += NVME_PAGE) {
            if (pages == 0) {
                *prp1 = addr;
            } else {
                if (pages - 1 >= NVME_PRP_LIST_ENTS) {
                    ans_log(core, "nvme: command in slot %u needs more than one PRP list page",
                            slot);
                    return ANS_ERR_PRP;
                }
                if (pages == 1)
                    second = page;
                ans_dma_write64(core, list, list_off + 8 * (size_t)(pages - 1), page);
            }
            pages++;
        }
    }

    if (pages == 1)
        *prp2 = 0;
    else if (pages == 2)
        *prp2 = second;
    else
        *prp2 = list->dva + list_off;
    *bytes = total;
    return ANS_OK;
}

/* Whether a command with this tag may be sent now. */
static int io_check(struct ans_core *core, uint16_t tag, const char *what)
{
    if (core->state == ANS_CRASHED)
        return ANS_ERR_CRASHED;
    if (core->state != ANS_READY) {
        if (core->env) /* never started: no environment to log to */
            ans_log(core, "nvme: %s refused while %s", what, state_name(core->state));
        return ANS_ERR_STATE;
    }
    if (tag >= core->config.io_depth) {
        ans_log(core, "nvme: %s tag %u out of range", what, tag);
        return ANS_ERR_INVALID;
    }
    if (core->nvme.inflight & BIT(tag)) {
        ans_log(core, "nvme: %s tag %u is in flight already", what, tag);
        return ANS_ERR_BUSY;
    }
    return ANS_OK;
}

static int io_submit(struct ans_core *core, uint16_t tag, const struct ans_nvme_cmd *cmd)
{
    int r;

    core->nvme.inflight |= BIT(tag);
    r = ans_nvme_submit(core, ANS_NVME_IOQ, (uint32_t)tag + 1, cmd);
    if (r)
        core->nvme.inflight &= ~BIT(tag);
    return r;
}

int ans_rw(struct ans_core *core, uint16_t tag, const struct ans_rw *rw)
{
    const struct ans_ns *ns;
    struct ans_nvme_cmd cmd;
    uint64_t bytes = 0;
    int r = io_check(core, tag, rw->write ? "write" : "read");

    if (r)
        return r;
    ns = ans_get_ns(core, rw->nsid);
    /* blocks past the namespace's end go to the controller, which answers 80h (stornvme) */
    if (!ns || !ns->usable || rw->blocks == 0 || rw->blocks > 0x10000 ||
        (uint64_t)rw->blocks * ns->block_size > core->info.max_transfer) {
        ans_log(core, "nvme: %s of %u blocks at %llu of namespace %u refused",
                rw->write ? "write" : "read", rw->blocks, (unsigned long long)rw->lba, rw->nsid);
        return ANS_ERR_INVALID;
    }

    nvme_cmd_zero(&cmd);
    r = nvme_build_prp(core, (uint32_t)tag + 1, rw->segs, rw->nsegs, &bytes, &cmd.prp1, &cmd.prp2);
    if (r)
        return r;
    if (bytes != (uint64_t)rw->blocks * ns->block_size) {
        ans_log(core, "nvme: %u blocks have 0x%llx bytes of memory", rw->blocks,
                (unsigned long long)bytes);
        return ANS_ERR_INVALID;
    }
    cmd.opcode = rw->write ? NVME_CMD_WRITE : NVME_CMD_READ;
    cmd.nsid = rw->nsid;
    cmd.cdw10 = (uint32_t)rw->lba;
    cmd.cdw11 = (uint32_t)(rw->lba >> 32);
    cmd.cdw12 = rw->blocks - 1; /* #blocks, 0-based */
    if (rw->fua)
        cmd.cdw12 |= (uint32_t)NVME_RW_FUA;
    return io_submit(core, tag, &cmd);
}

int ans_read(struct ans_core *core, uint16_t tag, uint64_t lba, uint32_t blocks,
             const struct ans_segment *segs, uint32_t nsegs)
{
    struct ans_rw rw;

    rw.write = false;
    rw.fua = false;
    rw.nsid = 1;
    rw.lba = lba;
    rw.blocks = blocks;
    rw.segs = segs;
    rw.nsegs = nsegs;
    return ans_rw(core, tag, &rw);
}

int ans_flush(struct ans_core *core, uint16_t tag, uint32_t nsid)
{
    struct ans_nvme_cmd cmd;
    int r = io_check(core, tag, "flush");

    if (r)
        return r;
    if (nsid != NVME_NSID_ALL && !ans_get_ns(core, nsid)) {
        ans_log(core, "nvme: flush of namespace %u refused", nsid);
        return ANS_ERR_INVALID;
    }
    nvme_cmd_zero(&cmd);
    cmd.opcode = NVME_CMD_FLUSH;
    cmd.nsid = nsid;
    return io_submit(core, tag, &cmd);
}

/* The ranges go into the tag's own page, the one other commands put their PRP list into. */
int ans_deallocate(struct ans_core *core, uint16_t tag, uint32_t nsid,
                   const struct ans_range *ranges, uint32_t nranges)
{
    const struct ans_dma *page = &core->nvme.prp;
    size_t off = ((size_t)tag + 1) * NVME_PAGE;
    const struct ans_ns *ns;
    struct ans_nvme_cmd cmd;
    int r = io_check(core, tag, "deallocate");

    if (r)
        return r;
    ns = ans_get_ns(core, nsid);
    if (!ns || (nranges && !ranges) || nranges > ANS_MAX_RANGES) {
        ans_log(core, "nvme: deallocate of %u ranges of namespace %u refused", nranges, nsid);
        return ANS_ERR_INVALID;
    }
    /*
     * As stornvme (sub_14000aee0): the page zeroed, then the ranges as given. Ranges past
     * the namespace's end are the controller's to answer; no ranges at all is sent too,
     * with NR FFh: 256 ranges of nothing.
     */
    for (size_t at = 0; at < NVME_PAGE; at += 8)
        ans_dma_write64(core, page, off + at, 0);
    for (uint32_t i = 0; i < nranges; i++) {
        ans_dma_write64(core, page, off + NVME_DSM_RANGE * (size_t)i,
                        (uint64_t)ranges[i].blocks << 32);
        ans_dma_write64(core, page, off + NVME_DSM_RANGE * (size_t)i + 8, ranges[i].lba);
    }
    nvme_cmd_zero(&cmd);
    cmd.opcode = NVME_CMD_DSM;
    cmd.nsid = nsid;
    cmd.prp1 = page->dva + off;
    cmd.cdw10 = (nranges - 1) & 0xffu; /* NR, 0-based */
    cmd.cdw11 = (uint32_t)NVME_DSM_AD;
    return io_submit(core, tag, &cmd);
}

/* The PRPs of a command of the caller's own: whatever memory it has, within the MDTS. */
static int command_prp(struct ans_core *core, uint32_t slot, const struct ans_segment *segs,
                       uint32_t nsegs, struct ans_nvme_cmd *cmd)
{
    uint64_t bytes = 0;
    int r;

    cmd->prp1 = cmd->prp2 = 0;
    if (nsegs == 0)
        return ANS_OK;
    r = nvme_build_prp(core, slot, segs, nsegs, &bytes, &cmd->prp1, &cmd->prp2);
    if (r)
        return r;
    if (core->info.mdts_bytes && bytes > core->info.mdts_bytes) {
        ans_log(core, "nvme: command with 0x%llx bytes, controller takes 0x%x",
                (unsigned long long)bytes, core->info.mdts_bytes);
        return ANS_ERR_INVALID;
    }
    return ANS_OK;
}

int ans_command(struct ans_core *core, uint16_t tag, const struct ans_nvme_cmd *cmd,
                const struct ans_segment *segs, uint32_t nsegs)
{
    struct ans_nvme_cmd c = *cmd;
    int r = io_check(core, tag, "command");

    if (r)
        return r;
    r = command_prp(core, (uint32_t)tag + 1, segs, nsegs, &c);
    if (r)
        return r;
    return io_submit(core, tag, &c);
}

int ans_admin(struct ans_core *core, const struct ans_nvme_cmd *cmd,
              const struct ans_segment *segs, uint32_t nsegs, uint32_t timeout_us,
              struct ans_completion *cqe)
{
    struct ans_nvme_cmd c = *cmd;
    int r;

    if (core->state == ANS_CRASHED)
        return ANS_ERR_CRASHED;
    if (core->state != ANS_READY) {
        if (core->env)
            ans_log(core, "nvme: admin command refused while %s", state_name(core->state));
        return ANS_ERR_STATE;
    }
    /* the PRP list page of slot 0 is the running command's until it has ended */
    if (core->nvme.admin != ANS_ADMIN_IDLE) {
        ans_log(core, "nvme: admin command not sent, %s",
                core->nvme.admin == ANS_ADMIN_LOST ? "an earlier one never completed"
                                                   : "another one is running");
        return core->nvme.admin == ANS_ADMIN_LOST ? ANS_ERR_DEVICE : ANS_ERR_BUSY;
    }
    r = command_prp(core, 0, segs, nsegs, &c);
    if (r)
        return r;
    r = nvme_run_admin(core, &c, timeout_us, "admin", true);
    if (r == ANS_OK) {
        cqe->status = core->nvme.admin_status;
        cqe->result = core->nvme.admin_result;
        cqe->result1 = core->nvme.admin_result1;
        cqe->phase = core->nvme.admin_phase;
    }
    check_rtkit(core);
    return r;
}

void ans_cancel_admin(struct ans_core *core)
{
    core->admin_cancels++;
}

void ans_completion_read(struct ans_core *core, int status, struct ans_completion *cqe)
{
    const struct ans_dma *q = &core->nvme.q[ANS_NVME_IOQ].cqes;
    size_t at = (size_t)core->nvme.cqe * NVME_CQE_SIZE;

    cqe->status = status;
    cqe->result = ans_dma_read32(core, q, at + CQE_RESULT);
    cqe->result1 = ans_dma_read32(core, q, at + CQE_RESULT1);
    cqe->phase = (uint8_t)((ans_dma_read32(core, q, at + CQE_TAG_STATUS) >> 16) & 1);
}

/*
 * For the interrupt handler, or a polling loop: empties the mailbox FIFO (which keeps
 * its line high while it holds anything) and takes the completions off both queues,
 * calling done for each command of the I/O queue. When no one will answer the coprocessor
 * (off, failed, crashed) its messages are thrown away. Never waits.
 */
bool ans_isr(struct ans_core *core, ans_done_fn *done, void *ctx)
{
    bool handled = false;

    if (!core->env)
        return false;

    switch (core->state) {
        case ANS_STARTING:
        case ANS_READY:
        case ANS_STOPPING:
            ans_asc_flush(core);
            if (ans_asc_drain(core))
                handled = true;
            break;
        default:
            if (ans_asc_discard(core))
                handled = true;
            break;
    }

    /* after a crash nothing of the NVMe range is touched: there is nothing to say it still works */
    if (core->state == ANS_CRASHED || rtkit_crashed(core))
        return handled;
    if (core->hw >= ANS_HW_NVME_EN && nvme_handle_cq(core, ANS_NVME_ADMINQ, NULL, NULL))
        handled = true;
    if (core->hw >= ANS_HW_IOCQ && nvme_handle_cq(core, ANS_NVME_IOQ, done, ctx))
        handled = true;
    return handled;
}

bool ans_fatal(struct ans_core *core)
{
    uint32_t csts;

    if (!core->env || core->hw < ANS_HW_NVME_EN || core->state == ANS_CRASHED ||
        rtkit_crashed(core))
        return false;
    csts = ans_read32(core, ANS_RGN_NVME, NVME_CSTS);
    return csts != 0xffffffffu && (csts & NVME_CSTS_CFS) != 0;
}

/*
 * Handles the coprocessor's messages that ans_isr() took in. Only while the core is
 * ready: during ans_start() and ans_stop() the waiting thread handles them itself,
 * because answering may need memory.
 *
 * When the coprocessor crashed, the controller is stopped on the spot, as ans_halt()
 * does: RUN cleared, then the reset; nothing of the NVMe range is touched. Commands in
 * flight are not completed; the caller completes them when it sees ANS_CRASHED. When the
 * conversation failed, the core only takes no more commands (ANS_FAILED, check_rtkit()).
 */
void ans_mbox_service(struct ans_core *core)
{
    if (core->state != ANS_READY)
        return;

    ans_asc_flush(core);
    ans_rtkit_service(core, false);
    ans_asc_flush(core);
    check_rtkit(core);
}

enum ans_state ans_get_state(const struct ans_core *core)
{
    return core->state;
}

const struct ans_info *ans_get_info(const struct ans_core *core)
{
    return &core->info;
}

const struct ans_ns *ans_get_ns(const struct ans_core *core, uint32_t nsid)
{
    if (nsid < 1 || nsid > ANS_MAX_NAMESPACES || core->ns[nsid - 1].blocks == 0)
        return NULL;
    return &core->ns[nsid - 1];
}

const struct ans_stats *ans_get_stats(const struct ans_core *core)
{
    return &core->stats;
}
