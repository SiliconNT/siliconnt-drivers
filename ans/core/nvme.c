/* SPDX-License-Identifier: MIT */
/*
 * Taken from m1n1 v1.9.9 (809541515659) src/nvme.c; see LICENSE.m1n1.
 * Changed for SiliconNT: no device tree and no heap, registers and memory through the
 * environment, many commands in flight completed from an interrupt handler, identify of
 * every namespace, PRP lists, writes, flushes and any other command, the reset in one
 * place, and the interface in ans_core.h. The differences and why are in SiliconNT
 * findings/0072.
 */

#include "ans_internal.h"

/* Timeouts in microseconds, as m1n1 has them. */
#define NVME_TIMEOUT          1000000
#define NVME_ENABLE_TIMEOUT   5000000
#define NVME_SHUTDOWN_TIMEOUT 5000000
#define BOOT_STATUS_TIMEOUT   1000000

/* How long one wait for the coprocessor or the controller lasts. */
#define ANS_WAIT_STEP 50

#define NVME_QUEUE_SIZE 64

#define NVME_CAP 0x00 /* 64 bits: timeouts and capabilities */
#define NVME_VS  0x08

#define NVME_CC            0x14
#define NVME_CC_SHN        GENMASK(15, 14)
#define NVME_CC_SHN_NORMAL 1
#define NVME_CC_EN         BIT(0)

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

#define NVME_ID_CNS_NS   0x00
#define NVME_ID_CNS_CTRL 0x01

#define NVME_CMD_FLUSH 0x00
#define NVME_CMD_WRITE 0x01
#define NVME_CMD_READ  0x02
#define NVME_CMD_DSM   0x09

#define NVME_RW_FUA       BIT(30) /* dword 12 of a read or write */
#define NVME_DSM_AD       BIT(2)  /* dword 11 of a dataset management command: deallocate */
#define NVME_DSM_RANGE    16      /* bytes per range: attributes, blocks, first block (u64) */
#define NVME_NSID_ALL     0xffffffffu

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
 * The environment may give up its lock inside coproc_env_dma_alloc() and _free(), and
 * the interrupt handler may then run: the core's own record changes only before or
 * after, never half way.
 */
bool ans_dma_alloc(struct ans_core *core, size_t size, struct coproc_dma *dma)
{
    struct coproc_dma tmp;

    if (!coproc_env_dma_alloc(core->env, size, &tmp)) {
        ans_log(core, "nvme: cannot allocate 0x%llx bytes of device memory",
                (unsigned long long)size);
        return false;
    }
    *dma = tmp;
    return true;
}

void ans_dma_free(struct ans_core *core, struct coproc_dma *dma)
{
    struct coproc_dma tmp = *dma;

    if (!tmp.va)
        return;
    dma->va = NULL;
    coproc_env_dma_free(core->env, &tmp);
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

/*
 * A buffer the coprocessor asks for: memory of the core's, let through the SART. Asked for
 * only while the coprocessor is being started or stopped (coproc_rtkit_service()'s
 * can_buffer), where the core may allocate.
 */
static enum coproc_rtkit_given ans_rtkit_buffer(void *ctx, struct coproc_rtkit_buffer *buf)
{
    struct ans_core *core = ctx;

    if (!ans_dma_alloc(core, buf->size, &buf->dma))
        return COPROC_RTKIT_REFUSED;
    if (!ans_sart_add(core, buf->dma.dva, buf->size)) {
        ans_log(core, "nvme: sart_add_allowed_region failed (%016llx, 0x%llx)",
                (unsigned long long)buf->dma.dva, (unsigned long long)buf->size);
        ans_dma_free(core, &buf->dma);
        return COPROC_RTKIT_REFUSED;
    }
    buf->iova = buf->dma.dva;
    return COPROC_RTKIT_TELL;
}

/* Returns false when the buffer's SART entry could not be taken back. */
static bool ans_rtkit_unbuffer(void *ctx, struct coproc_rtkit_buffer *buf)
{
    struct ans_core *core = ctx;
    bool removed = ans_sart_remove(core, buf->dma.dva, buf->size);

    if (!removed)
        ans_log(core, "nvme: sart_remove_allowed_region failed (%016llx, 0x%llx)",
                (unsigned long long)buf->dma.dva, (unsigned long long)buf->size);
    ans_dma_free(core, &buf->dma);
    return removed;
}

/* The disk controller's own endpoints say nothing the core needs: recv is NULL. */
static const struct coproc_rtkit_ops ans_rtkit_ops = {ans_rtkit_buffer, ans_rtkit_unbuffer,
                                                      NULL};

/* Returns false when an entry of the SART could not be taken back. */
static bool free_all_memory(struct ans_core *core)
{
    struct ans_nvme *nvme = &core->nvme;
    bool sart_clean = coproc_rtkit_free(&core->rtkit);

    ans_sart_remove_all(core);
    free_queue(core, &nvme->q[ANS_NVME_IOQ]);
    free_queue(core, &nvme->q[ANS_NVME_ADMINQ]);
    ans_dma_free(core, &nvme->prp);
    ans_dma_free(core, &nvme->identify);
    return sart_clean;
}

/* ----------------------------------------------------------------------------- */
/* Submitting commands                                                             */

void ans_nvme_submit(struct ans_core *core, enum ans_nvme_queue queue, uint32_t slot,
                     const struct ans_nvme_cmd *cmd)
{
    struct ans_nvme_queue_mem *q = &core->nvme.q[queue];
    size_t c = (size_t)slot * NVME_CMD_SIZE;
    size_t t = (size_t)slot * NVMMU_TCB_SIZE;
    uint32_t dma_flags;

    /*
     * Dwords 2, 3 and the metadata pointer (0x08-0x17) are never used: they stay zero, as
     * the memory came.
     */
    coproc_dma_write64(&q->cmds, c + CMD_DW0,
                    cmd->opcode | ((uint64_t)cmd->flags << 8) | ((uint64_t)slot << 16) |
                        ((uint64_t)cmd->nsid << 32));
    coproc_dma_write64(&q->cmds, c + CMD_PRP1, cmd->prp1);
    coproc_dma_write64(&q->cmds, c + CMD_PRP2, cmd->prp2);
    coproc_dma_write64(&q->cmds, c + CMD_CDW10, cmd->cdw10 | ((uint64_t)cmd->cdw11 << 32));
    coproc_dma_write64(&q->cmds, c + CMD_CDW10 + 0x08, cmd->cdw12 | ((uint64_t)cmd->cdw13 << 32));
    coproc_dma_write64(&q->cmds, c + CMD_CDW10 + 0x10, cmd->cdw14 | ((uint64_t)cmd->cdw15 << 32));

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
    coproc_dma_write64(&q->tcbs, t + TCB_HEAD,
                    ((uint64_t)dma_flags << 8) | ((uint64_t)slot << 16) |
                        ((uint64_t)(cmd->cdw12 & 0xffff) << 32));
    coproc_dma_write64(&q->tcbs, t + TCB_PRP1, cmd->prp1);
    coproc_dma_write64(&q->tcbs, t + TCB_PRP2, cmd->prp2);

    /* make sure ANS2 can see the command and tcb before triggering it */
    coproc_env_wmb(core->env);

    if (queue == ANS_NVME_ADMINQ)
        ans_write32(core, ANS_RGN_NVME, NVME_DB_LINEAR_ASQ, slot);
    else
        ans_write32(core, ANS_RGN_NVME, NVME_DB_LINEAR_IOSQ, slot);
}

/* ----------------------------------------------------------------------------- */
/* Completions                                                                     */

static void admin_completed(struct ans_core *core, uint32_t entry, uint32_t slot, int status)
{
    struct ans_nvme *nvme = &core->nvme;
    const struct coproc_dma *cqes = &nvme->q[ANS_NVME_ADMINQ].cqes;
    size_t at = (size_t)entry * NVME_CQE_SIZE;

    if (slot != 0 || nvme->admin != ANS_ADMIN_WAITING) {
        core->stray_completions++;
        ans_log(core, "nvme: unexpected admin completion, slot %u status 0x%x", slot, status);
        return;
    }
    nvme->admin_status = status;
    nvme->admin_result = coproc_dma_read32(cqes, at + CQE_RESULT);
    nvme->admin_result1 = coproc_dma_read32(cqes, at + CQE_RESULT1);
    nvme->admin_phase = (uint8_t)((coproc_dma_read32(cqes, at + CQE_TAG_STATUS) >> 16) & 1);
    nvme->admin = ANS_ADMIN_DONE;
}

static void io_completed(struct ans_core *core, uint32_t entry, uint32_t slot, int status,
                         ans_done_fn *done, void *ctx)
{
    struct ans_nvme *nvme = &core->nvme;
    uint32_t tag = slot - 1;

    if (slot == 0 || tag >= core->config.io_depth || !(nvme->inflight & BIT(tag))) {
        core->stray_completions++;
        ans_log(core, "nvme: completion for slot %u, which is not in flight", slot);
        return;
    }
    nvme->inflight &= ~BIT(tag);
    nvme->cqe = entry;
    if (status)
        ans_log(core, "nvme: command in slot %u failed with status 0x%x", slot, status);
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
        coproc_env_rmb(core->env);
        uint32_t entry = q->cq_head;
        uint32_t dw = coproc_dma_read32(&q->cqes, (size_t)entry * NVME_CQE_SIZE + CQE_TAG_STATUS);
        if (((dw >> 16) & 1) != q->cq_phase)
            break;
        /* the rest of the entry (dword 0) only after its phase: Linux's dma_rmb() */
        coproc_env_rmb(core->env);

        uint32_t slot = dw & 0xffff;
        int status = (int)((dw >> 17) & 0x7fff);
        handled = true;

        ans_write32(core, ANS_RGN_NVME, NVMMU_TCB_INVAL, slot);
        if (ans_read32(core, ANS_RGN_NVME, NVMMU_TCB_STAT)) {
            core->nvmmu_inval_failed++;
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
    coproc_rtkit_drain(&core->rtkit);
    coproc_rtkit_service(&core->rtkit, core->state != ANS_READY);
    if (core->hw >= ANS_HW_NVME_EN && !rtkit_crashed(core))
        nvme_handle_cq(core, ANS_NVME_ADMINQ, NULL, NULL);
}

typedef bool ans_cond_fn(struct ans_core *core);

/*
 * Waits until cond() holds, for at most timeout_us as the environment counts time.
 * Gives up at once when the coprocessor crashes, or (an admin command of the caller's)
 * when ans_cancel_admin() ran meanwhile.
 */
static int ans_wait_or_cancel(struct ans_core *core, ans_cond_fn *cond, uint32_t timeout_us,
                              const char *what, bool cancellable)
{
    uint32_t cancels = core->admin_cancels;
    uint32_t left = timeout_us;

    for (;;) {
        ans_pump(core);
        if (rtkit_crashed(core)) {
            ans_log(core, "nvme: coprocessor crashed while waiting for %s", what);
            core->state = ANS_CRASHED;
            return ANS_ERR_CRASHED;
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

        uint32_t spent = coproc_env_wait(core->env, left < ANS_WAIT_STEP ? left : ANS_WAIT_STEP);
        left = spent >= left ? 0 : left - spent;
    }
}

static int ans_wait(struct ans_core *core, ans_cond_fn *cond, uint32_t timeout_us,
                    const char *what)
{
    return ans_wait_or_cancel(core, cond, timeout_us, what, false);
}

/*
 * The core's result for how coproc_rtkit_boot() ended. A crash needs nothing more here:
 * ans_teardown() reads it from the coprocessor layer and leaves the core ANS_CRASHED.
 */
static int rtkit_result(int r)
{
    switch (r) {
        case COPROC_OK:
            return ANS_OK;
        case COPROC_ERR_TIMEOUT:
            return ANS_ERR_TIMEOUT;
        case COPROC_ERR_CRASHED:
            return ANS_ERR_CRASHED;
        default: /* COPROC_ERR_FAILED */
            return ANS_ERR_DEVICE;
    }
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

static int nvme_ctrl_disable(struct ans_core *core)
{
    ans_clear32(core, ANS_RGN_NVME, NVME_CC, NVME_CC_EN);
    return ans_wait(core, csts_not_ready, NVME_TIMEOUT, "CSTS.RDY to clear");
}

static int nvme_ctrl_enable(struct ans_core *core)
{
    ans_mask32(core, ANS_RGN_NVME, NVME_CC, NVME_CC_SHN, NVME_CC_EN);
    return ans_wait(core, csts_ready, NVME_ENABLE_TIMEOUT, "CSTS.RDY to be set");
}

static int nvme_ctrl_shutdown(struct ans_core *core)
{
    ans_mask32(core, ANS_RGN_NVME, NVME_CC, NVME_CC_SHN,
               FIELD_PREP(NVME_CC_SHN, NVME_CC_SHN_NORMAL));
    return ans_wait(core, csts_shutdown_done, NVME_SHUTDOWN_TIMEOUT, "controller shutdown");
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
    nvme->admin = ANS_ADMIN_WAITING;
    ans_nvme_submit(core, ANS_NVME_ADMINQ, 0, cmd);
    r = ans_wait_or_cancel(core, admin_done, timeout_us, what, cancellable);
    nvme->admin = r ? ANS_ADMIN_LOST : ANS_ADMIN_IDLE;
    return r;
}

/* An admin command of ans_start()'s or ans_stop()'s own: an error status is a failure. */
static int nvme_admin(struct ans_core *core, const struct ans_nvme_cmd *cmd, const char *what)
{
    int r = nvme_run_admin(core, cmd, NVME_TIMEOUT, what, false);

    if (r == ANS_OK && core->nvme.admin_status) {
        ans_log(core, "nvme: %s command failed with status 0x%x", what,
                (unsigned)core->nvme.admin_status);
        r = ANS_ERR_DEVICE;
    } else if (r) {
        ans_log(core, "nvme: %s command failed (%d)", what, r);
    }
    return r;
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
        uint8_t c = coproc_dma_read8(&core->nvme.identify, off + i);
        out[i] = (c >= 0x20 && c < 0x7f) ? (char)c : ' ';
    }
    out[len] = '\0';
}

static uint16_t identify16(struct ans_core *core, size_t off)
{
    return (uint16_t)(coproc_dma_read8(&core->nvme.identify, off) |
                      (coproc_dma_read8(&core->nvme.identify, off + 1) << 8));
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
    const struct coproc_dma *page = &core->nvme.identify;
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
    uint8_t mdts = coproc_dma_read8(page, 77);
    /* MDTS is a power of two in units of the minimum page size, 4 KiB here */
    info->mdts_bytes = (mdts == 0 || mdts > 19) ? 0 : (NVME_PAGE << mdts);
    info->version = coproc_dma_read32(page, 80);
    info->rtd3e = coproc_dma_read32(page, 88);
    info->rab = coproc_dma_read8(page, 72);
    info->cntlid = identify16(core, 78);
    info->oacs = identify16(core, 256);
    info->frmw = coproc_dma_read8(page, 260);
    info->lpa = coproc_dma_read8(page, 261);
    info->npss = coproc_dma_read8(page, 263);
    info->fwug = coproc_dma_read8(page, 319);
    info->wctemp = identify16(core, 266);
    info->cctemp = identify16(core, 268);
    info->sanicap = coproc_dma_read32(page, 328);
    info->nn = coproc_dma_read32(page, 516);
    info->oncs = identify16(core, 520);
    info->fna = coproc_dma_read8(page, 524);
    info->vwc = coproc_dma_read8(page, 525);

    /* not the serial number: logs leave the machine (R38) */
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
 * One namespace; offsets as in Linux's struct nvme_id_ns. A namespace without blocks is
 * inactive: its slot in core->ns stays empty.
 */
static int identify_namespace(struct ans_core *core, uint32_t nsid)
{
    const struct coproc_dma *page = &core->nvme.identify;
    struct ans_ns *ns = &core->ns[nsid - 1];
    int r = identify_page(core, NVME_ID_CNS_NS, nsid, "identify namespace");

    if (r)
        return r;
    uint64_t nsze = coproc_dma_read64(page, 0);
    if (nsze == 0) {
        ans_log(core, "nvme: namespace %u: inactive", nsid);
        return ANS_OK;
    }
    /* NLBAF 25, FLBAS 26, LBA formats from 128: metadata bytes, then log2 of the block size */
    uint8_t nlbaf = coproc_dma_read8(page, 25);
    uint8_t format = coproc_dma_read8(page, 26) & 0xf;
    uint32_t lbaf = format <= nlbaf ? coproc_dma_read32(page, 128 + 4 * (size_t)format) : 0;
    uint32_t lbads = (lbaf >> 16) & 0xff;

    ns->nsfeat = coproc_dma_read8(page, 24);
    ns->lbaf = format;
    ns->dps = coproc_dma_read8(page, 29) & 7;
    ns->rescap = coproc_dma_read8(page, 31);
    ns->npwg = identify16(core, 64);
    ns->npwa = identify16(core, 66);
    ns->npdg = identify16(core, 68);
    ns->npda = identify16(core, 70);
    ns->nows = identify16(core, 72);
    ns->nvmsetid = identify16(core, 100);
    ns->endgid = identify16(core, 102);
    for (size_t i = 0; i < sizeof(ns->nguid); i++)
        ns->nguid[i] = coproc_dma_read8(page, 104 + i);
    for (size_t i = 0; i < sizeof(ns->eui64); i++)
        ns->eui64[i] = coproc_dma_read8(page, 120 + i);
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
 * of active ones either (findings/0090). One the controller answers with an error status is
 * left out; the start goes on with any namespaces or none, as stornvme's does.
 */
static int identify_namespaces(struct ans_core *core)
{
    struct ans_info *info = &core->info;

    for (uint32_t nsid = 1; nsid <= info->nn && nsid <= ANS_MAX_NAMESPACES; nsid++) {
        int r = identify_namespace(core, nsid);
        if (r && r != ANS_ERR_DEVICE)
            return r;
    }
    info->blocks = core->ns[0].blocks;
    info->block_size = core->ns[0].block_size;
    return ANS_OK;
}

/* The controller and its namespaces, or what of them this start asks for (enum ans_identify). */
static int nvme_identify(struct ans_core *core)
{
    struct ans_info *info = &core->info;
    int r;

    if (core->config.identify == ANS_IDENTIFY_NONE) {
        ans_log(core, "nvme: what was identified before stays");
        return ANS_OK;
    }
    r = identify_controller(core);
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
    return ANS_OK;
}

/* ----------------------------------------------------------------------------- */
/* Bringing the controller up and down                                             */

/*
 * The reset through the power manager goes in two places, both with the RUN bit clear
 * (R40): here, right after the coprocessor is taken out of RUN, whenever the controller
 * is brought down (ans_stop(), a failed ans_start(), a crash); and in start_steps()
 * before RUN is set.
 */
static int ans_hw_off(struct ans_core *core)
{
    coproc_asc_cpu_stop(&core->rtkit.asc);
    return ans_pmgr_reset(core);
}

/* What an earlier start identified is asked again. */
static void forget_identity(struct ans_core *core)
{
    struct ans_info *info = &core->info;

    info->blocks = 0;
    info->block_size = 0;
    info->mdts_bytes = 0;
    info->max_transfer = 0;
    info->serial[0] = info->model[0] = info->firmware[0] = '\0';
    info->nn = 0;
    info->cap = 0;
    info->rtd3e = 0;
    info->rab = 0;
    for (uint32_t i = 0; i < ANS_MAX_NAMESPACES; i++) {
        core->ns[i].blocks = 0;
        core->ns[i].usable = false;
    }
}

static void reset_state(struct ans_core *core)
{
    struct ans_nvme *nvme = &core->nvme;

    coproc_rtkit_init(&core->rtkit);
    core->sart.protected_mask = 0;
    core->sart.added_mask = 0;
    nvme->inflight = 0;
    nvme->admin = ANS_ADMIN_IDLE;
    nvme->admin_status = 0;
    if (core->config.identify == ANS_IDENTIFY_ALL)
        forget_identity(core);
}

static int start_steps(struct ans_core *core)
{
    struct ans_nvme *nvme = &core->nvme;
    struct ans_nvme_cmd cmd;
    int r;

    core->hw = ANS_HW_MEMORY;
    if (!alloc_queue(core, &nvme->q[ANS_NVME_ADMINQ]) ||
        !alloc_queue(core, &nvme->q[ANS_NVME_IOQ]) ||
        !ans_dma_alloc(core, ((size_t)core->config.io_depth + 1) * NVME_PAGE, &nvme->prp) ||
        !ans_dma_alloc(core, NVME_PAGE, &nvme->identify))
        return ANS_ERR_NOMEM;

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
    r = rtkit_result(coproc_rtkit_boot(&core->rtkit));
    if (r)
        return r;
    core->hw = ANS_HW_RTKIT;

    r = ans_wait(core, boot_status_ok, BOOT_STATUS_TIMEOUT, "ANS boot status");
    if (r) {
        ans_log(core, "nvme: ANS did not boot correctly.");
        return r;
    }

    /* the controller's capabilities, for the owner (stornvme and Linux read them too) */
    core->info.cap = ans_read32(core, ANS_RGN_NVME, NVME_CAP) |
                     ((uint64_t)ans_read32(core, ANS_RGN_NVME, NVME_CAP + 4) << 32);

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
    if (core->config.before_queues) {
        r = core->config.before_queues(core, core->config.ctx);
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
 * core had failed before), ANS_STUCK when the coprocessor was running and did not go to
 * sleep, ANS_CRASHED after a crash.
 */
static void ans_teardown(struct ans_core *core)
{
    struct ans_nvme *nvme = &core->nvme;
    bool clean = core->state != ANS_FAILED;
    bool stuck = false;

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
        if (!rtkit_crashed(core) && nvme_ctrl_shutdown(core))
            clean = false;
        if (!rtkit_crashed(core) && nvme_ctrl_disable(core))
            clean = false;
    }
    /* asked for already: only waited for (a core taken over half way through a stop) */
    if (core->hw >= ANS_HW_RTKIT && !rtkit_crashed(core) && core->rtkit.phase != RTKIT_ASLEEP &&
        coproc_rtkit_sleep(&core->rtkit) != COPROC_OK)
        clean = false;
    if (core->hw >= ANS_HW_CPU_RUN) {
        /* R47: a coprocessor stopped while it runs does not answer again in this boot */
        stuck = core->rtkit.booted && core->rtkit.phase != RTKIT_ASLEEP;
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
        if (!free_all_memory(core))
            clean = false;
    }

    core->hw = ANS_HW_NONE;
    coproc_asc_init(&core->rtkit.asc);

    if (rtkit_crashed(core) || core->state == ANS_CRASHED)
        core->state = ANS_CRASHED;
    else if (stuck)
        core->state = ANS_STUCK;
    else if (!clean)
        core->state = ANS_FAILED;
    else
        core->state = ANS_OFF;
}

const char *ans_state_name(enum ans_state state)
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
        case ANS_STUCK:
            return "stuck";
        case ANS_CRASHED:
            return "crashed";
    }
    return "?";
}

/* ----------------------------------------------------------------------------- */
/* The interface                                                                   */

/*
 * Points the core and its coprocessor layer at env, and the coprocessor layer at this copy's
 * callbacks and core: a crash dump's copy of the caller is another image (ans_takeover()).
 */
static void bind_env(struct ans_core *core, struct coproc_env *env)
{
    core->env = env;
    for (int i = 0; i < ANS_RGN_COUNT; i++)
        core->regs[i] = ans_env_regs(env, (enum ans_region)i);
    coproc_rtkit_bind(&core->rtkit, env, core->regs[ANS_RGN_ASC], &ans_rtkit_ops, core);
}

int ans_probe(struct ans_core *core, struct coproc_env *env)
{
    bind_env(core, env);

    if (coproc_asc_cpu_running(&core->rtkit.asc)) {
        ans_log(core, "ans: coprocessor is running: the previous owner did not stop the "
                      "controller, not taking it over");
        return ANS_ERR_RUNNING;
    }
    uint32_t n = coproc_asc_discard(&core->rtkit.asc);
    if (n)
        ans_log(core, "ans: discarded %u stale mailbox messages", n);
    return ANS_OK;
}

int ans_start(struct ans_core *core, struct coproc_env *env, const struct ans_config *config)
{
    if ((core->state != ANS_OFF && core->state != ANS_FAILED) || core->hw != ANS_HW_NONE) {
        coproc_env_log(env, "ans: start while %s%s", ans_state_name(core->state),
                       core->hw != ANS_HW_NONE ? ", not stopped" : "");
        return ANS_ERR_STATE;
    }
    bind_env(core, env);
    core->config = *config;

    /* a running coprocessor is not taken over (findings/0071) */
    if (coproc_asc_cpu_running(&core->rtkit.asc)) {
        ans_log(core, "ans: coprocessor is running: the previous owner did not stop the "
                      "controller, not taking it over");
        return ANS_ERR_RUNNING;
    }

    reset_state(core);
    /* what the previous owner left in the mailbox would be taken for the answer to HELLO */
    uint32_t stale = coproc_asc_discard(&core->rtkit.asc);
    if (stale)
        ans_log(core, "ans: discarded %u stale mailbox messages", stale);

    core->state = ANS_STARTING;
    int r = start_steps(core);
    if (r == ANS_OK) {
        core->state = ANS_READY;
        ans_log(core, "ans: ready");
        return ANS_OK;
    }

    /* not tried again, as stornvme does not: brought down, RUN cleared, then the reset */
    ans_log(core, "ans: start failed (%d), bringing the controller down again", r);
    ans_teardown(core);
    if (core->state == ANS_OFF)
        core->state = ANS_FAILED;
    ans_log(core, "ans: controller %s", ans_state_name(core->state));
    return r;
}

void ans_stop(struct ans_core *core)
{
    if (core->state == ANS_OFF || core->state == ANS_STUCK)
        return;
    if (core->state == ANS_READY && core->nvme.inflight)
        ans_log(core, "ans: stop with commands in flight (%016llx)",
                (unsigned long long)core->nvme.inflight);
    /*
     * ANS_FAILED with the controller up: the conversation with the coprocessor failed
     * (check_rtkit()), and nothing stopped it. It is brought down the normal way, the
     * coprocessor put to sleep first, so that it can be started again (R47). While
     * ANS_FAILED, ans_isr() throws the coprocessor's messages away; while stopping it keeps
     * them for the answer to the sleep request.
     */
    if (core->state == ANS_READY ||
        (core->state == ANS_FAILED && core->hw > ANS_HW_MEMORY && !rtkit_crashed(core)))
        core->state = ANS_STOPPING;

    ans_teardown(core);
    ans_log(core, "ans: controller %s", ans_state_name(core->state));
}

/* ans_takeover() copies the core in 64-bit words. */
typedef char ans_core_size_check[sizeof(struct ans_core) % 8 == 0 ? 1 : -1];

/*
 * The other copy stopped wherever it was and never runs again (findings/0093): nothing of
 * what it was doing is waited for. What it left half done that ans_stop() would trip over is
 * put right here; the rest ans_stop() brings down step by step from where the hardware is.
 */
void ans_takeover(struct ans_core *core, const struct ans_core *from, struct coproc_env *env)
{
    /* plain stores: a structure copy could become a memcpy() call, which the core avoids */
    const volatile uint64_t *src = (const volatile uint64_t *)from;
    volatile uint64_t *dst = (volatile uint64_t *)core;
    enum ans_state was;

    for (size_t i = 0; i < sizeof(*core) / 8; i++)
        dst[i] = src[i];
    bind_env(core, env);
    was = core->state;

    /* the call it was inside will not return: it failed */
    if (core->state == ANS_STARTING || core->state == ANS_STOPPING)
        core->state = ANS_FAILED;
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
    ans_log(core, "ans: taken over while %s (hardware step %u), state now %s",
            ans_state_name(was), (unsigned)core->hw, ans_state_name(core->state));
}

/*
 * The coprocessor crashed while the controller was up: RUN off, then the reset, at once and
 * without its help; nothing of the NVMe range is touched. Never waits, allocates or frees.
 * Commands in flight never complete; the caller completes them. ans_stop() afterwards
 * gives back the memory.
 */
static void crash_stop(struct ans_core *core)
{
    ans_log(core, "ans: coprocessor crashed, stopping the controller");
    core->state = ANS_CRASHED;
    if (ans_hw_off(core))
        ans_log(core, "ans: reset after the crash failed");
    core->hw = ANS_HW_MEMORY;
    core->nvme.inflight = 0;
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
        crash_stop(core);
    }
}

/*
 * Describes a command's memory with PRPs. The first piece may start anywhere 4-byte
 * aligned; every other piece starts on a 4 KiB boundary, and every piece but the last
 * ends on one (findings/0071). One PRP list page per slot, not chained.
 */
static int nvme_build_prp(struct ans_core *core, uint32_t slot, const struct ans_segment *segs,
                          uint32_t nsegs, uint64_t *bytes, uint64_t *prp1, uint64_t *prp2)
{
    const struct coproc_dma *list = &core->nvme.prp;
    size_t list_off = (size_t)slot * NVME_PAGE;
    uint64_t total = 0, second = 0;
    uint32_t pages = 0;

    for (uint32_t i = 0; i < nsegs; i++) {
        uint64_t addr = segs[i].addr;
        uint64_t end = addr + segs[i].len;

        if (segs[i].len == 0 || (i == 0 && (addr & 3)) || (i > 0 && (addr & (NVME_PAGE - 1))) ||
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
                coproc_dma_write64(list, list_off + 8 * (size_t)(pages - 1), page);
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
        ans_log(core, "nvme: %s refused while %s", what, ans_state_name(core->state));
        return ANS_ERR_STATE;
    }
    if (core->nvme.inflight & BIT(tag)) {
        ans_log(core, "nvme: %s tag %u is in flight already", what, tag);
        return ANS_ERR_BUSY;
    }
    return ANS_OK;
}

static void io_submit(struct ans_core *core, uint16_t tag, const struct ans_nvme_cmd *cmd)
{
    core->nvme.inflight |= BIT(tag);
    ans_nvme_submit(core, ANS_NVME_IOQ, (uint32_t)tag + 1, cmd);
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
    io_submit(core, tag, &cmd);
    return ANS_OK;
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
    io_submit(core, tag, &cmd);
    return ANS_OK;
}

/* The ranges go into the tag's own page, the one other commands put their PRP list into. */
int ans_deallocate(struct ans_core *core, uint16_t tag, uint32_t nsid,
                   const struct ans_range *ranges, uint32_t nranges)
{
    const struct coproc_dma *page = &core->nvme.prp;
    size_t off = ((size_t)tag + 1) * NVME_PAGE;
    struct ans_nvme_cmd cmd;
    int r = io_check(core, tag, "deallocate");

    if (r)
        return r;
    if (!ans_get_ns(core, nsid)) {
        ans_log(core, "nvme: deallocate of namespace %u refused", nsid);
        return ANS_ERR_INVALID;
    }
    /*
     * As stornvme (sub_14000aee0): the page zeroed, then the ranges as given. Ranges past
     * the namespace's end are the controller's to answer; no ranges at all is sent too,
     * with NR FFh: 256 ranges of nothing.
     */
    for (size_t at = 0; at < NVME_PAGE; at += 8)
        coproc_dma_write64(page, off + at, 0);
    for (uint32_t i = 0; i < nranges; i++) {
        coproc_dma_write64(page, off + NVME_DSM_RANGE * (size_t)i, (uint64_t)ranges[i].blocks << 32);
        coproc_dma_write64(page, off + NVME_DSM_RANGE * (size_t)i + 8, ranges[i].lba);
    }
    nvme_cmd_zero(&cmd);
    cmd.opcode = NVME_CMD_DSM;
    cmd.nsid = nsid;
    cmd.prp1 = page->dva + off;
    cmd.cdw10 = (nranges - 1) & 0xffu; /* NR, 0-based */
    cmd.cdw11 = (uint32_t)NVME_DSM_AD;
    io_submit(core, tag, &cmd);
    return ANS_OK;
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
    io_submit(core, tag, &c);
    return ANS_OK;
}

int ans_admin(struct ans_core *core, const struct ans_nvme_cmd *cmd,
              const struct ans_segment *segs, uint32_t nsegs, uint32_t timeout_us,
              struct ans_completion *cqe)
{
    struct ans_nvme_cmd c = *cmd;
    bool ready = core->state == ANS_READY;
    int r;

    if (core->state == ANS_CRASHED)
        return ANS_ERR_CRASHED;
    if (!ready && core->state != ANS_STARTING) {
        ans_log(core, "nvme: admin command refused while %s", ans_state_name(core->state));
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
    /* a start is not cancelled: what cancels a ready core's command waits for the start */
    r = nvme_run_admin(core, &c, timeout_us, "admin", ready);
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
    const struct coproc_dma *q = &core->nvme.q[ANS_NVME_IOQ].cqes;
    size_t at = (size_t)core->nvme.cqe * NVME_CQE_SIZE;

    cqe->status = status;
    cqe->result = coproc_dma_read32(q, at + CQE_RESULT);
    cqe->result1 = coproc_dma_read32(q, at + CQE_RESULT1);
    cqe->phase = (uint8_t)((coproc_dma_read32(q, at + CQE_TAG_STATUS) >> 16) & 1);
}

/*
 * For the interrupt handler, or a polling loop: empties the mailbox FIFO (which keeps
 * its line high while it holds anything) and takes the completions off both queues,
 * calling done for each command of the I/O queue. When no one will answer the coprocessor
 * (off, failed, stuck, crashed) its messages are thrown away. Never waits.
 */
uint32_t ans_isr(struct ans_core *core, ans_done_fn *done, void *ctx)
{
    uint32_t found = ANS_ISR_NOTHING;

    switch (core->state) {
        case ANS_STARTING:
        case ANS_READY:
        case ANS_STOPPING:
            if (coproc_rtkit_drain(&core->rtkit))
                found |= ANS_ISR_MESSAGES;
            break;
        default:
            if (coproc_asc_discard(&core->rtkit.asc))
                found |= ANS_ISR_MESSAGES;
            break;
    }

    /* after a crash nothing of the NVMe range is touched: there is nothing to say it still works */
    if (core->state == ANS_CRASHED || rtkit_crashed(core))
        return found;
    if (core->hw >= ANS_HW_NVME_EN && nvme_handle_cq(core, ANS_NVME_ADMINQ, NULL, NULL))
        found |= ANS_ISR_COMPLETIONS;
    if (core->hw >= ANS_HW_IOCQ && nvme_handle_cq(core, ANS_NVME_IOQ, done, ctx))
        found |= ANS_ISR_COMPLETIONS;
    return found;
}

bool ans_fatal(struct ans_core *core)
{
    if (core->hw < ANS_HW_NVME_EN || core->state == ANS_CRASHED || rtkit_crashed(core))
        return false;
    return (ans_read32(core, ANS_RGN_NVME, NVME_CSTS) & NVME_CSTS_CFS) != 0;
}

/*
 * Handles the coprocessor's messages that ans_isr() took in. Only while the core is
 * ready: during ans_start() and ans_stop() the waiting thread handles them itself,
 * because answering may need memory.
 *
 * When the coprocessor crashed, the controller is stopped on the spot (crash_stop()).
 * Commands in flight are not completed; the caller completes them when it sees
 * ANS_CRASHED. When the conversation failed, the core only takes no more commands
 * (ANS_FAILED, check_rtkit()).
 */
void ans_mbox_service(struct ans_core *core)
{
    if (core->state != ANS_READY)
        return;

    coproc_rtkit_service(&core->rtkit, false);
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

void ans_get_stats(const struct ans_core *core, struct ans_stats *stats)
{
    stats->msgs_ignored = core->rtkit.ignored;
    stats->msgs_refused = core->rtkit.refused;
    stats->msgs_lost = core->rtkit.asc.lost_all;
    stats->nvmmu_inval_failed = core->nvmmu_inval_failed;
    stats->stray_completions = core->stray_completions;
}
