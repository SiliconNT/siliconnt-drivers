/* SPDX-License-Identifier: MIT */
/*
 * ans: Storport miniport for the internal disk controller of Apple silicon Macs (ANS).
 *
 * The device is ACPI\SLNT0001, the ANS0 node the SiliconNT firmware builds from the
 * Apple device tree. The node describes the whole controller; the miniport takes from it,
 * by the names _DSD gives them (dsd.h), the four register ranges the core uses and the two
 * interrupt lines it needs, and "sart-version" and "nvme-secure-bar".
 *
 * What Storport does with a miniport like this one: SiliconNT findings/0071; what
 * Windows's own NVMe driver does, which this one follows: findings/0092; the crash dump:
 * findings/0093. In short:
 *   - Everything that touches the controller is the core (core/, ans_core.h). This file
 *     never touches a register or a queue itself.
 *   - Windows controls the whole disk, as on any computer: each namespace is a LUN
 *     (LUN = namespace number - 1); every command is answered as Windows's own NVMe
 *     driver answers it (scsi.c, protocol.c). Reads, writes, flushes and deallocations go
 *     to the core from HwStartIo with the physical addresses Storport gives; requests
 *     that need admin commands go to a worker at PASSIVE_LEVEL.
 *   - The resource filter, before HwFindAdapter, leaves Storport only the two lines.
 *     HwFindAdapter maps the ranges, reads _DSD, and checks the controller was handed
 *     over stopped (ans_probe()). The controller is started in the passive
 *     initialization routine, after the interrupts are connected, with what stornvme
 *     sends at every start (start_controller()).
 *   - A command that times out: Storport sends a reset (or calls HwResetBus); the worker
 *     brings the controller down the normal way (ans_stop()), completes what was in
 *     flight with SRB_STATUS_BUS_RESET for Windows to send again, brings the controller
 *     up again, and then completes the reset.
 *   - Shutdown brings the controller down in the worker (SRB_FUNCTION_POWER, D3); a
 *     stop or removal in ScsiStopAdapter, which Storport calls at PASSIVE_LEVEL with the
 *     interrupts disconnected. Either way it can be started again.
 *   - Crash dump: diskdump.sys loads this file once more as "dump_ans.sys" and calls it
 *     at the crash, on one processor with interrupts off. That copy takes the core over
 *     from this one (struct ans_handoff, MiniportDumpData), brings the controller down the
 *     normal way and up again in this one's memory, all by polling, and writes.
 *     Hibernation is not supported: loaded for it, the copy refuses the adapter.
 */

#include "adapter.h"
#include <ntddscsi.h> /* SRB_IO_CONTROL, for the check below */
#include "dsd.h"
#include "resfilter.h"

#define STR2(x) #x
#define STR(x) STR2(x)
#ifdef ANS_BUILD_ID
#define BUILD STR(ANS_BUILD_ID)
#else
#define BUILD "(no build id)"
#endif
/*
 * What the crash dump's copy compares to be sure it is the same build as the normal copy
 * (handoff_ok()): the build id and the build time build.ps1 passes, so two builds of one
 * commit differ too: both "_dirty", or both without git. (The WDK compiles with
 * /d1nodatetime: there is no __DATE__ or __TIME__.)
 */
#ifdef ANS_BUILD_TIME
#define HANDOFF_BUILD BUILD " " STR(ANS_BUILD_TIME)
#else
#define HANDOFF_BUILD BUILD " (no build time)"
#endif

/* 'Ansd' in a memory dump. */
#define ANS_POOL_TAG ((ULONG)('A' | ('n' << 8) | ('s' << 16) | ('d' << 24)))

/* _DSD as an ACPI name: the bytes '_', 'D', 'S', 'D'. */
#define ACPI_METHOD_DSD ((ULONG)('_' | ('D' << 8) | ('S' << 16) | ('D' << 24)))
/* ACPI_EVAL_INPUT_BUFFER_SIGNATURE_V1 'BieA' (acpiioct.h): the bytes 'A', 'e', 'i', 'B'. */
#define ACPI_EVAL_INPUT_SIGNATURE ((ULONG)('A' | ('e' << 8) | ('i' << 16) | ('B' << 24)))

/* STORAGE_BUS_TYPE BusTypeNvme (ntddstor.h, which storport.h does not include). */
#define ANS_BUS_TYPE_NVME 0x11

/* SrbFlags bit 0: a request for the adapter, not a LUN (findings/0071). */
#define SRB_FLAGS_ADAPTER_REQUEST_BIT 0x00000001

/* How long Storport holds new requests during a recovery (as stornvme, 0x170f0). */
#define RECOVERY_PAUSE_SECONDS 120

/* How long the worker gives a command of its own when the request names no time. */
#define WORKER_TIMEOUT_US (10u * 1000000u)

/* How long the crash dump's copy waits for each flush before it brings the controller down. */
#define DUMP_FLUSH_US   (10u * 1000000u)
#define DUMP_POLL_US    1000u

/* The admin commands stornvme sends at every start, and how long it waits for each. */
#define START_COMMAND_US        (10u * 1000000u)
#define NVME_ADMIN_IDENTIFY     0x06
#define NVME_ADMIN_SET_FEATURES 0x09
#define NVME_ADMIN_GET_FEATURES 0x0a
#define NVME_ID_CNS_CMD_SET     0x06      /* identify for an I/O command set */
#define NVME_FEAT_ARBITRATION   0x01
#define NVME_FEAT_TEMPERATURE   0x04
#define NVME_FEAT_VWC           0x06
#define NVME_FEAT_QUEUES        0x07
#define NVME_FEAT_COALESCING    0x08
#define NVME_FEAT_SEL_SUPPORTED (3u << 8) /* SEL: the supported capabilities */
#define NVME_FEAT_CAP_SAVEABLE  0x1
#define NVME_ONCS_SAVE_SELECT   0x10      /* Save field and Select field supported */
#define NVME_NSID_ALL           0xffffffffu

/* How many lines of a kind are logged before only the counters go on (log.h). */
#define LOG_CAP_UNKNOWN  64
#define LOG_CAP_IO       64
#define LOG_CAP_EARLY    16
#define LOG_CAP_WORKER   64

/* The layouts resfilter.c and protocol.c write out for themselves. */
C_ASSERT(FIELD_OFFSET(IO_RESOURCE_REQUIREMENTS_LIST, AlternativeLists) == 28);
C_ASSERT(FIELD_OFFSET(IO_RESOURCE_REQUIREMENTS_LIST, List) == ANS_RES_HEADER);
C_ASSERT(FIELD_OFFSET(IO_RESOURCE_LIST, Descriptors) == ANS_RES_LIST_HEADER);
C_ASSERT(sizeof(IO_RESOURCE_DESCRIPTOR) == ANS_RES_DESCRIPTOR);
C_ASSERT(sizeof(SRB_IO_CONTROL) == 0x1c);

sp_DRIVER_INITIALIZE DriverEntry;
HW_FIND_ADAPTER AnsFindAdapter;
HW_INITIALIZE AnsInitialize;
HW_PASSIVE_INITIALIZE_ROUTINE AnsPassiveInitialize;
HW_STARTIO AnsStartIo;
HW_INTERRUPT AnsInterrupt;
HW_MESSAGE_SIGNALED_INTERRUPT_ROUTINE AnsMessageInterrupt;
HW_DPC_ROUTINE AnsDpc;
HW_RESET_BUS AnsResetBus;
HW_ADAPTER_CONTROL AnsAdapterControl;
HW_UNIT_CONTROL AnsUnitControl;
HW_WORKITEM AnsWork;
HW_TIMER AnsTimer;

static long g_logged_unknown, g_logged_io, g_logged_early, g_logged_worker;

/* True the first `cap` times for a counter of logged lines. */
static bool log_quota(long *counter, long cap)
{
    return InterlockedIncrement(counter) <= cap;
}

static void set_phase(PANS_ADAPTER a, enum ans_phase phase)
{
    a->phase = phase;
    ans_log_set(ANS_LC_PHASE, (long)phase);
}

/*
 * Mirrors the core's state and its counters into the log's counter block, and logs a
 * line whenever one of the five counters moved. Under the interrupt lock.
 */
static void copy_stats(PANS_ADAPTER a)
{
    struct ans_stats s;
    static const enum ans_log_counter where[5] = {
        ANS_LC_STATS_MSGS_IGNORED, ANS_LC_STATS_MSGS_REFUSED, ANS_LC_STATS_MSGS_LOST,
        ANS_LC_STATS_NVMMU_INVAL_FAILED, ANS_LC_STATS_STRAY_COMPLETIONS,
    };
    uint32_t now[5];
    bool moved = false;

    ans_get_stats(&a->core, &s);
    now[0] = s.msgs_ignored;
    now[1] = s.msgs_refused;
    now[2] = s.msgs_lost;
    now[3] = s.nvmmu_inval_failed;
    now[4] = s.stray_completions;
    for (int i = 0; i < 5; i++) {
        if ((uint32_t)ans_log_get(where[i]) != now[i]) {
            moved = true;
            ans_log_set(where[i], (long)now[i]);
        }
    }
    ans_log_set(ANS_LC_CORE_STATE, (long)ans_get_state(&a->core));
    if (moved)
        ans_log("stats: msgs_ignored %u msgs_refused %u msgs_lost %u nvmmu_inval_failed %u "
                "stray_completions %u",
                now[0], now[1], now[2], now[3], now[4]);
}

/* The core's count of completions for a tag that was not in flight. */
static uint32_t stray_completions(PANS_ADAPTER a)
{
    struct ans_stats s;

    ans_get_stats(&a->core, &s);
    return s.stray_completions;
}

static void add64(enum ans_log_counter lo, enum ans_log_counter hi, ULONG n)
{
    ULONGLONG total = ((ULONGLONG)(ULONG)ans_log_get(hi) << 32) | (ULONG)ans_log_get(lo);

    total += n;
    ans_log_set(lo, (long)(ULONG)total);
    ans_log_set(hi, (long)(ULONG)(total >> 32));
}

/* --------------------------------------------------------------------------------- */
/* Completing requests                                                                 */

static struct ans_srb_ext *ext_of(PSCSI_REQUEST_BLOCK srb)
{
    return (struct ans_srb_ext *)srb->SrbExtension;
}

static void complete(PANS_ADAPTER a, PSCSI_REQUEST_BLOCK srb, UCHAR status)
{
    srb->SrbStatus = status;
    StorPortNotification(RequestComplete, a, srb);
}

/* Completes a SCSI command as the reply of the SCSI layer says. */
static void finish(PANS_ADAPTER a, PSCSI_REQUEST_BLOCK srb, const struct ans_scsi_reply *r)
{
    UCHAR status = r->srb_status;

    /*
     * As stornvme: the transfer length only when the answer has one (an error leaves it as
     * the request came), the sense whatever SRB_FLAGS_DISABLE_AUTOSENSE says and without
     * changing SenseInfoBufferLength (findings/0092).
     */
    if (r->status != ANS_SCSI_GOOD)
        srb->ScsiStatus = r->status;
    if (r->set_length)
        srb->DataTransferLength = r->length;
    if (r->sense && srb->SenseInfoBuffer && srb->SenseInfoBufferLength) {
        ans_scsi_sense(r, (uint8_t *)srb->SenseInfoBuffer, srb->SenseInfoBufferLength);
        if (!r->plain_success)
            status |= SRB_STATUS_AUTOSENSE_VALID;
    }
    if (r->srb_status != ANS_SRB_SUCCESS && log_quota(&g_logged_unknown, LOG_CAP_UNKNOWN))
        ans_log("scsi: LUN %u opcode 0x%02x answered with SRB status 0x%02x, sense %x/%02x/%02x",
                srb->Lun, r->opcode, r->srb_status, r->sense_key, r->asc, r->ascq);
    complete(a, srb, status);
}

/* No disk behind this request: the controller is down (stornvme answers the same). */
static void no_device(PANS_ADAPTER a, PSCSI_REQUEST_BLOCK srb)
{
    struct ans_scsi_reply r;

    r.opcode = srb->Function == SRB_FUNCTION_EXECUTE_SCSI ? srb->Cdb[0] : 0;
    r.set_length = false;
    r.plain_success = false;
    ans_scsi_fail(&r, ANS_SRB_NO_DEVICE, ANS_SENSE_ILLEGAL_REQUEST, 0x25, 0);
    finish(a, srb, &r);
}

static void busy(PANS_ADAPTER a, PSCSI_REQUEST_BLOCK srb)
{
    ans_log_add(ANS_LC_BUSY, 1);
    complete(a, srb, SRB_STATUS_BUSY); /* Storport sends it again later */
}

/*
 * Completes every command the controller had, after it stopped without finishing them
 * (ans_stop(), a crash): the controller does no more DMA, so the memory can go back.
 * Windows sends them again. Under the interrupt lock.
 */
static void fail_in_flight(PANS_ADAPTER a, const char *why)
{
    ULONG n = 0;

    for (ULONG tag = 0; tag < ANS_IO_DEPTH; tag++) {
        PSCSI_REQUEST_BLOCK srb = a->tags[tag];

        if (!srb)
            continue;
        a->tags[tag] = NULL;
        if (srb == ANS_TAG_WORKER) {
            a->worker_cmd = ANS_WCMD_LOST;
            continue;
        }
        complete(a, srb, SRB_STATUS_BUS_RESET);
        n++;
    }
    if (n) {
        ans_log_add(ANS_LC_IO_ABORTED, (long)n);
        ans_log("io: %u in flight completed with BUS_RESET (%s)", n, why);
    }
}

/*
 * The crash dump's copy recovers nothing: stornvme's HwResetBus does nothing in its crash
 * dump mode either (findings/0092). Once the core says the controller is not ready (the
 * coprocessor crashed, or the conversation with it failed: nothing stornvme has), what is
 * in flight fails, and so does every later request (no_device()); diskdump gives the write
 * up. Left in flight, diskdump would wait for it for ever (findings/0093).
 */
static void dump_lost(PANS_ADAPTER a, const char *why)
{
    ans_log("dump: %s: controller %s, no more writes", why,
            ans_state_name(ans_get_state(&a->core)));
    set_phase(a, ANS_PHASE_STOPPED);
    for (ULONG tag = 0; tag < ANS_IO_DEPTH; tag++) {
        PSCSI_REQUEST_BLOCK srb = a->tags[tag];

        if (srb) {
            a->tags[tag] = NULL;
            complete(a, srb, SRB_STATUS_ERROR);
        }
    }
}

/*
 * After a call into the core: when the controller stopped being ready. Under the lock.
 * A crash stopped it on the spot, so what was in flight is completed now. A failed
 * conversation with the coprocessor left it running, its DMA perhaps still going, so
 * what is in flight stays until the recovery has brought it down. Either way the worker
 * recovers it, as stornvme recovers (findings/0092); meanwhile requests are answered BUSY.
 */
static void after_core(PANS_ADAPTER a, const char *why)
{
    enum ans_state s = ans_get_state(&a->core);

    if (a->phase == ANS_PHASE_UP && s != ANS_READY) {
        if (a->env.dump) {
            dump_lost(a, why);
        } else {
            ans_log("%s: controller went from ready to %s: recovering", why, ans_state_name(s));
            set_phase(a, ANS_PHASE_RECOVERING);
            a->recover = true;
            if (s == ANS_CRASHED)
                fail_in_flight(a, "coprocessor crashed");
        }
    }
    copy_stats(a);
}

/*
 * CSTS.CFS after a command that failed, as stornvme looks at it (0xc4e4): the controller
 * gave up, so it is recovered. In the interrupt handler, under the lock.
 */
static void controller_fatal(PANS_ADAPTER a, const char *why)
{
    if (a->phase != ANS_PHASE_UP || !ans_fatal(&a->core))
        return;
    if (a->env.dump) {
        /*
         * stornvme in its crash dump mode tries an asynchronous reset, which cannot get a
         * work item there, and goes on: the request ended with its error, later ones are
         * sent (findings/0092).
         */
        ans_log("dump: %s: CSTS says the controller failed; nothing is done", why);
        return;
    }
    ans_log("%s: CSTS says the controller failed: recovering", why);
    set_phase(a, ANS_PHASE_RECOVERING);
    a->recover = true;
    a->dpc_wanted = true;
    ans_cancel_admin(&a->core); /* the worker's command would get no answer */
}

/* --------------------------------------------------------------------------------- */
/* The disks                                                                            */

/* The namespaces as LUNs, after a start. Under the interrupt lock. */
static void refresh_luns(PANS_ADAPTER a)
{
    const struct ans_info *info = ans_get_info(&a->core);
    uint32_t n = 0;

    for (uint32_t nsid = 1; nsid <= info->nn && nsid <= ANS_MAX_LUNS; nsid++) {
        const struct ans_ns *ns = ans_get_ns(&a->core, nsid);
        if (ns) {
            a->luns[n++] = (uint8_t)(nsid - 1);
            ans_log("disk: LUN %u is namespace %u, %llu blocks of %u bytes%s", nsid - 1, nsid,
                    (unsigned long long)ns->blocks, ns->block_size,
                    ns->usable ? "" : ", not usable (metadata or protection)");
        }
    }
    a->ctrl.info = info;
    for (uint32_t i = 0; i < sizeof(a->serial); i++)
        a->serial[i] = info->serial[i];
    a->cntlid = info->cntlid;
    a->ctrl.max_transfer = ANS_MAX_TRANSFER_BYTES;
    a->ctrl.state = &a->scsi_state;
    a->scsi_state.unit_started = true; /* stornvme's start leaves the unit started, and its
                                          count of STOPs as it was */
    a->ctrl.nluns = n;
    a->ctrl.luns = a->luns;
    ans_log_set(ANS_LC_NAMESPACES, (long)n);
    ans_log_set(ANS_LC_BLOCKS_LO, (long)(ULONG)info->blocks);
    ans_log_set(ANS_LC_BLOCKS_HI, (long)(ULONG)(info->blocks >> 32));
    ans_log_set(ANS_LC_BLOCK_SIZE, (long)info->block_size);
    ans_log_set(ANS_LC_MDTS_BYTES, (long)info->mdts_bytes);
}

/* --------------------------------------------------------------------------------- */
/* Bringing the controller up, with what stornvme sends at every start                  */

static void admin_cmd(struct ans_nvme_cmd *cmd, uint8_t opcode, uint32_t cdw10, uint32_t cdw11)
{
    RtlZeroMemory(cmd, sizeof(*cmd));
    cmd->opcode = opcode;
    cmd->cdw10 = cdw10;
    cmd->cdw11 = cdw11;
}

/*
 * One of stornvme's start commands, its data (if any) in the bounce buffer. Returns the
 * core's result: anything but ANS_OK means it did not end, and the admin queue is lost.
 * An error status is logged; whether it matters is the caller's to say.
 */
static int start_command(PANS_ADAPTER a, const char *what, const struct ans_nvme_cmd *cmd,
                         bool data, struct ans_completion *cqe)
{
    struct ans_segment seg;
    int r;

    seg.addr = (uint64_t)a->bounce_pa.QuadPart;
    seg.len = 4096;
    r = ans_admin(&a->core, cmd, data ? &seg : NULL, data ? 1 : 0, START_COMMAND_US, cqe);
    if (r)
        ans_log("start: %s not answered (%d)", what, r);
    else if (!ans_nvme_ok(cqe->status))
        ans_log("start: %s: status 0x%x", what, (unsigned)cqe->status);
    return r;
}

/*
 * ans_start() calls this once the controller is identified (ans_config.before_queues):
 * what stornvme sends there (findings/0092). The NVM command set's identify data (CNS 06h)
 * whenever the controller was identified; the number of I/O queues, which must be granted;
 * interrupt coalescing (none) and the arbitration burst, but not in its crash dump mode.
 * The error statuses of all but the number of queues do not matter, as to stornvme.
 */
static int before_queues(struct ans_core *core, void *ctx)
{
    PANS_ADAPTER a = ctx;
    const struct ans_info *info = ans_get_info(core);
    const volatile ULONGLONG *page = (const volatile ULONGLONG *)a->bounce;
    struct ans_nvme_cmd cmd;
    struct ans_completion cqe;
    int r;

    if (a->config.identify != ANS_IDENTIFY_NONE) {
        if (a->config.identify == ANS_IDENTIFY_ALL) {
            a->ctrl.dmrl = 0;
            a->ctrl.dmsl = 0;
        }
        admin_cmd(&cmd, NVME_ADMIN_IDENTIFY, NVME_ID_CNS_CMD_SET, 0);
        cmd.nsid = NVME_NSID_ALL;
        r = start_command(a, "identify command set", &cmd, true, &cqe);
        if (r)
            return r;
        if (ans_nvme_ok(cqe.status)) {
            a->ctrl.dmrl = (uint8_t)(page[0] >> 24);
            a->ctrl.dmsl = page[1];
            ans_log("start: command set limits: DMRL %u, DMSL 0x%llx", a->ctrl.dmrl,
                    (unsigned long long)a->ctrl.dmsl);
        }
    }
    admin_cmd(&cmd, NVME_ADMIN_SET_FEATURES, NVME_FEAT_QUEUES, 0);
    r = start_command(a, "set number of queues", &cmd, false, &cqe);
    if (r)
        return r;
    if (!ans_nvme_ok(cqe.status))
        return ANS_ERR_DEVICE;
    if (a->env.dump)
        return ANS_OK;
    admin_cmd(&cmd, NVME_ADMIN_SET_FEATURES, NVME_FEAT_COALESCING, 0);
    r = start_command(a, "set interrupt coalescing", &cmd, false, &cqe);
    if (r)
        return r;
    admin_cmd(&cmd, NVME_ADMIN_SET_FEATURES, NVME_FEAT_ARBITRATION, info->rab < 7 ? info->rab : 7);
    return start_command(a, "set arbitration", &cmd, false, &cqe);
}

/*
 * What stornvme sends once the I/O queues are made (findings/0092): whether the write cache
 * setting can be saved (only with a volatile write cache, a version above 1.0 and ONCS
 * saying Get Features takes a Select field); the over temperature threshold, but not in its
 * crash dump mode; the write cache setting a MODE SELECT made, again, when the controller
 * cannot save it. Their error statuses do not matter. Not sent: log pages C0h, C1h,
 * feature D0h and the asynchronous event configuration.
 */
static int after_queues(PANS_ADAPTER a)
{
    const struct ans_info *info = ans_get_info(&a->core);
    uint32_t major = info->vs >> 16;
    uint32_t minor = (info->vs >> 8) & 0xff;
    struct ans_nvme_cmd cmd;
    struct ans_completion cqe;
    int r;

    a->ctrl.wc_saveable = false;
    a->ctrl.temp_threshold = 0xffff;
    if ((info->vwc & 1) && !(major <= 1 && minor == 0) && (info->oncs & NVME_ONCS_SAVE_SELECT)) {
        admin_cmd(&cmd, NVME_ADMIN_GET_FEATURES, NVME_FEAT_VWC | NVME_FEAT_SEL_SUPPORTED, 0);
        r = start_command(a, "write cache capabilities", &cmd, false, &cqe);
        if (r)
            return r;
        a->ctrl.wc_saveable = ans_nvme_ok(cqe.status) && (cqe.result & NVME_FEAT_CAP_SAVEABLE);
    }
    ans_log("start: write cache setting %s be saved", a->ctrl.wc_saveable ? "can" : "cannot");
    if (!a->env.dump) {
        admin_cmd(&cmd, NVME_ADMIN_GET_FEATURES, NVME_FEAT_TEMPERATURE, 0);
        r = start_command(a, "get temperature threshold", &cmd, false, &cqe);
        if (r)
            return r;
        if (ans_nvme_ok(cqe.status))
            a->ctrl.temp_threshold = (uint16_t)cqe.result;
    }
    if (a->scsi_state.write_cache != ANS_WC_LEAVE && (info->vwc & 1) && !a->ctrl.wc_saveable) {
        admin_cmd(&cmd, NVME_ADMIN_SET_FEATURES, NVME_FEAT_VWC,
                  a->scsi_state.write_cache == ANS_WC_ON ? 1 : 0);
        return start_command(a, "set the write cache again", &cmd, false, &cqe);
    }
    return ANS_OK;
}

/*
 * Brings the controller up and sends what stornvme sends after its start; when that is not
 * answered, brings it down again. Under the interrupt lock (passive callers), or in the
 * crash dump's copy.
 */
static int start_controller(PANS_ADAPTER a, enum ans_identify identify)
{
    int r;

    a->config.identify = identify;
    r = ans_start(&a->core, &a->env, &a->config);
    if (r == ANS_OK) {
        r = after_queues(a);
        if (r) {
            ans_log("start: bringing the controller down again");
            ans_stop(&a->core);
        }
    }
    ans_log_set(ANS_LC_START_RESULT, r);
    return r;
}

/* --------------------------------------------------------------------------------- */
/* The worker                                                                           */

/* Queues the worker. At or below DISPATCH_LEVEL, not under the interrupt lock. */
static void queue_worker(PANS_ADAPTER a);

/* Makes the worker's admin command give up; a start's commands go on. Under the lock. */
static void cancel_worker_command(PANS_ADAPTER a)
{
    if (a->phase == ANS_PHASE_UP)
        ans_cancel_admin(&a->core);
}

static BOOLEAN sync_enqueue(PVOID dev, PVOID context)
{
    PANS_ADAPTER a = dev;
    PSCSI_REQUEST_BLOCK srb = context;
    struct ans_srb_ext *e = ext_of(srb);
    /* during a stop or removal nothing queues the worker: ScsiStopAdapter takes what waits */
    bool need = !a->worker_queued && a->phase != ANS_PHASE_PNP_STOPPING;

    e->next = NULL;
    if (e->job == ANS_JOB_RESET) {
        e->next = a->resets;
        a->resets = srb;
        a->recover = true;
        cancel_worker_command(a); /* the recovery comes next */
    } else {
        if (a->queue_tail)
            ext_of(a->queue_tail)->next = srb;
        else
            a->queue_head = srb;
        a->queue_tail = srb;
    }
    if (need)
        a->worker_queued = true;
    return need ? TRUE : FALSE;
}

/* Hands a request to the worker. At or below DISPATCH_LEVEL, not under the lock. */
static void to_worker(PANS_ADAPTER a, PSCSI_REQUEST_BLOCK srb, enum ans_job job)
{
    ext_of(srb)->job = job;
    if (StorPortSynchronizeAccess(a, sync_enqueue, srb))
        queue_worker(a);
}

static BOOLEAN sync_recover_wanted(PVOID dev, PVOID context)
{
    PANS_ADAPTER a = dev;
    bool need = !a->worker_queued && a->phase != ANS_PHASE_PNP_STOPPING;

    UNREFERENCED_PARAMETER(context);
    a->recover = true;
    if (need)
        a->worker_queued = true;
    cancel_worker_command(a);
    return need ? TRUE : FALSE;
}

/* A recovery after_core() or controller_fatal() asked for: the worker unless it runs. */
static BOOLEAN sync_kick(PVOID dev, PVOID context)
{
    PANS_ADAPTER a = dev;
    bool need = a->recover && !a->worker_queued && a->phase != ANS_PHASE_PNP_STOPPING;

    UNREFERENCED_PARAMETER(context);
    if (need)
        a->worker_queued = true;
    return need ? TRUE : FALSE;
}

/* Not under the lock; looks first without it, then again with it. */
static void kick_worker(PANS_ADAPTER a)
{
    if (a->recover && !a->worker_queued && StorPortSynchronizeAccess(a, sync_kick, NULL))
        queue_worker(a);
}

/*
 * Everything waiting for the worker fails: it can no longer be queued (removal). During a
 * stop or removal the resets wait for ScsiStopAdapter, which completes them after what
 * was in flight. The SRB_FUNCTION_PNP request waiting for the worker is handed out, to
 * be completed outside the lock (context).
 */
static BOOLEAN sync_fail_queue(PVOID dev, PVOID context)
{
    PANS_ADAPTER a = dev;
    PSCSI_REQUEST_BLOCK *pnp = context;

    while (a->queue_head) {
        PSCSI_REQUEST_BLOCK srb = a->queue_head;
        a->queue_head = ext_of(srb)->next;
        complete(a, srb, SRB_STATUS_ERROR);
    }
    a->queue_tail = NULL;
    while (a->resets && a->phase != ANS_PHASE_PNP_STOPPING) {
        PSCSI_REQUEST_BLOCK srb = a->resets;
        a->resets = ext_of(srb)->next;
        complete(a, srb, SRB_STATUS_ERROR);
    }
    a->recover = false;
    if (a->phase == ANS_PHASE_RECOVERING) /* no recovery will come: not BUSY any more */
        set_phase(a, ANS_PHASE_STOPPED);
    a->worker_queued = false;
    *pnp = a->pnp_srb;
    a->pnp_srb = NULL;
    return TRUE;
}

static void queue_worker(PANS_ADAPTER a)
{
    ULONG status = StorPortQueueWorkItem(a, AnsWork, a->worker, NULL);

    if (status == STOR_STATUS_SUCCESS)
        return;
    if (status == STOR_STATUS_BUSY) {
        /* the worker is returning from its last round: queue it again a moment later */
        StorPortNotification(RequestTimerCall, a, AnsTimer, 1000);
        return;
    }
    {
        PSCSI_REQUEST_BLOCK pnp = NULL;

        ans_log("worker: cannot be queued (0x%x): what waits for it fails", status);
        StorPortSynchronizeAccess(a, sync_fail_queue, &pnp);
        StorPortResume(a); /* what AnsResetBus() paused */
        if (pnp)
            complete(a, pnp, SRB_STATUS_SUCCESS);
    }
}

VOID AnsTimer(PVOID dev)
{
    queue_worker((PANS_ADAPTER)dev);
}

/* What the worker does next. */
enum job_kind {
    JOB_RECOVER, /* recover the controller */
    JOB_REQUEST, /* srb */
    JOB_IDLE,    /* nothing more; srb: an SRB_FUNCTION_PNP request to complete, or NULL */
    JOB_DROPPED, /* as JOB_IDLE, and a recovery that was asked for will not come (a stop or
                    removal): what AnsResetBus() paused is resumed */
};

struct job {
    enum job_kind kind;
    PSCSI_REQUEST_BLOCK srb;
};

static BOOLEAN sync_take_job(PVOID dev, PVOID context)
{
    PANS_ADAPTER a = dev;
    struct job *j = context;

    j->srb = NULL;
    if (a->phase == ANS_PHASE_PNP_STOPPING) {
        /*
         * A stop or removal: nothing more is started. What waits is given back for Windows
         * to send again; resets wait for ScsiStopAdapter (stop_for_pnp()).
         */
        while (a->queue_head) {
            PSCSI_REQUEST_BLOCK srb = a->queue_head;
            a->queue_head = ext_of(srb)->next;
            complete(a, srb, SRB_STATUS_BUS_RESET);
        }
        a->queue_tail = NULL;
        j->kind = a->recover ? JOB_DROPPED : JOB_IDLE;
        a->recover = false;
        a->worker_queued = false;
        j->srb = a->pnp_srb;
        a->pnp_srb = NULL;
        return TRUE;
    }
    if (a->recover) {
        j->kind = JOB_RECOVER;
        return TRUE;
    }
    if (a->queue_head) {
        j->kind = JOB_REQUEST;
        j->srb = a->queue_head;
        a->queue_head = ext_of(j->srb)->next;
        if (!a->queue_head)
            a->queue_tail = NULL;
        return TRUE;
    }
    j->kind = JOB_IDLE;
    a->worker_queued = false;
    return TRUE;
}

/* The time a request gives its commands, a second short of Storport's own timeout. */
static uint32_t timeout_us(PSCSI_REQUEST_BLOCK srb)
{
    ULONG s = srb->TimeOutValue;

    if (s == 0)
        return WORKER_TIMEOUT_US;
    if (s > 4000) /* what fits into 32 bits of microseconds */
        s = 4000;
    return (s > 1 ? s - 1 : 1) * 1000000u;
}

/*
 * Whether the worker may send a command of its own: not once the controller is about to be
 * brought down, for a recovery or a stop or removal, which nobody could then cancel. Under
 * the interrupt lock.
 */
static bool worker_may_send(PANS_ADAPTER a)
{
    return a->phase == ANS_PHASE_UP && !a->recover;
}

static void copy_bytes(PUCHAR to, const UCHAR *from, ULONG n)
{
    for (ULONG i = 0; i < n; i++)
        to[i] = from[i];
}

/* The worker's own command on the I/O queue: takes a tag. Under the interrupt lock. */
struct io_cmd {
    const struct ans_nvme_cmd *cmd;
    struct ans_segment seg;
    uint32_t nsegs;
    int result;
};

static BOOLEAN sync_submit_worker(PVOID dev, PVOID context)
{
    PANS_ADAPTER a = dev;
    struct io_cmd *c = context;
    ULONG tag;

    c->result = ANS_ERR_BUSY;
    if (!worker_may_send(a)) {
        c->result = ANS_ERR_STATE;
        return TRUE;
    }
    for (tag = 0; tag < ANS_IO_DEPTH; tag++)
        if (!a->tags[tag])
            break;
    if (tag == ANS_IO_DEPTH)
        return TRUE;
    c->result = ans_command(&a->core, (uint16_t)tag, c->cmd, c->nsegs ? &c->seg : NULL,
                            c->nsegs);
    if (c->result == ANS_OK) {
        a->tags[tag] = ANS_TAG_WORKER;
        a->worker_cmd = ANS_WCMD_SENT;
    }
    return TRUE;
}

/* Whether the worker's command is no longer with the controller; then *cqe how it ended. */
struct worker_end {
    enum ans_worker_cmd cmd;
    struct ans_completion cqe;
};

static BOOLEAN sync_worker_done(PVOID dev, PVOID context)
{
    PANS_ADAPTER a = dev;
    struct worker_end *end = context;

    if (a->worker_cmd == ANS_WCMD_SENT)
        return FALSE;
    end->cmd = a->worker_cmd;
    end->cqe = a->worker_cqe;
    a->worker_cmd = ANS_WCMD_NONE;
    return TRUE;
}

/* Waits on the DPC's event for at most usec. PASSIVE_LEVEL, not under the lock. */
static void worker_sleep(PANS_ADAPTER a, uint32_t usec)
{
    LARGE_INTEGER t;

    t.QuadPart = -10 * (LONGLONG)usec;
    StorPortWaitForSingleObject(a, &a->env.wake, FALSE, &t);
}

static ULONGLONG now_ticks(PANS_ADAPTER a)
{
    LARGE_INTEGER t;

    t.QuadPart = 0;
    StorPortQueryPerformanceCounter(a, NULL, &t);
    return (ULONGLONG)t.QuadPart;
}

/* usec in ticks of the performance counter; times are compared as tick differences. */
static ULONGLONG us_to_ticks(PANS_ADAPTER a, uint32_t usec)
{
    return (ULONGLONG)usec * (ULONGLONG)a->env.freq.QuadPart / 1000000ull;
}

/*
 * Gives up early when a recovery is wanted or a stop or removal came: the controller is
 * brought down next anyway.
 */
static bool run_io(PANS_ADAPTER a, struct io_cmd *c, uint32_t usec, struct ans_completion *cqe)
{
    ULONGLONG t0 = now_ticks(a), limit = us_to_ticks(a, usec);
    struct worker_end end;

    for (;;) { /* a tag: Storport's requests may hold them all for a moment */
        StorPortSynchronizeAccess(a, sync_submit_worker, c);
        if (c->result != ANS_ERR_BUSY)
            break;
        if (now_ticks(a) - t0 > limit || a->recover || a->phase == ANS_PHASE_PNP_STOPPING)
            return false;
        worker_sleep(a, 1000);
    }
    if (c->result != ANS_OK)
        return false;
    for (;;) {
        if (StorPortSynchronizeAccess(a, sync_worker_done, &end)) {
            *cqe = end.cqe;
            return end.cmd == ANS_WCMD_DONE;
        }
        if (now_ticks(a) - t0 > limit || a->recover || a->phase == ANS_PHASE_PNP_STOPPING)
            return false; /* still with the controller: the recovery or the stop takes it back */
        worker_sleep(a, 10000);
    }
}

/*
 * Runs one command of the worker's, its data in the bounce buffer: copied there first
 * when it goes to the controller. Returns whether it ended (cqe). A command that did not
 * end leaves the controller to be recovered.
 */
static bool run_command(PANS_ADAPTER a, const struct ans_scsi_admin *ad, bool io_queue,
                        PUCHAR buf, ULONG len, uint32_t usec, struct ans_completion *cqe)
{
    struct ans_segment seg;
    int r;

    ans_log_add(ANS_LC_WORKER_COMMANDS, 1);
    /*
     * What the request has. A WRITE BUFFER longer than its request goes out as stornvme
     * sends it: the controller takes the rest from what the bounce buffer holds, as
     * stornvme's takes it from wherever its PRPs point (findings/0092).
     */
    if (ad->bytes && ad->to_device && ad->buf_offset < len)
        copy_bytes(a->bounce, buf + ad->buf_offset,
                   ad->bytes < len - ad->buf_offset ? ad->bytes : len - ad->buf_offset);
    seg.addr = (uint64_t)a->bounce_pa.QuadPart;
    /*
     * A command whose opcode says it moves data gets at least one page, as stornvme always
     * gives one: data the request did not count lands there, not at address 0.
     */
    seg.len = ad->bytes ? ad->bytes : ((ad->cmd.opcode & 3) ? 4096u : 0u);

    if (io_queue) {
        struct io_cmd c;
        c.cmd = &ad->cmd;
        c.seg = seg;
        c.nsegs = seg.len ? 1 : 0;
        if (run_io(a, &c, usec, cqe))
            return true;
        ans_log_add(ANS_LC_WORKER_FAILED, 1);
        if (c.result == ANS_OK) {
            ans_log("worker: I/O command 0x%02x did not end (limit %u ms): recovering",
                    ad->cmd.opcode, usec / 1000);
            StorPortSynchronizeAccess(a, sync_recover_wanted, NULL);
        }
        return false;
    }

    ans_env_enter(&a->env);
    if (!worker_may_send(a)) {
        ans_env_leave(&a->env);
        ans_log_add(ANS_LC_WORKER_FAILED, 1);
        return false;
    }
    r = ans_admin(&a->core, &ad->cmd, seg.len ? &seg : NULL, seg.len ? 1 : 0, usec, cqe);
    after_core(a, "worker");
    if (r == ANS_OK && !ans_nvme_ok(cqe->status))
        controller_fatal(a, "worker");
    ans_env_leave(&a->env);
    if (r == ANS_OK)
        return true;
    ans_log_add(ANS_LC_WORKER_FAILED, 1);
    if (log_quota(&g_logged_worker, LOG_CAP_WORKER))
        ans_log("worker: admin command 0x%02x: %d", ad->cmd.opcode, r);
    if (r == ANS_ERR_TIMEOUT) /* the admin queue is not usable until a new start */
        StorPortSynchronizeAccess(a, sync_recover_wanted, NULL);
    return false;
}

/* Brings the controller down the normal way and up again. PASSIVE_LEVEL, the worker. */
static bool recover_controller(PANS_ADAPTER a, const char *why, enum ans_identify identify);

/* A SCSI command that needs admin commands (scsi.c). */
static void work_scsi(PANS_ADAPTER a, PSCSI_REQUEST_BLOCK srb)
{
    struct ans_scsi_reply *r = &ext_of(srb)->scsi;
    uint32_t nsid = (uint32_t)srb->Lun + 1;
    const struct ans_ns *ns = ans_get_ns(&a->core, nsid);
    PUCHAR buf = srb->DataBuffer;
    ULONG len = srb->DataTransferLength;

    while (r->action == ANS_SCSI_ADMIN) {
        struct ans_completion cqe;
        bool ok = run_command(a, &r->admin, false, buf, len, timeout_us(srb), &cqe);
        ans_scsi_admin_done(&a->ctrl, ns, nsid, srb->Cdb, srb->CdbLength, buf, len,
                            ok ? &cqe : NULL, a->bounce, r);
    }
    if (r->reset_controller &&
        !recover_controller(a, "a new firmware takes effect", ANS_IDENTIFY_CONTROLLER))
        ans_scsi_plain_fail(r, SRB_STATUS_ERROR);
    finish(a, srb, r);
}

/* SRB_FUNCTION_IO_CONTROL and _PROTOCOL_COMMAND (protocol.c). */
static void work_protocol(PANS_ADAPTER a, PSCSI_REQUEST_BLOCK srb)
{
    struct ans_proto_reply *r = &ext_of(srb)->proto;
    uint32_t nsid = (uint32_t)srb->Lun + 1;
    const struct ans_ns *ns = ans_get_ns(&a->core, nsid);
    bool adapter = (srb->SrbFlags & SRB_FLAGS_ADAPTER_REQUEST_BIT) != 0;
    PUCHAR buf = srb->DataBuffer;
    ULONG len = srb->DataTransferLength;

    while (!r->complete) {
        struct ans_completion cqe;
        bool ok = run_command(a, &r->cmd, r->io_queue, buf, len, timeout_us(srb), &cqe);
        ans_proto_done(&a->ctrl, ns, nsid, adapter, buf, len, ok ? &cqe : NULL, a->bounce, r);
    }
    if (r->reset_controller &&
        !recover_controller(a, "a new firmware takes effect", ANS_IDENTIFY_CONTROLLER))
        ans_proto_reset_failed(buf, len);
    complete(a, srb, r->srb_status);
}

/* SRB_FUNCTION_POWER, D3 (shutdown, restart, hibernation): bring the controller down. */
static void work_power(PANS_ADAPTER a, PSCSI_REQUEST_BLOCK srb)
{
    enum ans_state s;

    ans_env_enter(&a->env);
    set_phase(a, ANS_PHASE_POWERED_DOWN); /* no recovery starts it again */
    ans_log("stop: bringing the controller down, it was %s",
            ans_state_name(ans_get_state(&a->core)));
    ans_stop(&a->core);
    fail_in_flight(a, "stop");
    copy_stats(a);
    s = ans_get_state(&a->core);
    ans_env_leave(&a->env);
    ans_log("stop: controller %s", ans_state_name(s));
    complete(a, srb, SRB_STATUS_SUCCESS);
}

/*
 * The controller could not be brought up: what stornvme tells Storport then (0x12b9c,
 * 0x17474, 0x38864, 0x38904), which makes a hardware error record of it: a fatal one
 * (bugcheck 124h) while the adapter has the boot volume or a page file. Not under the
 * interrupt lock.
 */
static void mark_failed(PANS_ADAPTER a, USHORT code, PWSTR what)
{
    ULONG critical[2];

    critical[0] = (ULONG)a->phase;
    critical[1] = (ULONG)ans_get_state(&a->core);
    StorPortMarkDeviceFailedEx(a, NULL, 0, code, what, 0, NULL, sizeof(critical),
                               (PUCHAR)critical);
}

/*
 * Returns whether the controller is up again. What was identified when the device started
 * stays, as in stornvme's resets; only a new firmware has the controller identified again
 * (0x140004cdc). An adapter powered down or being stopped is only brought down.
 */
static bool recover_controller(PANS_ADAPTER a, const char *why, enum ans_identify identify)
{
    PSCSI_REQUEST_BLOCK resets;
    bool restart, failed, up = false;
    int r = ANS_OK;

    ans_log("recover: %s", why);
    ans_log_add(ANS_LC_RECOVERIES, 1);
    /* new requests wait in Storport meanwhile; resets still come */
    StorPortPause(a, RECOVERY_PAUSE_SECONDS);

    ans_env_enter(&a->env);
    restart = a->phase != ANS_PHASE_POWERED_DOWN && a->phase != ANS_PHASE_PNP_STOPPING;
    if (restart)
        set_phase(a, ANS_PHASE_RECOVERING);
    ans_log("recover: bringing the controller down, it was %s",
            ans_state_name(ans_get_state(&a->core)));
    ans_stop(&a->core);
    /* the controller does no more DMA: Windows sends these again */
    fail_in_flight(a, "recovery");
    /* a stop or removal may have come while the controller was brought down */
    if (restart && a->phase == ANS_PHASE_RECOVERING) {
        r = start_controller(a, identify);
        up = r == ANS_OK;
    }
    if (up && a->phase == ANS_PHASE_RECOVERING) {
        refresh_luns(a);
        set_phase(a, ANS_PHASE_UP);
    } else if (a->phase == ANS_PHASE_RECOVERING) {
        set_phase(a, ANS_PHASE_STOPPED);
    }
    /* a stop, removal or D3 that cut the start short is no failure of the device */
    failed = r != ANS_OK && a->phase != ANS_PHASE_PNP_STOPPING &&
             a->phase != ANS_PHASE_POWERED_DOWN;
    resets = a->resets;
    a->resets = NULL;
    a->recover = false;
    copy_stats(a);
    ans_env_leave(&a->env);

    /* the old requests are completed: now the resets that waited for this */
    while (resets) {
        PSCSI_REQUEST_BLOCK srb = resets;
        resets = ext_of(srb)->next;
        complete(a, srb, up ? SRB_STATUS_SUCCESS : SRB_STATUS_ERROR);
    }
    StorPortResume(a);
    ans_log("recover: %s", up ? "the controller is up again" : "the controller is down");
    if (failed) {
        ans_log_add(ANS_LC_RECOVERIES_FAILED, 1);
        mark_failed(a, (USHORT)-r, L"Controller reset failed");
    }
    return up;
}

/*
 * The worker, PASSIVE_LEVEL: one request at a time, recoveries first. A worker cannot be
 * queued again while its routine runs (Storport answers STOR_STATUS_BUSY): it takes jobs
 * until there are none, and queue_worker() tries again by timer if it came too early.
 */
VOID AnsWork(PVOID dev, PVOID context, PVOID worker)
{
    PANS_ADAPTER a = dev;

    UNREFERENCED_PARAMETER(context);
    UNREFERENCED_PARAMETER(worker);
    for (;;) {
        struct job j;

        StorPortSynchronizeAccess(a, sync_take_job, &j);
        if (j.kind == JOB_RECOVER) {
            recover_controller(a, "asked for (a reset, a timeout, a controller error)",
                               ANS_IDENTIFY_NONE);
            continue;
        }
        if (j.kind == JOB_REQUEST) {
            switch (ext_of(j.srb)->job) {
                case ANS_JOB_SCSI:
                    work_scsi(a, j.srb);
                    break;
                case ANS_JOB_PROTOCOL:
                    work_protocol(a, j.srb);
                    break;
                default: /* ANS_JOB_POWER: resets wait in a->resets, not in the queue */
                    work_power(a, j.srb);
                    break;
            }
            continue;
        }
        if (j.kind == JOB_DROPPED) /* AnsResetBus() may have paused the adapter for it */
            StorPortResume(a);
        if (j.srb) /* last: Storport goes on with the stop or removal after this */
            complete(a, j.srb, SRB_STATUS_SUCCESS);
        return;
    }
}

/* --------------------------------------------------------------------------------- */
/* Commands of the I/O queue                                                            */

/* Called by ans_isr() for each command of the I/O queue that ended; interrupt lock held. */
static void io_done(void *ctx, uint16_t tag, int status)
{
    PANS_ADAPTER a = ctx;
    PSCSI_REQUEST_BLOCK srb = a->tags[tag];
    uint8_t op;

    a->tags[tag] = NULL;
    if (srb == ANS_TAG_WORKER) {
        ans_completion_read(&a->core, status, &a->worker_cqe);
        a->worker_cmd = ANS_WCMD_DONE;
        a->dpc_wanted = true;
        if (!ans_nvme_ok(status))
            controller_fatal(a, "worker");
        return;
    }
    op = srb->Cdb[0];
    if (ans_nvme_ok(status)) {
        if (op == 0x28 || op == 0x88) {
            ans_log_add(ANS_LC_READS_OK, 1);
            add64(ANS_LC_BYTES_READ_LO, ANS_LC_BYTES_READ_HI, srb->DataTransferLength);
        } else if (op == 0x2a || op == 0x8a) {
            ans_log_add(ANS_LC_WRITES_OK, 1);
            add64(ANS_LC_BYTES_WRITTEN_LO, ANS_LC_BYTES_WRITTEN_HI, srb->DataTransferLength);
        }
        srb->ScsiStatus = ANS_SCSI_GOOD;
        complete(a, srb, SRB_STATUS_SUCCESS);
        return;
    }
    if (a->phase == ANS_PHASE_RECOVERING) {
        /* aborted by the recovery's stop (queue deletion): Windows sends it again */
        ans_log_add(ANS_LC_IO_ABORTED, 1);
        complete(a, srb, SRB_STATUS_BUS_RESET);
        return;
    }
    if (op == 0x28 || op == 0x88)
        ans_log_add(ANS_LC_READS_FAILED, 1);
    else if (op == 0x2a || op == 0x8a)
        ans_log_add(ANS_LC_WRITES_FAILED, 1);
    else
        ans_log_add(ANS_LC_IO_FAILED_OTHER, 1);
    if (log_quota(&g_logged_io, LOG_CAP_IO))
        ans_log("io: LUN %u opcode 0x%02x failed, NVMe status 0x%x", srb->Lun, op, status);
    {
        struct ans_scsi_reply r;
        r.opcode = op;
        r.set_length = false;
        r.plain_success = false;
        ans_scsi_nvme_error(status, &r);
        finish(a, srb, &r);
    }
    controller_fatal(a, "io");
}

/* A SCSI command, decided and, if it is I/O, sent; under the interrupt lock. */
struct start {
    PSCSI_REQUEST_BLOCK srb;
    PSTOR_SCATTER_GATHER_LIST sg;
    bool to_worker;
    bool inquired;       /* a standard INQUIRY was answered: unit is its LUN */
    STOR_ADDR_BTL8 unit;
};

static int send_io(PANS_ADAPTER a, PSCSI_REQUEST_BLOCK srb, PSTOR_SCATTER_GATHER_LIST sg,
                   const struct ans_scsi_reply *r, uint32_t nsid)
{
    ULONG tag;
    int res;

    for (tag = 0; tag < ANS_IO_DEPTH; tag++)
        if (!a->tags[tag])
            break;
    if (tag == ANS_IO_DEPTH)
        return ANS_ERR_BUSY;
    a->tags[tag] = srb;
    switch (r->action) {
        case ANS_SCSI_READ:
        case ANS_SCSI_WRITE: {
            struct ans_rw rw;
            for (ULONG i = 0; i < sg->NumberOfElements; i++) {
                a->segs[i].addr = (uint64_t)sg->List[i].PhysicalAddress.QuadPart;
                a->segs[i].len = sg->List[i].Length;
            }
            rw.write = r->action == ANS_SCSI_WRITE;
            rw.fua = r->fua;
            rw.nsid = nsid;
            rw.lba = r->lba;
            rw.blocks = r->blocks;
            rw.segs = a->segs;
            rw.nsegs = sg->NumberOfElements;
            res = ans_rw(&a->core, (uint16_t)tag, &rw);
            break;
        }
        case ANS_SCSI_FLUSH:
            res = ans_flush(&a->core, (uint16_t)tag, nsid);
            break;
        default: /* ANS_SCSI_UNMAP: sync_start_scsi() took the others */
            res = ans_deallocate(&a->core, (uint16_t)tag, nsid, a->ranges, r->nranges);
            break;
    }
    if (res != ANS_OK)
        a->tags[tag] = NULL;
    /* on success the request may already be completed (another processor): not touched */
    return res;
}

/* The counter of the I/O commands of an action that went to the controller. */
static enum ans_log_counter sent_counter(enum ans_scsi_action action)
{
    switch (action) {
        case ANS_SCSI_READ:
            return ANS_LC_READS_SENT;
        case ANS_SCSI_WRITE:
            return ANS_LC_WRITES_SENT;
        case ANS_SCSI_FLUSH:
            return ANS_LC_FLUSHES;
        default: /* ANS_SCSI_UNMAP: the others send nothing */
            return ANS_LC_DEALLOCATES;
    }
}

static BOOLEAN sync_start_scsi(PVOID dev, PVOID context)
{
    PANS_ADAPTER a = dev;
    struct start *st = context;
    PSCSI_REQUEST_BLOCK srb = st->srb;
    struct ans_scsi_reply *r = &ext_of(srb)->scsi;
    uint32_t nsid = (uint32_t)srb->Lun + 1;
    const struct ans_ns *ns;
    enum ans_scsi_action action;
    int res;

    st->to_worker = false;
    if (a->phase == ANS_PHASE_RECOVERING) {
        busy(a, srb);
        return TRUE;
    }
    if (a->phase != ANS_PHASE_UP) { /* as stornvme after a stop or removal (0x283c, 0x2868) */
        no_device(a, srb);
        return TRUE;
    }
    ns = ans_get_ns(&a->core, nsid);
    ans_scsi_execute(&a->ctrl, ns, nsid, srb->Cdb, srb->CdbLength, srb->SrbFlags,
                     (uint8_t *)srb->DataBuffer, srb->DataTransferLength, a->ranges,
                     ANS_MAX_RANGES, r);
    action = r->action;
    switch (action) {
        case ANS_SCSI_COMPLETE:
            st->inquired = r->opcode == 0x12 && !(srb->Cdb[1] & 1) &&
                           r->srb_status == ANS_SRB_SUCCESS;
            st->unit.Path = srb->PathId;
            st->unit.Target = srb->TargetId;
            st->unit.Lun = srb->Lun;
            finish(a, srb, r);
            return TRUE;
        case ANS_SCSI_ADMIN:
            st->to_worker = true;
            return TRUE;
        default:
            break;
    }

    res = send_io(a, srb, st->sg, r, nsid);
    if (res == ANS_OK) {
        /* r is not touched any more: the request may be completed already */
        ans_log_add(sent_counter(action), 1);
        return TRUE;
    }
    if (res == ANS_ERR_BUSY) {
        busy(a, srb);
        return TRUE;
    }
    after_core(a, "io");
    if (a->phase == ANS_PHASE_RECOVERING) {
        busy(a, srb);
        return TRUE;
    }
    ans_log_add(action == ANS_SCSI_READ    ? ANS_LC_READS_REFUSED
                : action == ANS_SCSI_WRITE ? ANS_LC_WRITES_REFUSED
                                           : ANS_LC_IO_REFUSED_OTHER,
                1);
    if (log_quota(&g_logged_io, LOG_CAP_IO))
        ans_log("io: LUN %u opcode 0x%02x of %u blocks at %llu not sent (%d), controller %s",
                srb->Lun, r->opcode, r->blocks, (unsigned long long)r->lba, res,
                ans_state_name(ans_get_state(&a->core)));
    ans_scsi_plain_fail(r, SRB_STATUS_ERROR); /* no sense, as stornvme (0xace8) */
    finish(a, srb, r);
    return TRUE;
}

/*
 * BypassIO for the LUN, after every standard INQUIRY answered, as stornvme
 * (FormInquiryStandardData 0x14001a1f0). Storport takes a lock of its own to find the unit
 * (StorpSetUnitAttributes 0x140060b68), so not under the interrupt lock; it reads only the
 * address's type, length, path, target and LUN. Forwarded I/O stays off: the service key's
 * StorageSupportedFeatures is 1 (ans.inf).
 */
static void allow_bypass_io(PANS_ADAPTER a, STOR_ADDR_BTL8 *unit)
{
    STOR_UNIT_ATTRIBUTES attr;
    ULONG status;

    RtlZeroMemory(&attr, sizeof(attr));
    attr.BypassIOSupported = 1;
    status = StorPortSetUnitAttributes(a, (PSTOR_ADDRESS)unit, attr);
    if (status != STOR_STATUS_SUCCESS)
        ans_log("disk: BypassIO for LUN %u not set (0x%x)", unit->Lun, status);
}

static void execute_scsi(PANS_ADAPTER a, PSCSI_REQUEST_BLOCK srb)
{
    struct start st;

    RtlZeroMemory(&st, sizeof(st));
    st.srb = srb;
    st.sg = srb->DataTransferLength ? StorPortGetScatterGatherList(a, srb) : NULL;
    st.unit.Type = STOR_ADDRESS_TYPE_BTL8;
    st.unit.AddressLength = STOR_ADDR_BTL8_ADDRESS_LENGTH;
    StorPortSynchronizeAccess(a, sync_start_scsi, &st);
    if (st.inquired)
        allow_bypass_io(a, &st.unit);
    if (st.to_worker)
        to_worker(a, srb, ANS_JOB_SCSI);
    kick_worker(a);
}

/* A request protocol.c refused. For SRB_FUNCTION_IO_CONTROL the SRB_IO_CONTROL header says
 * which request it was: its Signature and ControlCode. */
static void log_refused_protocol(PSCSI_REQUEST_BLOCK srb, UCHAR status)
{
    const SRB_IO_CONTROL *ioc = srb->DataBuffer;
    char sig[sizeof(ioc->Signature) + 1];

    if (srb->Function != SRB_FUNCTION_IO_CONTROL || !ioc ||
        srb->DataTransferLength < sizeof(SRB_IO_CONTROL)) {
        ans_log("protocol: function 0x%02x answered with SRB status 0x%02x", srb->Function,
                status);
        return;
    }
    StorPortCopyMemory(sig, (PVOID)ioc->Signature, sizeof(ioc->Signature));
    sig[sizeof(ioc->Signature)] = 0;
    ans_log("protocol: function 0x%02x, signature \"%s\", control code 0x%x answered with SRB "
            "status 0x%02x", srb->Function, sig, ioc->ControlCode, status);
}

/* SRB_FUNCTION_IO_CONTROL and _PROTOCOL_COMMAND: decided under the lock, run by the worker. */
static BOOLEAN sync_start_protocol(PVOID dev, PVOID context)
{
    PANS_ADAPTER a = dev;
    struct start *st = context;
    PSCSI_REQUEST_BLOCK srb = st->srb;
    struct ans_proto_reply *r = &ext_of(srb)->proto;
    uint32_t nsid = (uint32_t)srb->Lun + 1;
    bool adapter = (srb->SrbFlags & SRB_FLAGS_ADAPTER_REQUEST_BIT) != 0;
    const struct ans_ns *ns;

    st->to_worker = false;
    if (a->phase == ANS_PHASE_RECOVERING) {
        busy(a, srb);
        return TRUE;
    }
    if (a->phase != ANS_PHASE_UP) {
        complete(a, srb, SRB_STATUS_NO_DEVICE);
        return TRUE;
    }
    ns = ans_get_ns(&a->core, nsid);
    if (srb->Function == SRB_FUNCTION_IO_CONTROL)
        ans_proto_ioctl(&a->ctrl, ns, nsid, adapter, (uint8_t *)srb->DataBuffer,
                        srb->DataTransferLength, r);
    else
        ans_proto_command(&a->ctrl, ns, nsid, adapter, (uint8_t *)srb->DataBuffer,
                          srb->DataTransferLength, r);
    if (!r->complete) {
        st->to_worker = true;
        return TRUE;
    }
    if (r->srb_status != SRB_STATUS_SUCCESS) {
        ans_log_add(ANS_LC_PASSTHROUGH_REFUSED, 1);
        if (log_quota(&g_logged_unknown, LOG_CAP_UNKNOWN))
            log_refused_protocol(srb, r->srb_status);
    }
    complete(a, srb, r->srb_status);
    return TRUE;
}

static void execute_protocol(PANS_ADAPTER a, PSCSI_REQUEST_BLOCK srb)
{
    struct start st;

    st.srb = srb;
    st.sg = NULL;
    st.to_worker = false;
    StorPortSynchronizeAccess(a, sync_start_protocol, &st);
    if (st.to_worker)
        to_worker(a, srb, ANS_JOB_PROTOCOL);
}

/* --------------------------------------------------------------------------------- */
/* The crash dump's copy: requests (findings/0093)                                     */

/*
 * diskdump sends one request at a time and calls HwInterrupt every few microseconds until
 * it is completed: INQUIRY, START STOP UNIT, READ CAPACITY, the WRITEs, SYNCHRONIZE CACHE,
 * then SRB_FUNCTION_SHUTDOWN. There is no lock and no other processor; only the shutdown
 * waits, polling.
 */
static void dump_start_io(PANS_ADAPTER a, PSCSI_REQUEST_BLOCK srb)
{
    struct start st;

    switch (srb->Function) {
        case SRB_FUNCTION_EXECUTE_SCSI:
            st.srb = srb;
            st.sg = srb->DataTransferLength ? StorPortGetScatterGatherList(a, srb) : NULL;
            st.to_worker = false;
            sync_start_scsi(a, &st);
            if (st.to_worker) {
                /* needs admin commands, which only the worker runs; diskdump sends none */
                ans_log("dump: LUN %u opcode 0x%02x needs admin commands: refused", srb->Lun,
                        srb->Cdb[0]);
                complete(a, srb, SRB_STATUS_INVALID_REQUEST);
            }
            break;

        case SRB_FUNCTION_SHUTDOWN:
            /* the end of the dump: stornvme brings the controller down here, in dump mode only */
            if (a->phase == ANS_PHASE_UP) {
                ans_log("dump: shutdown: bringing the controller down");
                set_phase(a, ANS_PHASE_STOPPED);
                ans_stop(&a->core);
                copy_stats(a);
                ans_log("dump: controller %s", ans_state_name(ans_get_state(&a->core)));
            }
            complete(a, srb, SRB_STATUS_SUCCESS);
            break;

        case SRB_FUNCTION_FLUSH:
            complete(a, srb, SRB_STATUS_SUCCESS);
            break;

        default:
            complete(a, srb, SRB_STATUS_INVALID_REQUEST);
            break;
    }
}

/* diskdump's poll: completions and the coprocessor's messages (no DPC runs in a dump). */
static BOOLEAN dump_interrupt(PANS_ADAPTER a)
{
    uint32_t stray;
    uint32_t found;

    if (a->phase != ANS_PHASE_UP)
        return FALSE;
    stray = stray_completions(a);
    found = ans_isr(&a->core, io_done, a);
    ans_mbox_service(&a->core);
    if (stray_completions(a) != stray)
        controller_fatal(a, "a completion nobody waits for");
    after_core(a, "poll");
    return found ? TRUE : FALSE;
}

/* --------------------------------------------------------------------------------- */
/* Storport entry points                                                               */

/*
 * SRB_FUNCTION_PNP for a stop or removal. Storport waits for this request, with no time
 * limit, before it disconnects the interrupts (findings/0091): it is completed only once
 * the worker is idle, so the worker never holds the interrupt lock or the core when
 * ScsiStopAdapter comes. Returns TRUE when it can be completed now.
 */
static BOOLEAN sync_pnp(PVOID dev, PVOID context)
{
    PANS_ADAPTER a = dev;

    /* the worker's command, or one a recovery sends after its start, gives up */
    ans_cancel_admin(&a->core);
    set_phase(a, ANS_PHASE_PNP_STOPPING);
    if (!a->worker_queued)
        return TRUE;
    a->pnp_srb = context; /* the worker completes it when it has nothing more to do */
    return FALSE;
}

BOOLEAN AnsStartIo(PVOID dev, PSCSI_REQUEST_BLOCK srb)
{
    PANS_ADAPTER a = dev;

    if (a->env.dump) {
        dump_start_io(a, srb);
        return TRUE;
    }
    switch (srb->Function) {
        case SRB_FUNCTION_EXECUTE_SCSI:
            execute_scsi(a, srb);
            break;

        case SRB_FUNCTION_IO_CONTROL:
        case SRB_FUNCTION_PROTOCOL_COMMAND:
            execute_protocol(a, srb);
            break;

        case SRB_FUNCTION_SHUTDOWN: /* disk.sys has flushed; D3 shuts the controller down */
        case SRB_FUNCTION_FLUSH:    /* CachesData is FALSE: Storport answers these itself */
            complete(a, srb, SRB_STATUS_SUCCESS);
            break;

        case SRB_FUNCTION_RESET_LOGICAL_UNIT:
        case SRB_FUNCTION_RESET_DEVICE:
        case SRB_FUNCTION_RESET_BUS:
            /*
             * Storport pauses this LUN until the reset completes. The worker recovers the
             * controller, completes what was in flight, and then the reset.
             */
            ans_log_add(ANS_LC_RESETS, 1);
            ans_log("reset: function 0x%02x for LUN %u", srb->Function, srb->Lun);
            to_worker(a, srb, ANS_JOB_RESET);
            break;

        case SRB_FUNCTION_POWER: {
            PSCSI_POWER_REQUEST_BLOCK p = (PSCSI_POWER_REQUEST_BLOCK)srb;

            if (!(p->SrbPowerFlags & SRB_POWER_FLAGS_ADAPTER_REQUEST)) {
                complete(a, srb, SRB_STATUS_INVALID_REQUEST); /* a unit: as stornvme (0x3820c) */
            } else if (p->DevicePowerState == StorPowerDeviceD3) {
                ans_log("stop: adapter power D3");
                to_worker(a, srb, ANS_JOB_POWER);
            } else {
                complete(a, srb, SRB_STATUS_SUCCESS);
            }
            break;
        }

        case SRB_FUNCTION_PNP: {
            PSCSI_PNP_REQUEST_BLOCK p = (PSCSI_PNP_REQUEST_BLOCK)srb;

            if ((p->SrbPnPFlags & SRB_PNP_FLAGS_ADAPTER_REQUEST) &&
                (p->PnPAction == StorStopDevice || p->PnPAction == StorRemoveDevice ||
                 p->PnPAction == StorSurpriseRemoval)) {
                /*
                 * Recorded only: ScsiStopAdapter comes next, at PASSIVE_LEVEL with the
                 * interrupts disconnected, and brings the controller down there
                 * (findings/0091).
                 */
                ans_log("pnp: adapter %s", p->PnPAction == StorStopDevice ? "stop"
                                           : p->PnPAction == StorRemoveDevice
                                               ? "removal"
                                               : "surprise removal");
                if (StorPortSynchronizeAccess(a, sync_pnp, srb))
                    complete(a, srb, SRB_STATUS_SUCCESS);
            } else {
                complete(a, srb, SRB_STATUS_INVALID_REQUEST);
            }
            break;
        }

        default:
            complete(a, srb, SRB_STATUS_INVALID_REQUEST);
            break;
    }
    return TRUE;
}

/*
 * Both lines come here, under one lock, and the routine cannot tell which fired
 * (findings/0071): the core looks at the mailbox and both completion queues every time.
 * What the core found tells which source had work (log.h).
 */
BOOLEAN AnsInterrupt(PVOID dev)
{
    PANS_ADAPTER a = dev;
    uint32_t stray, found;
    bool wanted;

    if (a->env.dump)
        return dump_interrupt(a);
    stray = stray_completions(a);
    found = ans_isr(&a->core, io_done, a);

    if (stray_completions(a) != stray) /* looked at here too (0xcc84) */
        controller_fatal(a, "a completion nobody waits for");
    wanted = a->dpc_wanted;
    a->dpc_wanted = false;
    ans_log_add(ANS_LC_ISR_CALLS, 1);
    if (found & ANS_ISR_MESSAGES)
        ans_log_add(ANS_LC_ISR_MBOX, 1);
    if (found & ANS_ISR_COMPLETIONS)
        ans_log_add(ANS_LC_ISR_CQ, 1);
    if (!found)
        ans_log_add(ANS_LC_ISR_NONE, 1);
    if (a->phase == ANS_PHASE_FOUND) {
        /* connected, not started: R38 saw one interrupt left over from before */
        ans_log_add(ANS_LC_EARLY_CALLS, 1);
        ans_log_add((found & ANS_ISR_MESSAGES) ? ANS_LC_EARLY_MBOX : ANS_LC_EARLY_NONE, 1);
        if (log_quota(&g_logged_early, LOG_CAP_EARLY))
            ans_log("isr: interrupt before the start, mailbox messages %s",
                    (found & ANS_ISR_MESSAGES) ? "thrown away" : "none");
    }
    copy_stats(a);

    /*
     * The DPC answers the coprocessor and wakes whoever waits at PASSIVE_LEVEL (a start,
     * a stop, an admin command, the worker's own command): needed when a message came,
     * anything came while the core is not ready or someone waits, or the worker's command
     * ended.
     */
    if (found && ((found & ANS_ISR_MESSAGES) || wanted || a->env.waiting ||
                  ans_get_state(&a->core) != ANS_READY))
        StorPortIssueDpc(a, &a->dpc, NULL, NULL);
    return found ? TRUE : FALSE;
}

/*
 * Never called: the device has no message-signaled interrupts. Storport connects every
 * line of the device, all to HwInterrupt, only when the miniport has this routine
 * (findings/0071).
 */
BOOLEAN AnsMessageInterrupt(PVOID dev, ULONG message)
{
    UNREFERENCED_PARAMETER(dev);
    UNREFERENCED_PARAMETER(message);
    return FALSE;
}

/* Under the interrupt lock: the coprocessor's messages, after every interrupt. */
static BOOLEAN dpc_synchronized(PVOID dev, PVOID context)
{
    PANS_ADAPTER a = dev;

    UNREFERENCED_PARAMETER(context);
    ans_mbox_service(&a->core);
    after_core(a, "dpc");
    return TRUE;
}

VOID AnsDpc(PSTOR_DPC dpc, PVOID dev, PVOID arg1, PVOID arg2)
{
    PANS_ADAPTER a = dev;

    UNREFERENCED_PARAMETER(dpc);
    UNREFERENCED_PARAMETER(arg1);
    UNREFERENCED_PARAMETER(arg2);
    ans_log_add(ANS_LC_DPC_CALLS, 1);
    StorPortSynchronizeAccess(a, dpc_synchronized, NULL);
    /* wakes a passive caller if one is waiting (env_storport.c, the worker) */
    StorPortSetEvent(a, &a->env.wake);
    kick_worker(a);
}

/*
 * After a timeout, once the resets did not help, or while one is pending too long.
 * Storport calls this at DISPATCH_LEVEL with its StartIo lock held: the worker recovers
 * the controller and completes what was in flight with BUS_RESET; a recovery already
 * asked for or running is enough.
 */
BOOLEAN AnsResetBus(PVOID dev, ULONG path)
{
    PANS_ADAPTER a = dev;

    ans_log_add(ANS_LC_RESETS, 1);
    ans_log("reset bus %u", path);
    if (a->env.dump) {
        /*
         * diskdump calls it once when it opens the disk, and after a request timed out:
         * stornvme does nothing here in its crash dump mode (findings/0092), nor does this
         * copy.
         */
        return TRUE;
    }
    /*
     * BusResetHoldTime is 0 (fill_config()): Storport resumes the queues when this returns,
     * and the recovery is only queued. Nothing new reaches a hung controller meanwhile; the
     * recovery resumes. After a stop or removal came no recovery does.
     */
    if (a->phase != ANS_PHASE_PNP_STOPPING)
        StorPortPause(a, RECOVERY_PAUSE_SECONDS);
    if (StorPortSynchronizeAccess(a, sync_recover_wanted, NULL))
        queue_worker(a);
    return TRUE;
}

static void withdraw_handoff(PANS_ADAPTER a);

/*
 * ScsiStopAdapter on a stop or removal: PASSIVE_LEVEL, the interrupts disconnected, so
 * the interrupt lock takes nothing and no DPC runs, and the worker is idle: Storport
 * waited for SRB_FUNCTION_PNP (sync_pnp()). The controller is brought down the normal
 * way, polling, and everything is given back, so it can be started again (findings/0091).
 */
static void stop_for_pnp(PANS_ADAPTER a)
{
    enum ans_state s;

    /* after a removal this memory goes back: the dump copy must not take it (findings/0091) */
    withdraw_handoff(a);
    ans_env_enter(&a->env);
    ans_log("stop: bringing the controller down (polling), it was %s",
            ans_state_name(ans_get_state(&a->core)));
    ans_stop(&a->core);
    fail_in_flight(a, "stop");
    /* resets that waited: the controller is down and what was in flight is completed */
    while (a->resets) {
        PSCSI_REQUEST_BLOCK srb = a->resets;
        a->resets = ext_of(srb)->next;
        complete(a, srb, SRB_STATUS_SUCCESS);
    }
    /* requests that came for the worker after it went idle: no worker runs any more */
    while (a->queue_head) {
        PSCSI_REQUEST_BLOCK srb = a->queue_head;
        a->queue_head = ext_of(srb)->next;
        complete(a, srb, SRB_STATUS_BUS_RESET);
    }
    a->queue_tail = NULL;
    a->recover = false;
    copy_stats(a);
    s = ans_get_state(&a->core);
    ans_env_leave(&a->env);
    ans_log("stop: controller %s", ans_state_name(s));

    StorPortFreeDmaMemory(a, (PVOID)a->bounce, ANS_BOUNCE_BYTES, MmNonCached, a->bounce_pa);
    a->bounce = NULL;
    StorPortFreeWorker(a, a->worker);
    a->worker = NULL;
    set_phase(a, ANS_PHASE_STOPPED);
    ans_log_release(a);
}

/* The serial number as a "field replaceable unit" identifier (0x1b28, 0x31f8). */
static bool fru_id(PANS_ADAPTER a, PVOID parameters)
{
    PSTOR_FRU_ID_DESCRIPTION d = parameters;

    if (d->Size < sizeof(STOR_FRU_ID_DESCRIPTION) || !a->ctrl.info)
        return false;
    RtlZeroMemory(d, sizeof(*d));
    d->Version = STOR_FRU_ID_DESCRIPTION_STRUCTURE_VERSION_1;
    d->Size = sizeof(STOR_FRU_ID_DESCRIPTION);
    for (ULONG i = 0; i < 20; i++)
        d->FruId[i] = (UCHAR)a->serial[i];
    return true;
}

static ULONG eval_dsd(PANS_ADAPTER a, PVOID *out, PULONG got);

/*
 * Before HwFindAdapter, PASSIVE_LEVEL, no lock: _DSD names the two lines the miniport uses,
 * and the requirements list keeps only those. Storport hands the list over to be changed
 * in place and takes whatever comes back. When _DSD cannot be read, no line is kept: none
 * of the lines that stay high can then be connected, and HwFindAdapter refuses the adapter.
 */
static void filter_resources(PANS_ADAPTER a, PSTOR_FILTER_RESOURCE_REQUIREMENTS f)
{
    struct ans_res_result res;
    struct ans_dsd dsd;
    PVOID out = NULL;
    ULONG got = 0;
    const uint32_t *keep = NULL;
    uint32_t nkeep = 0;

    if (eval_dsd(a, &out, &got) != SP_RETURN_FOUND) {
        ans_log("resources: _DSD could not be evaluated: no interrupt kept");
    } else {
        enum coproc_dsd_result r = ans_dsd_parse(out, got, &dsd);

        StorPortFreePool(a, out);
        if (r != COPROC_DSD_OK) {
            ans_log("resources: _DSD (%u bytes) not understood (%d): no interrupt kept", got, r);
        } else {
            keep = dsd.line;
            nkeep = ANS_LINE_COUNT;
        }
    }
    ans_res_filter(f->IoResourceRequirementsList, keep, nkeep, &res);
    ans_log("resources: %u lists, %u interrupts kept, %u left to other drivers", res.lists,
            res.kept, res.removed);
}

SCSI_ADAPTER_CONTROL_STATUS
AnsAdapterControl(PVOID dev, SCSI_ADAPTER_CONTROL_TYPE type, PVOID parameters)
{
    PANS_ADAPTER a = dev;

    /* diskdump never calls it (findings/0093); the stop paths are not for a dump */
    if (a->env.dump && type != ScsiQuerySupportedControlTypes)
        return ScsiAdapterControlUnsuccessful;
    switch (type) {
        case ScsiQuerySupportedControlTypes: {
            /*
             * Asked once, also before HwFindAdapter (STOR_FEATURE_ADAPTER_CONTROL_PRE_
             * FINDADAPTER), and kept: every type this driver answers is listed here. No
             * ScsiRestartAdapter, no ScsiAdapterPower: Storport uses neither without
             * runtime power management (findings/0091).
             */
            PSCSI_SUPPORTED_CONTROL_TYPE_LIST list = parameters;

            if (list->MaxControlType > ScsiQuerySupportedControlTypes)
                list->SupportedTypeList[ScsiQuerySupportedControlTypes] = TRUE;
            if (list->MaxControlType > ScsiStopAdapter)
                list->SupportedTypeList[ScsiStopAdapter] = TRUE;
            if (list->MaxControlType > ScsiAdapterSystemPowerHints)
                list->SupportedTypeList[ScsiAdapterSystemPowerHints] = TRUE;
            if (list->MaxControlType > ScsiAdapterFilterResourceRequirements)
                list->SupportedTypeList[ScsiAdapterFilterResourceRequirements] = TRUE;
            if (list->MaxControlType > ScsiAdapterSerialNumber)
                list->SupportedTypeList[ScsiAdapterSerialNumber] = TRUE;
            if (list->MaxControlType > ScsiAdapterQueryFruId)
                list->SupportedTypeList[ScsiAdapterQueryFruId] = TRUE;
            return ScsiAdapterControlSuccess;
        }
        case ScsiAdapterFilterResourceRequirements:
            filter_resources(a, parameters);
            return ScsiAdapterControlSuccess;
        case ScsiStopAdapter:
            if (a->phase == ANS_PHASE_PNP_STOPPING) {
                stop_for_pnp(a);
                return ScsiAdapterControlSuccess;
            }
            /*
             * The D3 path: DIRQL, the interrupt lock held. SRB_FUNCTION_POWER has brought
             * the controller down already (work_power()); nothing is touched here.
             */
            ans_log("stop: ScsiStopAdapter after D3, controller %s",
                    ans_state_name(ans_get_state(&a->core)));
            return ScsiAdapterControlSuccess;
        case ScsiAdapterSystemPowerHints: /* kept for the idle timeouts, which there are none of */
            return ScsiAdapterControlSuccess;
        case ScsiAdapterSerialNumber: { /* the controller's, '_' and its identifier (0x1aac) */
            static const char hex[] = "0123456789ABCDEF";
            PSTOR_SERIAL_NUMBER n = parameters;

            if (n->Version != 1 || !a->ctrl.info)
                return ScsiAdapterControlUnsuccessful;
            n->Unicode = FALSE;
            for (ULONG i = 0; i < 20; i++)
                n->SerialNumber[i] = (UCHAR)a->serial[i];
            n->SerialNumber[20] = '_';
            for (ULONG i = 0; i < 4; i++)
                n->SerialNumber[21 + i] = (UCHAR)hex[(a->cntlid >> (12 - 4 * i)) & 0xf];
            n->SerialNumber[25] = 0;
            return ScsiAdapterControlSuccess;
        }
        case ScsiAdapterQueryFruId: /* (0x1b28) */
            return fru_id(a, parameters) ? ScsiAdapterControlSuccess
                                         : ScsiAdapterControlUnsuccessful;
        default:
            return ScsiAdapterControlUnsuccessful;
    }
}

/*
 * Unit controls: the full model number and firmware revision, the serial number as the
 * replaceable unit's, and the ones stornvme answers without doing anything.
 */
static BOOLEAN sync_rich(PVOID dev, PVOID context)
{
    PANS_ADAPTER a = dev;
    PSTOR_RICH_DEVICE_DESCRIPTION d = context;
    const struct ans_info *info = ans_get_info(&a->core);
    bool v2 = d->Version == STOR_RICH_DEVICE_DESCRIPTION_STRUCTURE_VERSION_V2 &&
              d->Size >= sizeof(STOR_RICH_DEVICE_DESCRIPTION_V2);
    ULONG i, n = 0;

    if (a->phase != ANS_PHASE_UP)
        return FALSE;
    /* the vendor is never written (0x30c0); no namespace name is asked of the controller */
    RtlZeroMemory(d->VendorId, sizeof(d->VendorId));
    RtlZeroMemory(d->ModelNumber, sizeof(d->ModelNumber));
    RtlZeroMemory(d->FirmwareRevision, sizeof(d->FirmwareRevision));
    d->Version = v2 ? STOR_RICH_DEVICE_DESCRIPTION_STRUCTURE_VERSION_V2
                    : STOR_RICH_DEVICE_DESCRIPTION_STRUCTURE_VERSION;
    d->Size = v2 ? sizeof(STOR_RICH_DEVICE_DESCRIPTION_V2)
                 : sizeof(STOR_RICH_DEVICE_DESCRIPTION);
    for (i = 0; i < 40 && i < STOR_MODEL_NUMBER_LENGTH; i++)
        d->ModelNumber[i] = info->model[i];
    for (i = 0; i < 8; i++)
        if (info->firmware[i] > 0x20 && info->firmware[i] < 0x7f &&
            n < STOR_FIRMWARE_REVISION_LENGTH)
            d->FirmwareRevision[n++] = info->firmware[i];
    return TRUE;
}

SCSI_UNIT_CONTROL_STATUS
AnsUnitControl(PVOID dev, SCSI_UNIT_CONTROL_TYPE type, PVOID parameters)
{
    PANS_ADAPTER a = dev;

    /* diskdump never calls it: the dump copy needs no branch here (findings/0093) */
    switch (type) {
        case ScsiQuerySupportedUnitControlTypes: {
            /* asked once and kept */
            PSCSI_SUPPORTED_CONTROL_TYPE_LIST list = parameters;

            if (list->MaxControlType > ScsiQuerySupportedUnitControlTypes)
                list->SupportedTypeList[ScsiQuerySupportedUnitControlTypes] = TRUE;
            if (list->MaxControlType > ScsiUnitUsage)
                list->SupportedTypeList[ScsiUnitUsage] = TRUE;
            if (list->MaxControlType > ScsiUnitStart)
                list->SupportedTypeList[ScsiUnitStart] = TRUE;
            if (list->MaxControlType > ScsiUnitPower)
                list->SupportedTypeList[ScsiUnitPower] = TRUE;
            if (list->MaxControlType > ScsiUnitRemove)
                list->SupportedTypeList[ScsiUnitRemove] = TRUE;
            if (list->MaxControlType > ScsiUnitSurpriseRemoval)
                list->SupportedTypeList[ScsiUnitSurpriseRemoval] = TRUE;
            if (list->MaxControlType > ScsiUnitRichDescription)
                list->SupportedTypeList[ScsiUnitRichDescription] = TRUE;
            if (list->MaxControlType > ScsiUnitQueryFruId)
                list->SupportedTypeList[ScsiUnitQueryFruId] = TRUE;
            return ScsiUnitControlSuccess;
        }
        case ScsiUnitRichDescription: {
            PSTOR_RICH_DEVICE_DESCRIPTION d = parameters;

            if (d->Size < sizeof(STOR_RICH_DEVICE_DESCRIPTION))
                return ScsiUnitControlUnsuccessful;
            return StorPortSynchronizeAccess(dev, sync_rich, d) ? ScsiUnitControlSuccess
                                                                : ScsiUnitControlUnsuccessful;
        }
        case ScsiUnitUsage: /* software answers only, as stornvme's (0x28f0) */
        case ScsiUnitPower:
            return ScsiUnitControlSuccess;
        case ScsiUnitStart: { /* a LUN that has a namespace */
            PSTOR_ADDR_BTL8 addr = parameters;

            return ans_get_ns(&a->core, (uint32_t)addr->Lun + 1) ? ScsiUnitControlSuccess
                                                                  : ScsiUnitControlUnsuccessful;
        }
        case ScsiUnitRemove: /* REPORT LUNS leaves it out until the device is started again */
        case ScsiUnitSurpriseRemoval: { /* PASSIVE_LEVEL, maybe after ScsiStopAdapter: no lock */
            PSTOR_ADDR_BTL8 addr = parameters;

            a->scsi_state.hidden[addr->Lun / 8] |= (uint8_t)(1u << (addr->Lun % 8));
            return ScsiUnitControlSuccess;
        }
        case ScsiUnitQueryFruId:
            return fru_id(a, parameters) ? ScsiUnitControlSuccess : ScsiUnitControlUnsuccessful;
        default:
            return ScsiUnitControlUnsuccessful;
    }
}

/*
 * PASSIVE_LEVEL, after the interrupts are connected and enabled: the start
 * (findings/0071). A start that fails is not tried again, as stornvme's is not: the device
 * is marked failed and its start fails (findings/0092).
 */
BOOLEAN AnsPassiveInitialize(PVOID dev)
{
    PANS_ADAPTER a = dev;
    enum ans_state s;
    int r;

    set_phase(a, ANS_PHASE_STARTING);
    ans_log("start: bringing the controller up (sart-version %u, nvme-secure-bar %s)",
            a->config.sart_version, a->config.ioq_registers ? "yes" : "no");
    ans_env_enter(&a->env);
    r = start_controller(a, ANS_IDENTIFY_ALL);
    if (r == ANS_OK) {
        refresh_luns(a);
        set_phase(a, ANS_PHASE_UP);
    }
    copy_stats(a);
    s = ans_get_state(&a->core);
    ans_env_leave(&a->env);

    if (r != ANS_OK) {
        ans_log("start: failed (%d), controller %s: the device does not start", r,
                ans_state_name(s));
        set_phase(a, ANS_PHASE_START_FAILED);
        mark_failed(a, (USHORT)-r, L"Controller start failed");
        return FALSE;
    }
    ans_log("start: disk of %llu blocks of %u bytes (%llu MB), %u namespaces",
            (unsigned long long)a->ctrl.info->blocks, a->ctrl.info->block_size,
            (unsigned long long)(a->ctrl.info->blocks * a->ctrl.info->block_size / 1000000ull),
            a->ctrl.nluns);
    return TRUE;
}

/* DIRQL, interrupt lock held: nothing here touches the controller (findings/0071). */
BOOLEAN AnsInitialize(PVOID dev)
{
    PANS_ADAPTER a = dev;

    if (a->env.dump) /* the controller came up in HwFindAdapter already */
        return a->phase == ANS_PHASE_UP ? TRUE : FALSE;
    StorPortInitializeDpc(a, &a->dpc, AnsDpc);
    if (!StorPortEnablePassiveInitialization(a, AnsPassiveInitialize)) {
        ans_log("init: StorPortEnablePassiveInitialization failed");
        return FALSE;
    }
    return TRUE;
}

/* "dump=" in the argument string, the other sign of a crash dump or hibernation load. */
static bool dump_argument(const char *s)
{
    for (; s && *s; s++) {
        if ((s[0] | 0x20) == 'd' && (s[1] | 0x20) == 'u' && (s[2] | 0x20) == 'm' &&
            (s[3] | 0x20) == 'p' && s[4] == '=')
            return true;
    }
    return false;
}

/*
 * Evaluates _DSD into pool memory as large as it needs; the caller gives it back.
 * Storport answers STOR_STATUS_BUFFER_TOO_SMALL, with no bytes returned, for both of ACPI's
 * "too small" statuses (RaidSyncAcpiEvalMethod 0x14007ccb8, RaidNtStatusToStorStatus
 * 0x14001d288); ACPI then has said in the header how much it needs.
 */
static ULONG eval_dsd(PANS_ADAPTER a, PVOID *out, PULONG got)
{
    ULONG size = ANS_DSD_FIRST_SIZE;
    /*
     * ACPI_EVAL_INPUT_BUFFER_V1. StorPortInvokeAcpiMethod hands the input buffer to ACPI
     * as it is and does not use its MethodName argument (findings/0071): the name must be
     * in here.
     */
    ULONG in[2];

    in[0] = ACPI_EVAL_INPUT_SIGNATURE;
    in[1] = ACPI_METHOD_DSD;
    for (;;) {
        PVOID buf = NULL;
        ULONG returned = 0, next = 0;
        ULONG status = StorPortAllocatePool(a, size, ANS_POOL_TAG, &buf);

        if (status != STOR_STATUS_SUCCESS) {
            ans_log("dsd: no memory for %u bytes of _DSD (0x%x)", size, status);
            return SP_RETURN_ERROR;
        }
        RtlZeroMemory(buf, size);
        status = StorPortInvokeAcpiMethod(a, NULL, ACPI_METHOD_DSD, in, sizeof(in), buf, size,
                                          &returned);
        if (status == STOR_STATUS_SUCCESS) {
            *out = buf;
            *got = returned;
            return SP_RETURN_FOUND;
        }
        if (status == STOR_STATUS_BUFFER_TOO_SMALL)
            next = ans_dsd_next_size(buf);
        StorPortFreePool(a, buf);
        if (!next) {
            ans_log("dsd: evaluating _DSD failed (0x%x, %u bytes given, at most %u)", status,
                    size, ANS_DSD_MAX_SIZE);
            return SP_RETURN_BAD_CONFIG;
        }
        ans_log("dsd: _DSD needs more than %u bytes: trying %u", size, next);
        size = next;
    }
}

/* Reads _DSD (findings/0071, findings/0073). */
static ULONG read_dsd(PANS_ADAPTER a, struct ans_dsd *dsd)
{
    PVOID out = NULL;
    ULONG got = 0;
    ULONG status;
    enum coproc_dsd_result r;

    status = eval_dsd(a, &out, &got);
    if (status != SP_RETURN_FOUND)
        return status;
    r = ans_dsd_parse(out, got, dsd);
    StorPortFreePool(a, out);
    if (r != COPROC_DSD_OK) {
        ans_log("find: _DSD (%u bytes) not understood (%d)", got, r);
        return SP_RETURN_BAD_CONFIG;
    }
    a->config.sart_version = dsd->sart_version;
    a->config.ioq_registers = dsd->secure_bar;
    ans_log("find: _DSD of %u bytes: sart-version %u, nvme-secure-bar %s", got,
            a->config.sart_version, a->config.ioq_registers ? "yes" : "no");
    return SP_RETURN_FOUND;
}

/* The four ranges the core uses, by the places _DSD gives their names (dsd.h). */
static ULONG map_ranges(PANS_ADAPTER a, PPORT_CONFIGURATION_INFORMATION config,
                        const struct ans_dsd *dsd)
{
    for (ULONG i = 0; i < ANS_RGN_COUNT; i++) {
        ULONG at = dsd->range[i];
        PACCESS_RANGE range;
        PVOID base;

        if (at >= config->NumberOfAccessRanges) {
            ans_log("find: range %u is entry %u of the node, Storport gave %u", i, at,
                    config->NumberOfAccessRanges);
            return SP_RETURN_BAD_CONFIG;
        }
        range = &(*config->AccessRanges)[at];
        base = StorPortGetDeviceBase(a, config->AdapterInterfaceType, config->SystemIoBusNumber,
                                     range->RangeStart, range->RangeLength, FALSE);
        if (!base) {
            ans_log("find: range %u at %016llx cannot be mapped", i,
                    (unsigned long long)range->RangeStart.QuadPart);
            return SP_RETURN_ERROR;
        }
        a->env.regs[i].dev = a;
        a->env.regs[i].base = base;
        ans_log("find: range %u: entry %u, %016llx, 0x%x bytes", i, at,
                (unsigned long long)range->RangeStart.QuadPart, range->RangeLength);
    }
    return SP_RETURN_FOUND;
}

/* findings/0071, findings/0092 */
static void fill_config(PPORT_CONFIGURATION_INFORMATION config)
{
    config->VirtualDevice = FALSE;
    config->Dma64BitAddresses = SCSI_DMA64_MINIPORT_FULL64BIT_SUPPORTED;
    config->ScatterGather = TRUE;
    config->Master = TRUE;
    config->NeedPhysicalAddresses = TRUE;
    config->TaggedQueuing = TRUE;
    config->CachesData = FALSE;
    config->AlignmentMask = 3;
    config->BusResetHoldTime = 0; /* as stornvme; AnsResetBus() pauses itself */
    /*
     * stornvme's bits (0x127bc) but bit 31, which has no effect without a registry value that
     * makes Storport forward I/O past the miniport's SRBs: among them the one that has
     * Storport send temperature queries here, and START STOP UNIT at a shutdown. Storport's
     * own default (bit 3, DMA version 3) stays.
     */
    config->FeatureSupport |= STOR_ADAPTER_FEATURE_DEVICE_TELEMETRY |
                              STOR_ADAPTER_FEATURE_STOP_UNIT_DURING_POWER_DOWN |
                              STOR_ADAPTER_UNCACHED_EXTENSION_NUMA_NODE_PREFERRED |
                              STOR_ADAPTER_FEATURE_RICH_TEMPERATURE_THRESHOLD |
                              STOR_ADAPTER_FEATURE_UNIQUE_QUEUEING_TAG;
    config->NumberOfPhysicalBreaks = ANS_MAX_SEGMENTS;
    config->MaximumTransferLength = ANS_MAX_TRANSFER_BYTES;
    config->NumberOfBuses = 1;
    config->MaximumNumberOfTargets = 1;
    config->MaximumNumberOfLogicalUnits = ANS_MAX_LUNS;
    config->MaxNumberOfIO = ANS_IO_DEPTH;
    config->MaxIOsPerLun = ANS_IO_DEPTH;
    config->InitialLunQueueDepth = ANS_IO_DEPTH;
    config->SynchronizationModel = StorSynchronizeFullDuplex;
    config->InterruptSynchronizationMode = InterruptSynchronizeAll;
    config->HwMSInterruptRoutine = AnsMessageInterrupt;
}

static ULONG refuse(PANS_ADAPTER a, ULONG r)
{
    if (a->bounce) {
        StorPortFreeDmaMemory(a, (PVOID)a->bounce, ANS_BOUNCE_BYTES, MmNonCached, a->bounce_pa);
        a->bounce = NULL;
    }
    if (a->worker) {
        StorPortFreeWorker(a, a->worker);
        a->worker = NULL;
    }
    set_phase(a, ANS_PHASE_REFUSED);
    mark_failed(a, (USHORT)r, L"Controller not usable");
    return r;
}

/*
 * The optional controls this driver answers, to be declared at the start of HwFindAdapter;
 * Storport asks about the others by itself. stornvme declares more (0x12414): its internal
 * data, the early dump, soft restarts.
 */
static ULONG set_features(PVOID dev)
{
    BOOLEAN features[StorportFeatureMax];

    RtlZeroMemory(features, sizeof(features));
    features[StorportFeatureFruIdUnitControl] = TRUE;
    features[StorportFeatureFruIdAdapterControl] = TRUE;
    return StorPortSetFeatureList(dev, StorportFeatureMax, features);
}

/* The buffer for the data of the worker's and the start's commands: contiguous, not cached. */
static ULONG alloc_bounce(PANS_ADAPTER a)
{
    PHYSICAL_ADDRESS low, high, boundary;

    low.QuadPart = 0;
    high.QuadPart = -1;
    boundary.QuadPart = 0;
    a->bounce_pa.QuadPart = 0;
    return StorPortAllocateDmaMemory(a, ANS_BOUNCE_BYTES, low, high, boundary, MmNonCached,
                                     MM_ANY_NODE_OK, (PVOID *)&a->bounce, &a->bounce_pa);
}

/* --------------------------------------------------------------------------------- */
/* The crash dump's copy: finding the adapter (findings/0093)                          */

C_ASSERT(sizeof(HANDOFF_BUILD) <= ANS_HANDOFF_BUILD);

/*
 * The handoff changes at every HwFindAdapter and stop, and the crash can come while another
 * processor is in the middle of that (the device stopped and started again): that processor
 * is frozen where it is, and the dump copy reads what it left. So the magic goes to 0 before
 * any other field changes (the barrier after it), and back only after all of them (a release
 * store); handoff_ok() reads it first, with acquire. Withdrawn before the memory and the
 * mapped ranges it points to go back.
 */
static void withdraw_handoff(PANS_ADAPTER a)
{
    WriteULongNoFence(&a->handoff.magic, 0);
    MemoryBarrier();
}

/*
 * For the crash dump's copy: where the core, the registers and the bounce buffer are, and
 * what _DSD said. Storport copies the pointer when it builds the dump stack, and clears the
 * configuration at every start of the device: set at every HwFindAdapter (findings/0093).
 */
static void fill_handoff(PANS_ADAPTER a, PPORT_CONFIGURATION_INFORMATION config)
{
    struct ans_handoff *h = &a->handoff;
    ULONG i;

    withdraw_handoff(a);
    for (i = 0; i < ANS_HANDOFF_BUILD; i++)
        h->build[i] = i < sizeof(HANDOFF_BUILD) ? HANDOFF_BUILD[i] : '\0';
    h->core = &a->core;
    for (i = 0; i < ANS_RGN_COUNT; i++)
        h->base[i] = a->env.regs[i].base;
    h->bounce = a->bounce;
    h->bounce_pa = a->bounce_pa;
    h->sart_version = a->config.sart_version;
    h->ioq_registers = a->config.ioq_registers;
    WriteULongRelease(&h->magic, ANS_HANDOFF_MAGIC);
    config->MiniportDumpData = h;
}

/* Left whole by a copy of this very build (findings/0093). */
static bool handoff_ok(const struct ans_handoff *h)
{
    ULONG magic = ReadULongAcquire(&h->magic); /* before any other field: withdraw_handoff() */
    ULONG i;

    if (magic != ANS_HANDOFF_MAGIC) {
        ans_log("dump: the driver withdrew what it left (%08x)", magic);
        return false;
    }
    for (i = 0; i < sizeof(HANDOFF_BUILD); i++)
        if (h->build[i] != HANDOFF_BUILD[i])
            break;
    if (i < sizeof(HANDOFF_BUILD)) {
        if (h->build[ANS_HANDOFF_BUILD - 1] == '\0')
            ans_log("dump: the driver is build %s, this copy %s", h->build, HANDOFF_BUILD);
        else
            ans_log("dump: the driver is another build than this copy (%s)", HANDOFF_BUILD);
        return false;
    }
    return true;
}

/* The flush the crash dump's copy waits for; other completions are the normal copy's. */
struct dump_flush {
    uint16_t tag;
    bool done;
    int status;
};

static void dump_flush_done(void *ctx, uint16_t tag, int status)
{
    struct dump_flush *f = ctx;

    if (tag == f->tag) {
        f->done = true;
        f->status = status;
    }
}

/*
 * The crash dump's copy, before it brings the controller down: what the disk's volatile
 * cache holds reaches the medium, every namespace the normal copy had as a LUN, one at a
 * time, polling. The NVMe shutdown does not promise it (ans_core.h). Tags the normal copy
 * left in flight are refused (ANS_ERR_BUSY) and the next one is tried; their completions
 * are taken and dropped. A flush that fails or does not end in DUMP_FLUSH_US is only
 * logged: the controller is brought down anyway.
 */
static void dump_flush_all(PANS_ADAPTER a)
{
    const struct ans_info *info = ans_get_info(&a->core);

    if (ans_get_state(&a->core) != ANS_READY) {
        ans_log("dump: no flush, controller %s", ans_state_name(ans_get_state(&a->core)));
        return;
    }
    for (uint32_t nsid = 1; nsid <= info->nn && nsid <= ANS_MAX_LUNS; nsid++) {
        struct dump_flush f = {0};
        uint32_t waited = 0;
        int r;

        if (!ans_get_ns(&a->core, nsid))
            continue;
        while ((r = ans_flush(&a->core, f.tag, nsid)) == ANS_ERR_BUSY &&
               f.tag + 1 < ANS_IO_DEPTH)
            f.tag++;
        if (r != ANS_OK) {
            ans_log("dump: flush of namespace %u not sent (%d)", nsid, r);
            continue;
        }
        while (!f.done && ans_get_state(&a->core) == ANS_READY && waited < DUMP_FLUSH_US) {
            StorPortStallExecution(DUMP_POLL_US);
            waited += DUMP_POLL_US;
            ans_isr(&a->core, dump_flush_done, &f);
            ans_mbox_service(&a->core);
        }
        if (!f.done)
            ans_log("dump: flush of namespace %u did not end in %u ms, controller %s", nsid,
                    waited / 1000, ans_state_name(ans_get_state(&a->core)));
        else if (!ans_nvme_ok(f.status))
            ans_log("dump: flush of namespace %u failed (0x%x)", nsid, f.status);
    }
}

/*
 * HwFindAdapter of the crash dump's copy, called at the crash on one processor with
 * interrupts off. What the disk's cache holds is flushed first (dump_flush_all()). The
 * controller is then brought down the normal way (queues deleted, NVMe shutdown, CC.EN
 * off, the coprocessor asleep, RUN off, the reset) from wherever the normal copy left it,
 * and up again with what stornvme sends in its crash dump mode, in the normal copy's
 * memory, all polling (findings/0093, findings/0119, findings/0092). No dump when the
 * coprocessor does not go to sleep (it would not start again, R47) or the controller does
 * not come up. Hibernation and resume: refused; marking the dump stack's memory for
 * hibernation: nothing touched.
 */
static ULONG dump_find(PANS_ADAPTER a, PPORT_CONFIGURATION_INFORMATION config)
{
    const struct ans_handoff *h = config->MiniportDumpData;
    int r;

    a->env.dev = a;
    a->env.dump = true;
    ans_log("dump: ans build %s loaded for dump mode %u", BUILD, config->DumpMode);
    if (config->DumpMode == DUMP_MODE_MARK_MEMORY)
        return SP_RETURN_FOUND; /* while hibernating: the controller stays the normal copy's */
    if (config->DumpMode != DUMP_MODE_CRASH) {
        ans_log("dump: only crash dumps are supported, no hibernation: refused");
        set_phase(a, ANS_PHASE_REFUSED);
        return SP_RETURN_NOT_FOUND;
    }
    if (!handoff_ok(h)) {
        ans_log("dump: no dump");
        set_phase(a, ANS_PHASE_REFUSED);
        return SP_RETURN_NOT_FOUND;
    }
    for (ULONG i = 0; i < ANS_RGN_COUNT; i++) {
        a->env.regs[i].dev = a;
        a->env.regs[i].base = h->base[i];
    }
    a->bounce = h->bounce;
    a->bounce_pa = h->bounce_pa;

    set_phase(a, ANS_PHASE_STARTING);
    ans_takeover(&a->core, h->core, &a->env);
    dump_flush_all(a);
    ans_stop(&a->core);
    a->config.ioq_registers = h->ioq_registers;
    a->config.sart_version = h->sart_version;
    a->config.io_depth = ANS_IO_DEPTH;
    a->config.max_transfer = ANS_MAX_TRANSFER_BYTES;
    a->config.before_queues = before_queues;
    a->config.ctx = a;
    r = start_controller(a, ANS_IDENTIFY_ALL);
    copy_stats(a);
    if (r != ANS_OK) {
        ans_log("dump: the controller did not come up (%d), controller %s: no dump", r,
                ans_state_name(ans_get_state(&a->core)));
        set_phase(a, ANS_PHASE_START_FAILED);
        return SP_RETURN_ERROR;
    }
    refresh_luns(a);
    set_phase(a, ANS_PHASE_UP);
    fill_config(config);
    ans_log("dump: controller up again, %u namespaces", a->ctrl.nluns);
    return SP_RETURN_FOUND;
}

ULONG
AnsFindAdapter(PVOID dev, PVOID context, PVOID bus, PCHAR argument,
               PPORT_CONFIGURATION_INFORMATION config, PBOOLEAN again)
{
    PANS_ADAPTER a = dev;
    struct ans_dsd dsd;
    LARGE_INTEGER now;
    ULONG r;
    int pr;

    UNREFERENCED_PARAMETER(context);
    UNREFERENCED_PARAMETER(bus);
    UNREFERENCED_PARAMETER(again);

    /* The dump_ copy of the driver (crash dump, hibernation) */
    if (config->DumpMode != 0 || dump_argument(argument))
        return dump_find(a, config);

    ans_log("find: ans build %s", BUILD);
    a->env.dev = dev;
    if (!ans_log_keep(dev))
        return refuse(a, SP_RETURN_ERROR);

    /* the first time, or again after a refusal: Storport has not started the device yet */
    if (a->phase == ANS_PHASE_LOADED || a->phase == ANS_PHASE_REFUSED) {
        now.QuadPart = 0;
        StorPortQueryPerformanceCounter(dev, &a->env.freq, &now);
        r = StorPortInitializeEvent(dev, &a->env.wake, StorSynchronizationEvent, FALSE);
        if (r != STOR_STATUS_SUCCESS) {
            ans_log("find: cannot set up the event (0x%x)", r);
            return refuse(a, SP_RETURN_ERROR);
        }
        r = set_features(dev); /* Storport takes it once */
        if (r != STOR_STATUS_SUCCESS) {
            ans_log("find: StorPortSetFeatureList failed (0x%x)", r);
            return refuse(a, SP_RETURN_ERROR);
        }
    } else {
        /* again, after a stop (rebalance, or the device was stopped and started) */
        ans_log("find: called again; mapping again");
        RtlZeroMemory(a->scsi_state.hidden, sizeof(a->scsi_state.hidden));
    }

    r = read_dsd(a, &dsd);
    if (r != SP_RETURN_FOUND)
        return refuse(a, r);
    r = map_ranges(a, config, &dsd);
    if (r != SP_RETURN_FOUND)
        return refuse(a, r);
    if (!a->worker) {
        r = StorPortInitializeWorker(dev, &a->worker);
        if (r != STOR_STATUS_SUCCESS) {
            ans_log("find: cannot set up the work item (0x%x)", r);
            return refuse(a, SP_RETURN_ERROR);
        }
    }
    if (!a->bounce) {
        r = alloc_bounce(a);
        if (r != STOR_STATUS_SUCCESS) {
            ans_log("find: no memory for the bounce buffer (0x%x)", r);
            return refuse(a, SP_RETURN_ERROR);
        }
    }

    /* Handed over stopped? Leaves both lines low before Storport connects them. */
    pr = ans_probe(&a->core, &a->env);
    if (pr != ANS_OK) {
        ans_log("find: the controller was not handed over stopped (%d): not taken", pr);
        return refuse(a, SP_RETURN_ERROR);
    }

    a->config.io_depth = ANS_IO_DEPTH;
    a->config.max_transfer = ANS_MAX_TRANSFER_BYTES;
    a->config.before_queues = before_queues; /* every start sends what stornvme's sends */
    a->config.ctx = a;
    fill_config(config);

    r = StorPortSetAdapterBusType(dev, ANS_BUS_TYPE_NVME);
    if (r != STOR_STATUS_SUCCESS) {
        ans_log("find: StorPortSetAdapterBusType failed (0x%x)", r);
        return refuse(a, SP_RETURN_ERROR);
    }
    fill_handoff(a, config);

    set_phase(a, ANS_PHASE_FOUND);
    ans_log("find: done; Storport connects the interrupts next");
    return SP_RETURN_FOUND;
}

ULONG DriverEntry(PVOID driver, PVOID registry)
{
    HW_INITIALIZATION_DATA init;
    ULONG status;

    ans_log_init();
    ans_log_set(ANS_LC_PHASE, (long)ANS_PHASE_LOADED);

    RtlZeroMemory(&init, sizeof(init));
    init.HwInitializationDataSize = sizeof(init);

    /* The device is enumerated by ACPI, as the in-box storufs.sys registers. */
    init.AdapterInterfaceType = ACPIBus;

    /* The field is a PVOID because virtual miniports put another type of routine here. */
#pragma warning(suppress : 4152)
    init.HwFindAdapter = AnsFindAdapter;
    init.HwInitialize = AnsInitialize;
    init.HwStartIo = AnsStartIo;
    init.HwInterrupt = AnsInterrupt;
    init.HwResetBus = AnsResetBus;
    init.HwAdapterControl = AnsAdapterControl;
    init.HwUnitControl = AnsUnitControl;

    init.DeviceExtensionSize = sizeof(ANS_ADAPTER);
    init.SrbExtensionSize = sizeof(struct ans_srb_ext);
    init.NumberOfAccessRanges = ANS_NODE_RANGES;
    /* INQUIRY and the like are answered by the CPU; reads and writes are never mapped */
    init.MapBuffers = STOR_MAP_NON_READ_WRITE_BUFFERS;
    init.NeedPhysicalAddresses = TRUE;
    init.TaggedQueuing = TRUE;
    init.AutoRequestSense = TRUE;
    init.MultipleRequestPerLu = TRUE;
    /* Classic SCSI_REQUEST_BLOCK. ScsiAdapterFilterResourceRequirements is answered before
       HwFindAdapter (filter_resources()). */
    init.FeatureSupport = STOR_FEATURE_ADAPTER_CONTROL_PRE_FINDADAPTER |
                          STOR_FEATURE_DEVICE_NAME_NO_SUFFIX;

    status = StorPortInitialize(driver, registry, &init, NULL);
    ans_log("driver: ans build %s loaded, StorPortInitialize 0x%x", BUILD, status);
    return status;
}
