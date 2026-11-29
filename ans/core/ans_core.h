/* SPDX-License-Identifier: MIT */
/*
 * The core: everything that talks to the internal disk controller of an Apple silicon
 * Mac (ANS): the coprocessor and its mailbox, the SART, the RTKit protocol, the NVMe
 * queues and the reset through the power manager. The coprocessor and the RTKit protocol
 * are the coprocessor layer's (../../coproc). It reaches the outside world only through
 * ans_env.h, so the same code runs in the Windows miniport and in the firmware.
 * What m1n1's and Linux's drivers, which it follows, do: SiliconNT findings/0072.
 *
 * The core sends whatever NVMe command its caller wants; it checks only what the
 * hardware needs (tags, memory described by PRPs, block ranges), not which command it
 * is. Which commands may reach the disk is for the operating system to say.
 *
 * Use:
 *   - The caller allocates a struct ans_core, fills it with zeros once, and keeps it
 *     for as long as the device exists. Its contents are the core's own.
 *   - Only one call is inside the core at a time (the environment holds a lock).
 *   - ans_probe() (optional) checks that the controller was handed over stopped.
 *   - ans_start() brings the controller up; ans_get_info() then says what controller
 *     it is and ans_get_ns() what namespaces it has. ans_get_stats() counts what went
 *     wrong along the way.
 *   - ans_rw(), ans_flush(), ans_deallocate() and ans_command() hand a command to the
 *     controller; it completes in ans_isr(). ans_admin() runs an admin command and
 *     waits for it.
 *   - ans_isr() is called from the interrupt handler, or in a loop by an environment
 *     that polls; ans_mbox_service() afterwards, outside the interrupt handler.
 *   - ans_stop() brings the controller down again: for the next owner, or for another
 *     ans_start().
 *   - ans_takeover() takes over a core another copy of the caller left behind, stopped
 *     wherever it was: the crash dump's copy of the Windows driver. It then brings the
 *     controller down with ans_stop() and up again with ans_start().
 */

#ifndef ANS_CORE_H
#define ANS_CORE_H

#include "ans_env.h"
#include "nvme.h"
#include "sart.h"
#include "../../coproc/rtkit.h"

/*
 * Tags 0..61 at this interface. The controller sees them as 1..62: its two queues share
 * one numbering, number 0 belongs to the admin queue and 62 is the highest Linux uses
 * (findings/0072). 63 commands at most are with the controller.
 */
#define ANS_MAX_IO_DEPTH 62
#define ANS_MAX_TRANSFER (512u * 4096u)   /* one PRP list page, not chained */

#define ANS_MAX_NAMESPACES 255 /* as Windows's own NVMe driver (findings/0092) */
#define ANS_MAX_RANGES 256     /* ranges of one ans_deallocate() */

enum ans_state {
    ANS_OFF = 0,  /* stopped and handed back cleanly (or never started) */
    ANS_STARTING, /* inside ans_start() */
    ANS_READY,    /* commands can be sent */
    ANS_STOPPING, /* inside ans_stop() */
    ANS_FAILED,   /* stopped after an error, or not handed back cleanly; no more commands */
    ANS_STUCK,    /* the coprocessor was stopped while it ran: it does not start again in
                     this boot (R47) */
    ANS_CRASHED,  /* the coprocessor crashed; only ans_stop() still does anything */
};

/* Results: 0 for success, a negative value for an error. */
enum ans_result {
    ANS_OK = 0,
    ANS_ERR_STATE = -1,   /* not allowed in the current state */
    ANS_ERR_INVALID = -2, /* bad argument or configuration */
    ANS_ERR_RUNNING = -3, /* the coprocessor was already running: not taken over */
    ANS_ERR_TIMEOUT = -4, /* the coprocessor or the controller did not answer in time */
    ANS_ERR_NOMEM = -5,   /* the environment could not allocate device memory */
    ANS_ERR_DEVICE = -6,  /* the coprocessor or the controller answered wrong */
    ANS_ERR_PRP = -7,     /* the command's memory cannot be described by PRPs */
    ANS_ERR_BUSY = -8,    /* the tag is in flight already */
    ANS_ERR_CRASHED = -9  /* the coprocessor crashed */
};

/*
 * What ans_start() asks the controller to identify. The caller says ALL at the first start
 * of a core; afterwards what the last start identified stays when it says less.
 */
enum ans_identify {
    ANS_IDENTIFY_ALL = 0,    /* the controller and its namespaces */
    ANS_IDENTIFY_NONE,       /* nothing */
    ANS_IDENTIFY_CONTROLLER, /* not the namespaces */
};

struct ans_core;

/*
 * Called by ans_start() once the controller is identified, before the I/O queues are
 * made: for the caller's own admin commands, sent with ans_admin(). Anything but ANS_OK
 * fails this try of the start, as a step of the start would.
 */
typedef int ans_before_queues_fn(struct ans_core *core, void *ctx);

/* What the environment tells the core. */
struct ans_config {
    bool ioq_registers;    /* nvme-secure-bar: write 0x1200 and 0x1208 after the I/O queues
                              are made (findings/0057) */
    uint32_t sart_version; /* 0, 2, 3 or 4: the device tree's sart-version (findings/0138) */
    uint32_t io_depth;     /* I/O tags in flight at once, 1..ANS_MAX_IO_DEPTH */
    uint32_t max_transfer; /* the largest read or write in bytes, at most ANS_MAX_TRANSFER;
                              checked against the controller's MDTS at start. 0: as much as
                              the controller takes (its MDTS, at most ANS_MAX_TRANSFER);
                              ans_info.max_transfer says how much that is */
    enum ans_identify identify;
    ans_before_queues_fn *before_queues; /* NULL: none */
    void *ctx;                           /* handed to before_queues */
};

/*
 * What ans_start() found out, the last time it asked (enum ans_identify). The strings are
 * ASCII, padded with spaces, ended by NUL. From nn on: fields of the identify controller
 * data, as the controller gives them.
 */
struct ans_info {
    uint64_t blocks;     /* namespace 1: number of blocks; 0 without it */
    uint32_t block_size; /* bytes per block */
    uint32_t mdts_bytes; /* largest transfer the controller takes; 0 = no limit */
    uint32_t max_transfer; /* the largest read or write ans_rw() takes, bytes: what ans_config
                              says or, when that is 0, what the controller takes */
    char serial[21];
    char model[41];
    char firmware[9];
    uint32_t nn;      /* highest namespace number */
    uint32_t version; /* VER, 0 on the Apple controllers seen */
    uint32_t vs;      /* the version register (VS, offset 8 of the NVMe registers) */
    uint32_t sanicap;
    uint16_t vid;
    uint16_t ssvid;
    uint16_t oacs;    /* optional admin commands */
    uint16_t oncs;    /* optional NVM commands; bit 2: ans_deallocate() works */
    uint16_t wctemp;  /* warning and critical temperature, kelvin; 0 not reported */
    uint16_t cctemp;
    uint8_t vwc;      /* bit 0: there is a volatile write cache */
    uint8_t frmw;     /* firmware slots */
    uint8_t lpa;
    uint8_t fna;
    uint8_t npss;
    uint8_t fwug;     /* firmware update granularity, 4 KiB units; 0xff: no restriction */
    uint64_t cap;     /* the capabilities register (CAP, offset 0 of the NVMe registers) */
    uint32_t rtd3e;   /* RTD3 entry latency, microseconds; 0 not reported */
    uint8_t rab;      /* recommended arbitration burst */
    uint16_t cntlid;  /* controller identifier */
};

/* One namespace, as ans_start() identified it. */
struct ans_ns {
    uint64_t blocks;     /* NSZE; 0: no such namespace, or an inactive one */
    uint32_t block_size; /* bytes per block */
    bool usable;         /* the core can read and write it: 512 to 4096 bytes per block, no
                            metadata, no end-to-end protection */
    uint8_t nsfeat;
    uint8_t lbaf;        /* the LBA format in use (FLBAS bits 0-3) */
    uint8_t dps;         /* protection type, bits 0-2 */
    uint8_t rescap;
    uint16_t metadata;   /* bytes of metadata per block */
    uint16_t npwg, npwa; /* preferred write granularity and alignment, blocks - 1 */
    uint16_t npdg, npda; /* preferred deallocate granularity and alignment, blocks - 1 */
    uint16_t nows;       /* optimal write size, blocks - 1 */
    uint16_t nvmsetid;   /* NVM set the namespace is in */
    uint16_t endgid;     /* endurance group the namespace is in */
    uint8_t nguid[16];
    uint8_t eui64[8];
};

/*
 * Things that went wrong without stopping the call that met them. Counted from the
 * first ans_start() on, never reset; all should stay 0.
 */
struct ans_stats {
    uint32_t msgs_ignored;       /* coprocessor messages of a kind the core does not know:
                                    logged and not answered, as m1n1 does */
    uint32_t msgs_refused;       /* coprocessor messages that needed an answer the core could
                                    not give (a buffer asked for while running, a second
                                    buffer): the core goes to ANS_FAILED */
    uint32_t msgs_lost;          /* messages dropped because the receive ring was full, or not
                                    sent because the send ring was full: ANS_FAILED */
    uint32_t nvmmu_inval_failed; /* NVMMU_TCB_STAT not 0 after a completion */
    uint32_t stray_completions;  /* completions for a tag that was not in flight */
};

/*
 * A physically contiguous piece of a command's memory, in device addresses. The first
 * piece may start at any multiple of 4; every other one starts on a 4 KiB boundary and
 * every one but the last ends on one (the rules of NVMe PRPs).
 */
struct ans_segment {
    uint64_t addr;
    uint32_t len;
};

/* A read or a write of one namespace. */
struct ans_rw {
    bool write;
    bool fua; /* force unit access: a write is on the medium, a read comes from it */
    uint32_t nsid;
    uint64_t lba; /* block number of the namespace */
    uint32_t blocks;
    const struct ans_segment *segs;
    uint32_t nsegs;
};

/* Blocks a namespace no longer needs. */
struct ans_range {
    uint64_t lba;
    uint32_t blocks;
};

/*
 * Called from ans_isr() for every I/O command that completed. status is 0 for success,
 * otherwise the NVMe status field of the completion (bits 0-7 code, 8-10 type).
 */
typedef void ans_done_fn(void *ctx, uint16_t tag, int status);

/* How a command ended. */
struct ans_completion {
    int status;       /* as for ans_done_fn */
    uint32_t result;  /* dword 0 of the completion */
    uint32_t result1; /* dword 1 */
    uint8_t phase;    /* the phase tag, dword 3 bit 16 */
};

/* What ans_isr() found: one bit for each kind of work there was. */
enum ans_isr_found {
    ANS_ISR_NOTHING = 0,
    ANS_ISR_MESSAGES = 1 << 0,    /* messages of the coprocessor: ans_mbox_service() next */
    ANS_ISR_COMPLETIONS = 1 << 1, /* completions, on either queue */
};

/* How far the hardware is up; the steps of ans_start() in order. */
enum ans_hw {
    ANS_HW_NONE = 0,
    ANS_HW_MEMORY,  /* device memory allocated */
    ANS_HW_CPU_RUN, /* the coprocessor's RUN bit may be set */
    ANS_HW_RTKIT,   /* the coprocessor is running and talking */
    ANS_HW_NVME_EN, /* the admin queue is set up, CC.EN may be set */
    ANS_HW_IOCQ,    /* the I/O completion queue exists */
    ANS_HW_IOSQ,    /* the I/O submission queue exists */
};

struct ans_core {
    enum ans_state state;
    enum ans_hw hw;
    uint32_t admin_cancels; /* ans_cancel_admin() calls; an ans_admin() that sees it change
                               gives up */
    struct coproc_env *env;
    struct coproc_regs *regs[ANS_RGN_COUNT];
    struct ans_config config;
    struct ans_info info;
    struct ans_ns ns[ANS_MAX_NAMESPACES]; /* by namespace number, from 1 */
    uint32_t nvmmu_inval_failed; /* for ans_get_stats() */
    uint32_t stray_completions;
    struct ans_sart sart;
    struct coproc_rtkit rtkit;
    struct ans_nvme nvme;
};

/*
 * ans_start(), ans_stop() and ans_admin() wait, and are the only calls that call
 * coproc_env_wait(); the first two are the only ones that allocate or free device memory.
 * The others never wait, allocate or free, and may be called with the environment's lock
 * held at any IRQL.
 *
 * ans_start() starts from ANS_OFF or a stopped ANS_FAILED. It fails without touching
 * anything when the RUN bit is set already (the controller is not taken over). Once it
 * has begun, a failure brings the controller down again (RUN cleared, then the reset);
 * it is not tried again, as stornvme does not try again. The state is then ANS_FAILED,
 * ANS_STUCK or ANS_CRASHED.
 *
 * ans_stop() brings the controller down the normal way: queues deleted, NVMe shutdown, CC.EN
 * off, the coprocessor asleep, RUN off, the reset. The shutdown does not promise that the
 * volatile write cache reaches the medium: an owner that hands the controller on flushes
 * every namespace first. A step that fails does not keep the later ones from being taken,
 * so a controller that answers no more NVMe commands can still be started again as long
 * as its coprocessor went to sleep (ANS_FAILED); one whose coprocessor did not cannot
 * (ANS_STUCK). ans_start() afterwards works; that is how a controller is recovered.
 *
 * ans_stop() never calls done for commands still in flight; the caller completes those
 * itself.
 *
 * After ans_mbox_service(), ans_admin() or a refused command the caller looks at
 * ans_get_state():
 *   ANS_CRASHED  the coprocessor crashed; the core has stopped the controller on the spot
 *                (CC.EN untouched, RUN off, the reset) and no command in flight will
 *                complete: the caller completes them as failed. It cannot be started again
 *                in this boot. After a crash the core never touches the NVMe registers
 *                again.
 *   ANS_FAILED   the conversation with the coprocessor failed. The core takes no more
 *                commands but leaves the controller running: commands in flight may still
 *                complete, and their memory is still the controller's. The caller brings
 *                it down with ans_stop() (the coprocessor goes to sleep first), completes
 *                what is left in flight, and may start it again.
 *
 * ans_rw(), ans_flush(), ans_deallocate(), ans_command(): tag is 0..io_depth-1, not in
 * flight. On ANS_OK the command is with the controller and done is called for it once;
 * otherwise it is not and done is not.
 *
 *   ans_flush()       makes what the namespace's volatile cache holds reach the medium;
 *                     nsid 0xffffffff means every namespace
 *   ans_deallocate()  tells the namespace which blocks are no longer needed (TRIM)
 *   ans_command()     any command for the I/O queue; opcode, flags, nsid and cdw10-15 of
 *                     cmd are used, its memory is what segs says (nsegs 0: none)
 *
 * ans_admin() runs any admin command and waits for it, at most timeout_us: while the core
 * is ready, or from config.before_queues inside ans_start(). One at a time, only a caller
 * that may wait, and never while ans_stop() runs or the other way round (both use the
 * admin queue). While it waits, ans_isr() and the I/O calls go on. ANS_OK: *cqe says how
 * it ended. Otherwise it did not end: after ANS_ERR_TIMEOUT or ANS_ERR_STATE the
 * controller may still have it, and no further admin command is sent until the controller
 * was brought down and up again. ans_cancel_admin() makes an ans_admin() of a ready core
 * that is waiting give up (ANS_ERR_STATE).
 *
 * ans_fatal() whether CSTS.CFS says the controller gave up: it will not answer, and only
 * bringing it down and up again helps. Reads a register.
 *
 * ans_completion_read(), only from inside done: that command's completion.
 *
 * ans_takeover() makes *core what *from is, with env as its environment, for a caller that
 * takes over from another copy of itself which will never run again and may have stopped
 * anywhere, even half way through a call: the crash dump's copy of the Windows driver, the
 * other copy frozen by the crash (findings/0093). from is only read. A call from was inside
 * counts as failed (ANS_FAILED). The caller's environment gives the device memory the
 * other copy had back out again when ans_start() asks for it (ans_env.h).
 */
int ans_probe(struct ans_core *core, struct coproc_env *env);
int ans_start(struct ans_core *core, struct coproc_env *env, const struct ans_config *config);
void ans_stop(struct ans_core *core);
int ans_rw(struct ans_core *core, uint16_t tag, const struct ans_rw *rw);
int ans_flush(struct ans_core *core, uint16_t tag, uint32_t nsid);
int ans_deallocate(struct ans_core *core, uint16_t tag, uint32_t nsid,
                   const struct ans_range *ranges, uint32_t nranges);
int ans_command(struct ans_core *core, uint16_t tag, const struct ans_nvme_cmd *cmd,
                const struct ans_segment *segs, uint32_t nsegs);
int ans_admin(struct ans_core *core, const struct ans_nvme_cmd *cmd,
              const struct ans_segment *segs, uint32_t nsegs, uint32_t timeout_us,
              struct ans_completion *cqe);
void ans_cancel_admin(struct ans_core *core);
void ans_completion_read(struct ans_core *core, int status, struct ans_completion *cqe);
bool ans_fatal(struct ans_core *core);
uint32_t ans_isr(struct ans_core *core, ans_done_fn *done, void *ctx);
void ans_mbox_service(struct ans_core *core);
void ans_takeover(struct ans_core *core, const struct ans_core *from, struct coproc_env *env);

enum ans_state ans_get_state(const struct ans_core *core);
const char *ans_state_name(enum ans_state state); /* "off", "ready" ... for logs */
const struct ans_info *ans_get_info(const struct ans_core *core);
/* Namespace nsid (1..info->nn) if the controller has it and it has blocks, else NULL. */
const struct ans_ns *ans_get_ns(const struct ans_core *core, uint32_t nsid);
void ans_get_stats(const struct ans_core *core, struct ans_stats *stats);

#endif
