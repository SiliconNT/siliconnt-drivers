/* SPDX-License-Identifier: MIT */
/*
 * The core: everything that talks to the internal disk controller of an Apple silicon
 * Mac (ANS): the coprocessor and its mailbox, the SART, the RTKit protocol, the NVMe
 * queues and the reset through the power manager. It reaches the outside world only
 * through ans_env.h, so the same code runs in the Windows miniport, the m1n1 test
 * guest, the model test on the host and the firmware. SiliconNT findings/0071
 * conclusions 16-24 say why it is built this way, findings/0090 conclusion 3 and
 * findings/0092 what versions 2 to 5 of the interface add, findings/0093 version 6.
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
 *   - ans_halt() stops the controller's DMA at once, without waiting; ans_stop() then
 *     gives back the memory. The controller cannot be started again in this boot.
 *   - ans_takeover() takes over a core another copy of the caller left behind, stopped
 *     wherever it was: the crash dump's copy of the Windows driver. It then brings the
 *     controller down with ans_stop() and up again with ans_start().
 */

#ifndef ANS_CORE_H
#define ANS_CORE_H

#include "ans_env.h"
#include "asc.h"
#include "nvme.h"
#include "rtkit.h"
#include "sart.h"

/* The interface only grows; environments check this when they need something new. */
#define ANS_CORE_API_VERSION 6

/*
 * Tags 0..61 at this interface. The controller sees them as 1..62: its two queues share
 * one numbering, number 0 belongs to the admin queue and 62 is the highest Linux uses
 * (findings/0090 conclusion 3). 63 commands at most are with the controller.
 */
#define ANS_MAX_IO_DEPTH 62
#define ANS_MAX_TRANSFER (512u * 4096u)   /* one PRP list page, not chained */

#define ANS_MAX_NAMESPACES 255 /* as Windows's own NVMe driver (findings/0090 conclusion 2) */
#define ANS_MAX_RANGES 256     /* ranges of one ans_deallocate() */
#define ANS_START_RETRIES 2    /* ans_start() tries at most this many times more */

enum ans_state {
    ANS_OFF = 0,  /* stopped and handed back cleanly (or never started) */
    ANS_STARTING, /* inside ans_start() */
    ANS_READY,    /* commands can be sent */
    ANS_STOPPING, /* inside ans_stop() */
    ANS_FAILED,   /* stopped after an error, or not handed back cleanly; no more commands */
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
    ANS_ERR_DENIED = -7,  /* an NVMe command whose memory PRPs cannot describe (0xD8) */
    ANS_ERR_PRP = -8,     /* the command's memory cannot be described by PRPs */
    ANS_ERR_BUSY = -9,    /* the tag is in flight already */
    ANS_ERR_CRASHED = -10 /* the coprocessor crashed */
};

/*
 * Which NVMe commands ans_start() sends beyond those every owner needs (identify the
 * controller and each namespace, make the I/O queues). findings/0092 conclusion 7.
 */
enum ans_start_steps {
    ANS_START_PLAIN = 0, /* only those: the firmware and the m1n1 test guest, as an ordinary
                            UEFI NVMe driver brings a controller up */
    ANS_START_STORNVME,  /* also what Windows's own NVMe driver, stornvme.sys, sends at every
                            start: the Windows miniport */
    ANS_START_STORNVME_DUMP, /* what stornvme sends when it is loaded for a crash dump: as
                                ANS_START_STORNVME without interrupt coalescing, arbitration
                                and the temperature threshold (findings/0093) */
};

/*
 * The volatile write cache setting the owner made, for a controller that cannot save it
 * (ans_info.wc_saveable): the next start would lose it, so stornvme sets it again
 * (findings/0092 conclusion 7).
 */
enum ans_write_cache {
    ANS_WC_LEAVE = 0, /* none made: the controller's default stays */
    ANS_WC_OFF,
    ANS_WC_ON,
};

/*
 * What ans_start() asks the controller to identify; ANS_START_STORNVME and _DUMP only, and
 * only when an earlier start has identified everything (otherwise everything is). stornvme identifies
 * the namespaces once, when the device starts: a recovery keeps what is known, so that an
 * identify answered wrong then cannot take a disk away (findings/0092 conclusion 7).
 */
enum ans_identify {
    ANS_IDENTIFY_ALL = 0,    /* the controller and its namespaces: the device starts */
    ANS_IDENTIFY_NONE,       /* nothing: the controller is recovered */
    ANS_IDENTIFY_CONTROLLER, /* not the namespaces: recovered for a new firmware to take effect */
};

/* What the environment tells the core. findings/0071 conclusions 19, 32. */
struct ans_config {
    bool ioq_registers;    /* nvme-secure-bar: write 0x1200 and 0x1208 after the I/O queues are made */
    uint32_t sart_version; /* 0, 2, 3 or 4 */
    uint32_t io_depth;     /* I/O tags in flight at once, 1..ANS_MAX_IO_DEPTH */
    uint32_t max_transfer; /* the largest read or write in bytes, at most ANS_MAX_TRANSFER;
                              checked against the controller's MDTS at start. 0: as much as
                              the controller takes (its MDTS, at most ANS_MAX_TRANSFER);
                              ans_info.max_transfer says how much that is */
    enum ans_start_steps steps; /* 0 (a zeroed configuration): ANS_START_PLAIN */
    enum ans_write_cache write_cache; /* ANS_START_STORNVME and _DUMP only: what ans_start()
                                         sets again */
    enum ans_identify identify;       /* ANS_START_STORNVME and _DUMP only */
};

/*
 * What ans_start() found out, the last time it asked (enum ans_identify). The strings are
 * ASCII, padded with spaces, ended by NUL. From nn on: fields of the identify controller
 * data, as the controller gives them.
 */
struct ans_info {
    uint64_t blocks;     /* namespace 1: number of blocks */
    uint32_t block_size; /* bytes per block, 512..4096 */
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
    bool wc_saveable; /* the controller said the volatile write cache feature can be saved,
                         asked as stornvme asks (ans_start()); false when not asked */
    uint64_t cap;     /* the capabilities register (CAP, offset 0 of the NVMe registers) */
    uint32_t rtd3e;   /* RTD3 entry latency, microseconds; 0 not reported */
    uint8_t rab;      /* recommended arbitration burst */
    uint16_t cntlid;  /* controller identifier */
    /* ANS_START_STORNVME only: */
    uint16_t temp_threshold; /* the over temperature threshold in effect, kelvin; 0xffff when
                                the controller did not say */
    /* from identify with CNS 06h; 0 until the controller answers it, asked again at every
       start but ANS_IDENTIFY_NONE's; only ANS_IDENTIFY_ALL's begins with 0 */
    uint8_t dmrl;     /* most ranges of one dataset management command; 0: none said */
    uint8_t vsl, wzsl, wusl;
    uint32_t dmrsl;
    uint64_t dmsl;    /* most blocks of one dataset management command; 0: none said */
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
                                    buffer, one at the coprocessor's own address): the core
                                    goes to ANS_FAILED */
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

/* The commands of ANS_START_STORNVME whose failure stornvme does not mind (nvme.c). */
enum ans_optional_step {
    ANS_STEP_COMMAND_SET = 1 << 0, /* identify CNS 06h */
    ANS_STEP_COALESCING = 1 << 1,  /* set features 08h */
    ANS_STEP_ARBITRATION = 1 << 2, /* set features 01h */
    ANS_STEP_SAVEABLE = 1 << 3,    /* get features 06h, SEL 3 */
    ANS_STEP_TEMPERATURE = 1 << 4, /* get features 04h */
    ANS_STEP_WRITE_CACHE = 1 << 5, /* set features 06h */
};

/*
 * Device memory a core that was taken over (ans_takeover()) keeps when it gives it back,
 * to hand out again: it may not ask its environment for any.
 */
#define ANS_POOL_BLOCKS 16
struct ans_pooled {
    struct ans_dma dma; /* dma.size: how large the block is */
    bool in_use;
};

struct ans_core {
    enum ans_state state;
    enum ans_hw hw;
    uint32_t halts; /* ans_halt() calls; a wait that sees it change gives up */
    uint32_t admin_cancels; /* ans_cancel_admin() calls; an ans_admin() that sees it change
                               gives up */
    bool no_restart; /* the coprocessor was stopped while it was running: it does not start
                        again in this boot (R47) */
    bool teardown;   /* bringing the controller down: the limits of a stop, not of a start */
    bool identified; /* the controller and its namespaces, by a start of this core */
    uint32_t skip_steps; /* enum ans_optional_step: commands not answered in the ans_start()
                            now running, left out when it tries again */
    uint32_t no_answer;  /* the one that ended the start now running by not being answered */
    bool reuse_memory;   /* taken over: device memory only from pool[], never the environment */
    struct ans_pooled pool[ANS_POOL_BLOCKS];
    struct ans_env *env;
    struct ans_config config;
    struct ans_info info;
    struct ans_ns ns[ANS_MAX_NAMESPACES]; /* by namespace number, from 1 */
    struct ans_stats stats;
    struct ans_asc asc;
    struct ans_sart sart;
    struct ans_rtkit rtkit;
    struct ans_nvme nvme;
};

/*
 * ans_start(), ans_stop() and ans_admin() wait, and are the only calls that call
 * ans_env_wait(); the first two are the only ones that allocate or free device memory.
 * The others never wait, allocate or free, and may be called with the environment's lock
 * held at any IRQL.
 *
 * ans_start() fails without touching anything when the RUN bit is set already (the
 * controller is not taken over), the configuration is wrong, or the coprocessor was
 * stopped in this boot without being put to sleep first. Once it has begun, a failure
 * that another try may cure (the coprocessor or the controller did not answer) brings
 * the controller down again (RUN cleared, then the reset) and is tried again, at most
 * ANS_START_RETRIES times. When that does not help either, the controller is down and the
 * state is ANS_FAILED (or ANS_CRASHED). From ANS_FAILED the caller may start again.
 *
 * ans_stop() brings the controller down the normal way: queues deleted, NVMe shutdown (the
 * volatile cache reaches the medium), CC.EN off, the coprocessor asleep, RUN off, the
 * reset. A step that fails does not keep the later ones from being taken, so a controller
 * that answers no more NVMe commands can still be started again as long as its coprocessor
 * went to sleep. ans_start() afterwards works; that is how a controller is recovered.
 *
 * ans_stop() and ans_halt() never call done for commands still in flight; the caller
 * completes those itself.
 *
 * After ans_mbox_service(), ans_admin() or a refused command the caller looks at
 * ans_get_state():
 *   ANS_CRASHED  the coprocessor crashed; the core has stopped the controller on the spot
 *                (as ans_halt() does) and no command in flight will complete: the caller
 *                completes them as failed. It cannot be started again in this boot. After
 *                a crash the core never touches the NVMe registers again.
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
 *   ans_read()        a read of namespace 1 (version 1 of the interface)
 *
 * ans_admin() runs any admin command and waits for it, at most timeout_us; one at a time,
 * only a caller that may wait, and never while ans_stop() runs or the other way round (both
 * use the admin queue). While it waits, ans_isr() and the I/O calls go on.
 * ANS_OK: *cqe says how it ended. Otherwise it did not end: after ANS_ERR_TIMEOUT or
 * ANS_ERR_STATE the controller may still have it, and no further admin command is sent
 * until the controller was brought down and up again. ans_cancel_admin() makes a waiting
 * ans_admin() give up (ANS_ERR_STATE).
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
 * counts as failed (ANS_FAILED). From then on the core asks env for no device memory: what
 * ans_stop() gives back it keeps, and ans_start() takes from that, each block at least as
 * large as asked and zeroed, or fails with ANS_ERR_NOMEM. The caller brings the controller
 * down with ans_stop() (the coprocessor put to sleep first, so that it starts again), looks
 * at ans_can_start(), and brings it up with ans_start().
 */
int ans_probe(struct ans_core *core, struct ans_env *env);
int ans_start(struct ans_core *core, struct ans_env *env, const struct ans_config *config);
void ans_stop(struct ans_core *core);
void ans_halt(struct ans_core *core);
int ans_read(struct ans_core *core, uint16_t tag, uint64_t lba, uint32_t blocks,
             const struct ans_segment *segs, uint32_t nsegs);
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
bool ans_isr(struct ans_core *core, ans_done_fn *done, void *ctx);
void ans_mbox_service(struct ans_core *core);
void ans_takeover(struct ans_core *core, const struct ans_core *from, struct ans_env *env);

enum ans_state ans_get_state(const struct ans_core *core);
const struct ans_info *ans_get_info(const struct ans_core *core);
/* Namespace nsid (1..info->nn) if the controller has it and it has blocks, else NULL. */
const struct ans_ns *ans_get_ns(const struct ans_core *core, uint32_t nsid);
const struct ans_stats *ans_get_stats(const struct ans_core *core);
/* Whether ans_start() may be called now (off, or failed and stopped, and startable). */
bool ans_can_start(const struct ans_core *core);

#endif
