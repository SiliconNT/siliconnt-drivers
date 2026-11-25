/* SPDX-License-Identifier: MIT */
/*
 * The miniport's per-adapter state, shared by miniport.c (the Storport entry points)
 * and env_storport.c (the core's environment on Windows).
 */
#ifndef ANS_ADAPTER_H
#define ANS_ADAPTER_H

#include <miniport.h> /* base types and INTERFACE_TYPE; storport.h does not include it */
#include <storport.h>

#include "core/ans_core.h"
#include "log.h"
#include "protocol.h"
#include "scsi.h"

#if NTDDI_VERSION < NTDDI_WIN10_VB
#error "the Storport event functions this driver waits with need NTDDI_WIN10_VB or later"
#endif

/* Commands in flight at once: the core's tags 0..61 (findings/0090 conclusion 3). */
#define ANS_IO_DEPTH ANS_MAX_IO_DEPTH
/* 63 pages: any buffer of this size, wherever it starts, spans at most 64 pages. */
#define ANS_MAX_TRANSFER_BYTES (63u * 4096u)
#define ANS_MAX_SEGMENTS 64
/* One LUN per namespace, LUN = namespace number - 1 (findings/0090 conclusion 2). */
#define ANS_MAX_LUNS 255
/* The miniport's own buffer for the data of the commands it runs itself. */
#define ANS_BOUNCE_BYTES ANS_MAX_TRANSFER_BYTES

/*
 * The core's environment on Windows (ans_env.h). Every call into the core is made
 * with Storport's interrupt lock held (findings/0071 conclusion 5): HwInterrupt gets it
 * from Storport, HwStartIo, the DPC and HwResetBus through StorPortSynchronizeAccess,
 * and the passive callers (passive initialization, the worker) with ans_env_enter().
 * Only those call the core's calls that wait or allocate; there the environment gives
 * the lock up while it waits or allocates. Once Storport has disconnected the interrupt
 * (ScsiStopAdapter for a stop or a removal), the lock takes nothing and nothing else runs.
 * The crash dump's copy of the driver has no lock, no interrupts and no clock of Storport's:
 * one processor, one call at a time, waits spin (findings/0091 conclusion 2).
 */
struct ans_env {
    void *dev;                                /* the device extension */
    volatile UCHAR *base[ANS_RGN_COUNT];      /* mapped _CRS memory ranges, in order */
    ULONG length[ANS_RGN_COUNT];
    bool dump;                                /* the crash dump's copy (findings/0093) */
    bool passive;                             /* the lock was taken by ans_env_enter() */
    STOR_LOCK_HANDLE lock;
    STOR_EVENT wake;                          /* set by the DPC after every interrupt */
    LARGE_INTEGER freq;                       /* performance counter frequency */
    volatile LONG mbox_reads;                 /* messages read out of the mailbox FIFO */
    volatile LONG completions;                /* completions the core took off a queue */
    volatile bool waiting;                    /* a passive caller sleeps in ans_env_wait() */
};

/* PASSIVE_LEVEL only: take and give back the interrupt lock around a call that waits. */
void ans_env_enter(struct ans_env *env);
void ans_env_leave(struct ans_env *env);

/* What the worker does for a request (struct ans_srb_ext.job). */
enum ans_job {
    ANS_JOB_NONE = 0,
    ANS_JOB_SCSI,     /* a SCSI command that needs admin commands */
    ANS_JOB_PROTOCOL, /* SRB_FUNCTION_IO_CONTROL or _PROTOCOL_COMMAND */
    ANS_JOB_RESET,    /* a reset: recover the controller */
    ANS_JOB_POWER,    /* D3: bring the controller down */
};

/* Each request's own memory (HW_INITIALIZATION_DATA.SrbExtensionSize). */
struct ans_srb_ext {
    PSCSI_REQUEST_BLOCK next; /* in the worker's queue */
    enum ans_job job;
    struct ans_scsi_reply scsi;
    struct ans_proto_reply proto;
};

/* A tag the worker uses for a command of its own on the I/O queue. */
#define ANS_TAG_WORKER ((PSCSI_REQUEST_BLOCK)(ULONG_PTR)1)

/*
 * What this copy of the driver leaves for its crash dump copy (findings/0093). HwFindAdapter
 * puts the address into PORT_CONFIGURATION_INFORMATION.MiniportDumpData; Storport copies the
 * pointer when the dump stack is built and hands it to the dump copy's HwFindAdapter. The dump
 * copy is the same file loaded once more, and takes nothing from another build.
 */
#define ANS_HANDOFF_MAGIC   0x66446e41u /* "AnDf" */
#define ANS_HANDOFF_VERSION 1
#define ANS_HANDOFF_BUILD   48
struct ans_handoff {
    volatile ULONG magic;                /* 0 while the rest changes; set last, with release */
    ULONG version;
    ULONG size;                          /* sizeof(struct ans_handoff) */
    ULONG core_size;                     /* sizeof(struct ans_core) */
    ULONG adapter_size;                  /* sizeof(ANS_ADAPTER) */
    char build[ANS_HANDOFF_BUILD];       /* build id and compile time of the copy that filled it */
    const struct ans_core *core;         /* that copy's core */
    volatile UCHAR *base[ANS_RGN_COUNT]; /* its mapped ranges, which the dump copy uses too */
    ULONG length[ANS_RGN_COUNT];
    uint32_t sart_version;               /* from _DSD, which the dump copy cannot evaluate */
    bool ioq_registers;
};

typedef struct _ANS_ADAPTER {
    struct ans_env env;
    struct ans_core core;
    struct ans_config config;
    enum ans_phase phase;                /* where the adapter stands (log.h); also in the log */
    bool found;                          /* HwFindAdapter succeeded once */
    bool disk_present;                   /* the controller is up: SCSI answers for the disks */
    bool dump;                           /* this is the crash dump's copy (findings/0093) */
    struct ans_handoff handoff;          /* what this copy leaves for its crash dump copy */

    /* the namespaces as LUNs, and what the SCSI layer reads; under the interrupt lock */
    struct ans_scsi_ctrl ctrl;
    uint8_t luns[ANS_MAX_LUNS];
    struct ans_scsi_state scsi_state;    /* kept over a stop and start of the device */
    char serial[21];                     /* as identified last; kept while the controller is down */
    uint16_t cntlid;

    STOR_DPC dpc;
    bool dpc_ready;                      /* dpc initialized (HwInitialize) */

    /* commands in flight, by tag; under the interrupt lock */
    PSCSI_REQUEST_BLOCK tags[ANS_IO_DEPTH];
    struct ans_segment segs[ANS_MAX_SEGMENTS]; /* the command being sent; interrupt lock */
    struct ans_range ranges[ANS_MAX_RANGES];   /* the UNMAP being sent; interrupt lock */

    /* the worker and what it has to do; under the interrupt lock */
    PVOID worker;
    bool worker_queued;                  /* queued or running */
    STOR_EVENT idle;                     /* set when the worker found nothing more to do */
    PSCSI_REQUEST_BLOCK queue_head, queue_tail;
    PSCSI_REQUEST_BLOCK resets;          /* reset requests waiting for the recovery */
    bool recover;                        /* recover the controller (HwResetBus, a reset) */
    bool recovering;                     /* a recovery is due or running: I/O is answered BUSY */
    bool kick_worker;                    /* after_core() asked for a recovery: queue the worker */
    bool powered_down;                   /* D3: the controller stays down */
    bool worker_done;                    /* the worker's own command on the I/O queue ended */
    struct ans_completion worker_cqe;
    bool dpc_wanted;                     /* the interrupt handler should queue the DPC */

    /* stop and removal */
    bool pnp_stop;                       /* SRB_FUNCTION_PNP came: ScsiStopAdapter brings it down */
    PSCSI_REQUEST_BLOCK pnp_srb;         /* that request, until the worker is idle */

    /* the worker's buffer for the data of its commands, physically contiguous */
    PUCHAR bounce;
    PHYSICAL_ADDRESS bounce_pa;
} ANS_ADAPTER, *PANS_ADAPTER;

/*
 * The crash dump's copy gets its device extension from diskdump's 64 KiB heap, which also
 * holds diskdump's own context (about 1.2 KiB) and the block headers (findings/0091
 * conclusion 2): larger, and no dump could be written.
 */
C_ASSERT(sizeof(ANS_ADAPTER) <= 60u * 1024u);

#endif
