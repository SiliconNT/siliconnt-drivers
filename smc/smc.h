/* SPDX-License-Identifier: MIT */
/*
 * The SMC driver's device: what driver.c and env_kmdf.c share.
 *
 * Locking: the interrupt lock (WdfInterruptAcquireLock) guards everything below that is not
 * set in EvtDevicePrepareHardware, and is the coprocessor layer's lock (coproc_env.h). The
 * interrupt handler holds it already. It exists only between EvtInterruptEnable and
 * EvtInterruptDisable, so the SMC is started and stopped in
 * EvtDeviceD0EntryPostInterruptsEnabled and EvtDeviceD0ExitPreInterruptsDisabled, and the
 * queue is power-managed.
 *
 * event_lock guards the events and their listeners. The DPC holds it from before it takes the
 * interrupt lock until the last listener was called, so events are delivered in order, and a
 * listener that was removed is not called any more.
 */
#ifndef SMC_SMC_H
#define SMC_SMC_H

#include <ntddk.h>
#include <wdf.h>

#include "../coproc/rtkit.h"
#include "log.h"

struct coproc_env {
    WDFINTERRUPT irq; /* the mailbox's "message received" line, "smc-2" */
    KEVENT wake;      /* set by the DPC after it handled the messages */
};

struct coproc_regs {
    PUCHAR base;
};

/* Where the SMC stands, and who handles its messages. */
enum smc_state {
    SMC_OFF = 0,      /* not started, or quiesced */
    SMC_STARTING,     /* RTKit boots: coproc_rtkit_boot() handles the messages */
    SMC_INITIALIZING, /* INITIALIZE sent, waiting for the shared area's address: the DPC */
    SMC_READY,        /* keys can be read and written: the DPC */
    SMC_STOPPING,     /* RTKit quiesces: coproc_rtkit_quiesce() handles the messages */
    SMC_BROKEN,       /* the SMC did not start: nothing until the next start */
};

typedef struct _SMC_DEVICE {
    struct coproc_env env;
    struct coproc_regs asc;      /* "smc-0": control register and mailbox */
    SIZE_T asc_size;
    PUCHAR sram;                 /* "smc-region": the SMC's SRAM, mapped */
    ULONGLONG sram_pa;
    SIZE_T sram_size;
    struct coproc_rtkit rtk;
    enum smc_state state;
    ULONGLONG shmem;             /* the shared area: the SMC's address, in "smc-region" */
    UINT8 id;                    /* the last command's id */
    BOOLEAN reply_due;           /* the last command is not answered yet */
    ULONGLONG reply;
    KSPIN_LOCK event_lock;
    LIST_ENTRY listeners;        /* struct siliconnt_smc_listener */
    ULONG events[ASC_RX_RING];   /* those of one DPC, which empties the receive ring once */
    ULONG event_count;
} SMC_DEVICE, *PSMC_DEVICE;

WDF_DECLARE_CONTEXT_TYPE_WITH_NAME(SMC_DEVICE, smc_get)

void smc_lock(PSMC_DEVICE d);
void smc_unlock(PSMC_DEVICE d);

#endif
