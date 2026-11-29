/* SPDX-License-Identifier: MIT */
/*
 * What the core needs from the environment it runs in.
 *
 * The core (this directory) drives the disk controller and touches nothing else. Each
 * environment it is built into implements, in one C file, every function of the
 * coprocessor layer's coproc_env.h and the one below: the Windows miniport and the
 * firmware. Calls arrive one at a time: the environment makes sure that only one thread
 * is inside the core at any moment (SiliconNT findings/0071).
 *
 * The core calls coproc_env_dma_alloc() and coproc_env_dma_free() only from inside
 * ans_start() and ans_stop(), and coproc_env_wait() only from inside ans_start(),
 * ans_stop() and ans_admin(). It never calls them from ans_isr() or ans_mbox_service().
 *
 * An environment whose core was taken over (ans_takeover()) does not allocate: it keeps
 * what coproc_env_dma_free() gives back and hands it out again, the smallest block that
 * is large enough, zeroed; when none is, the allocation fails.
 */
#ifndef ANS_ENV_H
#define ANS_ENV_H

#include "../../coproc/coproc_env.h"

/* The register ranges of the controller the core uses (findings/0071). */
enum ans_region {
    ANS_RGN_NVME = 0, /* NVMe and NVMMU registers */
    ANS_RGN_ASC = 1,  /* coprocessor control at +0, mailbox at +0x8000 */
    ANS_RGN_SART = 2, /* the SART in front of the coprocessor */
    ANS_RGN_PMGR = 3, /* the controller's one 32-bit power state register, 4 bytes */
    ANS_RGN_COUNT
};

/* The environment's handle for the register range rgn. */
struct coproc_regs *ans_env_regs(struct coproc_env *env, enum ans_region rgn);

#endif
