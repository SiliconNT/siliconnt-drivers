/* SPDX-License-Identifier: MIT */
/*
 * The coprocessor layer's environment (coproc_env.h) on KMDF. The MTP's buffers are in
 * "mtp-buffers", so coproc_env_dma_alloc() and coproc_env_dma_free() are not here.
 */

#include "mtp.h"

uint32_t coproc_env_read32(struct coproc_regs *regs, uint32_t offset)
{
    return READ_REGISTER_ULONG((volatile ULONG *)(regs->base + offset));
}

void coproc_env_write32(struct coproc_regs *regs, uint32_t offset, uint32_t value)
{
    WRITE_REGISTER_ULONG((volatile ULONG *)(regs->base + offset), value);
}

uint64_t coproc_env_read64(struct coproc_regs *regs, uint32_t offset)
{
    return READ_REGISTER_ULONG64((volatile ULONG64 *)(regs->base + offset));
}

void coproc_env_write64(struct coproc_regs *regs, uint32_t offset, uint64_t value)
{
    WRITE_REGISTER_ULONG64((volatile ULONG64 *)(regs->base + offset), value);
}

void coproc_env_udelay(struct coproc_env *env, uint32_t usec)
{
    UNREFERENCED_PARAMETER(env);
    KeStallExecutionProcessor(usec);
}

/*
 * Gives the mailbox's lock up and sleeps until its DPC says an interrupt came or usec ran
 * out, whichever is first; as ../smc/env_kmdf.c. Only at PASSIVE_LEVEL.
 */
uint32_t coproc_env_wait(struct coproc_env *env, uint32_t usec)
{
    LARGE_INTEGER timeout;
    ULONGLONG t0 = KeQueryInterruptTime(), us;

    WdfInterruptReleaseLock(env->irq);
    timeout.QuadPart = -10 * (LONGLONG)usec;
    KeWaitForSingleObject(&env->wake, Executive, KernelMode, FALSE, &timeout);
    WdfInterruptAcquireLock(env->irq);
    us = (KeQueryInterruptTime() - t0) / 10; /* 100 ns units */
    return us ? (uint32_t)us : 1;
}

/* m1n1's dma_wmb() and dma_rmb(): dmb oshst, dmb oshld. */
void coproc_env_wmb(struct coproc_env *env)
{
    UNREFERENCED_PARAMETER(env);
    __dmb(_ARM64_BARRIER_OSHST);
}

void coproc_env_rmb(struct coproc_env *env)
{
    UNREFERENCED_PARAMETER(env);
    __dmb(_ARM64_BARRIER_OSHLD);
}

void coproc_env_log(struct coproc_env *env, const char *fmt, ...)
{
    va_list ap;

    UNREFERENCED_PARAMETER(env);
    va_start(ap, fmt);
    mtp_vlog(fmt, ap);
    va_end(ap);
}
