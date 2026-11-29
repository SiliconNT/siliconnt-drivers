/* SPDX-License-Identifier: MIT */
/*
 * The coprocessor layer's environment (coproc_env.h) on KMDF. The SMC asks for no memory of
 * the CPU's (its buffers are in its SRAM), so coproc_env_dma_alloc() and
 * coproc_env_dma_free() are not here; nor is coproc_env_udelay(), which the layer does not
 * call.
 */

#include <stdarg.h>

#include "smc.h"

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

void smc_lock(PSMC_DEVICE d)
{
    WdfInterruptAcquireLock(d->env.irq);
}

void smc_unlock(PSMC_DEVICE d)
{
    WdfInterruptReleaseLock(d->env.irq);
}

/*
 * Gives the lock up and sleeps until the DPC says an interrupt came or usec ran out,
 * whichever is first. Called only at PASSIVE_LEVEL. The kernel's timers do not go below
 * its clock tick, so this can sleep much longer than asked: what it returns is the time
 * that really went by.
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
    return us ? (uint32_t)(us < MAXULONG ? us : MAXULONG) : 1;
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

/*
 * A line to an attached kernel debugger, prefixed "smc: ". DbgPrintEx may be called at
 * any IRQL up to DIRQL as long as the format has no Unicode conversions.
 */
static void smc_vlog(const char *fmt, va_list ap)
{
    char line[200];
    size_t n = 0;

    while (fmt[n] && n < sizeof(line) - 2) {
        line[n] = fmt[n];
        n++;
    }
    line[n] = '\n';
    line[n + 1] = '\0';
    vDbgPrintExWithPrefix("smc: ", DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL, line, ap);
}

void smc_log(const char *fmt, ...)
{
    va_list ap;

    va_start(ap, fmt);
    smc_vlog(fmt, ap);
    va_end(ap);
}

void coproc_env_log(struct coproc_env *env, const char *fmt, ...)
{
    va_list ap;

    UNREFERENCED_PARAMETER(env);
    va_start(ap, fmt);
    smc_vlog(fmt, ap);
    va_end(ap);
}
