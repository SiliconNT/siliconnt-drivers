/* SPDX-License-Identifier: MIT */
/*
 * The core's environment on Windows: ans_env.h and coproc_env.h, implemented with
 * Storport. The locking rules are in adapter.h; what Storport gives: SiliconNT
 * findings/0071.
 */

#include "adapter.h"

/*
 * Memory for the device is aligned to 16 KiB, as m1n1 aligns it (findings/0072);
 * StorPortAllocateDmaMemory aligns to a page only (findings/0071), so each block is this
 * much larger.
 */
#define DMA_ALIGN 0x4000u
#define DMA_EXTRA (DMA_ALIGN - PAGE_SIZE)

/* --------------------------------------------------------------------------------- */
/* Registers                                                                           */

struct coproc_regs *ans_env_regs(struct coproc_env *env, enum ans_region rgn)
{
    return &env->regs[rgn];
}

uint32_t coproc_env_read32(struct coproc_regs *regs, uint32_t offset)
{
    return StorPortReadRegisterUlong(regs->dev, (PULONG)(regs->base + offset));
}

void coproc_env_write32(struct coproc_regs *regs, uint32_t offset, uint32_t value)
{
    StorPortWriteRegisterUlong(regs->dev, (PULONG)(regs->base + offset), value);
}

uint64_t coproc_env_read64(struct coproc_regs *regs, uint32_t offset)
{
    return StorPortReadRegisterUlong64(regs->dev, (PULONG64)(regs->base + offset));
}

void coproc_env_write64(struct coproc_regs *regs, uint32_t offset, uint64_t value)
{
    StorPortWriteRegisterUlong64(regs->dev, (PULONG64)(regs->base + offset), value);
}

/* --------------------------------------------------------------------------------- */
/* The lock                                                                            */

void ans_env_enter(struct coproc_env *env)
{
    StorPortAcquireSpinLock(env->dev, InterruptLock, NULL, &env->lock);
}

void ans_env_leave(struct coproc_env *env)
{
    StorPortReleaseSpinLock(env->dev, &env->lock);
}

/* --------------------------------------------------------------------------------- */
/* Memory for the device                                                               */

/* Zeroes the first size bytes of a block with aligned 64-bit writes. */
static void zero(void *va, size_t size)
{
    volatile ULONGLONG *p = va;

    for (size_t i = 0; i < (size + 7) / 8; i++)
        p[i] = 0;
}

/*
 * The crash dump's copy allocates nothing: it hands out again what the core gave back,
 * the smallest block that is large enough (ans_env.h).
 */
static bool pool_take(struct coproc_env *env, size_t size, struct coproc_dma *dma)
{
    struct ans_pooled *best = NULL;

    for (ULONG i = 0; i < ANS_DUMP_POOL; i++) {
        struct ans_pooled *p = &env->pool[i];

        if (p->dma.va && !p->in_use && p->dma.size >= size &&
            (!best || p->dma.size < best->dma.size))
            best = p;
    }
    if (!best) {
        ans_log("env: no device memory of 0x%llx bytes left to use again",
                (unsigned long long)size);
        return false;
    }
    best->in_use = true;
    zero(best->dma.va, size);
    *dma = best->dma;
    dma->size = size;
    return true;
}

/* The block keeps the size it was first allocated with. */
static void pool_give(struct coproc_env *env, const struct coproc_dma *dma)
{
    struct ans_pooled *empty = NULL;

    for (ULONG i = 0; i < ANS_DUMP_POOL; i++) {
        struct ans_pooled *p = &env->pool[i];

        if (p->dma.va == dma->va) {
            p->in_use = false;
            return;
        }
        if (!p->dma.va && !empty)
            empty = p;
    }
    empty->dma = *dma;
    empty->in_use = false;
}

/*
 * StorPortAllocateDmaMemory, not cached: physically contiguous, and its physical address is
 * the device address (no IOMMU is described to Windows). The aligned part of the block is
 * handed out; env_priv keeps the address the allocation really starts at. Not zeroed by
 * Storport: zeroed here, before the lock is taken back, because uncached writes are slow.
 */
bool coproc_env_dma_alloc(struct coproc_env *env, size_t size, struct coproc_dma *dma)
{
    PHYSICAL_ADDRESS low, high, boundary, pa;
    PVOID va = NULL;
    SIZE_T whole;
    ULONGLONG skip;
    ULONG status;

    if (env->dump)
        return pool_take(env, size, dma);
    whole = ((size + PAGE_SIZE - 1) & ~(SIZE_T)(PAGE_SIZE - 1)) + DMA_EXTRA;
    low.QuadPart = 0;
    high.QuadPart = -1;
    boundary.QuadPart = 0;
    pa.QuadPart = 0;
    ans_env_leave(env);
    status = StorPortAllocateDmaMemory(env->dev, whole, low, high, boundary, MmNonCached,
                                       MM_ANY_NODE_OK, &va, &pa);
    skip = ((ULONGLONG)pa.QuadPart + DMA_ALIGN - 1) / DMA_ALIGN * DMA_ALIGN -
           (ULONGLONG)pa.QuadPart;
    if (status == STOR_STATUS_SUCCESS)
        zero((PUCHAR)va + skip, size);
    ans_env_enter(env);
    if (status != STOR_STATUS_SUCCESS) {
        ans_log("env: StorPortAllocateDmaMemory of 0x%llx bytes failed (0x%x)",
                (unsigned long long)whole, status);
        return false;
    }

    dma->va = (PUCHAR)va + skip;
    dma->dva = (ULONGLONG)pa.QuadPart + skip;
    dma->size = size;
    dma->env_priv = va;
    return true;
}

void coproc_env_dma_free(struct coproc_env *env, struct coproc_dma *dma)
{
    PHYSICAL_ADDRESS pa;
    PVOID va = dma->env_priv;
    SIZE_T whole;

    if (env->dump) {
        pool_give(env, dma);
        return;
    }
    whole = ((dma->size + PAGE_SIZE - 1) & ~(SIZE_T)(PAGE_SIZE - 1)) + DMA_EXTRA;
    pa.QuadPart = (LONGLONG)(dma->dva - (ULONGLONG)((PUCHAR)dma->va - (PUCHAR)va));
    ans_env_leave(env);
    StorPortFreeDmaMemory(env->dev, va, whole, MmNonCached, pa);
    ans_env_enter(env);
}

/* --------------------------------------------------------------------------------- */
/* Waiting, barriers, log                                                              */

void coproc_env_udelay(struct coproc_env *env, uint32_t usec)
{
    UNREFERENCED_PARAMETER(env);
    StorPortStallExecution(usec);
}

static ULONGLONG now_ticks(struct coproc_env *env)
{
    LARGE_INTEGER t;

    t.QuadPart = 0;
    StorPortQueryPerformanceCounter(env->dev, NULL, &t);
    return (ULONGLONG)t.QuadPart;
}

/*
 * Gives the lock up and sleeps until the DPC says an interrupt came (it sets the
 * event every time) or usec ran out, whichever is first. The kernel's timers do not
 * go below its clock tick, so this can sleep much longer than asked: what it returns
 * is the time that really went by, from the performance counter. The crash dump's copy
 * spins: nothing else runs, and the core polls between waits.
 */
uint32_t coproc_env_wait(struct coproc_env *env, uint32_t usec)
{
    LARGE_INTEGER timeout;
    ULONGLONG t0, us;

    if (env->dump) {
        StorPortStallExecution(usec);
        return usec;
    }
    t0 = now_ticks(env);
    env->waiting = true; /* the interrupt handler queues the DPC that wakes this */
    ans_env_leave(env);
    timeout.QuadPart = -10 * (LONGLONG)usec;
    StorPortWaitForSingleObject(env->dev, &env->wake, FALSE, &timeout);
    ans_env_enter(env);
    env->waiting = false;
    us = (now_ticks(env) - t0) * 1000000ull / (ULONGLONG)env->freq.QuadPart;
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
    ans_vlog(fmt, ap);
    va_end(ap);
}
