/* SPDX-License-Identifier: MIT */
/*
 * What code that drives an Apple coprocessor needs from the environment it runs in: the
 * coprocessor layer (this directory) and the drivers built on it. Each environment
 * implements every function below in its own C file: the disk driver, the firmware, the
 * MTP and SMC drivers. Calls arrive one at a time: the environment makes sure that only
 * one thread is inside the code that uses it at any moment (SiliconNT findings/0071).
 */
#ifndef COPROC_ENV_H
#define COPROC_ENV_H

#include <stdbool.h>
#include <stddef.h>
#if defined(_MSC_VER) && defined(_KERNEL_MODE)
/*
 * The WDK's kernel headers come with no <stdint.h>, and MSVC's own pulls in
 * <vcruntime.h>, which does not go with the kernel's <vadefs.h>.
 */
typedef unsigned __int8 uint8_t;
typedef unsigned __int16 uint16_t;
typedef unsigned __int32 uint32_t;
typedef unsigned __int64 uint64_t;
typedef __int8 int8_t;
typedef __int16 int16_t;
typedef __int32 int32_t;
typedef __int64 int64_t;
#else
#include <stdint.h>
#endif

/* Defined by the environment. The code only stores the pointers and hands them back. */
struct coproc_env;
struct coproc_regs; /* one register range of the device */

/*
 * Register access. The offset counts from the start of the range and is aligned to the
 * access size. A 64-bit access is one single 64-bit access, not two 32-bit ones.
 */
uint32_t coproc_env_read32(struct coproc_regs *regs, uint32_t offset);
void coproc_env_write32(struct coproc_regs *regs, uint32_t offset, uint32_t value);
uint64_t coproc_env_read64(struct coproc_regs *regs, uint32_t offset);
void coproc_env_write64(struct coproc_regs *regs, uint32_t offset, uint64_t value);

/*
 * Memory a device reads or writes.
 *
 * coproc_env_dma_alloc() gives a block that is physically contiguous, starts at a
 * physical address aligned to 16 KiB, is filled with zeros, and is coherent between the
 * CPU and the device without cache maintenance (not cached). The CPU address is at least
 * 8-byte aligned. Only aligned 32-bit and 64-bit accesses are made to it (findings/0071).
 * The code never derives one address from the other.
 *
 * The code calls these two only where its own state is consistent, so an environment may
 * give up its lock around them.
 */
struct coproc_dma {
    void *va;       /* CPU address */
    uint64_t dva;   /* the address a device reaches it at with no IOMMU in between */
    size_t size;    /* bytes, as asked for */
    void *env_priv; /* the environment's own bookkeeping; the code does not touch it */
};

bool coproc_env_dma_alloc(struct coproc_env *env, size_t size, struct coproc_dma *dma);
void coproc_env_dma_free(struct coproc_env *env, struct coproc_dma *dma);

/* Spins for at least usec microseconds and gives nothing up. */
void coproc_env_udelay(struct coproc_env *env, uint32_t usec);

/*
 * Pauses while the code waits for a coprocessor or a device, for about usec microseconds.
 * Called only from the calls that are said to wait, at points where the code's state is
 * consistent: the environment may give up its lock, let its interrupt handler and DPC
 * run, and take the lock again before returning.
 *
 * Returns the microseconds the environment counts as gone by, at least 1. The code takes
 * that from its timeout and never reads a clock itself. Returning usec is always right;
 * an environment that wakes early on an interrupt and can tell how long it really waited
 * may return less.
 */
uint32_t coproc_env_wait(struct coproc_env *env, uint32_t usec);

/*
 * Barriers between memory a device shares and the device's registers (m1n1's dma_wmb()
 * and dma_rmb()).
 * coproc_env_wmb(): writes to device memory before it are visible to the device before
 *                   any register write after it.
 * coproc_env_rmb(): reads of device memory after it see what the device wrote before the
 *                   reads (of registers or device memory) before it.
 */
void coproc_env_wmb(struct coproc_env *env);
void coproc_env_rmb(struct coproc_env *env);

/*
 * One line of log, without the trailing newline. Only these conversions are used: %s, %d,
 * %u, %x, %02x, %08x, %llu, %llx, %016llx; 64-bit values are always passed as unsigned
 * long long.
 */
#if defined(__GNUC__)
__attribute__((format(printf, 2, 3)))
#endif
void coproc_env_log(struct coproc_env *env, const char *fmt, ...);

#endif
